package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

// newApprovalsRepo makes a git repository with a commit on main and changes
// the current directory to it.
func newApprovalsRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	repo := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(repo); err == nil {
		repo = resolved
	}
	runGitOrFail(t, repo, "init", "-q")
	runGitOrFail(t, repo, "config", "user.email", "ada@example.com")
	runGitOrFail(t, repo, "config", "user.name", "Ada Reviewer")
	runGitOrFail(t, repo, "config", "commit.gpgsign", "false")
	writeTestFile(t, filepath.Join(repo, "README.md"), "app\n")
	runGitOrFail(t, repo, "add", "README.md")
	runGitOrFail(t, repo, "commit", "-q", "-m", "initial commit")
	runGitOrFail(t, repo, "branch", "-M", "main")
	t.Chdir(repo)
	return repo
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func runCLI(t *testing.T, args ...string) (stdout string, err error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	err = run(args, &out, &errBuf)
	return out.String(), err
}

func readTestApprovals(t *testing.T, path string) *approvals.File {
	t.Helper()
	f, err := readApprovalsFile(path)
	if err != nil || f == nil {
		t.Fatalf("read %s: %v (file %v)", path, err, f)
	}
	return f
}

func TestCLIApprovalsAddListRevoke(t *testing.T) {
	repo := newApprovalsRepo(t)
	file := filepath.Join(repo, approvals.DefaultPath)
	hookSRI := testSRI("hook-lib-1.0.1")
	hookHex := lockdiff.ParseIntegritySHA512(hookSRI)
	otherHex := lockdiff.ParseIntegritySHA512(testSRI("hook-lib-1.0.1-other"))

	// Run from a subdirectory: the file is still at the repository root.
	sub := filepath.Join(repo, "packages", "web")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)

	before := time.Now().UTC().Truncate(time.Second)
	out, err := runCLI(t, "approvals", "add", "hook-lib@1.0.1", "--sha512", hookSRI, "--reason", "Reviewed the postinstall script",
		"--ttl", "30d", "--reference", "https://example.com/review/7")
	if err != nil {
		t.Fatalf("approvals add: %v", err)
	}
	if !strings.Contains(out, "Approved hook-lib@1.0.1 in "+file+" (review_id="+model.ReviewID("hook-lib", "1.0.1", hookHex)) {
		t.Fatalf("unexpected output:\n%s", out)
	}
	f := readTestApprovals(t, file)
	e, ok := f.Find("hook-lib", "1.0.1")
	if !ok || e.SHA512 != hookHex || e.ApprovedBy != "Ada Reviewer" || e.Reason != "Reviewed the postinstall script" ||
		e.Reference != "https://example.com/review/7" || e.CreatedAt.Before(before) || e.ExpiresAt.Sub(e.CreatedAt) != 30*24*time.Hour {
		t.Fatalf("unexpected entry: %+v", e)
	}

	if _, err := runCLI(t, "approvals", "add", "@scope/aaa@2.0.0", "--sha512", strings.ToUpper(otherHex), "--reason", "Vendored fork",
		"--by", "Grace", "--expires", "2099-01-31"); err != nil {
		t.Fatalf("approvals add: %v", err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	f = readTestApprovals(t, file)
	if len(f.Approvals) != 2 || f.Approvals[0].Package != "@scope/aaa" || f.Approvals[1].Package != "hook-lib" {
		t.Fatalf("expected the entries sorted by package, got %+v", f.Approvals)
	}
	if e := f.Approvals[0]; e.SHA512 != otherHex || e.ApprovedBy != "Grace" || !e.ExpiresAt.Equal(time.Date(2099, 1, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected entry: %+v", e)
	}
	again, err := f.Marshal()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("expected the file to be written as Marshal writes it:\n%s\n%s", raw, again)
	}

	// Another digest for an approved release needs --replace.
	_, err = runCLI(t, "approvals", "add", "hook-lib@1.0.1", "--sha512", otherHex, "--reason", "Rebuilt")
	if err == nil || !strings.Contains(err.Error(), "pass --replace") {
		t.Fatalf("expected a refusal to replace the digest, got %v", err)
	}
	if now, _ := os.ReadFile(file); !bytes.Equal(now, raw) {
		t.Fatal("a refused add must leave the file as it was")
	}
	out, err = runCLI(t, "approvals", "add", "hook-lib@1.0.1", "--sha512", hookHex, "--reason", "Reviewed again", "--ttl", "48h")
	if err != nil || !strings.Contains(out, "Updated the approval of hook-lib@1.0.1") {
		t.Fatalf("expected the same digest to renew the approval, got %v:\n%s", err, out)
	}
	if e, _ := readTestApprovals(t, file).Find("hook-lib", "1.0.1"); e.Reason != "Reviewed again" || e.ExpiresAt.Sub(e.CreatedAt) != 48*time.Hour {
		t.Fatalf("unexpected renewed entry: %+v", e)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"hook-lib@1.0.2", "--sha512", hookHex}, "--reason is required"},
		{[]string{"hook-lib@1.0.2", "--sha512", hookHex, "--reason", "x", "--ttl", "1d", "--expires", "2099-01-01"}, "not both"},
		{[]string{"hook-lib@1.0.2", "--sha512", hookHex, "--reason", "x", "--expires", "2001-01-01"}, "not after now"},
		{[]string{"hook-lib@1.0.2", "--sha512", hookHex, "--reason", "x", "--ttl", "soon"}, "--ttl"},
		{[]string{"hook-lib@1.0.2", "--sha512", "abc", "--reason", "x"}, "--sha512"},
		{[]string{"hook-lib@latest", "--sha512", hookHex, "--reason", "x"}, "exact semver"},
		{[]string{"hook-lib@1.0.2", "--sha512", hookHex, "--reason", "line\nbreak"}, "reason"},
	} {
		if _, err := runCLI(t, append([]string{"approvals", "add"}, tc.args...)...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("approvals add %v: expected an error about %q, got %v", tc.args, tc.want, err)
		}
	}

	out, err = runCLI(t, "approvals", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		file + ": 2 approval(s)",
		"@scope/aaa@2.0.0 [" + model.ReviewID("@scope/aaa", "2.0.0", otherHex) + "] sha512=" + otherHex[:12] + " by Grace, expires 2099-01-31T00:00:00Z: Vendored fork",
		"hook-lib@1.0.1 [" + model.ReviewID("hook-lib", "1.0.1", hookHex) + "] sha512=" + hookHex[:12] + " by Ada Reviewer, expires ",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in:\n%s", want, out)
		}
	}
	out, err = runCLI(t, "approvals", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Source    string `json:"source"`
		Found     bool   `json:"found"`
		Approvals []struct {
			Package  string `json:"package"`
			ReviewID string `json:"review_id"`
			Expired  bool   `json:"expired"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("decode list JSON: %v\n%s", err, out)
	}
	if !listed.Found || listed.Source != file || len(listed.Approvals) != 2 || listed.Approvals[1].ReviewID != model.ReviewID("hook-lib", "1.0.1", hookHex) {
		t.Fatalf("unexpected list: %+v", listed)
	}

	out, err = runCLI(t, "approvals", "revoke", model.ReviewID("hook-lib", "1.0.1", hookHex))
	if err != nil || !strings.Contains(out, "Revoked the approval of hook-lib@1.0.1 (sha512="+hookHex+")") {
		t.Fatalf("revoke by review ID: %v\n%s", err, out)
	}
	if _, err := runCLI(t, "approvals", "revoke", "hook-lib@1.0.1"); err == nil || !strings.Contains(err.Error(), "holds no approval of hook-lib@1.0.1") {
		t.Fatalf("expected revoking twice to fail, got %v", err)
	}
	if _, err := runCLI(t, "approvals", "revoke", "@scope/aaa@2.0.0"); err != nil {
		t.Fatal(err)
	}
	if f := readTestApprovals(t, file); len(f.Approvals) != 0 {
		t.Fatalf("expected an empty file, got %+v", f.Approvals)
	}
}

func TestCLIApprovalsAddFromReviewID(t *testing.T) {
	newApprovalsRepo(t)
	dataDir := t.TempDir()
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	sha := lockdiff.ParseIntegritySHA512(testSRI("hook-lib-2.0.0"))
	if err := st.PutDecision(model.DecisionRecord{Package: "hook-lib", Version: "2.0.0", SHA512: sha, State: model.TrustQuarantined, Quarantined: true, Reason: "install lifecycle hook introduced"}); err != nil {
		t.Fatal(err)
	}
	malSHA := lockdiff.ParseIntegritySHA512(testSRI("evil-2.0.0"))
	if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{Package: "evil", Version: "2.0.0", SHA512: malSHA, State: model.TrustQuarantined, Quarantined: true,
		Reason: "malware", MalwareAdvisories: []string{"MAL-2026-1"}}); err != nil {
		t.Fatal(err)
	}

	id := model.ReviewID("hook-lib", "2.0.0", sha)
	out, err := runCLI(t, "approvals", "add", id, "--reason", "Reviewed", "--data-dir", dataDir)
	if err != nil || !strings.Contains(out, "Resolved recorded SHA-512 for hook-lib@2.0.0") || !strings.Contains(out, "Approved hook-lib@2.0.0") {
		t.Fatalf("approvals add by review ID: %v\n%s", err, out)
	}
	if e, ok := readTestApprovals(t, approvals.DefaultPath).Find("hook-lib", "2.0.0"); !ok || e.SHA512 != sha {
		t.Fatalf("expected the recorded digest to be approved, got %+v", e)
	}
	if _, err := runCLI(t, "approvals", "add", id, "--reason", "Reviewed", "--sha512", malSHA, "--data-dir", dataDir); err == nil ||
		!strings.Contains(err.Error(), "does not name hook-lib@2.0.0") {
		t.Fatalf("expected a review ID and another digest to be refused, got %v", err)
	}
	if _, err := runCLI(t, "approvals", "add", "evil@2.0.0", "--reason", "Reviewed", "--data-dir", dataDir); err == nil ||
		!strings.Contains(err.Error(), "malware advisory") {
		t.Fatalf("expected a release with a malware advisory on record to be refused, got %v", err)
	}
}

// TestCLIApprovalsListAtARevision checks that approvals list --ref shows the
// file as a git revision holds it, which is what checks honor, rather than
// the working tree's copy.
func TestCLIApprovalsListAtARevision(t *testing.T) {
	repo := newApprovalsRepo(t)
	sha := lockdiff.ParseIntegritySHA512(testSRI("hook-lib-1.0.1"))
	if _, err := runCLI(t, "approvals", "add", "hook-lib@1.0.1", "--sha512", sha, "--reason", "Reviewed"); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", approvals.DefaultPath)
	runGitOrFail(t, repo, "commit", "-q", "-m", "approve hook-lib")
	commit := gitOutput(t, repo, "rev-parse", "HEAD")
	if _, err := runCLI(t, "approvals", "revoke", "hook-lib@1.0.1"); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI(t, "approvals", "list", "--ref", "main")
	if want := "douse-approvals.json at main (" + commit[:12] + "): 1 approval(s)\n  hook-lib@1.0.1 ["; err != nil || !strings.HasPrefix(out, want) {
		t.Fatalf("approvals list --ref main: %v, want %q in:\n%s", err, want, out)
	}
	out, err = runCLI(t, "approvals", "list")
	if want := filepath.Join(repo, approvals.DefaultPath) + ": 0 approval(s)\n"; err != nil || out != want {
		t.Fatalf("approvals list: %v, want %q, got:\n%s", err, want, out)
	}
	out, err = runCLI(t, "approvals", "list", "--ref", "HEAD~1")
	if want := "No project approvals: there is no douse-approvals.json at HEAD~1 ("; err != nil || !strings.HasPrefix(out, want) {
		t.Fatalf("approvals list --ref HEAD~1: %v, want %q in:\n%s", err, want, out)
	}
	if _, err := runCLI(t, "approvals", "list", "--ref", "no-such-branch"); err == nil || !strings.Contains(err.Error(), `resolve git ref "no-such-branch"`) {
		t.Fatalf("expected an unknown revision to be refused, got %v", err)
	}
}

// projectApprovedRelease records hook-lib@3.0.0 as allowed by a project
// approval, as the proxy does, and returns its digest and the approval's
// source.
func projectApprovedRelease(t *testing.T, st *store.Store, audit bool) (sha, source string) {
	t.Helper()
	sha = lockdiff.ParseIntegritySHA512(testSRI("hook-lib-3.0.0"))
	source = "douse-approvals.json at main (0123456789ab)"
	expires := time.Date(2099, 1, 31, 0, 0, 0, 0, time.UTC)
	reason := policy.ApprovedReason(&model.ApprovalRecord{ApprovedBy: "Ada Reviewer", ExpiresAt: &expires, Source: source}, sha)
	if err := st.PutDecision(model.DecisionRecord{Package: "hook-lib", Version: "3.0.0", SHA512: sha, State: model.TrustApproved,
		Reason: reason, ApprovalSource: source}); err != nil {
		t.Fatal(err)
	}
	if audit {
		if err := st.AppendAudit(model.AuditEvent{Package: "hook-lib", NewVersion: "3.0.0", SHA512: sha, Decision: model.DecisionAllowApproved,
			Reason: reason, ApprovalSource: source}); err != nil {
			t.Fatal(err)
		}
	}
	return sha, source
}

func explainJSON(t *testing.T, args ...string) explainEntry {
	t.Helper()
	out, err := runCLI(t, append([]string{"explain", "--json"}, args...)...)
	if err != nil {
		t.Fatalf("explain %v: %v", args, err)
	}
	var rep explainReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Entries) != 1 {
		t.Fatalf("decode explain JSON (%v):\n%s", err, out)
	}
	return rep.Entries[0]
}

func TestCLIExplainProjectApproval(t *testing.T) {
	for _, audit := range []bool{true, false} {
		dataDir := t.TempDir()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		sha, source := projectApprovedRelease(t, st, audit)
		e := explainJSON(t, "hook-lib@3.0.0", "--data-dir", dataDir)
		if e.Decision != model.DecisionAllowApproved || e.ApprovalSource != source || e.ApprovalStatus != "project approval in "+source ||
			e.RootCause != "project_approved" || e.ApproveCommand != "" ||
			!strings.Contains(e.NextStep, "allowed by the project approval in "+source+". To withdraw it, run `douse approvals revoke hook-lib@3.0.0`") {
			t.Fatalf("audit event %v: unexpected explain entry %+v", audit, e)
		}

		// A local approval of the release is shown beside the project's.
		expired := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		if err := st.PutApproval(model.ApprovalRecord{Package: "hook-lib", Version: "3.0.0", SHA512: sha, ApprovedBy: "Grace",
			ApprovedAt: expired.Add(-time.Hour), ExpiresAt: &expired}); err != nil {
			t.Fatal(err)
		}
		e = explainJSON(t, "hook-lib@3.0.0", "--data-dir", dataDir)
		want := "project approval in " + source + "; local approval expired (approved by Grace, expired " + expired.Format(time.RFC3339) + ")"
		if e.ApprovalStatus != want {
			t.Fatalf("audit event %v: approval status %q, want %q", audit, e.ApprovalStatus, want)
		}
		out, err := runCLI(t, "explain", "hook-lib@3.0.0", "--data-dir", dataDir)
		if err != nil || !strings.Contains(out, "\nApproval:   "+want+"\n") {
			t.Fatalf("audit event %v: expected the approval line in the text report (%v):\n%s", audit, err, out)
		}
	}
}

// TestCLIRevokeNamesTheProjectApproval checks that douse revoke, which edits
// the local ledger, says that it leaves a project approval standing.
func TestCLIRevokeNamesTheProjectApproval(t *testing.T) {
	dataDir := t.TempDir()
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	sha, source := projectApprovedRelease(t, st, true)
	note := "the project approval in " + source + " allowed hook-lib@3.0.0, and checks that read it keep honoring it: " +
		"run `douse approvals revoke hook-lib@3.0.0` in a change of its own to withdraw it"
	_, err = runCLI(t, "revoke", "hook-lib@3.0.0", "--data-dir", dataDir)
	if err == nil || err.Error() != "no local approval of hook-lib@3.0.0 to revoke: "+note {
		t.Fatalf("expected the refusal to name the project approval, got %v", err)
	}
	if rec, err := st.GetDecision("hook-lib", "3.0.0"); err != nil || rec.State != model.TrustApproved {
		t.Fatalf("a refused revoke must leave the record as it was: %+v, %v", rec, err)
	}

	if err := st.PutApproval(model.ApprovalRecord{Package: "hook-lib", Version: "3.0.0", SHA512: sha, ApprovedBy: "Grace"}); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "revoke", "hook-lib@3.0.0", "--data-dir", dataDir)
	if err != nil || out != "Revoked approval for hook-lib@3.0.0\nNote: "+note+".\n" {
		t.Fatalf("revoke: %v\n%s", err, out)
	}
	if rec, err := st.GetDecision("hook-lib", "3.0.0"); err != nil || rec.State != model.TrustRevoked || rec.ApprovalSource != "" {
		t.Fatalf("expected the release to be recorded as revoked: %+v, %v", rec, err)
	}
}
