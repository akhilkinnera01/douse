package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
)

// approvalsLockfile is a lockfile with plain@1.0.0 and, when withHook is
// set, hook-adder@1.0.0, which has an install script.
func approvalsLockfile(withHook bool) string {
	hook := ""
	if withHook {
		hook = `,
		"node_modules/hook-adder": {
			"version": "1.0.0",
			"resolved": "https://registry.npmjs.org/hook-adder/-/hook-adder-1.0.0.tgz",
			"integrity": "` + testSRI("hook-adder-1.0.0") + `",
			"hasInstallScript": true
		}`
	}
	return `{
	"lockfileVersion": 3,
	"packages": {
		"": {},
		"node_modules/plain": {
			"version": "1.0.0",
			"resolved": "https://registry.npmjs.org/plain/-/plain-1.0.0.tgz",
			"integrity": "` + testSRI("plain-1.0.0") + `"
		}` + hook + `
	}
}`
}

func lockdiffJSON(t *testing.T, args ...string) (*lockdiff.Report, error) {
	t.Helper()
	out, err := runCLI(t, append([]string{"lockdiff", "--offline", "--json"}, args...)...)
	var rep lockdiff.Report
	if out != "" {
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			t.Fatalf("decode lockdiff JSON: %v\n%s", jerr, out)
		}
	}
	return &rep, err
}

func exitCode(err error) int {
	var ec exitCodeError
	if errors.As(err, &ec) {
		return ec.code
	}
	if err != nil {
		return -1
	}
	return 0
}

// TestCLILockdiffProjectApprovalsComeFromTheBase checks that a change cannot
// approve its own dependencies: the approval it adds is reported, and is
// honored only once it is on the base revision.
func TestCLILockdiffProjectApprovalsComeFromTheBase(t *testing.T) {
	repo := newApprovalsRepo(t)
	hookHex := lockdiff.ParseIntegritySHA512(testSRI("hook-adder-1.0.0"))
	writeTestFile(t, filepath.Join(repo, "package-lock.json"), approvalsLockfile(false))
	runGitOrFail(t, repo, "add", "package-lock.json")
	runGitOrFail(t, repo, "commit", "-q", "-m", "add lockfile")

	// The dependency change approves the release it adds.
	runGitOrFail(t, repo, "checkout", "-q", "-b", "deps")
	writeTestFile(t, filepath.Join(repo, "package-lock.json"), approvalsLockfile(true))
	if _, err := runCLI(t, "approvals", "add", "hook-adder@1.0.0", "--sha512", hookHex, "--reason", "Reviewed the postinstall script"); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "package-lock.json", approvals.DefaultPath)
	runGitOrFail(t, repo, "commit", "-q", "-m", "add hook-adder and approve it")
	mainCommit := gitOutput(t, repo, "rev-parse", "main")
	depsCommit := gitOutput(t, repo, "rev-parse", "deps")
	mainSource := "douse-approvals.json at main (" + mainCommit[:12] + ")"
	pendingNote := "the project approval of SHA-512 " + hookHex[:12] + " in douse-approvals.json at deps (" + depsCommit[:12] +
		") is not honored until it is in " + mainSource

	rep, err := lockdiffJSON(t, "--base", "main", "--head", "deps")
	if exitCode(err) != 1 || len(rep.Items) != 1 || rep.Items[0].Decision != model.DecisionQuarantine || !strings.HasSuffix(rep.Items[0].Reason, "; "+pendingNote) {
		t.Fatalf("a change must not approve its own dependency: exit %d, %+v", exitCode(err), rep.Items)
	}
	if sum := rep.ProjectApprovals; sum == nil || sum.Found || sum.Source != mainSource || len(sum.Pending) != 1 || sum.Pending[0].Package != "hook-adder" {
		t.Fatalf("unexpected project approvals summary: %+v", rep.ProjectApprovals)
	}

	// The working tree is the change under review when --head is not given.
	rep, err = lockdiffJSON(t, "--base", "main")
	wantNote := "the project approval of SHA-512 " + hookHex[:12] + " in douse-approvals.json is not honored until it is in " + mainSource
	if exitCode(err) != 1 || len(rep.Items) != 1 || !strings.HasSuffix(rep.Items[0].Reason, "; "+wantNote) {
		t.Fatalf("expected the working tree's approval to be reported, not honored: exit %d, %+v", exitCode(err), rep.Items)
	}

	out, err := runCLI(t, "lockdiff", "--offline", "--markdown", "--base", "main", "--head", "deps")
	for _, want := range []string{
		"### Project Approvals\n\nNo approvals file at `" + mainSource + "`.",
		"| `hook-adder@1.0.0` | `" + hookHex[:12] + "` | `Ada Reviewer` |",
		"- `hook-adder@1.0.0`: this change approves it in `douse-approvals.json at deps (" + depsCommit[:12] + ")`, which applies once that approval is on `" + mainSource + "`",
	} {
		if exitCode(err) != 1 || !strings.Contains(out, want) {
			t.Fatalf("expected %q in the markdown report (exit %d):\n%s", want, exitCode(err), out)
		}
	}
	out, err = runCLI(t, "lockdiff", "--offline", "--base", "main", "--head", "deps")
	for _, want := range []string{
		"Project approvals: none, there is no " + mainSource,
		"  1 approval(s) in douse-approvals.json at deps (" + depsCommit[:12] + "), not honored until they are in " + mainSource + ":",
		"    hook-adder@1.0.0 sha512=" + hookHex[:12] + " by Ada Reviewer, expires ",
	} {
		if exitCode(err) != 1 || !strings.Contains(out, want) {
			t.Fatalf("expected %q in the text report (exit %d):\n%s", want, exitCode(err), out)
		}
	}

	// Merged on its own, the approval is honored for the dependency change.
	runGitOrFail(t, repo, "checkout", "-q", "main")
	runGitOrFail(t, repo, "checkout", "-q", "deps", "--", approvals.DefaultPath)
	runGitOrFail(t, repo, "commit", "-q", "-m", "approve hook-adder")
	mainCommit = gitOutput(t, repo, "rev-parse", "main")
	mainSource = "douse-approvals.json at main (" + mainCommit[:12] + ")"
	rep, err = lockdiffJSON(t, "--base", "main", "--head", "deps")
	if err != nil || !rep.Passed || rep.Items[0].Decision != model.DecisionAllowApproved || rep.Items[0].ApprovalSource != mainSource ||
		!strings.Contains(rep.Items[0].Reason, "approved by Ada Reviewer via SHA-512 override ("+hookHex[:12]+") from project approvals in "+mainSource) {
		t.Fatalf("expected the approval on main to be honored: %v, %+v", err, rep.Items)
	}
	if sum := rep.ProjectApprovals; sum == nil || !sum.Found || sum.Entries != 1 || len(sum.Pending) != 0 {
		t.Fatalf("unexpected project approvals summary: %+v", rep.ProjectApprovals)
	}
	out, err = runCLI(t, "approvals", "list", "--ref", "main")
	if err != nil || !strings.Contains(out, mainSource+": 1 approval(s)") || !strings.Contains(out, "hook-adder@1.0.0 [") {
		t.Fatalf("approvals list --ref main: %v\n%s", err, out)
	}

	// An empty --approvals-ref reads no approvals.
	rep, err = lockdiffJSON(t, "--base", "main", "--head", "deps", "--approvals-ref=")
	if exitCode(err) != 1 || rep.ProjectApprovals != nil || rep.Items[0].Decision != model.DecisionQuarantine {
		t.Fatalf("expected no approvals with an empty --approvals-ref: exit %d, %+v", exitCode(err), rep)
	}
	// Two lockfiles on disk are compared with approvals only from a revision.
	dir := t.TempDir()
	base, head := filepath.Join(dir, "base.json"), filepath.Join(dir, "head.json")
	writeTestFile(t, base, approvalsLockfile(false))
	writeTestFile(t, head, approvalsLockfile(true))
	if rep, err = lockdiffJSON(t, base, head); exitCode(err) != 1 || rep.ProjectApprovals != nil {
		t.Fatalf("expected no approvals without a revision: exit %d, %+v", exitCode(err), rep.ProjectApprovals)
	}
	if rep, err = lockdiffJSON(t, base, head, "--approvals-ref", "main"); err != nil || rep.Items[0].Decision != model.DecisionAllowApproved {
		t.Fatalf("expected --approvals-ref to honor main's approvals: %v, %+v", err, rep.Items)
	}
	if _, err = runCLI(t, "lockdiff", "--offline", base, head, "--approvals", approvals.DefaultPath); exitCode(err) != 2 ||
		!strings.Contains(err.Error(), "--approvals needs a git revision") {
		t.Fatalf("expected --approvals without a revision to be refused, got %v", err)
	}
}

func TestCLILockdiffRefusesABrokenTrustedApprovalsFile(t *testing.T) {
	repo := newApprovalsRepo(t)
	writeTestFile(t, filepath.Join(repo, "package-lock.json"), approvalsLockfile(false))
	runGitOrFail(t, repo, "add", "package-lock.json")
	runGitOrFail(t, repo, "commit", "-q", "-m", "add lockfile")
	writeTestFile(t, filepath.Join(repo, "package-lock.json"), approvalsLockfile(true))

	cases := []struct {
		name  string
		setup func(t *testing.T)
		want  string
	}{
		{"malformed", func(t *testing.T) {
			writeTestFile(t, filepath.Join(repo, approvals.DefaultPath), `{"schema_version": 1, "approvals": [}`)
		}, "douse-approvals.json at broken ("},
		{"unknown key", func(t *testing.T) {
			writeTestFile(t, filepath.Join(repo, approvals.DefaultPath), `{"schema_version": 1, "approvals": [], "trust_all": true}`)
		}, "trust_all"},
		{"symlink", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("symlinks need privileges on Windows")
			}
			if err := os.Symlink("README.md", filepath.Join(repo, approvals.DefaultPath)); err != nil {
				t.Skip(err)
			}
		}, "is not a regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runGitOrFail(t, repo, "checkout", "-q", "-B", "broken", "main")
			tc.setup(t)
			runGitOrFail(t, repo, "add", approvals.DefaultPath)
			runGitOrFail(t, repo, "commit", "-q", "-m", "break the approvals file")
			_, err := runCLI(t, "lockdiff", "--offline", "--base", "broken", "--lockfile", "package-lock.json")
			if exitCode(err) != 2 || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected an operational error naming %q, got exit %d: %v", tc.want, exitCode(err), err)
			}
			runGitOrFail(t, repo, "rm", "-q", "--cached", approvals.DefaultPath)
			if err := os.Remove(filepath.Join(repo, approvals.DefaultPath)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCLIProxyApprovalsNeedARevision(t *testing.T) {
	newApprovalsRepo(t)
	_, err := runCLI(t, "run", "--approvals", approvals.DefaultPath, "--", "true")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "--approvals needs --approvals-ref") {
		t.Fatalf("expected --approvals without --approvals-ref to be refused, got %v", err)
	}
	_, err = runCLI(t, "run", "--approvals-ref", "no-such-branch", "--", "true")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), `resolve git ref "no-such-branch"`) {
		t.Fatalf("expected an unknown revision to be refused, got %v", err)
	}
	if _, err = runCLI(t, "start", "--approvals-ref", "--all"); err == nil || !strings.Contains(err.Error(), "must not start with '-'") {
		t.Fatalf("expected an option-like revision to be refused, got %v", err)
	}
}

func TestCLILockdiffApprovalsAtAnotherPath(t *testing.T) {
	repo := newApprovalsRepo(t)
	hookHex := lockdiff.ParseIntegritySHA512(testSRI("hook-adder-1.0.0"))
	lock := filepath.Join("apps", "web", "package-lock.json")
	file := filepath.Join("apps", "web", approvals.DefaultPath)
	writeTestFile(t, filepath.Join(repo, lock), approvalsLockfile(false))
	if _, err := runCLI(t, "approvals", "add", "hook-adder@1.0.0", "--sha512", hookHex, "--reason", "Reviewed", "--file", file); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", ".")
	runGitOrFail(t, repo, "commit", "-q", "-m", "add the web app")
	writeTestFile(t, filepath.Join(repo, lock), approvalsLockfile(true))
	commit := gitOutput(t, repo, "rev-parse", "main")

	rep, err := lockdiffJSON(t, "--base", "main", "--lockfile", lock, "--approvals", file)
	if err != nil || rep.Items[0].ApprovalSource != "apps/web/douse-approvals.json at main ("+commit[:12]+")" {
		t.Fatalf("expected the approval in apps/web to be honored: %v, %+v", err, rep.Items)
	}
	rep, err = lockdiffJSON(t, "--base", "main", "--lockfile", lock)
	if exitCode(err) != 1 || rep.ProjectApprovals == nil || rep.ProjectApprovals.Found {
		t.Fatalf("expected the default file at the repository root, which does not exist: exit %d, %+v", exitCode(err), rep.ProjectApprovals)
	}
	outside := filepath.Join(t.TempDir(), approvals.DefaultPath)
	if _, err := runCLI(t, "lockdiff", "--offline", "--base", "main", "--lockfile", lock, "--approvals", outside); exitCode(err) != 2 ||
		!strings.Contains(err.Error(), "is outside git repository") {
		t.Fatalf("expected a file outside the repository to be refused, got %v", err)
	}
}
