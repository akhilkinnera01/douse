package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// policyDigest is the hex SHA-256 that douse reports for a policy file with
// body.
func policyDigest(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// jsonEvent returns the first JSON log line on stderr whose event is event,
// decoded into v.
func jsonEvent(t *testing.T, stderr, event string, v any) {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		var rec struct {
			Event string `json:"event"`
		}
		line = strings.TrimSpace(line)
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Event != event {
			continue
		}
		if err := json.Unmarshal([]byte(line), v); err != nil {
			t.Fatalf("decode %s event: %v\n%s", event, err, line)
		}
		return
	}
	t.Fatalf("no %s event on stderr:\n%s", event, stderr)
}

func TestCLILockdiffNamesThePolicyFile(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	head := filepath.Join(dir, "head.json")
	writeTestFile(t, base, approvalsLockfile(false))
	writeTestFile(t, head, approvalsLockfile(false))
	body := `{"blocked_packages":["left-pad"]}` + "\n"
	policyPath := filepath.Join(dir, "douse-policy.json")
	writeTestFile(t, policyPath, body)
	want := policy.Source{Path: policyPath, SHA256: policyDigest(body)}

	rep, err := lockdiffJSON(t, base, head, "--policy", policyPath)
	if exitCode(err) != 0 || rep.Policy == nil || *rep.Policy != want {
		t.Fatalf("lockdiff --policy: exit %d, policy %+v, want %+v", exitCode(err), rep.Policy, want)
	}
	out, err := runCLI(t, "lockdiff", "--offline", base, head, "--policy", policyPath)
	if wantLine := "Policy: " + policyPath + ", sha256 " + want.SHA256 + "\n"; err != nil || !strings.Contains(out, wantLine) {
		t.Fatalf("expected %q in the text report (%v):\n%s", wantLine, err, out)
	}
	out, err = runCLI(t, "lockdiff", "--offline", "--markdown", base, head, "--policy", policyPath)
	if wantLine := "Policy: `" + policyPath + "` · sha256: `" + want.SHA256 + "`  \n"; err != nil || !strings.Contains(out, wantLine) {
		t.Fatalf("expected %q in the markdown report (%v):\n%s", wantLine, err, out)
	}

	// A check without a policy file names none.
	rep, err = lockdiffJSON(t, base, head)
	if exitCode(err) != 0 || rep.Policy != nil {
		t.Fatalf("lockdiff without --policy: exit %d, policy %+v", exitCode(err), rep.Policy)
	}
	if out, _ := runCLI(t, "lockdiff", "--offline", base, head); strings.Contains(out, "Policy:") {
		t.Fatalf("a check without a policy file printed one:\n%s", out)
	}
}

func TestCLIRunNamesThePolicyFile(t *testing.T) {
	body := `{"profile":"balanced","blocked_packages":["left-pad"]}`
	policyPath := filepath.Join(t.TempDir(), "douse-policy.json")
	writeTestFile(t, policyPath, body)
	want := policy.Source{Path: policyPath, SHA256: policyDigest(body)}

	runNoop := func(t *testing.T, extra ...string) string {
		t.Helper()
		t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
		args := append([]string{"run", "--data-dir", t.TempDir(), "--osv=false", "--policy", policyPath}, extra...)
		args = append(args, "--", os.Args[0], "-test.run=^TestHelperUXChildProcess$")
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("douse run %v: %v\nstderr:\n%s", extra, err, errBuf.String())
		}
		return errBuf.String()
	}

	stderr := runNoop(t, "--log-format", "json")
	var started struct {
		Policy policy.Source `json:"policy"`
	}
	jsonEvent(t, stderr, "policy_file", &started)
	var summary struct {
		Policy *policy.Source `json:"policy"`
	}
	jsonEvent(t, stderr, "run_summary", &summary)
	if started.Policy != want || summary.Policy == nil || *summary.Policy != want {
		t.Fatalf("policy at startup %+v and in the run summary %+v, want %+v", started.Policy, summary.Policy, want)
	}
	if wantLine := "[douse] Policy: " + policyPath + ", sha256 " + want.SHA256 + "\n"; !strings.Contains(runNoop(t), wantLine) {
		t.Fatalf("expected %q on stderr", wantLine)
	}
}

// douse start prints the policy file it enforces with its startup line. The
// listen address is taken, so start returns right after that.
func TestCLIStartNamesThePolicyFile(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	body := `{"blocked_packages":["left-pad"]}`
	policyPath := filepath.Join(t.TempDir(), "douse-policy.json")
	writeTestFile(t, policyPath, body)

	var out, errBuf bytes.Buffer
	if err := run([]string{"start", "--data-dir", t.TempDir(), "--addr", busy.Addr().String(), "--osv=false", "--policy", policyPath}, &out, &errBuf); err == nil {
		t.Fatal("expected start to fail on an address that is taken")
	}
	if wantLine := "Policy: " + policyPath + ", sha256 " + policyDigest(body) + "\n"; !strings.Contains(out.String(), wantLine) {
		t.Fatalf("expected %q in the startup output:\n%s", wantLine, out.String())
	}
}

// pinnedPolicyPath is where the tests of --policy-ref commit the policy file.
const pinnedPolicyPath = ".github/douse-policy.json"

// policyRepo makes a git repository, as newApprovalsRepo does, with body
// committed on main as the policy file, and returns the repository and the
// commit.
func policyRepo(t *testing.T, body string) (repo, commit string) {
	t.Helper()
	repo = newApprovalsRepo(t)
	writeTestFile(t, filepath.Join(repo, filepath.FromSlash(pinnedPolicyPath)), body)
	runGitOrFail(t, repo, "add", pinnedPolicyPath)
	runGitOrFail(t, repo, "commit", "-q", "-m", "add the douse policy")
	return repo, gitOutput(t, repo, "rev-parse", "HEAD")
}

// pinnedLockdiff runs douse lockdiff with --json and returns its report, the
// exit code and the error.
func pinnedLockdiff(t *testing.T, args ...string) (lockdiff.Report, int, error) {
	t.Helper()
	out, err := runCLI(t, append([]string{"lockdiff", "--json"}, args...)...)
	var rep lockdiff.Report
	if out != "" {
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			t.Fatalf("decode lockdiff JSON: %v\n%s", jerr, out)
		}
	}
	return rep, exitCode(err), err
}

// TestCLILockdiffPolicyRefReadsTheCommittedPolicy checks that a change under
// review cannot loosen the policy it is checked with when the policy is read
// from a trusted revision: editing or deleting the working tree copy changes
// nothing.
func TestCLILockdiffPolicyRefReadsTheCommittedPolicy(t *testing.T) {
	srv, v1, _ := colorPadRegistry(t)
	committed := `{"blocked_packages":["color-pad"]}` + "\n"
	repo, commit := policyRepo(t, committed)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	head := filepath.Join(dir, "head.json")
	writeTestFile(t, base, `{"lockfileVersion":3,"packages":{"":{}}}`)
	writeTestFile(t, head, colorPadLockfile(srv.URL, "1.0.0", v1))
	online := []string{base, head, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--policy", pinnedPolicyPath}
	pinned := append(append([]string{}, online...), "--policy-ref", "main")
	want := policy.Source{Path: pinnedPolicyPath, Revision: "main", Commit: commit, SHA256: policyDigest(committed)}

	blocked := func(t *testing.T, what string) {
		t.Helper()
		rep, code, err := pinnedLockdiff(t, pinned...)
		if code != 1 || len(rep.Items) != 1 || rep.Items[0].Decision != model.DecisionQuarantine ||
			!strings.Contains(rep.Items[0].Reason, `policy blocklist pattern "color-pad"`) {
			t.Fatalf("%s: expected the committed policy to block color-pad, got exit %d (%v), %+v", what, code, err, rep.Items)
		}
		if rep.Policy == nil || *rep.Policy != want {
			t.Fatalf("%s: report policy = %+v, want %+v", what, rep.Policy, want)
		}
	}
	blocked(t, "unchanged working tree")

	// The change under review loosens the policy in its working tree. Read
	// from disk, the loosened copy lets color-pad in.
	writeTestFile(t, filepath.Join(repo, filepath.FromSlash(pinnedPolicyPath)), "{}\n")
	if rep, code, err := pinnedLockdiff(t, online...); code != 0 || len(rep.Items) != 1 || rep.Items[0].Decision == model.DecisionQuarantine {
		t.Fatalf("the loosened working tree copy should allow color-pad when read from disk: exit %d (%v), %+v", code, err, rep.Items)
	}
	blocked(t, "loosened working tree")

	// Deleting the file and its directory does not escape it either.
	if err := os.RemoveAll(filepath.Join(repo, ".github")); err != nil {
		t.Fatal(err)
	}
	blocked(t, "deleted working tree copy")

	out, err := runCLI(t, append([]string{"lockdiff"}, pinned...)...)
	if wantLine := "Policy: " + pinnedPolicyPath + " at main (" + commit[:12] + "), sha256 " + want.SHA256 + "\n"; exitCode(err) != 1 || !strings.Contains(out, wantLine) {
		t.Fatalf("expected %q in the text report (exit %d):\n%s", wantLine, exitCode(err), out)
	}
}

// TestCLIPolicyRefRefusesWhatItCannotRead checks that a policy that cannot
// be read from the revision stops the check, with exit 2, rather than
// leaving it to run without the policy.
func TestCLIPolicyRefRefusesWhatItCannotRead(t *testing.T) {
	repo, _ := policyRepo(t, `{"blocked_packages":["color-pad"]}`)
	// A symlink in place of a policy file, a file over the size cap, and a
	// policy with a field douse does not know.
	cmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	cmd.Stdin = strings.NewReader(pinnedPolicyPath)
	target, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+strings.TrimSpace(string(target))+",link.json")
	writeTestFile(t, filepath.Join(repo, "big.json"), "{}"+strings.Repeat(" ", maxPolicyFileBytes))
	writeTestFile(t, filepath.Join(repo, "loose.json"), `{"allow_everything":true}`)
	runGitOrFail(t, repo, "add", "big.json", "loose.json")
	runGitOrFail(t, repo, "commit", "-q", "-m", "add policies douse cannot use")
	commit := gitOutput(t, repo, "rev-parse", "HEAD")

	dir := t.TempDir()
	lockfile := filepath.Join(dir, "package-lock.json")
	writeTestFile(t, lockfile, approvalsLockfile(false))
	outside := filepath.Join(dir, "douse-policy.json")
	writeTestFile(t, outside, "{}")

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"ref without a policy", []string{"--policy-ref", "main"}, "--policy-ref names the revision to read the --policy file from, and needs --policy"},
		{"malformed ref", []string{"--policy", pinnedPolicyPath, "--policy-ref", "-main"}, `policy ref: invalid git ref "-main"`},
		{"unknown ref", []string{"--policy", pinnedPolicyPath, "--policy-ref", "no-such-ref"}, `policy: resolve git ref "no-such-ref"`},
		{"missing at the ref", []string{"--policy", "missing.json", "--policy-ref", "main"}, "policy: missing.json at main (" + commit[:12] + ") does not exist"},
		{"symlink", []string{"--policy", "link.json", "--policy-ref", "main"}, "policy: link.json at main (" + commit[:12] + ") is not a regular file"},
		{"too large", []string{"--policy", "big.json", "--policy-ref", "main"}, "policy: big.json at main (" + commit[:12] + ") is larger than the 4194304 bytes allowed"},
		{"unknown field", []string{"--policy", "loose.json", "--policy-ref", "main"}, "policy: decode loose.json at main (" + commit[:12] + "): "},
		{"outside a repository", []string{"--policy", outside, "--policy-ref", "main"}, "--policy-ref reads the policy file from git, and " + outside + " is not in a git repository"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, code, err := pinnedLockdiff(t, append([]string{"--offline", lockfile, lockfile}, tc.args...)...)
			if code != 2 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("lockdiff: exit %d, %v; want exit 2 and %q", code, err, tc.want)
			}
			// douse run and douse start refuse before they start anything.
			t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
			for _, args := range [][]string{
				append(append([]string{"run", "--data-dir", t.TempDir(), "--osv=false"}, tc.args...), "--", os.Args[0], "-test.run=^TestHelperUXChildProcess$"),
				append([]string{"start", "--data-dir", t.TempDir(), "--addr", "127.0.0.1:0", "--osv=false"}, tc.args...),
			} {
				var out, errBuf bytes.Buffer
				if err := run(args, &out, &errBuf); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(out.String(), "listening") {
					t.Fatalf("%s: %v (stdout %q); want an error with %q", args[0], err, out.String(), tc.want)
				}
			}
		})
	}
}

func TestCLIRunPolicyRefNamesTheRevision(t *testing.T) {
	committed := `{"blocked_packages":["color-pad"]}`
	_, commit := policyRepo(t, committed)
	t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
	var out, errBuf bytes.Buffer
	err := run([]string{"run", "--data-dir", t.TempDir(), "--osv=false", "--log-format", "json",
		"--policy", pinnedPolicyPath, "--policy-ref", "main", "--", os.Args[0], "-test.run=^TestHelperUXChildProcess$"}, &out, &errBuf)
	if err != nil {
		t.Fatalf("douse run: %v\nstderr:\n%s", err, errBuf.String())
	}
	var summary struct {
		Policy *policy.Source `json:"policy"`
	}
	jsonEvent(t, errBuf.String(), "run_summary", &summary)
	want := policy.Source{Path: pinnedPolicyPath, Revision: "main", Commit: commit, SHA256: policyDigest(committed)}
	if summary.Policy == nil || *summary.Policy != want {
		t.Fatalf("run summary policy = %+v, want %+v", summary.Policy, want)
	}
}

// TestCLIPolicyRefReadsACentralPolicyRepository checks that the policy file
// is read from the repository that holds it, such as a central policy
// repository checked out next to the project, pinned by commit.
func TestCLIPolicyRefReadsACentralPolicyRepository(t *testing.T) {
	newApprovalsRepo(t) // the project, and the current directory
	central := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(central); err == nil {
		central = resolved
	}
	runGitOrFail(t, central, "init", "-q")
	runGitOrFail(t, central, "config", "user.email", "policy-owner@example.com")
	runGitOrFail(t, central, "config", "user.name", "Policy Owner")
	runGitOrFail(t, central, "config", "commit.gpgsign", "false")
	first := `{"blocked_packages":["left-pad"]}`
	writeTestFile(t, filepath.Join(central, "npm", "douse-policy.json"), first)
	runGitOrFail(t, central, "add", "npm/douse-policy.json")
	runGitOrFail(t, central, "commit", "-q", "-m", "first policy")
	pinned := gitOutput(t, central, "rev-parse", "HEAD")
	writeTestFile(t, filepath.Join(central, "npm", "douse-policy.json"), `{"blocked_packages":["left-pad","color-pad"]}`)
	runGitOrFail(t, central, "commit", "-q", "-am", "second policy")

	lockfile := filepath.Join(t.TempDir(), "package-lock.json")
	writeTestFile(t, lockfile, approvalsLockfile(false))
	rep, code, err := pinnedLockdiff(t, "--offline", lockfile, lockfile,
		"--policy", filepath.Join(central, "npm", "douse-policy.json"), "--policy-ref", pinned)
	want := policy.Source{Path: "npm/douse-policy.json", Revision: pinned, Commit: pinned, SHA256: policyDigest(first)}
	if code != 0 || rep.Policy == nil || *rep.Policy != want {
		t.Fatalf("lockdiff: exit %d (%v), policy %+v, want %+v", code, err, rep.Policy, want)
	}
}

// TestCLIPolicySHA256PinsTheBytes checks that --policy-sha256 refuses any
// policy file but the one it names, read from disk or from a revision, as
// when a tag of a central policy repository has moved.
func TestCLIPolicySHA256PinsTheBytes(t *testing.T) {
	first := `{"blocked_packages":["color-pad"]}`
	repo, firstCommit := policyRepo(t, first)
	second := `{"blocked_packages":[]}`
	writeTestFile(t, filepath.Join(repo, filepath.FromSlash(pinnedPolicyPath)), second)
	runGitOrFail(t, repo, "commit", "-q", "-am", "empty the blocklist")
	runGitOrFail(t, repo, "tag", "policy-v1", firstCommit)
	lockfile := filepath.Join(t.TempDir(), "package-lock.json")
	writeTestFile(t, lockfile, approvalsLockfile(false))
	check := []string{"--offline", lockfile, lockfile, "--policy", pinnedPolicyPath}

	// The digest of the file read, in either case, passes.
	for _, args := range [][]string{
		{"--policy-sha256", policyDigest(second)},
		{"--policy-sha256", strings.ToUpper(policyDigest(second))},
		{"--policy-ref", "policy-v1", "--policy-sha256", policyDigest(first)},
	} {
		rep, code, err := pinnedLockdiff(t, append(append([]string{}, check...), args...)...)
		if code != 0 || rep.Policy == nil || rep.Policy.SHA256 != strings.ToLower(args[len(args)-1]) {
			t.Fatalf("%v: exit %d (%v), policy %+v", args, code, err, rep.Policy)
		}
	}

	// The tag moves to the commit that empties the blocklist: the pinned
	// digest no longer matches, and the check stops.
	runGitOrFail(t, repo, "tag", "-f", "policy-v1", "HEAD")
	secondCommit := gitOutput(t, repo, "rev-parse", "HEAD")
	moved := "policy: " + pinnedPolicyPath + " at policy-v1 (" + secondCommit[:12] + ") has SHA-256 " + policyDigest(second) +
		", not the " + policyDigest(first) + " that --policy-sha256 pins"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"moved tag", []string{"--policy", pinnedPolicyPath, "--policy-ref", "policy-v1", "--policy-sha256", policyDigest(first)}, moved},
		{"edited file", []string{"--policy", pinnedPolicyPath, "--policy-sha256", policyDigest(first)},
			"policy: " + pinnedPolicyPath + " has SHA-256 " + policyDigest(second) + ", not the " + policyDigest(first) + " that --policy-sha256 pins"},
		{"short digest", []string{"--policy", pinnedPolicyPath, "--policy-sha256", policyDigest(first)[:63]}, "invalid --policy-sha256"},
		{"not hexadecimal", []string{"--policy", pinnedPolicyPath, "--policy-sha256", strings.Repeat("g", 64)}, "invalid --policy-sha256"},
		{"no policy", []string{"--policy-sha256", policyDigest(first)}, "--policy-sha256 pins the --policy file, and needs --policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, code, err := pinnedLockdiff(t, append([]string{"--offline", lockfile, lockfile}, tc.args...)...)
			if code != 2 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("lockdiff: exit %d, %v; want exit 2 and %q", code, err, tc.want)
			}
			t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
			for _, args := range [][]string{
				append(append([]string{"run", "--data-dir", t.TempDir(), "--osv=false"}, tc.args...), "--", os.Args[0], "-test.run=^TestHelperUXChildProcess$"),
				append([]string{"start", "--data-dir", t.TempDir(), "--addr", "127.0.0.1:0", "--osv=false"}, tc.args...),
			} {
				var out, errBuf bytes.Buffer
				if err := run(args, &out, &errBuf); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(out.String(), "listening") {
					t.Fatalf("%s: %v (stdout %q); want an error with %q", args[0], err, out.String(), tc.want)
				}
			}
		})
	}
}
