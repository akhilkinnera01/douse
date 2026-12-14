package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
