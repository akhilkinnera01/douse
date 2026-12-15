package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// writePolicyTestFile writes body to name under dir and returns its path.
func writePolicyTestFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runLockdiffJSON runs lockdiff with --json and returns its report and exit
// code (0 when it returned no error).
func runLockdiffJSON(t *testing.T, args ...string) (lockdiff.Report, int) {
	t.Helper()
	var out, errBuf bytes.Buffer
	err := run(append(append([]string{"lockdiff"}, args...), "--json"), &out, &errBuf)
	code := 0
	if err != nil {
		var ec exitCodeError
		if !errors.As(err, &ec) {
			t.Fatalf("lockdiff %v: %v (stderr=%s)", args, err, errBuf.String())
		}
		code = ec.code
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("lockdiff %v: decode report (exit %d, stderr=%s): %v", args, code, errBuf.String(), err)
	}
	return rep, code
}

func TestCLILockdiffAppliesPolicyFileProfile(t *testing.T) {
	dir := t.TempDir()
	basePath := writePolicyTestFile(t, dir, "base.json", `{"lockfileVersion":3,"packages":{"":{}}}`)
	// An added release whose lockfile entry has no sha512 integrity warns
	// under balanced and quarantines under strict.
	headPath := writePolicyTestFile(t, dir, "head.json", `{"lockfileVersion":3,"packages":{"":{},
		"node_modules/pkg-a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.0.tgz"}}}`)
	strictPolicy := writePolicyTestFile(t, dir, "strict.json", `{"profile":"strict"}`)

	rep, code := runLockdiffJSON(t, basePath, headPath, "--offline", "--policy", strictPolicy)
	if code != 1 || rep.Profile != policy.ProfileStrict || rep.Quarantined != 1 || rep.Passed {
		t.Fatalf("policy file strict: exit=%d profile=%q quarantined=%d passed=%v, want exit 1 under strict",
			code, rep.Profile, rep.Quarantined, rep.Passed)
	}

	// An explicit --profile still replaces the file's profile.
	rep, code = runLockdiffJSON(t, basePath, headPath, "--offline", "--policy", strictPolicy, "--profile", "balanced")
	if code != 0 || rep.Profile != policy.ProfileBalanced || rep.Warned != 1 || !rep.Passed {
		t.Fatalf("explicit --profile balanced: exit=%d profile=%q warned=%d passed=%v, want exit 0 under balanced",
			code, rep.Profile, rep.Warned, rep.Passed)
	}

	// The text header names the profile in force.
	var out, errBuf bytes.Buffer
	_ = run([]string{"lockdiff", basePath, headPath, "--offline", "--policy", strictPolicy}, &out, &errBuf)
	if !strings.Contains(out.String(), "profile=strict") {
		t.Fatalf("text header does not name the policy file's profile:\n%s", out.String())
	}
}

func TestCLIRunSummaryReportsPolicyFileProfile(t *testing.T) {
	dir := t.TempDir()
	auditPolicy := writePolicyTestFile(t, dir, "audit.json", `{"profile":"audit-only"}`)

	runNoop := func(t *testing.T, extra ...string) string {
		t.Helper()
		t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
		args := append([]string{"run", "--data-dir", t.TempDir(), "--osv=false", "--policy", auditPolicy}, extra...)
		args = append(args, "--", os.Args[0], "-test.run=^TestHelperUXChildProcess$")
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("douse run %v: %v\nstderr:\n%s", extra, err, errBuf.String())
		}
		return errBuf.String()
	}
	summaryProfile := func(t *testing.T, stderr string) string {
		t.Helper()
		for _, line := range strings.Split(stderr, "\n") {
			var rec struct {
				Event   string `json:"event"`
				Profile string `json:"profile"`
			}
			if json.Unmarshal([]byte(strings.TrimSpace(line)), &rec) == nil && rec.Event == "run_summary" {
				return rec.Profile
			}
		}
		t.Fatalf("no run_summary line in stderr:\n%s", stderr)
		return ""
	}

	if got := summaryProfile(t, runNoop(t, "--log-format", "json")); got != "audit-only" {
		t.Fatalf("run_summary profile = %q, want the policy file's audit-only", got)
	}
	if stderr := runNoop(t); !strings.Contains(stderr, "profile=audit-only") {
		t.Fatalf("text summary does not name the policy file's profile:\n%s", stderr)
	}
	if got := summaryProfile(t, runNoop(t, "--profile", "strict", "--log-format", "json")); got != "strict" {
		t.Fatalf("run_summary profile with --profile strict = %q, want strict", got)
	}
}

func TestCLILockdiffOfflineAppliesBlocklist(t *testing.T) {
	dir := t.TempDir()
	basePath := writePolicyTestFile(t, dir, "base.json", `{"lockfileVersion":3,"packages":{"":{}}}`)
	headPath := writePolicyTestFile(t, dir, "head.json", `{"lockfileVersion":3,"packages":{"":{},
		"node_modules/evil-pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz","integrity":"`+testSRI("evil-pkg-1.0.0")+`"}}}`)
	blockPolicy := writePolicyTestFile(t, dir, "block.json", `{"profile":"audit-only","blocked_packages":["evil-pkg@1.0.0"]}`)

	rep, code := runLockdiffJSON(t, basePath, headPath, "--offline", "--policy", blockPolicy)
	if code != 1 || rep.Quarantined != 1 || !strings.Contains(rep.Items[0].Reason, "policy blocklist") {
		t.Fatalf("offline lockdiff of a blocked release: exit=%d quarantined=%d items=%+v, want exit 1 by the blocklist",
			code, rep.Quarantined, rep.Items)
	}
}

// The --compare-profile preview answers what the same check would decide
// under another profile, so the policy file applies to it as it does to the
// check itself: a rollout preview from audit-only to balanced must show what
// the organization's policy would block, not what the bare profile would.
func TestCLILockdiffComparePreviewKeepsPolicyFile(t *testing.T) {
	t.Run("offline blocklist", func(t *testing.T) {
		dir := t.TempDir()
		basePath := writePolicyTestFile(t, dir, "base.json", `{"lockfileVersion":3,"packages":{"":{}}}`)
		headPath := writePolicyTestFile(t, dir, "head.json", `{"lockfileVersion":3,"packages":{"":{},
			"node_modules/evil-pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz","integrity":"`+testSRI("evil-pkg-1.0.0")+`"}}}`)
		blockPolicy := writePolicyTestFile(t, dir, "block.json", `{"blocked_packages":["evil-pkg"]}`)

		rep, code := runLockdiffJSON(t, basePath, headPath, "--offline", "--policy", blockPolicy,
			"--profile", "audit-only", "--compare-profile", "balanced")
		if code != 1 || rep.PolicyComparison == nil {
			t.Fatalf("exit=%d comparison=%+v, want exit 1 with a comparison", code, rep.PolicyComparison)
		}
		if n := len(rep.PolicyComparison.NewlyAllowed); n != 0 || rep.Items[0].CompareDecision != "QUARANTINE" {
			t.Fatalf("the preview drops the blocklist: newly allowed=%d compare=%s (%s)",
				n, rep.Items[0].CompareDecision, rep.Items[0].CompareReason)
		}
	})

	t.Run("online deny_capabilities", func(t *testing.T) {
		v1, v1SRI := buildTestTarball(t, "net-lib", "1.0.0", map[string][]byte{"index.js": []byte("exports.ok = 1;\n")}, nil)
		v2, v2SRI := buildTestTarball(t, "net-lib", "1.0.1", map[string][]byte{"index.js": []byte("exports.ping = (u) => fetch(u);\n")}, nil)
		now := time.Now().UTC()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/net-lib":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"time": map[string]string{
					"1.0.0": now.Add(-60 * 24 * time.Hour).Format(time.RFC3339),
					"1.0.1": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				}})
			case "/net-lib/-/net-lib-1.0.0.tgz":
				_, _ = w.Write(v1)
			case "/net-lib/-/net-lib-1.0.1.tgz":
				_, _ = w.Write(v2)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		dir := t.TempDir()
		lockFor := func(name, ver, sri string) string {
			return writePolicyTestFile(t, dir, name, `{"lockfileVersion":3,"packages":{"":{},
				"node_modules/net-lib":{"version":"`+ver+`","resolved":"`+srv.URL+`/net-lib/-/net-lib-`+ver+`.tgz","integrity":"`+sri+`"}}}`)
		}
		basePath, headPath := lockFor("base.json", "1.0.0", v1SRI), lockFor("head.json", "1.0.1", v2SRI)
		denyPolicy := writePolicyTestFile(t, dir, "deny.json", `{"deny_capabilities":["NET_EGRESS"]}`)

		rep, code := runLockdiffJSON(t, basePath, headPath, "--registry", srv.URL, "--allow-private-upstream", "--osv=false",
			"--policy", denyPolicy, "--profile", "audit-only", "--compare-profile", "balanced")
		if code != 0 || rep.PolicyComparison == nil {
			t.Fatalf("audit-only check: exit=%d comparison=%+v, want exit 0 with a comparison", code, rep.PolicyComparison)
		}
		newly := rep.PolicyComparison.NewlyQuarantined
		if len(newly) != 1 || newly[0].Package != "net-lib" || !strings.Contains(newly[0].CompareReason, "policy denies capability") {
			t.Fatalf("the balanced preview must quarantine the denied capability: %+v", rep.PolicyComparison)
		}
	})
}
