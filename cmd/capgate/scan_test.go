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

	"github.com/akhilkinnera01/capgate/internal/lockdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/sarif"
	"github.com/akhilkinnera01/capgate/internal/store"
)

func TestCLIScan_MalwareLocalQuarantineCVEAndOutputs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			type resEntry struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns,omitempty"`
			}
			out := struct {
				Results []resEntry `json:"results"`
			}{Results: make([]resEntry, len(req.Queries))}
			for i, q := range req.Queries {
				switch q.Package.Name + "@" + q.Version {
				case "bad-leaf@1.2.3":
					out.Results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "MAL-2026-4242"}}
				case "old-util@0.9.0":
					out.Results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "GHSA-1111-2222-3333"}}
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case "/v1/query":
			var req struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.Package.Name + "@" + req.Version {
			case "bad-leaf@1.2.3":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-4242"}]}`))
			case "old-util@0.9.0":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-1111-2222-3333","aliases":["CVE-2026-55555"]}]}`))
			default:
				_, _ = w.Write([]byte(`{"vulns":[]}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	dataDir := t.TempDir()
	lockPath := filepath.Join(workDir, "package-lock.json")

	lockJSON := `{
  "name": "acme-mono",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "acme-mono", "workspaces": ["apps/web", "apps/api"] },
    "apps/web": { "name": "web-app", "dependencies": { "wrapper": "^1.0.0", "old-util": "^0.9.0" } },
    "apps/api": { "name": "api-app", "dependencies": { "local-q": "^2.0.0" } },
    "node_modules/wrapper": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/wrapper/-/wrapper-1.0.0.tgz",
      "dependencies": { "bad-leaf": "^1.2.3" }
    },
    "node_modules/bad-leaf": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/bad-leaf/-/bad-leaf-1.2.3.tgz"
    },
    "node_modules/old-util": {
      "version": "0.9.0",
      "resolved": "https://registry.npmjs.org/old-util/-/old-util-0.9.0.tgz"
    },
    "node_modules/local-q": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/local-q/-/local-q-2.0.0.tgz"
    }
  }
}`
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{
		Package:     "local-q",
		Version:     "2.0.0",
		SHA512:      strings.Repeat("ab", 64),
		State:       model.TrustQuarantined,
		Quarantined: true,
		Reason:      "suspicious postinstall hook",
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. JSON output exits 1 due to malware + local quarantine, and traces workspace paths.
	var out, errBuf bytes.Buffer
	err = run([]string{"scan", "--lockfile", lockPath, "--osv-url", srv.URL, "--data-dir", dataDir, "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1, got %v (stderr=%s)", err, errBuf.String())
	}

	var rep lockdiff.ScanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal scan JSON: %v\n%s", err, out.String())
	}
	if rep.TotalPackages != 4 || rep.MalwareCount != 1 || rep.LocalQuarantineCount != 1 || rep.CVECount != 1 || rep.BlockingCount != 2 || rep.Passed {
		t.Fatalf("unexpected scan summary: %+v", rep)
	}
	if len(rep.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Severity != lockdiff.ScanSeverityMalware || rep.Findings[0].Package != "bad-leaf" {
		t.Fatalf("expected malware finding sorted first, got %+v", rep.Findings[0])
	}
	if len(rep.Findings[0].DependencyPaths) == 0 || !strings.Contains(rep.Findings[0].DependencyPaths[0], "apps/web") || !strings.Contains(rep.Findings[0].DependencyPaths[0], "wrapper@1.0.0") {
		t.Fatalf("expected workspace path for bad-leaf, got %+v", rep.Findings[0].DependencyPaths)
	}
	if rep.Findings[1].Severity != lockdiff.ScanSeverityQuarantined || rep.Findings[1].Package != "local-q" {
		t.Fatalf("expected local quarantine finding second, got %+v", rep.Findings[1])
	}
	if rep.Findings[2].Severity != lockdiff.ScanSeverityCVE || rep.Findings[2].Blocking {
		t.Fatalf("expected non-blocking CVE finding third, got %+v", rep.Findings[2])
	}

	// 2. Markdown output embeds stable issue marker, blocking findings, workspaces, and collapsed CVEs.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"scan", "--lockfile", lockPath, "--osv-url", srv.URL, "--data-dir", dataDir, "--markdown"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 on markdown scan, got %v", err)
	}
	md := out.String()
	for _, want := range []string{
		lockdiff.ScanCommentMarker,
		"Action Required (2 blocking)",
		"apps/web",
		"apps/api",
		"MAL-2026-4242",
		"Non-blocking CVE advisories (1)",
		"CVE-2026-55555",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected %q in scan markdown:\n%s", want, md)
		}
	}

	// 3. SARIF output emits CAPGATE018, CAPGATE022, and CAPGATE019.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"scan", "--lockfile", lockPath, "--osv-url", srv.URL, "--data-dir", dataDir, "--sarif"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 on sarif scan, got %v", err)
	}
	var slog sarif.Log
	if err := json.Unmarshal(out.Bytes(), &slog); err != nil {
		t.Fatalf("unmarshal scan SARIF: %v", err)
	}
	if len(slog.Runs) != 1 || len(slog.Runs[0].Results) != 3 {
		t.Fatalf("unexpected SARIF results: %+v", slog)
	}
	rules := map[string]bool{}
	for _, r := range slog.Runs[0].Results {
		rules[r.RuleID] = true
	}
	for _, id := range []string{"CAPGATE018", "CAPGATE019", "CAPGATE022"} {
		if !rules[id] {
			t.Fatalf("expected SARIF rule %s, got %+v", id, rules)
		}
	}
}

func TestCLIScan_FailOnCVEAndOSVOutageSemantics(t *testing.T) {
	cveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-2026-90001"}]}]}`))
		case "/v1/query":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2026-90001"}]}`))
		}
	}))
	defer cveSrv.Close()

	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()

	workDir := t.TempDir()
	dataDir := t.TempDir()
	lockPath := filepath.Join(workDir, "package-lock.json")
	lockJSON := `{
  "name": "svc",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "svc", "dependencies": { "only-cve": "1.0.0" } },
    "node_modules/only-cve": { "version": "1.0.0" }
  }
}`
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default mode: CVE alone does NOT exit non-zero.
	var out, errBuf bytes.Buffer
	if err := run([]string{"scan", "--lockfile", lockPath, "--osv-url", cveSrv.URL, "--data-dir", dataDir}, &out, &errBuf); err != nil {
		t.Fatalf("expected CVE-only scan to exit 0 by default, got %v", err)
	}

	// With --fail-on-cve: CVE exits 1.
	out.Reset()
	err := run([]string{"scan", "--lockfile", lockPath, "--osv-url", cveSrv.URL, "--data-dir", dataDir, "--fail-on-cve"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 with --fail-on-cve, got %v", err)
	}

	// OSV outage under default closed mode exits 2 so scheduled jobs never falsely close issues.
	out.Reset()
	err = run([]string{"scan", "--lockfile", lockPath, "--osv-url", downSrv.URL, "--data-dir", dataDir, "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 2 {
		t.Fatalf("expected exit 2 on OSV outage (closed), got %v", err)
	}
	var rep lockdiff.ScanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal outage JSON: %v", err)
	}
	if rep.Passed || !rep.OSVUnavailable {
		t.Fatalf("expected Passed=false and OSVUnavailable=true on outage, got %+v", rep)
	}

	// OSV outage under explicit --osv-fail-mode open exits 0 when no local blocking hits exist.
	out.Reset()
	if err := run([]string{"scan", "--lockfile", lockPath, "--osv-url", downSrv.URL, "--data-dir", dataDir, "--osv-fail-mode", "open"}, &out, &errBuf); err != nil {
		t.Fatalf("expected exit 0 under --osv-fail-mode open, got %v", err)
	}
}

func TestCLIScan_ExitCodesAndSourceValidation(t *testing.T) {
	workDir := t.TempDir()
	lockPath := filepath.Join(workDir, "package-lock.json")
	lockJSON := `{
  "name": "svc",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "svc", "dependencies": { "clean-pkg": "1.0.0" } },
    "node_modules/clean-pkg": { "version": "1.0.0" }
  }
}`
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	assertExit2 := func(t *testing.T, args []string, wantErrSubstr string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		var ec exitCodeError
		if !errors.As(err, &ec) || ec.code != 2 {
			t.Fatalf("args=%v: expected exitCodeError(2), got %T (%v) stderr=%s", args, err, err, errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("args=%v: expected empty stdout on operational error, got:\n%s", args, out.String())
		}
		if wantErrSubstr != "" && !strings.Contains(ec.msg, wantErrSubstr) && !strings.Contains(errBuf.String(), wantErrSubstr) {
			t.Fatalf("args=%v: expected error containing %q, got msg=%q stderr=%q", args, wantErrSubstr, ec.msg, errBuf.String())
		}
	}

	// 1. Missing lockfile -> exit 2, empty stdout.
	assertExit2(t, []string{"scan", "--lockfile", filepath.Join(workDir, "missing-lock.json"), "--markdown"}, "read lockfile")

	// 2. Invalid flag -> exit 2, empty stdout.
	assertExit2(t, []string{"scan", "--definitely-not-a-flag"}, "")

	// 3. Explicit nonexistent --data-dir -> exit 2 (fail closed instead of silently skipping).
	assertExit2(t, []string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", filepath.Join(workDir, "does-not-exist")}, "data dir")

	// 4. Explicit file path passed as --data-dir -> exit 2.
	notADir := filepath.Join(workDir, "not-a-dir")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertExit2(t, []string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", notADir}, "not a directory")

	// 5. Zero active advisory sources (--osv=false and empty --data-dir) -> exit 2.
	assertExit2(t, []string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", ""}, "no advisory sources active")

	// 6. Zero active advisory sources (--osv=false and nonexistent default ~/.capgate) -> exit 2.
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)
	assertExit2(t, []string{"scan", "--lockfile", lockPath, "--osv=false"}, "no advisory sources active")

	// 7. --osv=false with valid existing empty --data-dir -> exit 0, explicit source status, honest prose.
	validStoreDir := t.TempDir()
	var out, errBuf bytes.Buffer
	if err := run([]string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", validStoreDir}, &out, &errBuf); err != nil {
		t.Fatalf("expected exit 0 with valid local store, got %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "Sources: osv=disabled | local_store=checked") {
		t.Fatalf("expected explicit source status in text report:\n%s", text)
	}
	if !strings.Contains(text, "live OSV lookup disabled") || strings.Contains(text, "no OSV malware advisories") {
		t.Fatalf("expected honest offline prose when OSV is disabled:\n%s", text)
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", validStoreDir, "--markdown"}, &out, &errBuf); err != nil {
		t.Fatalf("expected exit 0 for markdown with valid local store, got %v", err)
	}
	md := out.String()
	if !strings.Contains(md, lockdiff.ScanCommentMarker) || !strings.Contains(md, "osv=disabled") || !strings.Contains(md, "local_store=checked") {
		t.Fatalf("expected marker and explicit source states in markdown:\n%s", md)
	}

	// 8. --osv=false with local quarantine record -> exit 1 + JSON source statuses.
	st, err := store.New(validStoreDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{
		Package:     "clean-pkg",
		Version:     "1.0.0",
		SHA512:      strings.Repeat("cd", 64),
		State:       model.TrustQuarantined,
		Quarantined: true,
		Reason:      "manual quarantine test",
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	err = run([]string{"scan", "--lockfile", lockPath, "--osv=false", "--data-dir", validStoreDir, "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 for local quarantine finding, got %v", err)
	}
	var rep lockdiff.ScanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal scan JSON: %v", err)
	}
	if rep.OSVStatus != "disabled" || rep.LocalStoreStatus != "checked" || rep.BlockingCount != 1 {
		t.Fatalf("unexpected source status or blocking count: %+v", rep)
	}
}
