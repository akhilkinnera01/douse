package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/proxy"
)

type parsedRunSummaryLog struct {
	Event     string           `json:"event"`
	ExitCode  int              `json:"exit_code"`
	Coverage  RunCoverage      `json:"coverage"`
	Timing    RunTiming        `json:"timing"`
	Resources RunResources     `json:"resources"`
	Summary   proxy.RunSummary `json:"summary"`
}

func parseRunSummaryJSONLog(t *testing.T, stderr string) parsedRunSummaryLog {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec parsedRunSummaryLog
		if err := json.Unmarshal([]byte(line), &rec); err == nil && rec.Event == "run_summary" {
			return rec
		}
	}
	t.Fatalf("missing run_summary JSON event in stderr:\n%s", stderr)
	return parsedRunSummaryLog{}
}

// TestHelperCoverageChild is a deterministic child process invoked by
// `douse run` in coverage and state-change tests to exercise real proxy HTTP
// calls and installed-tree (`node_modules/.package-lock.json`) reconciliation.
func TestHelperCoverageChild(t *testing.T) {
	mode := os.Getenv("DOUSE_TEST_COVERAGE_CHILD")
	if mode == "" {
		return
	}
	reg := strings.TrimRight(os.Getenv("NPM_CONFIG_REGISTRY"), "/")
	upstreamOrigin := strings.TrimRight(os.Getenv("DOUSE_TEST_COVERAGE_UPSTREAM"), "/")
	if upstreamOrigin == "" {
		upstreamOrigin = reg
	}
	pkg := os.Getenv("DOUSE_TEST_COVERAGE_PKG")
	ver := os.Getenv("DOUSE_TEST_COVERAGE_VER")
	sri := os.Getenv("DOUSE_TEST_COVERAGE_SRI")
	resolved := os.Getenv("DOUSE_TEST_COVERAGE_RESOLVED")
	omitResolved := os.Getenv("DOUSE_TEST_COVERAGE_OMIT_RESOLVED") == "1"
	if resolved == "" && !omitResolved {
		resolved = fmt.Sprintf("%s/%s/-/%s-%s.tgz", upstreamOrigin, pkg, filepath.Base(pkg), ver)
	}

	writeTree := func() {
		nmDir := "node_modules"
		if err := os.MkdirAll(nmDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir node_modules: %v\n", err)
			os.Exit(2)
		}
		packages := map[string]any{}
		if rawTree := os.Getenv("DOUSE_TEST_COVERAGE_PACKAGES_JSON"); rawTree != "" {
			if err := json.Unmarshal([]byte(rawTree), &packages); err != nil {
				fmt.Fprintf(os.Stderr, "decode packages json: %v\n", err)
				os.Exit(2)
			}
			// Substitute __UPSTREAM__ / __PROXY__ placeholders with test URLs.
			for k, v := range packages {
				if m, ok := v.(map[string]any); ok {
					if r, ok := m["resolved"].(string); ok {
						r = strings.ReplaceAll(r, "__UPSTREAM__", upstreamOrigin)
						r = strings.ReplaceAll(r, "__PROXY__", reg)
						m["resolved"] = r
					}
					packages[k] = m
				}
			}
		} else {
			entry := map[string]any{
				"version":   ver,
				"integrity": sri,
			}
			if !omitResolved {
				entry["resolved"] = resolved
			}
			packages["node_modules/"+pkg] = entry
		}
		doc := map[string]any{
			"name":            "coverage-child",
			"lockfileVersion": 3,
			"packages":        packages,
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(filepath.Join(nmDir, ".package-lock.json"), raw, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write hidden lock: %v\n", err)
			os.Exit(2)
		}
	}

	switch mode {
	case "fetch_and_install":
		tarURL := fmt.Sprintf("%s/%s/-/%s-%s.tgz", reg, pkg, filepath.Base(pkg), ver)
		doFetch := func(authHeader string) int {
			req, err := http.NewRequest(http.MethodGet, tarURL, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "build req %s: %v\n", tarURL, err)
				os.Exit(2)
			}
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fetch %s: %v\n", tarURL, err)
				os.Exit(2)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if code := doFetch(os.Getenv("DOUSE_TEST_COVERAGE_AUTH1")); code != http.StatusOK {
			os.Exit(1)
		}
		if auth2 := os.Getenv("DOUSE_TEST_COVERAGE_AUTH2"); auth2 != "" {
			if code := doFetch(auth2); code != http.StatusOK {
				os.Exit(1)
			}
		}
		writeTree()
		os.Exit(0)
	case "cache_only_install":
		// Simulates npm satisfying the install purely from its own cache or
		// existing node_modules without requesting the tarball from Douse.
		writeTree()
		os.Exit(0)
	default:
		os.Exit(9)
	}
}

func TestRunCoverageTruthfulnessAndStateChanges(t *testing.T) {
	tmp := t.TempDir()
	cleanTarPath, _ := writeTempTarball(t, tmp, "clean-cov-1.0.0.tgz", "clean-cov", "1.0.0", nil, map[string]string{
		"index.js": "exports.v = 1;\n",
	})
	cleanBytes, err := os.ReadFile(cleanTarPath)
	if err != nil {
		t.Fatal(err)
	}
	cleanSRI := sriFromBytes(cleanBytes)

	scriptTarPath, scriptSHA := writeTempTarball(t, tmp, "script-cov-1.0.0.tgz", "script-cov", "1.0.0",
		map[string]string{"postinstall": "node -e 'console.log(1)'"},
		map[string]string{"index.js": "exports.v = 1;\n"},
	)
	scriptBytes, err := os.ReadFile(scriptTarPath)
	if err != nil {
		t.Fatal(err)
	}
	scriptSRI := sriFromBytes(scriptBytes)

	var osvMalware atomic.Bool
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if osvMalware.Load() && strings.Contains(string(body), `"clean-cov"`) {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-9999"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clean-cov":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"clean-cov","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"clean-cov","version":"1.0.0","dist":{"tarball":"%s/clean-cov/-/clean-cov-1.0.0.tgz","integrity":%q}}}}`, upstream.URL, cleanSRI)
		case "/clean-cov/-/clean-cov-1.0.0.tgz":
			_, _ = w.Write(cleanBytes)
		case "/script-cov":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"script-cov","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"script-cov","version":"1.0.0","dist":{"tarball":"%s/script-cov/-/script-cov-1.0.0.tgz","integrity":%q}}}}`, upstream.URL, scriptSRI)
		case "/script-cov/-/script-cov-1.0.0.tgz":
			_, _ = w.Write(scriptBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	runChild := func(t *testing.T, workDir, mode, pkg, ver, sri, resolved string, extraFlags ...string) (parsedRunSummaryLog, error) {
		t.Helper()
		t.Chdir(workDir)
		t.Setenv("DOUSE_TEST_COVERAGE_CHILD", mode)
		t.Setenv("DOUSE_TEST_COVERAGE_UPSTREAM", upstream.URL)
		t.Setenv("DOUSE_TEST_COVERAGE_PKG", pkg)
		t.Setenv("DOUSE_TEST_COVERAGE_VER", ver)
		t.Setenv("DOUSE_TEST_COVERAGE_SRI", sri)
		t.Setenv("DOUSE_TEST_COVERAGE_RESOLVED", resolved)

		args := []string{
			"run",
			"--upstream", upstream.URL,
			"--allow-private-upstream",
			"--data-dir", dataDir,
			"--osv=true",
			"--osv-url", osvSrv.URL,
			"--log-format", "json",
		}
		args = append(args, extraFlags...)
		args = append(args, "--", os.Args[0], "-test.run=^TestHelperCoverageChild$")
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		return parseRunSummaryJSONLog(t, errBuf.String()), err
	}

	// 1. Cold CAS run: freshly evaluated under current policy.
	rec, err := runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
	if err != nil {
		t.Fatalf("cold run failed: %v", err)
	}
	if rec.Coverage.InstalledTreeSource != "node_modules/.package-lock.json" ||
		rec.Coverage.InstalledArtifacts != 1 ||
		rec.Coverage.InstalledEvaluatedCurrent != 1 ||
		rec.Coverage.InstalledEvaluatedFresh != 1 ||
		rec.Coverage.InstalledEvaluatedWarmCAS != 0 ||
		rec.Coverage.InstalledPriorVerdict != 0 ||
		rec.Coverage.InstalledUnobserved != 0 {
		t.Fatalf("unexpected cold coverage: %+v", rec.Coverage)
	}
	if rec.Summary.Telemetry.TarballUpstreamFetches != 1 || rec.Summary.Telemetry.OSVHTTPRequests < 1 {
		t.Fatalf("expected cold telemetry counts, got %+v", rec.Summary.Telemetry)
	}

	// 2. Warm CAS run (cold npm cache): tarball & fingerprint reused from CAS,
	//    but re-evaluated under current policy/OSV/approvals (prior_verdict_reused=0).
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
	if err != nil {
		t.Fatalf("warm CAS run failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 1 ||
		rec.Coverage.InstalledEvaluatedCurrent != 1 ||
		rec.Coverage.InstalledEvaluatedFresh != 0 ||
		rec.Coverage.InstalledEvaluatedWarmCAS != 1 ||
		rec.Coverage.InstalledPriorVerdict != 0 ||
		rec.Coverage.InstalledUnobserved != 0 {
		t.Fatalf("unexpected warm CAS coverage: %+v", rec.Coverage)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.Telemetry.TarballCacheHits != 1 || rec.Summary.Telemetry.TarballUpstreamFetches != 0 {
		t.Fatalf("expected warm CAS cache hit telemetry, got metrics=%+v tel=%+v", rec.Summary.Metrics, rec.Summary.Telemetry)
	}

	// 3. Warm npm cache / existing node_modules (child never fetches from Douse,
	//    even though Douse CAS holds clean-cov@1.0.0): MUST report unobserved=1.
	rec, err = runChild(t, t.TempDir(), "cache_only_install", "clean-cov", "1.0.0", cleanSRI, "")
	if err != nil {
		t.Fatalf("cache-only run failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 1 ||
		rec.Coverage.InstalledEvaluatedCurrent != 0 ||
		rec.Coverage.InstalledEvaluatedFresh != 0 ||
		rec.Coverage.InstalledEvaluatedWarmCAS != 0 ||
		rec.Coverage.InstalledPriorVerdict != 0 ||
		rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("warm npm cache hit must be reported as unobserved, got %+v", rec.Coverage)
	}
	// No tarball request reached Douse, so npm supplied the artifact itself,
	// and the verdict Douse recorded for these bytes in run 2 is current.
	if rec.Coverage.InstalledNPMFulfilled != 1 || rec.Coverage.InstalledOtherRegistry != 0 || rec.Coverage.InstalledUnattributed != 0 ||
		rec.Coverage.NPMFulfilledVerdictCurrent != 1 || rec.Coverage.PolicyDigest == "" {
		t.Fatalf("warm npm cache hit must count as npm-fulfilled with a current verdict, got %+v", rec.Coverage)
	}

	// 4. Tampered integrity in node_modules/.package-lock.json must be unobserved
	//    even when Douse served clean-cov@1.0.0 with a different digest.
	tamperedSRI := sriFromBytes([]byte("different-bytes"))
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", tamperedSRI, "")
	if err != nil {
		t.Fatalf("tampered-lock run failed: %v", err)
	}
	if rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("mismatched digest in installed tree must be unobserved, got %+v", rec.Coverage)
	}
	// Douse saw a request for the version, but not for these bytes.
	if rec.Coverage.InstalledUnattributed != 1 || rec.Coverage.InstalledNPMFulfilled != 0 {
		t.Fatalf("mismatched digest after a request must be unattributed, not npm-fulfilled, got %+v", rec.Coverage)
	}

	// 5. Scoped/non-public registry resolved URL must be reported as unobserved.
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "https://npm.pkg.github.com/clean-cov/-/clean-cov-1.0.0.tgz")
	if err != nil {
		t.Fatalf("scoped-url run failed: %v", err)
	}
	if rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("non-public registry entry must be unobserved, got %+v", rec.Coverage)
	}
	if rec.Coverage.InstalledOtherRegistry != 1 || rec.Coverage.InstalledNPMFulfilled != 0 {
		t.Fatalf("non-public registry entry must count as other_registry, got %+v", rec.Coverage)
	}

	// 5b. Different registry origin with identical (pkg, version, digest):
	//     upstream is local httptest server, while hidden lockfile claims
	//     https://registry.npmjs.org -> MUST NOT be conflated with upstream!
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "https://registry.npmjs.org/clean-cov/-/clean-cov-1.0.0.tgz")
	if err != nil {
		t.Fatalf("mismatched-origin run failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 1 || rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("mismatched registry origin must be unobserved, got %+v", rec.Coverage)
	}
	if rec.Coverage.InstalledOtherRegistry != 1 || rec.Coverage.InstalledNPMFulfilled != 0 {
		t.Fatalf("mismatched registry origin must count as other_registry, got %+v", rec.Coverage)
	}

	// 5c. Registry-aware deduplication: identical (pkg, version, digest) installed
	//     from BOTH this proxy's upstream AND a separate private registry MUST NOT
	//     collapse into 1 covered artifact! Must report 2 instances, 2 unique
	//     registry-aware artifacts, 1 evaluated_warm_cas, 1 unobserved.
	t.Run("identical_artifact_across_two_registries_not_conflated", func(t *testing.T) {
		pkgsJSON, _ := json.Marshal(map[string]any{
			"node_modules/clean-cov": map[string]any{
				"version":   "1.0.0",
				"resolved":  "__UPSTREAM__/clean-cov/-/clean-cov-1.0.0.tgz",
				"integrity": cleanSRI,
			},
			"node_modules/other/node_modules/clean-cov": map[string]any{
				"version":   "1.0.0",
				"resolved":  "https://private.corp.example/clean-cov/-/clean-cov-1.0.0.tgz",
				"integrity": cleanSRI,
			},
		})
		t.Setenv("DOUSE_TEST_COVERAGE_PACKAGES_JSON", string(pkgsJSON))
		rec, err := runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
		if err != nil {
			t.Fatalf("dual-registry run failed: %v", err)
		}
		if rec.Coverage.InstalledInstances != 2 || rec.Coverage.InstalledArtifacts != 2 ||
			rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledUnobserved != 1 {
			t.Fatalf("expected 2 instances / 2 artifacts (1 warm_cas + 1 unobserved), got %+v", rec.Coverage)
		}
		if rec.Coverage.InstalledOtherRegistry != 1 {
			t.Fatalf("the private registry copy must count as other_registry, got %+v", rec.Coverage)
		}
	})

	// 5d. Same (registry, pkg, version, digest) installed at two node_modules paths:
	//     explicitly distinguishes 2 installed instances vs 1 unique artifact.
	t.Run("duplicate_instances_same_registry_distinguished", func(t *testing.T) {
		pkgsJSON, _ := json.Marshal(map[string]any{
			"node_modules/clean-cov": map[string]any{
				"version":   "1.0.0",
				"resolved":  "__UPSTREAM__/clean-cov/-/clean-cov-1.0.0.tgz",
				"integrity": cleanSRI,
			},
			"node_modules/other/node_modules/clean-cov": map[string]any{
				"version":   "1.0.0",
				"resolved":  "__UPSTREAM__/clean-cov/-/clean-cov-1.0.0.tgz",
				"integrity": cleanSRI,
			},
		})
		t.Setenv("DOUSE_TEST_COVERAGE_PACKAGES_JSON", string(pkgsJSON))
		rec, err := runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
		if err != nil {
			t.Fatalf("duplicate-instance run failed: %v", err)
		}
		if rec.Coverage.InstalledInstances != 2 || rec.Coverage.InstalledArtifacts != 1 ||
			rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledUnobserved != 0 {
			t.Fatalf("expected 2 instances / 1 unique artifact (1 warm_cas, 0 unobserved), got %+v", rec.Coverage)
		}
	})

	// 5e. Ambiguous provenance: omitted resolved on non-npm / custom upstream
	//     MUST conservatively report unobserved rather than assuming coverage.
	t.Run("omitted_resolved_ambiguous_provenance_unobserved", func(t *testing.T) {
		t.Setenv("DOUSE_TEST_COVERAGE_OMIT_RESOLVED", "1")
		rec, err := runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
		if err != nil {
			t.Fatalf("ambiguous omitted-resolved run failed: %v", err)
		}
		if rec.Coverage.InstalledArtifacts != 1 || rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 1 {
			t.Fatalf("ambiguous omitted-resolved provenance must be unobserved, got %+v", rec.Coverage)
		}
		if rec.Coverage.InstalledUnattributed != 1 || rec.Coverage.InstalledNPMFulfilled != 0 {
			t.Fatalf("ambiguous omitted-resolved provenance must be unattributed, got %+v", rec.Coverage)
		}
	})

	// 5f. Conflicting auth contexts for identical (registry, pkg, version, digest):
	//     observed under two distinct Authorization headers in the same run ->
	//     conservatively reported as unobserved in auth-unaware lockfile audit.
	t.Run("multi_auth_context_ambiguous_provenance_unobserved", func(t *testing.T) {
		t.Setenv("DOUSE_TEST_COVERAGE_AUTH1", "Bearer tenant-alpha")
		t.Setenv("DOUSE_TEST_COVERAGE_AUTH2", "Bearer tenant-beta")
		rec, err := runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
		if err != nil {
			t.Fatalf("multi-auth run failed: %v", err)
		}
		if rec.Coverage.ObservedEvaluatedCurrentPolicy != 2 {
			t.Fatalf("expected 2 distinct auth-scoped proxy observations, got %+v", rec.Coverage)
		}
		if rec.Coverage.InstalledArtifacts != 1 || rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 1 {
			t.Fatalf("multi-auth provenance must be conservatively reported unobserved, got %+v", rec.Coverage)
		}
		if rec.Coverage.InstalledUnattributed != 1 || rec.Coverage.InstalledNPMFulfilled != 0 {
			t.Fatalf("multi-auth provenance must be unattributed, not npm-fulfilled, got %+v", rec.Coverage)
		}
	})

	// 6. OSV advisory state change against warm CAS:
	//    When OSV later flags clean-cov@1.0.0 as MAL-2026-9999 after the cache
	//    TTL expires (simulated with --osv-cache-ttl 0), warm CAS MUST
	//    quarantine it immediately instead of reusing the prior allow verdict.
	osvMalware.Store(true)
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "", "--osv-cache-ttl", "0")
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 when OSV flags warm CAS artifact, got err=%v summary=%+v", err, rec.Summary)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.UnresolvedQuarantines != 1 || rec.Coverage.ObservedQuarantined != 1 {
		t.Fatalf("expected warm CAS OSV malware quarantine, got metrics=%+v cov=%+v", rec.Summary.Metrics, rec.Coverage)
	}

	// Withdraw the OSV advisory -> warm CAS recovers on the next run.
	osvMalware.Store(false)
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "")
	if err != nil {
		t.Fatalf("warm CAS recovery after OSV withdrawal failed: %v", err)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledUnobserved != 0 {
		t.Fatalf("unexpected post-withdrawal warm CAS coverage: %+v", rec.Coverage)
	}

	// 7. Policy change against warm CAS:
	//    a) Blocklist policy added for previously allowed warm CAS artifact.
	blockPolicyPath := filepath.Join(t.TempDir(), "block.json")
	if err := os.WriteFile(blockPolicyPath, []byte(`{"blocked_packages":["clean-cov@1.0.0"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "clean-cov", "1.0.0", cleanSRI, "", "--policy", blockPolicyPath)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected blocklist policy change to quarantine warm CAS artifact, got err=%v", err)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.UnresolvedQuarantines != 1 {
		t.Fatalf("expected warm CAS blocklist quarantine, got %+v", rec.Summary)
	}

	//    b) Profile tightening + Approval grant & revoke against warm CAS:
	//       Admit script-cov@1.0.0 into CAS under audit-only, then enforce strict.
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "script-cov", "1.0.0", scriptSRI, "", "--profile", "audit-only")
	if err != nil {
		t.Fatalf("audit-only seed for script-cov failed: %v", err)
	}
	if rec.Coverage.InstalledEvaluatedFresh != 1 {
		t.Fatalf("expected fresh audit-only install, got %+v", rec.Coverage)
	}
	// Switching to --profile strict against the same warm CAS must quarantine it.
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "script-cov", "1.0.0", scriptSRI, "", "--profile", "strict")
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected strict profile to quarantine warm CAS script-cov, got err=%v", err)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.UnresolvedQuarantines != 1 {
		t.Fatalf("expected warm CAS strict quarantine, got %+v", rec.Summary)
	}

	// Grant SHA-512 approval -> same warm CAS under strict becomes ALLOW_APPROVED.
	var appOut, appErr bytes.Buffer
	if err := run([]string{"approve", "script-cov@1.0.0", "--sha512", scriptSHA, "--data-dir", dataDir, "--reason", "test approval"}, &appOut, &appErr); err != nil {
		t.Fatalf("douse approve failed: %v\n%s", err, appErr.String())
	}
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "script-cov", "1.0.0", scriptSRI, "", "--profile", "strict")
	if err != nil {
		t.Fatalf("approved warm CAS install failed: %v", err)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.Metrics.Approvals != 1 || rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledUnobserved != 0 {
		t.Fatalf("expected warm CAS ALLOW_APPROVED coverage, got metrics=%+v cov=%+v", rec.Summary.Metrics, rec.Coverage)
	}

	// Revoke approval -> same warm CAS under strict immediately quarantines again.
	appOut.Reset()
	appErr.Reset()
	if err := run([]string{"revoke", "script-cov@1.0.0", "--data-dir", dataDir}, &appOut, &appErr); err != nil {
		t.Fatalf("douse revoke failed: %v\n%s", err, appErr.String())
	}
	rec, err = runChild(t, t.TempDir(), "fetch_and_install", "script-cov", "1.0.0", scriptSRI, "", "--profile", "strict")
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected revoked warm CAS artifact to quarantine again, got err=%v", err)
	}
	if rec.Summary.Metrics.CacheHits != 1 || rec.Summary.UnresolvedQuarantines != 1 {
		t.Fatalf("expected warm CAS post-revoke quarantine, got %+v", rec.Summary)
	}
}

func TestRunCoverageRealNPMCacheMatrix(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_ignore_scripts", "true")
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))

	pubTar, pubSRI := buildTestTarball(t, "cov-pub", "1.0.0", nil, nil)
	scopedTar, scopedSRI := buildTestTarball(t, "@priv/cov-scoped", "1.0.0", nil, nil)

	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cov-pub":
			w.Header().Set("Content-Type", "application/json")
			origin := "http://" + r.Host
			if r.Header.Get("X-Douse-Test-Public-Registry") == "1" {
				origin = "https://registry.npmjs.org"
			}
			fmt.Fprintf(w, `{"name":"cov-pub","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"cov-pub","version":"1.0.0","dist":{"tarball":"%s/cov-pub/-/cov-pub-1.0.0.tgz","integrity":%q}}}}`, origin, pubSRI)
		case "/cov-pub/-/cov-pub-1.0.0.tgz":
			_, _ = w.Write(pubTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer pubSrv.Close()

	scopedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@priv/cov-scoped", "/@priv%2fcov-scoped", "/@priv%2Fcov-scoped":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"@priv/cov-scoped","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"@priv/cov-scoped","version":"1.0.0","dist":{"tarball":"%s/@priv/cov-scoped/-/cov-scoped-1.0.0.tgz","integrity":%q}}}}`, "http://"+r.Host, scopedSRI)
		case "/@priv/cov-scoped/-/cov-scoped-1.0.0.tgz":
			_, _ = w.Write(scopedTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer scopedSrv.Close()

	var osvFlagged atomic.Bool
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if osvFlagged.Load() && strings.Contains(string(body), `"cov-pub"`) {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-8888"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	withMockPublicNPMUpstream(t, pubSrv)

	userConfig := filepath.Join(t.TempDir(), "user.npmrc")
	npmrc := "registry=https://registry.npmjs.org/\n@priv:registry=" + scopedSrv.URL + "/\n"
	if err := os.WriteFile(userConfig, []byte(npmrc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("npm_config_userconfig", userConfig)

	pkgJSON := `{"name":"cov-matrix","version":"1.0.0","private":true,"dependencies":{"cov-pub":"1.0.0","@priv/cov-scoped":"1.0.0"}}`

	// Seed a canonical pinned package-lock.json (with canonical
	// https://registry.npmjs.org/... resolved URLs, matching standard repos)
	// plus a primed npm cache and a primed Douse CAS.
	seedDir := t.TempDir()
	warmNPMCache := t.TempDir()
	warmCASDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(seedDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	runDouseNPMWithFlags := func(t *testing.T, workDir, npmCache, casDir string, extraFlags []string, npmArgs ...string) (parsedRunSummaryLog, error) {
		t.Helper()
		t.Chdir(workDir)
		t.Setenv("npm_config_cache", npmCache)
		args := []string{
			"run",
			"--data-dir", casDir,
			"--osv=true",
			"--osv-url", osvSrv.URL,
			"--log-format", "json",
		}
		args = append(args, extraFlags...)
		args = append(args, "--", npm)
		args = append(args, npmArgs...)
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		return parseRunSummaryJSONLog(t, errBuf.String()), err
	}
	runDouseNPM := func(t *testing.T, workDir, npmCache, casDir string, npmArgs ...string) (parsedRunSummaryLog, error) {
		t.Helper()
		return runDouseNPMWithFlags(t, workDir, npmCache, casDir, nil, npmArgs...)
	}

	seedRec, err := runDouseNPM(t, seedDir, warmNPMCache, warmCASDir, "install")
	if err != nil {
		t.Fatalf("seed install failed: %v", err)
	}
	if seedRec.Coverage.InstalledArtifacts != 2 || seedRec.Coverage.InstalledEvaluatedFresh != 1 || seedRec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("seed coverage mismatch (expected 1 public fresh + 1 scoped unobserved): %+v", seedRec.Coverage)
	}
	omittedResolvedLock, err := os.ReadFile(filepath.Join(seedDir, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Construct the canonical npm-generated lockfile form (same pinned graph,
	// with canonical https://registry.npmjs.org/ resolved URL on cov-pub).
	var lockDoc map[string]any
	if err := json.Unmarshal(omittedResolvedLock, &lockDoc); err != nil {
		t.Fatal(err)
	}
	pkgsMap := lockDoc["packages"].(map[string]any)
	covPubEntry := pkgsMap["node_modules/cov-pub"].(map[string]any)
	covPubEntry["resolved"] = "https://registry.npmjs.org/cov-pub/-/cov-pub-1.0.0.tgz"
	canonicalLock, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	newCheckout := func(t *testing.T, lockBytes []byte) string {
		t.Helper()
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "package.json"), []byte(pkgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "package-lock.json"), lockBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// Mode 1: cold npm / cold CAS (`npm ci` with canonical lockfile)
	rec, err := runDouseNPM(t, newCheckout(t, canonicalLock), t.TempDir(), t.TempDir(), "ci")
	if err != nil {
		t.Fatalf("cold_npm_cold_cas npm ci failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedFresh != 1 || rec.Coverage.InstalledEvaluatedWarmCAS != 0 || rec.Coverage.InstalledPriorVerdict != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("cold_npm_cold_cas coverage mismatch: %+v", rec.Coverage)
	}

	// Mode 2: cold npm / warm CAS (`npm ci` with canonical lockfile)
	rec, err = runDouseNPM(t, newCheckout(t, canonicalLock), t.TempDir(), warmCASDir, "ci")
	if err != nil {
		t.Fatalf("cold_npm_warm_cas npm ci failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedFresh != 0 || rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledPriorVerdict != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("cold_npm_warm_cas coverage mismatch: %+v", rec.Coverage)
	}

	// Mode 3: warm npm / cold CAS (`npm ci` with canonical lockfile). With its
	// own cache, pacote would take the archive by digest without asking the
	// registry, since resolved and integrity are set. douse run gives npm an
	// empty cache instead, so the public package comes through Douse.
	rec, err = runDouseNPM(t, newCheckout(t, canonicalLock), warmNPMCache, t.TempDir(), "ci")
	if err != nil {
		t.Fatalf("warm_npm_cold_cas npm ci failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedFresh != 1 || rec.Coverage.InstalledPriorVerdict != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("warm_npm_cold_cas coverage mismatch (expected 1 public fresh + 1 scoped unobserved): %+v", rec.Coverage)
	}

	// Mode 4: warm npm / warm CAS (`npm ci` with canonical lockfile): the public
	// package again comes through Douse, from its warm CAS.
	rec, err = runDouseNPM(t, newCheckout(t, canonicalLock), warmNPMCache, warmCASDir, "ci")
	if err != nil {
		t.Fatalf("warm_npm_warm_cas npm ci failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledPriorVerdict != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("warm_npm_warm_cas coverage mismatch (expected 1 public warm_cas + 1 scoped unobserved): %+v", rec.Coverage)
	}

	// Mode 4b: warm npm / warm CAS with Douse-omitted `resolved` lockfile ->
	// pacote cannot short-circuit without `resolved`, so npm still routes the
	// public tarball through Douse and gets re-evaluated under current policy.
	rec, err = runDouseNPM(t, newCheckout(t, omittedResolvedLock), warmNPMCache, warmCASDir, "ci")
	if err != nil {
		t.Fatalf("warm_npm_warm_cas (omitted resolved) npm ci failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledPriorVerdict != 0 || rec.Coverage.InstalledUnobserved != 1 {
		t.Fatalf("warm_npm_warm_cas (omitted resolved) coverage mismatch: %+v", rec.Coverage)
	}

	// Mode 4c: scoped private package with omitted `resolved` in hidden lockfile
	// must NEVER be treated as covered by the default public registry even if its
	// provenance string is empty, because effective npm config maps @priv:registry
	// to scopedSrv.
	t.Run("scoped_omitted_resolved_reported_unobserved", func(t *testing.T) {
		var omittedScopedDoc map[string]any
		if err := json.Unmarshal(omittedResolvedLock, &omittedScopedDoc); err != nil {
			t.Fatal(err)
		}
		pkgs := omittedScopedDoc["packages"].(map[string]any)
		delete(pkgs["node_modules/@priv/cov-scoped"].(map[string]any), "resolved")
		scopedOmittedBytes, _ := json.MarshalIndent(omittedScopedDoc, "", "  ")
		rec, err := runDouseNPM(t, newCheckout(t, scopedOmittedBytes), t.TempDir(), warmCASDir, "ci")
		if err != nil {
			t.Fatalf("scoped omitted-resolved npm ci failed: %v", err)
		}
		if rec.Coverage.InstalledInstances != 2 || rec.Coverage.InstalledArtifacts != 2 ||
			rec.Coverage.InstalledEvaluatedWarmCAS != 1 || rec.Coverage.InstalledUnobserved != 1 {
			t.Fatalf("expected 1 public warm_cas + 1 scoped unobserved, got %+v", rec.Coverage)
		}
	})

	// Mode 5: repeat install with existing node_modules (`npm install` on seedDir)
	rec, err = runDouseNPM(t, seedDir, warmNPMCache, warmCASDir, "install")
	if err != nil {
		t.Fatalf("repeat_existing_node_modules failed: %v", err)
	}
	if rec.Coverage.InstalledArtifacts != 2 || rec.Coverage.InstalledEvaluatedCurrent != 0 || rec.Coverage.InstalledUnobserved != 2 {
		t.Fatalf("repeat existing node_modules must report all 2 unobserved: %+v", rec.Coverage)
	}

	// OSV advisory flip: blocks the package whether or not npm cached it
	// before, since npm cannot take it from its own cache under douse run.
	// Pass --osv-cache-ttl 0 to simulate querying OSV after the prior run's
	// cache window expired.
	osvFlagged.Store(true)
	for _, mode := range []struct {
		name     string
		npmCache string
	}{
		{"cold_npm_warm_cas", t.TempDir()},
		{"warm_npm_warm_cas", warmNPMCache},
	} {
		rec, err = runDouseNPMWithFlags(t, newCheckout(t, canonicalLock), mode.npmCache, warmCASDir, []string{"--osv-cache-ttl", "0"}, "ci")
		if err == nil {
			t.Fatalf("%s: expected OSV malware advisory to block npm ci, got coverage=%+v", mode.name, rec.Coverage)
		}
		if rec.Summary.UnresolvedQuarantines != 1 || rec.Coverage.ObservedQuarantined != 1 {
			t.Fatalf("%s: expected quarantine recorded for OSV-flagged package, got summary=%+v cov=%+v", mode.name, rec.Summary, rec.Coverage)
		}
	}
}

func TestClassifyInstalledEntryProvenance(t *testing.T) {
	proxyOrigin := "http://127.0.0.1:43123"
	publicOrigin := "https://registry.npmjs.org"
	customOrigin := "https://corp.example.test"

	npmPublicPlan := npmRunPlan{
		isNPM: true,
		scopeRegistries: map[string]string{
			"@priv": "https://private.example.test/",
			"@pub":  "https://registry.npmjs.org/",
		},
	}

	cases := []struct {
		name           string
		entry          lockdiff.Entry
		plan           npmRunPlan
		upstreamOrigin string
		wantLookup     string
		wantAmbiguous  bool
	}{
		{
			name:           "proxy listener URL attributes to upstream",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: proxyOrigin + "/zod/-/zod-3.24.2.tgz"},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     publicOrigin,
		},
		{
			name:           "canonical upstream URL attributes to upstream",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: publicOrigin + "/zod/-/zod-3.24.2.tgz"},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     publicOrigin,
		},
		{
			name:           "external registry URL never attributes to upstream",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: "https://mirror.example.test/zod/-/zod-3.24.2.tgz"},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     "",
		},
		{
			name:           "credentialed URL is ambiguous and unobserved",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: "https://user:secret@registry.npmjs.org/zod/-/zod-3.24.2.tgz"},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     "",
			wantAmbiguous:  true,
		},
		{
			name:           "non-http URL is ambiguous and unobserved",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: "file:../vendor/zod-3.24.2.tgz"},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     "",
			wantAmbiguous:  true,
		},
		{
			name:           "omitted resolved for unscoped npm public package",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: ""},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     publicOrigin,
		},
		{
			name:           "omitted resolved for public-mapped scoped npm package",
			entry:          lockdiff.Entry{Package: "@pub/util", Version: "1.0.0", Resolved: ""},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     publicOrigin,
		},
		{
			name:           "omitted resolved for private-scoped npm package is ambiguous",
			entry:          lockdiff.Entry{Package: "@priv/secret", Version: "1.0.0", Resolved: ""},
			plan:           npmPublicPlan,
			upstreamOrigin: publicOrigin,
			wantLookup:     "",
			wantAmbiguous:  true,
		},
		{
			name:           "omitted resolved on custom non-public upstream is ambiguous",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: ""},
			plan:           npmPublicPlan,
			upstreamOrigin: customOrigin,
			wantLookup:     "",
			wantAmbiguous:  true,
		},
		{
			name:           "omitted resolved for non-npm tool is ambiguous",
			entry:          lockdiff.Entry{Package: "zod", Version: "3.24.2", Resolved: ""},
			plan:           npmRunPlan{isNPM: false},
			upstreamOrigin: publicOrigin,
			wantLookup:     "",
			wantAmbiguous:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyInstalledEntryProvenance(tc.entry, tc.plan, proxyOrigin, tc.upstreamOrigin)
			if got.lookupOrigin != tc.wantLookup || got.ambiguous != tc.wantAmbiguous {
				t.Fatalf("classifyInstalledEntryProvenance(%+v) = %+v, want lookupOrigin=%q ambiguous=%v", tc.entry, got, tc.wantLookup, tc.wantAmbiguous)
			}
		})
	}
}
