package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/store"
)

const reviewFixtureName = "catalog-fixture"

type reviewFixtureArchive struct {
	body []byte
	sri  string
}

func reviewFixtureRegistry(t *testing.T, dates map[string]time.Time, omitTarball string) (*httptest.Server, map[string]reviewFixtureArchive) {
	t.Helper()
	archives := make(map[string]reviewFixtureArchive, len(dates))
	for v := range dates {
		body, sri := buildTestTarball(t, reviewFixtureName, v, map[string][]byte{"index.js": []byte("exports.name = 'catalog fixture';\n")}, nil)
		archives[v] = reviewFixtureArchive{body, sri}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for v, a := range archives {
			if r.URL.Path == reviewFixtureTarballPath(v) {
				_, _ = w.Write(a.body)
				return
			}
		}
		if r.URL.Path != "/"+reviewFixtureName {
			http.NotFound(w, r)
			return
		}
		versions := make(map[string]any, len(archives))
		for v, a := range archives {
			dist := map[string]string{"integrity": a.sri}
			if v != omitTarball {
				dist["tarball"] = "http://" + r.Host + reviewFixtureTarballPath(v)
			}
			versions[v] = map[string]any{"name": reviewFixtureName, "version": v, "dist": dist}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": reviewFixtureName, "versions": versions, "time": dates})
	}))
	t.Cleanup(srv.Close)
	return srv, archives
}

func reviewFixtureTarballPath(ver string) string {
	return "/" + reviewFixtureName + "/-/" + reviewFixtureName + "-" + ver + ".tgz"
}

func reviewFixtureLock(ver, resolved, sri string) string {
	if ver == "" {
		return `{"lockfileVersion":3,"packages":{"":{}}}`
	}
	return fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{},"node_modules/%s":{"version":%q,"resolved":%q,"integrity":%q}}}`,
		reviewFixtureName, ver, resolved, sri)
}

func TestCLILockdiffReportsPreviousAndHistoricalOSVFailures(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, base, outage, omitTarball, young, wantSource string
		block                                              bool
	}{
		{name: "lockfile previous", base: "1.0.1", outage: "1.0.1", wantSource: "lockfile_base"},
		{name: "verified predecessor", outage: "1.0.1", wantSource: "registry_aged_predecessor"},
		{name: "continuity anchor", outage: "1.0.0", young: "1.0.1", wantSource: "registry_aged_predecessor"},
		{name: "aged fallback", outage: "1.0.1", omitTarball: "1.0.1", wantSource: "unverified"},
		{name: "blocking takes precedence", base: "1.0.1", outage: "1.0.1", wantSource: "lockfile_base", block: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dates := map[string]time.Time{"1.0.1": now.Add(-7 * 24 * time.Hour), "1.0.2": now}
			if tc.young != "" {
				dates[tc.young] = now.Add(-24 * time.Hour)
				dates["1.0.0"] = now.Add(-30 * 24 * time.Hour)
			}
			reg, archives := reviewFixtureRegistry(t, dates, tc.omitTarball)
			osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/querybatch" {
					_, _ = w.Write([]byte(`{"results":[{}]}`))
					return
				}
				var q struct{ Version string }
				if r.URL.Path != "/v1/query" || json.NewDecoder(r.Body).Decode(&q) != nil {
					http.NotFound(w, r)
					return
				}
				if q.Version == tc.outage {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer osvSrv.Close()

			dir := t.TempDir()
			base, head := filepath.Join(dir, "base.json"), filepath.Join(dir, "head.json")
			writeTestFile(t, base, reviewFixtureLock(tc.base, reg.URL+reviewFixtureTarballPath(tc.base), archives[tc.base].sri))
			writeTestFile(t, head, reviewFixtureLock("1.0.2", reg.URL+reviewFixtureTarballPath("1.0.2"), archives["1.0.2"].sri))
			args := []string{"lockdiff", base, head, "--registry", reg.URL, "--allow-private-upstream",
				"--osv-url", osvSrv.URL, "--compare-profile", "strict", "--json"}
			var out, stderr bytes.Buffer
			err := run(args, &out, &stderr)
			if err != nil {
				t.Fatalf("open gate: %v, %s", err, stderr.String())
			}
			var rep lockdiff.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.Items) != 1 || rep.Items[0].BaselineSource != tc.wantSource ||
				rep.Items[0].OSVStatus != model.OSVAnswered || rep.Items[0].BaselineOSVStatus != model.OSVUnavailable ||
				rep.OSVStatus != "partial" || !rep.Passed || rep.OSVUnavailableCount != 1 {
				t.Fatalf("target answered, %s unavailable: %+v, items %+v", tc.name, rep, rep.Items)
			}
			if tc.block {
				policy := filepath.Join(dir, "policy.json")
				writeTestFile(t, policy, `{"blocked_packages":["catalog-fixture@1.0.2"]}`)
				args = append(args, "--policy", policy)
			}
			out.Reset()
			stderr.Reset()
			err = run(append(args, "--osv-fail-mode", "closed"), &out, &stderr)
			wantExit := 2
			if tc.block {
				wantExit = 1
			}
			if exitCode(err) != wantExit {
				t.Fatalf("closed gate exit=%d, want %d: %v, %s\n%s", exitCode(err), wantExit, err, stderr.String(), out.String())
			}
		})
	}
}

func TestScanCVEDoesNotUseLocalDigestDecision(t *testing.T) {
	const recordedCVE = "CVE-2026-12345"
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = fmt.Fprintf(w, `{"results":[{"vulns":[{"id":%q}]}]}`, recordedCVE)
		case "/v1/vulns/" + recordedCVE:
			_, _ = fmt.Fprintf(w, `{"id":%q}`, recordedCVE)
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	otherSHA512 := lockdiff.ParseIntegritySHA512(testSRI("unrelated digest"))
	if err := st.PutDecision(model.DecisionRecord{
		Package: reviewFixtureName, Version: "1.0.0", SHA512: otherSHA512,
		State: model.TrustQuarantined, Quarantined: true, UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	lf, err := lockdiff.ParseLockfile([]byte(reviewFixtureLock("1.0.0", "https://registry.npmjs.org"+reviewFixtureTarballPath("1.0.0"), testSRI("checked digest"))))
	if err != nil {
		t.Fatal(err)
	}
	client := osv.NewClient(osv.Options{BaseURL: osvSrv.URL})
	for _, fail := range []bool{false, true} {
		rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
			OSVClient: client, Store: st, FailOnCVE: fail,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) != 1 || rep.CVECount != 1 || rep.LocalQuarantineCount != 1 ||
			rep.Findings[0].Severity != lockdiff.ScanSeverityCVE || rep.Findings[0].Blocking != fail ||
			rep.Passed == fail || rep.Findings[0].LocalDecisionScope != "digest_mismatch" {
			t.Fatalf("fail_on_cve=%v must reflect live CVE despite local digest mismatch: %+v", fail, rep)
		}
	}
}

func TestPublicOSVCoverageFromExplicitLockfileOrigins(t *testing.T) {
	now := time.Now().UTC()
	reg, archives := reviewFixtureRegistry(t, map[string]time.Time{"1.0.1": now.Add(-10 * 24 * time.Hour), "1.0.2": now}, "")
	regURL, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	var queriesMu sync.Mutex
	queried := make(map[string]int)
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Version string
			Queries []struct{ Version string }
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		queriesMu.Lock()
		defer queriesMu.Unlock()
		for _, q := range payload.Queries {
			queried[q.Version]++
		}
		if payload.Version != "" {
			queried[payload.Version]++
			_, _ = w.Write([]byte(`{}`))
		} else {
			_, _ = w.Write([]byte(`{"results":[{}]}`))
		}
	}))
	defer osvSrv.Close()
	for _, tc := range []struct {
		name, baseOrigin, headOrigin, wantState string
		prevOrigin, nextOrigin                  lockdiff.PackageOrigin
	}{
		{"npm without resolved despite public fetch default", "", "", "skipped", lockdiff.OriginUnknown, lockdiff.OriginUnknown},
		{"unknown historical origin cannot inherit head origin", "", "https://registry.npmjs.org", "partial", lockdiff.OriginUnknown, lockdiff.OriginPublicNPM},
		{"private historical origin cannot inherit head origin", reg.URL, "https://registry.npmjs.org", "partial", lockdiff.OriginPrivate, lockdiff.OriginPublicNPM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queriesMu.Lock()
			clear(queried)
			queriesMu.Unlock()
			load := func(v, origin string) lockdiff.Lockfile {
				t.Helper()
				if origin != "" {
					origin += reviewFixtureTarballPath(v)
				}
				lf, err := lockdiff.ParseLockfile([]byte(reviewFixtureLock(v, origin, archives[v].sri)))
				if err != nil {
					t.Fatal(err)
				}
				return lf
			}
			base, head := load("1.0.1", tc.baseOrigin), load("1.0.2", tc.headOrigin)
			rep, err := lockdiff.Evaluate(context.Background(), base, head, lockdiff.Options{
				HTTPClient: &http.Client{Transport: mockPublicNPMRoundTripper{target: regURL, base: reg.Client().Transport}},
				OSVClient:  osv.NewClient(osv.Options{BaseURL: osvSrv.URL}), OSVPublicService: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Items) != 1 || rep.Items[0].Change.PrevOrigin != tc.prevOrigin ||
				rep.Items[0].Change.NextOrigin != tc.nextOrigin || rep.OSVStatus != tc.wantState || !rep.Passed {
				t.Fatalf("unexpected coverage result: %+v, items %+v", rep, rep.Items)
			}
			queriesMu.Lock()
			defer queriesMu.Unlock()
			if queried["1.0.1"] > 0 || (queried["1.0.2"] > 0) != (tc.nextOrigin == lockdiff.OriginPublicNPM) {
				t.Fatalf("unexpected public OSV queries: %v", queried)
			}
		})
	}
}

func TestScanDoesNotMarkExcludedAdvisoryCoverageClean(t *testing.T) {
	for _, tc := range []struct {
		name, path, lock string
	}{
		{"npm unresolved origin", "package-lock.json", reviewFixtureLock("1.0.0", "", testSRI("only unresolved bytes"))},
		{"pnpm runtime registry", "pnpm-lock.yaml", pnpmReviewFixtureLock("1.0.0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.path)
			writeTestFile(t, path, tc.lock)
			var out, stderr bytes.Buffer
			args := []string{"scan", "--lockfile", path, "--osv-fail-mode", "open"}
			if err := run(args, &out, &stderr); exitCode(err) != 2 || strings.Contains(out.String(), "All clear") ||
				!strings.Contains(out.String(), "No advisory sources covered") {
				t.Fatalf("zero coverage must be incomplete: %v\n%s\n%s", err, out.String(), stderr.String())
			}
			out.Reset()
			if err := run(append(args, "--markdown"), &out, &stderr); exitCode(err) != 2 ||
				strings.Contains(out.String(), lockdiff.ScanCompleteOSVMarker) ||
				!strings.Contains(out.String(), "Incomplete (OSV exclusions)") {
				t.Fatalf("excluded scan must not signal a clear monitor result: %v\n%s", err, out.String())
			}
		})
	}
}

func pnpmReviewFixtureLock(version string) string {
	return fmt.Sprintf("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      catalog-fixture:\n        specifier: '1.0.0'\n        version: %q\npackages:\n  catalog-fixture@%s:\n    resolution: {integrity: %s}\nsnapshots:\n  catalog-fixture@%s: {}\n", version, version, testSRI("pnpm bytes"), version)
}

func TestLockdiffFirstNestedProjectLockfile(t *testing.T) {
	repo := t.TempDir()
	runGitOrFail(t, repo, "init", "-q", "-b", "main")
	runGitOrFail(t, repo, "config", "user.email", "test@example.com")
	runGitOrFail(t, repo, "config", "user.name", "Test User")
	writeTestFile(t, filepath.Join(repo, "package-lock.json"), reviewFixtureLock("", "", ""))
	runGitOrFail(t, repo, "add", ".")
	runGitOrFail(t, repo, "commit", "-qm", "base")
	runGitOrFail(t, repo, "checkout", "-qb", "feature")
	dir := filepath.Join(repo, "apps", "app with spaces")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "npm-shrinkwrap.json"), reviewFixtureLock("1.0.0", "", testSRI("first nested lockfile")))
	runGitOrFail(t, repo, "add", ".")
	runGitOrFail(t, repo, "commit", "-qm", "nested lockfile")
	t.Chdir(dir)
	var out, stderr bytes.Buffer
	err := run([]string{"lockdiff", "--base", "main", "--head", "HEAD", "--offline", "--json"}, &out, &stderr)
	if err != nil {
		t.Fatalf("first lockfile: %v\n%s", err, stderr.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Added != 1 ||
		!strings.Contains(rep.HeadLockfile, "apps/app with spaces/npm-shrinkwrap.json") {
		t.Fatalf("nested first lockfile did not compare as an addition: %v %+v", err, rep)
	}
}

func TestScanMonitorCoverageMarkerForExplicitPNPMRegistry(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer osvSrv.Close()
	named := strings.ReplaceAll(pnpmReviewFixtureLock("npmjs:1.0.0"), "specifier: '1.0.0'", "specifier: 'npmjs:1.0.0'")
	for _, mixed := range []bool{false, true} {
		lf, err := lockdiff.ParsePnpmLockfile([]byte(named))
		if err != nil {
			t.Fatal(err)
		}
		if mixed {
			lf.Entries = append(lf.Entries, lockdiff.Entry{Package: "unknown-fixture", Version: "1.0.0"})
		}
		rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
			OSVClient: osv.NewClient(osv.Options{BaseURL: osvSrv.URL}), OSVPublicService: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		md := lockdiff.ScanToMarkdown("dev", rep)
		if rep.OSVCheckedPackages != 1 || strings.Contains(md, lockdiff.ScanCompleteOSVMarker) == mixed ||
			strings.Contains(md, "OSV exclusions") != mixed {
			t.Fatalf("mixed=%v: scan coverage result must distinguish explicit npmjs and unknown origin: %+v\n%s", mixed, rep, md)
		}
	}
}
