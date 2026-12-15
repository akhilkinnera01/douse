package main

import (
	"bytes"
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

	"github.com/akhilkinnera01/douse/internal/proxy"
)

// verdictCoverage is what a douse run reported about the artifacts npm
// supplied without a tarball request reaching Douse.
type verdictCoverage struct {
	fulfilled, current, stale, refused, none int
}

func npmFulfilledCounts(c RunCoverage) verdictCoverage {
	return verdictCoverage{
		fulfilled: c.InstalledNPMFulfilled,
		current:   c.NPMFulfilledVerdictCurrent,
		stale:     c.NPMFulfilledVerdictStale,
		refused:   c.NPMFulfilledVerdictRefused,
		none:      c.NPMFulfilledVerdictNone,
	}
}

func expectNPMFulfilled(t *testing.T, label string, c RunCoverage, want verdictCoverage, why string) {
	t.Helper()
	if got := npmFulfilledCounts(c); got != want {
		t.Fatalf("%s: npm-fulfilled counts %+v, want %+v (coverage %+v)", label, got, want, c)
	}
	if c.InstalledNPMFulfilled+c.InstalledOtherRegistry+c.InstalledUnattributed != c.InstalledUnobserved {
		t.Fatalf("%s: the split of unobserved artifacts does not add up: %+v", label, c)
	}
	if c.NPMFulfilledVerdictCurrent+c.NPMFulfilledVerdictStale+c.NPMFulfilledVerdictRefused+c.NPMFulfilledVerdictNone != c.InstalledNPMFulfilled {
		t.Fatalf("%s: the verdict split of npm-fulfilled artifacts does not add up: %+v", label, c)
	}
	if why == "" {
		if len(c.NPMFulfilledNotCurrentSample) != 0 {
			t.Fatalf("%s: unexpected sample %+v", label, c.NPMFulfilledNotCurrentSample)
		}
		return
	}
	if len(c.NPMFulfilledNotCurrentSample) == 0 || !strings.Contains(c.NPMFulfilledNotCurrentSample[0].Why, why) {
		t.Fatalf("%s: sample %+v, want the first to mention %q", label, c.NPMFulfilledNotCurrentSample, why)
	}
}

// When npm installs bytes without asking Douse, douse run reports the
// verdict Douse holds on record for them and whether it still speaks for the
// run: a change of policy makes it stale, and an advisory or a blocklist
// entry recorded since makes it a refusal, which the text summary warns
// about.
func TestRunCoverageReportsVerdictsOnRecordForNPMFulfilledArtifacts(t *testing.T) {
	tarBytes, sri := buildTestTarball(t, "verdict-cov", "1.0.0", map[string][]byte{"index.js": []byte("exports.v = 1;\n")}, nil)

	var osvMalware atomic.Bool
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if osvMalware.Load() && strings.Contains(string(body), `"verdict-cov"`) {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-7777"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/verdict-cov":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"verdict-cov","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"verdict-cov","version":"1.0.0","dist":{"tarball":"%s/verdict-cov/-/verdict-cov-1.0.0.tgz","integrity":%q}}}}`, upstream.URL, sri)
		case "/verdict-cov/-/verdict-cov-1.0.0.tgz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	blockPolicy := filepath.Join(t.TempDir(), "block.json")
	if err := os.WriteFile(blockPolicy, []byte(`{"blocked_packages":["verdict-cov@1.0.0"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	runChild := func(t *testing.T, mode, logFormat string, extraFlags ...string) (RunCoverage, string, error) {
		t.Helper()
		t.Chdir(t.TempDir())
		t.Setenv("DOUSE_TEST_COVERAGE_CHILD", mode)
		t.Setenv("DOUSE_TEST_COVERAGE_UPSTREAM", upstream.URL)
		t.Setenv("DOUSE_TEST_COVERAGE_PKG", "verdict-cov")
		t.Setenv("DOUSE_TEST_COVERAGE_VER", "1.0.0")
		t.Setenv("DOUSE_TEST_COVERAGE_SRI", sri)
		t.Setenv("DOUSE_TEST_COVERAGE_RESOLVED", "")
		args := []string{
			"run",
			"--upstream", upstream.URL,
			"--allow-private-upstream",
			"--data-dir", dataDir,
			"--osv-url", osvSrv.URL,
			"--log-format", logFormat,
		}
		args = append(args, extraFlags...)
		args = append(args, "--", os.Args[0], "-test.run=^TestHelperCoverageChild$")
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		if logFormat != "json" {
			return RunCoverage{}, errBuf.String(), err
		}
		return parseRunSummaryJSONLog(t, errBuf.String()).Coverage, errBuf.String(), err
	}

	// npm supplies bytes Douse never judged.
	cov, _, err := runChild(t, "cache_only_install", "json")
	if err != nil {
		t.Fatalf("cache-only run on an empty data directory failed: %v", err)
	}
	expectNPMFulfilled(t, "never judged", cov, verdictCoverage{fulfilled: 1, none: 1}, "never judged")
	if cov.NPMFulfilledNotCurrentSample[0].Artifact != "verdict-cov@1.0.0" || cov.NPMFulfilledNotCurrentSample[0].Standing != string(proxy.VerdictNone) {
		t.Fatalf("unexpected sample %+v", cov.NPMFulfilledNotCurrentSample)
	}

	// A request through Douse judges them; afterwards npm's copy has a
	// current verdict on record.
	cov, _, err = runChild(t, "fetch_and_install", "json")
	if err != nil || cov.InstalledEvaluatedFresh != 1 || cov.InstalledUnobserved != 0 {
		t.Fatalf("fetch through Douse: err=%v coverage=%+v", err, cov)
	}
	cov, _, err = runChild(t, "cache_only_install", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectNPMFulfilled(t, "same settings", cov, verdictCoverage{fulfilled: 1, current: 1}, "")

	// A verdict reached with OSV's answer speaks for a run without OSV.
	cov, _, err = runChild(t, "cache_only_install", "json", "--osv=false")
	if err != nil {
		t.Fatal(err)
	}
	expectNPMFulfilled(t, "run without OSV", cov, verdictCoverage{fulfilled: 1, current: 1}, "")

	// Settings that change verdicts make it stale; the run still succeeds.
	for _, flags := range [][]string{{"--profile", "strict"}, {"--fail-mode", "open"}, {"--require-publish-timestamps=false"}} {
		cov, _, err = runChild(t, "cache_only_install", "json", flags...)
		if err != nil {
			t.Fatalf("%v: %v", flags, err)
		}
		expectNPMFulfilled(t, strings.Join(flags, " "), cov, verdictCoverage{fulfilled: 1, stale: 1}, "another policy")
	}

	// A blocklist entry refuses the bytes on record whatever verdict Douse
	// reached before.
	cov, _, err = runChild(t, "cache_only_install", "json", "--policy", blockPolicy)
	if err != nil {
		t.Fatalf("a refusal on record must not change the exit code: %v", err)
	}
	expectNPMFulfilled(t, "blocklisted", cov, verdictCoverage{fulfilled: 1, refused: 1}, "blocklist")

	// OSV flags the version. A request through Douse refuses it and records
	// the advisory; npm's copy of the same bytes is then refused on record,
	// and the text summary says so.
	osvMalware.Store(true)
	_, _, err = runChild(t, "fetch_and_install", "json")
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected the flagged version to be refused, got %v", err)
	}
	cov, _, err = runChild(t, "cache_only_install", "json")
	if err != nil {
		t.Fatalf("a refusal on record must not change the exit code: %v", err)
	}
	expectNPMFulfilled(t, "malware advisory on record", cov, verdictCoverage{fulfilled: 1, refused: 1}, "MAL-2026-7777")
	// The record outlives OSV: a run without OSV still sees the refusal.
	cov, _, err = runChild(t, "cache_only_install", "json", "--osv=false")
	if err != nil {
		t.Fatal(err)
	}
	expectNPMFulfilled(t, "malware advisory, run without OSV", cov, verdictCoverage{fulfilled: 1, refused: 1}, "MAL-2026-7777")
	_, text, err := runChild(t, "cache_only_install", "text")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"unobserved=1 (npm_fulfilled=1, other_registry=0, unattributed=0)",
		"npm supplied 1 artifact(s) itself (no tarball request reached Douse); Douse's verdict on record for the same bytes: current=0 stale=0 refused=1 none=0",
		"WARNING: Douse refuses 1 of them on record: verdict-cov@1.0.0 (malware advisory on record (MAL-2026-7777))",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("text summary lacks %q:\n%s", want, text)
		}
	}

	// OSV withdraws the advisory: the next request through Douse judges the
	// bytes again and npm's copy has a current verdict once more.
	osvMalware.Store(false)
	if _, _, err := runChild(t, "fetch_and_install", "json"); err != nil {
		t.Fatalf("fetch after the advisory was withdrawn: %v", err)
	}
	cov, _, err = runChild(t, "cache_only_install", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectNPMFulfilled(t, "advisory withdrawn and judged again", cov, verdictCoverage{fulfilled: 1, current: 1}, "")
}

func TestPrintRunCoverageLineSplitsUnobservedArtifacts(t *testing.T) {
	cov := RunCoverage{
		InstalledTreeSource:        "node_modules/.package-lock.json",
		InstalledInstances:         7,
		InstalledArtifacts:         7,
		InstalledEvaluatedCurrent:  1,
		InstalledEvaluatedWarmCAS:  1,
		InstalledUnobserved:        6,
		InstalledNPMFulfilled:      5,
		InstalledOtherRegistry:     1,
		NPMFulfilledVerdictCurrent: 1,
		NPMFulfilledVerdictStale:   1,
		NPMFulfilledVerdictRefused: 2,
		NPMFulfilledVerdictNone:    1,
		NPMFulfilledNotCurrentSample: []RecordedVerdictSample{
			{Artifact: "bad@1.0.0", Standing: "refused", Why: "quarantined"},
			{Artifact: "evil\x1b[2J@1.0.0", Standing: "refused", Why: "matches the policy blocklist"},
			{Artifact: "fresh@2.0.0", Standing: "none", Why: "never judged"},
			{Artifact: "old@3.0.0", Standing: "stale", Why: "reached under another policy"},
		},
	}
	var buf bytes.Buffer
	printRunCoverageLine(&buf, cov)
	out := buf.String()
	for _, want := range []string{
		"unobserved=6 (npm_fulfilled=5, other_registry=1, unattributed=0)\n",
		"npm supplied 5 artifact(s) itself (no tarball request reached Douse); Douse's verdict on record for the same bytes: current=1 stale=1 refused=2 none=1 (OSV not asked again; douse scan does)\n",
		`WARNING: Douse refuses 2 of them on record: bad@1.0.0 (quarantined), "evil\x1b[2J@1.0.0 (matches the policy blocklist)". Remove node_modules and reinstall through Douse with an empty npm cache.` + "\n",
		"2 of them have no verdict that speaks for this run's settings (never judged: fresh@2.0.0 (never judged); stale: old@3.0.0 (reached under another policy)); reinstall through Douse to judge them now.\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("coverage line lacks %q:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("a control character from the installed tree reached the terminal:\n%q", out)
	}

	// With more refusals than the sample names, the rest are counted.
	cov.NPMFulfilledVerdictRefused = 6
	buf.Reset()
	printRunCoverageLine(&buf, cov)
	if !strings.Contains(buf.String(), "Douse refuses 6 of them on record: bad@1.0.0 (quarantined), \"evil\\x1b[2J@1.0.0 (matches the policy blocklist)\", 4 more. Remove") {
		t.Fatalf("refusals beyond the sample must be counted:\n%s", buf.String())
	}

	// Nothing fulfilled by npm: no verdict lines.
	buf.Reset()
	printRunCoverageLine(&buf, RunCoverage{InstalledTreeSource: "node_modules/.package-lock.json", InstalledArtifacts: 1, InstalledEvaluatedCurrent: 1, InstalledEvaluatedFresh: 1})
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("expected the coverage line alone:\n%s", buf.String())
	}
}

// With real npm, a repeat install over an existing node_modules sends no
// tarball through Douse. douse run reports those artifacts as fulfilled by
// npm and reads Douse's record for them: current after a clean install,
// stale under another profile, and refused once OSV flags the version.
// This holds whatever cache douse run gives npm, since the tree is already
// installed.
func TestRunCoverageRealNPMExistingTreeVerdicts(t *testing.T) {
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

	pubTar, pubSRI := buildTestTarball(t, "cov-tree", "1.0.0", nil, nil)
	scopedTar, scopedSRI := buildTestTarball(t, "@priv/cov-tree-scoped", "1.0.0", nil, nil)
	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cov-tree":
			w.Header().Set("Content-Type", "application/json")
			origin := "http://" + r.Host
			if r.Header.Get("X-Douse-Test-Public-Registry") == "1" {
				origin = "https://registry.npmjs.org"
			}
			fmt.Fprintf(w, `{"name":"cov-tree","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"cov-tree","version":"1.0.0","dist":{"tarball":"%s/cov-tree/-/cov-tree-1.0.0.tgz","integrity":%q}}}}`, origin, pubSRI)
		case "/cov-tree/-/cov-tree-1.0.0.tgz":
			_, _ = w.Write(pubTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer pubSrv.Close()
	scopedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@priv/cov-tree-scoped", "/@priv%2fcov-tree-scoped", "/@priv%2Fcov-tree-scoped":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"@priv/cov-tree-scoped","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"@priv/cov-tree-scoped","version":"1.0.0","dist":{"tarball":"%s/@priv/cov-tree-scoped/-/cov-tree-scoped-1.0.0.tgz","integrity":%q}}}}`, "http://"+r.Host, scopedSRI)
		case "/@priv/cov-tree-scoped/-/cov-tree-scoped-1.0.0.tgz":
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
		if osvFlagged.Load() && strings.Contains(string(body), `"cov-tree"`) {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-6666"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()
	withMockPublicNPMUpstream(t, pubSrv)

	userConfig := filepath.Join(t.TempDir(), "user.npmrc")
	if err := os.WriteFile(userConfig, []byte("registry=https://registry.npmjs.org/\n@priv:registry="+scopedSrv.URL+"/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("npm_config_userconfig", userConfig)

	pkgJSON := `{"name":"cov-tree-app","version":"1.0.0","private":true,"dependencies":{"cov-tree":"1.0.0","@priv/cov-tree-scoped":"1.0.0"}}`
	projectDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projectDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	runDouseNPM := func(t *testing.T, workDir string, flags []string, npmArgs ...string) (RunCoverage, error) {
		t.Helper()
		t.Chdir(workDir)
		t.Setenv("npm_config_cache", t.TempDir())
		args := append([]string{"run", "--data-dir", dataDir, "--osv-url", osvSrv.URL, "--log-format", "json"}, flags...)
		args = append(args, "--", npm)
		args = append(args, npmArgs...)
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		return parseRunSummaryJSONLog(t, errBuf.String()).Coverage, err
	}

	cov, err := runDouseNPM(t, projectDir, nil, "install")
	if err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	if cov.InstalledEvaluatedFresh != 1 || cov.InstalledOtherRegistry != 1 || cov.InstalledNPMFulfilled != 0 {
		t.Fatalf("first install: want 1 fresh public artifact and 1 scoped artifact from another registry, got %+v", cov)
	}
	lockBytes, err := os.ReadFile(filepath.Join(projectDir, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}

	cov, err = runDouseNPM(t, projectDir, nil, "install")
	if err != nil {
		t.Fatalf("repeat install failed: %v", err)
	}
	if cov.InstalledEvaluatedCurrent != 0 || cov.InstalledOtherRegistry != 1 {
		t.Fatalf("repeat install over the existing tree must not reach Douse, got %+v", cov)
	}
	expectNPMFulfilled(t, "existing tree, same settings", cov, verdictCoverage{fulfilled: 1, current: 1}, "")

	cov, err = runDouseNPM(t, projectDir, []string{"--profile", "strict"}, "install")
	if err != nil {
		t.Fatalf("repeat install under strict failed: %v", err)
	}
	expectNPMFulfilled(t, "existing tree, strict profile", cov, verdictCoverage{fulfilled: 1, stale: 1}, "another policy")

	// OSV flags cov-tree. A fresh checkout with an empty npm cache asks
	// Douse, which refuses the version and records the advisory.
	osvFlagged.Store(true)
	checkout := t.TempDir()
	if err := os.WriteFile(filepath.Join(checkout, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "package-lock.json"), lockBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runDouseNPM(t, checkout, nil, "ci"); err == nil {
		t.Fatal("a fresh install of a version OSV flags must fail")
	}

	// The existing tree still holds the bytes npm installed before. The
	// repeat install does not ask Douse, and douse run reports them as
	// refused on record.
	cov, err = runDouseNPM(t, projectDir, nil, "install")
	if err != nil {
		t.Fatalf("repeat install after the advisory failed: %v", err)
	}
	expectNPMFulfilled(t, "existing tree, advisory on record", cov, verdictCoverage{fulfilled: 1, refused: 1}, "MAL-2026-6666")
	if cov.NPMFulfilledNotCurrentSample[0].Artifact != "cov-tree@1.0.0" {
		t.Fatalf("unexpected sample %+v", cov.NPMFulfilledNotCurrentSample)
	}
}
