package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/sarif"
	"github.com/akhilkinnera01/douse/internal/store"
)

func TestCLILockdiffAndScan_ShrinkwrapPrecedenceAndTypeSwitch(t *testing.T) {
	repo := t.TempDir()
	runGitOrFail(t, repo, "init", "-q", "-b", "main")
	runGitOrFail(t, repo, "config", "user.email", "test@example.com")
	runGitOrFail(t, repo, "config", "user.name", "Test User")

	sriV1 := testSRI("shrink-lib-1.0.0")
	sriV2 := testSRI("shrink-lib-1.0.1")
	sriTampered := testSRI("shrink-lib-TAMPERED")

	basePkgLock := `{
  "name": "shrink-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "shrink-app", "dependencies": { "shrink-lib": "^1.0.0" } },
    "node_modules/shrink-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/shrink-lib/-/shrink-lib-1.0.0.tgz",
      "integrity": "` + sriV1 + `"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(basePkgLock), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "package-lock.json")
	runGitOrFail(t, repo, "commit", "-q", "-m", "base package-lock")

	// Head introduces npm-shrinkwrap.json with an integrity mutation while leaving
	// package-lock.json untouched. npm 11 installs from npm-shrinkwrap.json.
	headShrinkwrap := `{
  "name": "shrink-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "shrink-app", "dependencies": { "shrink-lib": "^1.0.0" } },
    "node_modules/shrink-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/shrink-lib/-/shrink-lib-1.0.0.tgz",
      "integrity": "` + sriTampered + `"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(repo, "npm-shrinkwrap.json"), []byte(headShrinkwrap), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Default lockdiff --base main must compare main:package-lock.json against
	//    npm-shrinkwrap.json and block the integrity mutation.
	t.Chdir(repo)
	var out, errBuf bytes.Buffer
	err := run([]string{"lockdiff", "--base", "main", "--offline", "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 catching shrinkwrap takeover, got %v (stdout=%s stderr=%s)", err, out.String(), errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal lockdiff JSON: %v", err)
	}
	if rep.IntegrityMutations != 1 || rep.BaseLockfile != "main:package-lock.json" || filepath.Base(rep.HeadLockfile) != "npm-shrinkwrap.json" {
		t.Fatalf("unexpected shrinkwrap diff report: %+v", rep)
	}

	// 2. Explicitly pinning --lockfile package-lock.json while npm-shrinkwrap.json
	//    shadows it must fail operationally (exit 2) for both lockdiff and scan.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", "--base", "main", "--lockfile", "package-lock.json", "--offline"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 2 {
		t.Fatalf("shadowed --lockfile package-lock.json in lockdiff must exit 2, got %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "npm-shrinkwrap.json") {
		t.Fatalf("expected shadowing error to name npm-shrinkwrap.json, got:\n%s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	err = run([]string{"scan", "--lockfile", "package-lock.json", "--osv=false", "--data-dir", t.TempDir()}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 2 {
		t.Fatalf("shadowed --lockfile package-lock.json in scan must exit 2, got %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "npm-shrinkwrap.json") {
		t.Fatalf("expected scan shadowing error to name npm-shrinkwrap.json, got:\n%s", errBuf.String())
	}

	// 3. Default scan without --lockfile must pick npm-shrinkwrap.json over package-lock.json.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"scan", "--osv=false", "--data-dir", t.TempDir(), "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("default scan with shrinkwrap failed: %v (stderr=%s)", err, errBuf.String())
	}
	var scanRep lockdiff.ScanReport
	if err := json.Unmarshal(out.Bytes(), &scanRep); err != nil {
		t.Fatalf("unmarshal scan JSON: %v", err)
	}
	if filepath.Base(scanRep.Lockfile) != "npm-shrinkwrap.json" {
		t.Fatalf("scan selected %q, want npm-shrinkwrap.json", scanRep.Lockfile)
	}

	// 4. Switching lockfile type across git commits (package-lock.json -> pnpm-lock.yaml)
	//    on a branch must diff cleanly with --base main --head feat.
	runGitOrFail(t, repo, "checkout", "-q", "-b", "feat")
	if err := os.Remove(filepath.Join(repo, "npm-shrinkwrap.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	pnpmHead := "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      shrink-lib:\n        specifier: ^1.0.1\n        version: 1.0.1\n\npackages:\n  shrink-lib@1.0.1:\n    resolution: {integrity: " + sriV2 + "}\n\nsnapshots:\n  shrink-lib@1.0.1: {}\n"
	if err := os.WriteFile(filepath.Join(repo, "pnpm-lock.yaml"), []byte(pnpmHead), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "-A")
	runGitOrFail(t, repo, "commit", "-q", "-m", "migrate to pnpm-lock.yaml")

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"lockdiff", "--base", "main", "--head", "feat", "--offline", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("cross-type lockdiff main..feat failed: %v (stderr=%s)", err, errBuf.String())
	}
	rep = lockdiff.Report{}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal cross-type lockdiff JSON: %v", err)
	}
	if !rep.Passed || rep.Upgraded != 1 || rep.BaseLockfile != "main:package-lock.json" || rep.HeadLockfile != "feat:pnpm-lock.yaml" {
		t.Fatalf("unexpected cross-type lockdiff report: %+v", rep)
	}

	// 5. Removing npm-shrinkwrap.json while exposing a shadowed package-lock.json
	//    must still compare against base's active npm-shrinkwrap.json even when
	//    the caller explicitly passes --lockfile package-lock.json.
	runGitOrFail(t, repo, "checkout", "-q", "-b", "with-shrinkwrap", "main")
	if err := os.WriteFile(filepath.Join(repo, "npm-shrinkwrap.json"), []byte(headShrinkwrap), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "npm-shrinkwrap.json")
	runGitOrFail(t, repo, "commit", "-q", "-m", "commit shrinkwrap alongside package-lock")

	runGitOrFail(t, repo, "checkout", "-q", "-b", "drop-shrinkwrap")
	if err := os.Remove(filepath.Join(repo, "npm-shrinkwrap.json")); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "-A")
	runGitOrFail(t, repo, "commit", "-q", "-m", "remove shrinkwrap exposing package-lock")

	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", "--base", "with-shrinkwrap", "--head", "drop-shrinkwrap", "--lockfile", "package-lock.json", "--offline", "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 catching effective integrity mutation when dropping shrinkwrap, got %v (stdout=%s stderr=%s)", err, out.String(), errBuf.String())
	}
	rep = lockdiff.Report{}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal drop-shrinkwrap lockdiff JSON: %v", err)
	}
	if rep.IntegrityMutations != 1 || rep.BaseLockfile != "with-shrinkwrap:npm-shrinkwrap.json" || rep.HeadLockfile != "drop-shrinkwrap:package-lock.json" {
		t.Fatalf("unexpected drop-shrinkwrap lockdiff report: %+v", rep)
	}
}

func TestCLILockdiff_OSVCompletenessAndFailClosedGate(t *testing.T) {
	v1Tgz, v1SRI := buildTestTarball(t, "osv-gate-lib", "1.0.0", map[string][]byte{"index.js": []byte("exports.v = 1;\n")}, nil)
	v2Tgz, v2SRI := buildTestTarball(t, "osv-gate-lib", "1.0.1", map[string][]byte{"index.js": []byte("exports.v = 2;\n")}, nil)

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/osv-gate-lib/-/osv-gate-lib-1.0.0.tgz":
			_, _ = w.Write(v1Tgz)
		case "/osv-gate-lib/-/osv-gate-lib-1.0.1.tgz":
			_, _ = w.Write(v2Tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer regSrv.Close()

	downOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downOSV.Close()

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.lock.json")
	headPath := filepath.Join(dir, "head.lock.json")
	writeLock := func(p, ver, sri string) {
		body := `{"lockfileVersion":3,"packages":{"":{},"node_modules/osv-gate-lib":{"version":"` + ver + `","resolved":"` + regSrv.URL + `/osv-gate-lib/-/osv-gate-lib-` + ver + `.tgz","integrity":"` + sri + `"}}}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeLock(basePath, "1.0.0", v1SRI)
	writeLock(headPath, "1.0.1", v2SRI)

	// 1. Default (--osv-fail-mode open) passes static check while making OSV
	//    incompleteness explicit in JSON and Markdown.
	var out, errBuf bytes.Buffer
	if err := run([]string{"lockdiff", basePath, headPath, "--registry", regSrv.URL, "--allow-private-upstream", "--osv-url", downOSV.URL, "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdiff --osv-fail-mode open failed: %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if !rep.Passed || !rep.OSVEnabled || rep.OSVStatus != "unavailable" || rep.OSVUnavailableCount != 1 {
		t.Fatalf("expected Passed=true with visible unavailable OSV state, got %+v", rep)
	}
	if len(rep.Items) != 1 || rep.Items[0].OSVStatus != model.OSVUnavailable {
		t.Fatalf("expected item OSVStatus=unavailable, got %+v", rep.Items)
	}
	md := lockdiff.ToMarkdown("v1.2.1", &rep)
	for _, want := range []string{"Passed (OSV incomplete)", "osv: `unavailable`", "OSV advisory lookup was unavailable for **1** change(s)"} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected %q in lockdiff markdown:\n%s", want, md)
		}
	}

	// 2. Explicit --osv-fail-mode closed exits 2 on OSV outage and marks report Failed.
	out.Reset()
	errBuf.Reset()
	err := run([]string{"lockdiff", basePath, headPath, "--registry", regSrv.URL, "--allow-private-upstream", "--osv-url", downOSV.URL, "--osv-fail-mode", "closed", "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 2 {
		t.Fatalf("lockdiff --osv-fail-mode closed must exit 2 on OSV outage, got %v (stderr=%s)", err, errBuf.String())
	}
	rep = lockdiff.Report{}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode closed JSON: %v", err)
	}
	if rep.Passed || !rep.OSVFailClosed || rep.OSVUnavailableCount != 1 {
		t.Fatalf("unexpected closed OSV report: %+v", rep)
	}
	mdClosed := lockdiff.ToMarkdown("v1.2.1", &rep)
	if !strings.Contains(mdClosed, "Incomplete (OSV unavailable for 1 change(s))") {
		t.Fatalf("expected incomplete badge in closed markdown:\n%s", mdClosed)
	}
}

func TestScanAndLockdiff_PublicOSVExcludesPrivateAndUnknownOrigins(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"", true},
		{"https://api.osv.dev", true},
		{"https://api.osv.dev/", true},
		{"https://sub.osv.dev", true},
		{"https://osv.corp.internal", false},
		{"http://127.0.0.1:8080", false},
	} {
		if got := lockdiff.IsPublicOSVEndpoint(tc.url); got != tc.want {
			t.Fatalf("IsPublicOSVEndpoint(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}

	var mu sync.Mutex
	var queried []string
	var osvHits atomic.Int32
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			for _, q := range req.Queries {
				queried = append(queried, q.Package.Name+"@"+q.Version)
			}
			mu.Unlock()
			type resEntry struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns,omitempty"`
			}
			_ = json.NewEncoder(w).Encode(struct {
				Results []resEntry `json:"results"`
			}{Results: make([]resEntry, len(req.Queries))})
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer osvSrv.Close()

	rawLock := `{
  "name": "mixed-pilot",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "mixed-pilot" },
    "node_modules/pub-pkg": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/pub-pkg/-/pub-pkg-1.0.0.tgz",
      "integrity": "` + testSRI("pub-pkg") + `"
    },
    "node_modules/@corp/secret-lib": {
      "version": "2.0.0",
      "resolved": "https://npm.corp.internal/@corp/secret-lib/-/secret-lib-2.0.0.tgz",
      "integrity": "` + testSRI("secret-lib") + `"
    },
    "node_modules/unknown-origin": {
      "version": "3.0.0",
      "integrity": "` + testSRI("unknown-origin") + `"
    }
  }
}`
	lf, err := lockdiff.ParseNamedLockfile("package-lock.json", []byte(rawLock))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Public OSV default excludes private and unknown origins.
	client := osv.NewClient(osv.Options{BaseURL: osvSrv.URL})
	rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath:     "package-lock.json",
		OSVClient:        client,
		OSVPublicService: true,
		OSVFailClosed:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OSVCheckedPackages != 1 || rep.OSVSkippedPrivate != 1 || rep.OSVSkippedUnknown != 1 {
		t.Fatalf("unexpected public-OSV boundary counts: %+v", rep)
	}
	mu.Lock()
	gotQueried := slices.Clone(queried)
	queried = nil
	mu.Unlock()
	if !slices.Equal(gotQueried, []string{"pub-pkg@1.0.0"}) {
		t.Fatalf("public OSV received %v, want only [pub-pkg@1.0.0]", gotQueried)
	}
	md := lockdiff.ScanToMarkdown("v1.2.1", rep)
	if !strings.Contains(md, "private=1, unknown_origin=1") {
		t.Fatalf("expected skipped coverage note in scan markdown:\n%s", md)
	}

	// 2. Approved custom advisory endpoint (OSVPublicService=false) queries all 3.
	clientCustom := osv.NewClient(osv.Options{BaseURL: osvSrv.URL})
	repCustom, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath:     "package-lock.json",
		OSVClient:        clientCustom,
		OSVPublicService: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repCustom.OSVCheckedPackages != 3 || repCustom.OSVSkippedPrivate != 0 || repCustom.OSVSkippedUnknown != 0 {
		t.Fatalf("custom advisory endpoint should query all 3 packages, got %+v", repCustom)
	}

	// 3. Explicit OSVIncludePrivate=true opts into querying all 3 on public OSV.
	clientOptIn := osv.NewClient(osv.Options{BaseURL: osvSrv.URL})
	repOptIn, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath:      "package-lock.json",
		OSVClient:         clientOptIn,
		OSVPublicService:  true,
		OSVIncludePrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repOptIn.OSVCheckedPackages != 3 || repOptIn.OSVSkippedPrivate != 0 || repOptIn.OSVSkippedUnknown != 0 {
		t.Fatalf("OSVIncludePrivate=true should query all 3 packages, got %+v", repOptIn)
	}

	// 4. Online lockdiff targeting a private registry with public OSV skips querying api.osv.dev.
	v1Tgz, v1SRI := buildTestTarball(t, "@corp/internal-pkg", "1.0.0", map[string][]byte{"index.js": []byte("exports.a = 1;\n")}, nil)
	v2Tgz, v2SRI := buildTestTarball(t, "@corp/internal-pkg", "1.0.1", map[string][]byte{"index.js": []byte("exports.a = 2;\n")}, nil)
	privReg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@corp/internal-pkg/-/internal-pkg-1.0.0.tgz":
			_, _ = w.Write(v1Tgz)
		case "/@corp/internal-pkg/-/internal-pkg-1.0.1.tgz":
			_, _ = w.Write(v2Tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer privReg.Close()

	basePriv, err := lockdiff.ParseLockfile([]byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/@corp/internal-pkg":{"version":"1.0.0","resolved":"` + privReg.URL + `/@corp/internal-pkg/-/internal-pkg-1.0.0.tgz","integrity":"` + v1SRI + `"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	headPriv, err := lockdiff.ParseLockfile([]byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/@corp/internal-pkg":{"version":"1.0.1","resolved":"` + privReg.URL + `/@corp/internal-pkg/-/internal-pkg-1.0.1.tgz","integrity":"` + v2SRI + `"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	hitsBefore := osvHits.Load()
	ldClient := osv.NewClient(osv.Options{BaseURL: osvSrv.URL})
	ldRep, err := lockdiff.Evaluate(context.Background(), basePriv, headPriv, lockdiff.Options{
		RegistryURL:      privReg.URL,
		AllowPrivate:     true,
		OSVClient:        ldClient,
		OSVPublicService: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if osvHits.Load() != hitsBefore {
		t.Fatalf("lockdiff sent %d OSV request(s) for private package to public OSV endpoint", osvHits.Load()-hitsBefore)
	}
	if !ldRep.Passed || ldRep.OSVStatus != "skipped" || ldRep.OSVSkippedPrivate != 1 || len(ldRep.Items) != 1 || ldRep.Items[0].OSVStatus != model.OSVSkippedPrivate {
		t.Fatalf("unexpected private lockdiff OSV state: %+v", ldRep)
	}
}

func TestScan_PreservesArtifactIdentityAndIntegrityConflicts(t *testing.T) {
	sriMatch := testSRI("match-bytes")
	sriLockOther := testSRI("lockfile-bytes")
	sriLocalOther := testSRI("local-quarantined-bytes")
	sriConflictA := testSRI("conflict-bytes-A")
	sriConflictB := testSRI("conflict-bytes-B")

	shaMatch := lockdiff.ParseIntegritySHA512(sriMatch)
	shaLockOther := lockdiff.ParseIntegritySHA512(sriLockOther)
	shaLocalOther := lockdiff.ParseIntegritySHA512(sriLocalOther)

	rawLock := `{
  "name": "identity-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "identity-app" },
    "node_modules/match-q": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/match-q/-/match-q-1.0.0.tgz",
      "integrity": "` + sriMatch + `"
    },
    "node_modules/mismatch-q": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mismatch-q/-/mismatch-q-1.0.0.tgz",
      "integrity": "` + sriLockOther + `"
    },
    "node_modules/absent-q": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/absent-q/-/absent-q-1.0.0.tgz"
    },
    "node_modules/revoked-pkg": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/revoked-pkg/-/revoked-pkg-1.0.0.tgz",
      "integrity": "` + sriLockOther + `"
    },
    "node_modules/conflict-lib": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/conflict-lib/-/conflict-lib-2.0.0.tgz",
      "integrity": "` + sriConflictA + `"
    },
    "node_modules/wrapper/node_modules/conflict-lib": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/conflict-lib/-/conflict-lib-2.0.0.tgz",
      "integrity": "` + sriConflictB + `"
    }
  }
}`
	lf, err := lockdiff.ParseNamedLockfile("package-lock.json", []byte(rawLock))
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, rec := range []model.DecisionRecord{
		{Package: "match-q", Version: "1.0.0", SHA512: shaMatch, State: model.TrustQuarantined, Quarantined: true, Reason: "bad hook", UpdatedAt: now},
		{Package: "mismatch-q", Version: "1.0.0", SHA512: shaLocalOther, State: model.TrustQuarantined, Quarantined: true, Reason: "different copy quarantined", UpdatedAt: now},
		{Package: "absent-q", Version: "1.0.0", SHA512: shaLocalOther, State: model.TrustQuarantined, Quarantined: true, Reason: "local quarantine", UpdatedAt: now},
		{Package: "revoked-pkg", Version: "1.0.0", SHA512: shaLocalOther, State: model.TrustRevoked, Quarantined: true, Reason: "version revoked", UpdatedAt: now},
	} {
		if err := st.PutDecision(rec); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath: "package-lock.json",
		Store:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.IntegrityConflictCount != 1 {
		t.Fatalf("IntegrityConflictCount = %d, want 1 (%+v)", rep.IntegrityConflictCount, rep)
	}

	byPkg := map[string]lockdiff.ScanFinding{}
	for _, f := range rep.Findings {
		byPkg[f.Package] = f
	}

	if f := byPkg["match-q"]; f.LocalDecisionScope != "digest_match" || !f.Blocking || f.SHA512 != shaMatch || f.IntegrityStatus != "present" {
		t.Fatalf("match-q unexpected: %+v", f)
	}
	if f := byPkg["mismatch-q"]; f.LocalDecisionScope != "digest_mismatch" || f.Blocking || f.SHA512 != shaLockOther || f.LocalDecisionSHA512 != shaLocalOther || !strings.Contains(f.Summary, "different digest") {
		t.Fatalf("mismatch-q must preserve lockfile digest, note mismatch, and not falsely block: %+v", f)
	}
	if f := byPkg["absent-q"]; f.LocalDecisionScope != "digest_unverified" || !f.Blocking || f.SHA512 != "" || f.LocalDecisionSHA512 != shaLocalOther || f.IntegrityStatus != "absent" {
		t.Fatalf("absent-q must not substitute local SHA512 as lockfile SHA512: %+v", f)
	}
	if f := byPkg["revoked-pkg"]; f.LocalDecisionScope != "version_wide" || !f.Blocking || !strings.Contains(f.Summary, "version-wide") {
		t.Fatalf("revoked-pkg must be version-wide blocking even when digests differ: %+v", f)
	}
	if f := byPkg["conflict-lib"]; f.Severity != lockdiff.ScanSeverityIntegrityConflict || !f.Blocking || f.IntegrityStatus != "conflicting" || len(f.LockfileSHA512s) != 2 || f.SHA512 != "" {
		t.Fatalf("conflict-lib must report conflicting lockfile digests explicitly: %+v", f)
	}

	sarifLog := lockdiff.ScanToSARIF("v1.2.1", rep)
	var foundDOUSE017 bool
	for _, r := range sarifLog.Runs[0].Results {
		if r.RuleID == "DOUSE017" {
			foundDOUSE017 = true
		}
	}
	if !foundDOUSE017 {
		t.Fatalf("expected DOUSE017 SARIF result for conflicting integrity, got %+v", sarif.Log(sarifLog))
	}
}
