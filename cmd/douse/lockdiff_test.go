package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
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
	"github.com/akhilkinnera01/douse/internal/sarif"
)

func buildTestTarball(t *testing.T, pkg, ver string, files map[string][]byte, extraPkgFields map[string]any) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	manifest := map[string]any{"name": pkg, "version": ver}
	for k, v := range extraPkgFields {
		manifest[k] = v
	}
	pkgBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeEntry := func(name string, body []byte) {
		hdr := &tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry("package.json", pkgBytes)
	for name, body := range files {
		writeEntry(name, body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha512.Sum512(raw)
	return raw, "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func testSRI(seed string) string {
	sum := sha512.Sum512([]byte(seed))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestCLILockdiffOfflineAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.lock.json")
	headCleanPath := filepath.Join(dir, "head-clean.lock.json")
	headBadPath := filepath.Join(dir, "head-bad.lock.json")

	base := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.0.tgz",
				"integrity": "` + testSRI("pkg-a-1.0.0") + `"
			}
		}
	}`
	headClean := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.1",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.1.tgz",
				"integrity": "` + testSRI("pkg-a-1.0.1") + `"
			}
		}
	}`
	headBad := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.0.tgz",
				"integrity": "` + testSRI("pkg-a-TAMPERED") + `"
			}
		}
	}`
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headCleanPath, []byte(headClean), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headBadPath, []byte(headBad), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean offline upgrade exits 0 with JSON output.
	var out, errBuf bytes.Buffer
	if err := run([]string{"lockdiff", basePath, headCleanPath, "--offline", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("clean lockdiff failed: %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode report JSON: %v", err)
	}
	if !rep.Passed || rep.Upgraded != 1 || rep.Quarantined != 0 {
		t.Fatalf("unexpected clean report: %+v", rep)
	}

	// Tampered integrity offline exits with code 1 and valid SARIF.
	out.Reset()
	errBuf.Reset()
	err := run([]string{"lockdiff", basePath, headBadPath, "--offline", "--sarif"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 for tampered lockfile, got %v", err)
	}
	var log sarif.Log
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "DOUSE017" {
		t.Fatalf("unexpected SARIF results: %+v", log)
	}

	// Human-readable output smoke check.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headBadPath, "--offline"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1, got %v", err)
	}
	if !strings.Contains(out.String(), "INTEGRITY_MUTATION") || !strings.Contains(out.String(), "QUARANTINE") {
		t.Fatalf("unexpected human output:\n%s", out.String())
	}

	// Operational errors must exit 2 (never 1) with empty stdout so CI workflows
	// never confuse missing files, bad git refs, or bad flags with blocking findings.
	assertOpExit2 := func(args ...string) {
		t.Helper()
		out.Reset()
		errBuf.Reset()
		err := run(args, &out, &errBuf)
		var ec exitCodeError
		if !errors.As(err, &ec) || ec.code != 2 {
			t.Fatalf("args=%v: expected exit code 2, got %T (%v)", args, err, err)
		}
		if out.Len() != 0 {
			t.Fatalf("args=%v: expected empty stdout on exit 2, got:\n%s", args, out.String())
		}
	}
	assertOpExit2("lockdiff", filepath.Join(dir, "missing.json"), headCleanPath, "--offline", "--markdown")
	assertOpExit2("lockdiff", basePath, headCleanPath, "--offline", "--json", "--markdown")
	assertOpExit2("lockdiff", "--base=--all", "--lockfile", headCleanPath, "--offline")
	assertOpExit2("lockdiff", "--not-a-real-flag")

	// Confirmed quarantined finding with --markdown must still exit 1 and emit comment marker.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headBadPath, "--offline", "--markdown"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 for quarantined markdown diff, got %v", err)
	}
	if !strings.HasPrefix(out.String(), lockdiff.MarkdownCommentMarker) {
		t.Fatalf("expected markdown comment marker on exit 1, got:\n%s", out.String())
	}
}

func TestCLILockdiffOnlineOperationalVsSecurityExitCodes(t *testing.T) {
	v1Tgz, v1SRI := buildTestTarball(t, "good-lib", "1.0.0", map[string][]byte{"index.js": []byte("exports.a = 1;\n")}, nil)
	v2Tgz, v2SRI := buildTestTarball(t, "good-lib", "1.0.1", map[string][]byte{"index.js": []byte("exports.a = 2;\n")}, nil)
	sriTgz, _ := buildTestTarball(t, "sri-lib", "1.0.1", map[string][]byte{"index.js": []byte("exports.b = 2;\n")}, nil)
	sriV1Tgz, sriV1SRI := buildTestTarball(t, "sri-lib", "1.0.0", map[string][]byte{"index.js": []byte("exports.b = 1;\n")}, nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good-lib/-/good-lib-1.0.0.tgz":
			_, _ = w.Write(v1Tgz)
		case "/good-lib/-/good-lib-1.0.1.tgz":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/sri-lib/-/sri-lib-1.0.0.tgz":
			_, _ = w.Write(sriV1Tgz)
		case "/sri-lib/-/sri-lib-1.0.1.tgz":
			_, _ = w.Write(sriTgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.lock.json")
	headOutagePath := filepath.Join(dir, "head-outage.lock.json")
	headSRIPath := filepath.Join(dir, "head-sri.lock.json")
	headMixedPath := filepath.Join(dir, "head-mixed.lock.json")

	writeLock := func(p string, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeLock(basePath, `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/good-lib": {
				"version": "1.0.0",
				"resolved": "`+srv.URL+`/good-lib/-/good-lib-1.0.0.tgz",
				"integrity": "`+v1SRI+`"
			},
			"node_modules/sri-lib": {
				"version": "1.0.0",
				"resolved": "`+srv.URL+`/sri-lib/-/sri-lib-1.0.0.tgz",
				"integrity": "`+sriV1SRI+`"
			}
		}
	}`)
	// 1. Registry 503 outage only -> exit code 2 (operational failure, NOT security finding).
	writeLock(headOutagePath, `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/good-lib": {
				"version": "1.0.1",
				"resolved": "`+srv.URL+`/good-lib/-/good-lib-1.0.1.tgz",
				"integrity": "`+v2SRI+`"
			},
			"node_modules/sri-lib": {
				"version": "1.0.0",
				"resolved": "`+srv.URL+`/sri-lib/-/sri-lib-1.0.0.tgz",
				"integrity": "`+sriV1SRI+`"
			}
		}
	}`)
	// 2. Confirmed SRI mismatch only -> exit code 1 (security finding).
	writeLock(headSRIPath, `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/good-lib": {
				"version": "1.0.0",
				"resolved": "`+srv.URL+`/good-lib/-/good-lib-1.0.0.tgz",
				"integrity": "`+v1SRI+`"
			},
			"node_modules/sri-lib": {
				"version": "1.0.1",
				"resolved": "`+srv.URL+`/sri-lib/-/sri-lib-1.0.1.tgz",
				"integrity": "`+testSRI("wrong-sri-digest")+`"
			}
		}
	}`)
	// 3. Mixed: both HTTP 503 AND confirmed SRI mismatch -> exit code 1 (security finding wins).
	writeLock(headMixedPath, `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/good-lib": {
				"version": "1.0.1",
				"resolved": "`+srv.URL+`/good-lib/-/good-lib-1.0.1.tgz",
				"integrity": "`+v2SRI+`"
			},
			"node_modules/sri-lib": {
				"version": "1.0.1",
				"resolved": "`+srv.URL+`/sri-lib/-/sri-lib-1.0.1.tgz",
				"integrity": "`+testSRI("wrong-sri-digest")+`"
			}
		}
	}`)
	_ = v2Tgz

	var out, errBuf bytes.Buffer
	var ec exitCodeError

	// Outage -> exit 2.
	err := run([]string{"lockdiff", basePath, headOutagePath, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 2 {
		t.Fatalf("expected exit 2 on registry 503 outage, got %T (%v) stderr=%s", err, err, errBuf.String())
	}
	var repOutage lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &repOutage); err != nil {
		t.Fatalf("decode outage report: %v\n%s", err, out.String())
	}
	if repOutage.Passed || repOutage.OperationalErrors != 1 || repOutage.HasSecurityBlockingFindings() {
		t.Fatalf("unexpected outage report: %+v", repOutage)
	}

	// SRI mismatch -> exit 1.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headSRIPath, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 on SRI mismatch, got %T (%v)", err, err)
	}
	var repSRI lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &repSRI); err != nil {
		t.Fatalf("decode SRI report: %v", err)
	}
	if repSRI.Passed || repSRI.OperationalErrors != 0 || !repSRI.HasSecurityBlockingFindings() {
		t.Fatalf("unexpected SRI report: %+v", repSRI)
	}

	// Mixed outage + SRI mismatch -> exit 1.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headMixedPath, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 when both security finding and operational outage occur, got %T (%v)", err, err)
	}
}

func TestCLILockdiffOnlinePlatformBinaryCooldownAndOverride(t *testing.T) {
	elfV1 := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("a"), 64)...)
	elfV2 := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("b"), 64)...)
	elfV3 := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("c"), 64)...)
	platFields := map[string]any{"os": []string{"linux"}, "cpu": []string{"x64"}}

	v1Tgz, v1SRI := buildTestTarball(t, "@esbuild/linux-x64", "0.25.11", map[string][]byte{"bin/esbuild": elfV1}, platFields)
	v2Tgz, v2SRI := buildTestTarball(t, "@esbuild/linux-x64", "0.25.12", map[string][]byte{"bin/esbuild": elfV2}, platFields)
	v3Tgz, v3SRI := buildTestTarball(t, "@esbuild/linux-x64", "0.25.13", map[string][]byte{"bin/esbuild": elfV3}, platFields)

	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@esbuild/linux-x64":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"time": map[string]string{
					"0.25.11": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
					"0.25.12": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
					"0.25.13": now.Add(-1 * time.Hour).Format(time.RFC3339),
				},
			})
		case "/@esbuild/linux-x64/-/linux-x64-0.25.11.tgz":
			_, _ = w.Write(v1Tgz)
		case "/@esbuild/linux-x64/-/linux-x64-0.25.12.tgz":
			_, _ = w.Write(v2Tgz)
		case "/@esbuild/linux-x64/-/linux-x64-0.25.13.tgz":
			_, _ = w.Write(v3Tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	lockFor := func(name, ver, sri string) string {
		p := filepath.Join(dir, name)
		body := `{
			"lockfileVersion": 3,
			"packages": {
				"": {},
				"node_modules/@esbuild/linux-x64": {
					"version": "` + ver + `",
					"resolved": "` + srv.URL + `/@esbuild/linux-x64/-/linux-x64-` + ver + `.tgz",
					"integrity": "` + sri + `"
				}
			}
		}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	l1 := lockFor("l1.json", "0.25.11", v1SRI)
	l2 := lockFor("l2.json", "0.25.12", v2SRI)
	l3 := lockFor("l3.json", "0.25.13", v3SRI)

	var out, errBuf bytes.Buffer
	// Aged platform-binary upgrade -> exit 0.
	if err := run([]string{"lockdiff", l1, l2, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("expected aged platform-binary lockdiff to exit 0, got %v (stderr=%s)", err, errBuf.String())
	}

	// Young (<72h) platform-binary upgrade -> exit 1 by default.
	out.Reset()
	errBuf.Reset()
	err := run([]string{"lockdiff", l2, l3, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 for young platform-binary lockdiff by default, got %T (%v)", err, err)
	}

	// Explicit --allow-young-platform-binary override -> exit 0.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"lockdiff", l2, l3, "--registry", srv.URL, "--allow-private-upstream", "--osv=false", "--allow-young-platform-binary", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("expected exit 0 with --allow-young-platform-binary, got %v (stderr=%s)", err, errBuf.String())
	}
}

// newFakeOSV serves OSV's query API, answering with the advisory that
// malware maps "pkg@version" to, and with none for any other version.
func newFakeOSV(t *testing.T, malware map[string]string) string {
	t.Helper()
	type query struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Version string `json:"version"`
	}
	type vuln struct {
		ID string `json:"id"`
	}
	vulnsOf := func(q query) []vuln {
		if id := malware[q.Package.Name+"@"+q.Version]; id != "" {
			return []vuln{{ID: id}}
		}
		return []vuln{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/query":
			var q query
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": vulnsOf(q)})
		case "/v1/querybatch":
			var req struct {
				Queries []query `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				results[i] = map[string]any{"vulns": vulnsOf(q)}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestCLILockdiffOSVURL checks that lockdiff asks the OSV API that --osv-url
// names, as douse start and douse run do.
func TestCLILockdiffOSVURL(t *testing.T) {
	v1, v1SRI := buildTestTarball(t, "left-pad", "1.0.0", map[string][]byte{"index.js": []byte("module.exports = 1;\n")}, nil)
	v2, v2SRI := buildTestTarball(t, "left-pad", "1.0.1", map[string][]byte{"index.js": []byte("module.exports = 2;\n")}, nil)
	published := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/left-pad":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "left-pad", "time": map[string]string{"1.0.0": published, "1.0.1": published}})
		case "/left-pad/-/left-pad-1.0.0.tgz":
			_, _ = w.Write(v1)
		case "/left-pad/-/left-pad-1.0.1.tgz":
			_, _ = w.Write(v2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	lockFor := func(name, ver, sri string) string {
		p := filepath.Join(dir, name)
		body := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {"version": "` + ver + `", "resolved": "` +
			srv.URL + `/left-pad/-/left-pad-` + ver + `.tgz", "integrity": "` + sri + `"}}}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base, head := lockFor("base.json", "1.0.0", v1SRI), lockFor("head.json", "1.0.1", v2SRI)
	osvURL := newFakeOSV(t, map[string]string{"left-pad@1.0.1": "MAL-2026-0042"})

	var out, errBuf bytes.Buffer
	err := run([]string{"lockdiff", base, head, "--registry", srv.URL, "--allow-private-upstream", "--osv-url", osvURL + "/", "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit 1 for a release OSV flags as malware, got %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out.String())
	}
	if len(rep.Items) != 1 || rep.Items[0].Decision != "QUARANTINE" || !strings.Contains(rep.Items[0].Reason, "OSV malware advisory MAL-2026-0042") {
		t.Fatalf("expected the advisory from --osv-url, got %+v", rep.Items)
	}

	err = run([]string{"lockdiff", base, head, "--registry", srv.URL, "--allow-private-upstream", "--osv-url", "ftp://osv.example", "--json"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 2 || !strings.Contains(err.Error(), "invalid --osv-url") {
		t.Fatalf("expected exit 2 for an invalid --osv-url, got %v", err)
	}
}
