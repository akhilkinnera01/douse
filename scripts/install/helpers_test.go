package install_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

// The tests run install.sh and install.ps1 against a local server that serves
// releases shaped like the GoReleaser output: one archive per platform holding
// the binary, LICENSE, README.md and CHANGELOG.md, plus checksums.txt. The
// binaries are small stand-ins built from testdata, so nothing is downloaded.

var fixtureDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "douse-installer-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fixtureDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

var (
	buildMu sync.Mutex
	built   = map[string]string{}
)

// buildProgram compiles a testdata program for this platform, once per set of
// -X linker variables, and returns the executable's path.
func buildProgram(t *testing.T, pkg string, vars ...string) string {
	t.Helper()
	key := pkg + "\x00" + strings.Join(vars, "\x00")
	buildMu.Lock()
	defer buildMu.Unlock()
	if path, ok := built[key]; ok {
		return path
	}
	ldflags := "-s -w"
	for _, v := range vars {
		ldflags += " -X main." + v
	}
	out := filepath.Join(fixtureDir, fmt.Sprintf("%s-%d%s", pkg, len(built), exeSuffix()))
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", out, "./testdata/"+pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testdata/%s: %v\n%s", pkg, err, output)
	}
	built[key] = out
	return out
}

// fakeDouse returns a stand-in douse binary that reports version.
func fakeDouse(t *testing.T, version string, vars ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(buildProgram(t, "fakedouse", append([]string{"version=" + version}, vars...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func binaryName() string {
	return "douse" + exeSuffix()
}

// archiveName is the release asset that the installers pick on this platform.
func archiveName(tag string) string {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("douse_%s_%s_%s.%s", strings.TrimPrefix(tag, "v"), runtime.GOOS, runtime.GOARCH, ext)
}

type archiveEntry struct {
	name    string
	body    []byte
	mode    int64
	symlink string
}

func releaseEntries(binary []byte) []archiveEntry {
	return []archiveEntry{
		{name: binaryName(), body: binary, mode: 0o755},
		{name: "LICENSE", body: []byte("Apache License, Version 2.0\n"), mode: 0o644},
		{name: "README.md", body: []byte("# douse\n"), mode: 0o644},
		{name: "CHANGELOG.md", body: []byte("# Changelog\n"), mode: 0o644},
	}
}

// buildArchive packs entries the way the release does: tar.gz everywhere
// except Windows, which gets a zip. It stores the files uncompressed, which
// is still a valid archive and keeps the tests fast under the race detector.
func buildArchive(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&buf)
		for _, e := range entries {
			h := &zip.FileHeader{Name: e.name, Method: zip.Store}
			h.SetMode(os.FileMode(e.mode))
			w, err := zw.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	gz, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.symlink != "" {
			h.Typeflag = tar.TypeSymlink
			h.Linkname = e.symlink
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.symlink == "" {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// checksums renders checksums.txt in GoReleaser's format for files.
func checksums(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(files[name]), name)
	}
	return b.Bytes()
}

// release returns the assets of a well-formed release whose archive for this
// platform holds binary. Another platform's archive keeps checksums.txt from
// having a single line.
func release(t *testing.T, tag string, binary []byte) map[string][]byte {
	t.Helper()
	assets := map[string][]byte{
		archiveName(tag): buildArchive(t, releaseEntries(binary)),
		fmt.Sprintf("douse_%s_plan9_amd64.tar.gz", strings.TrimPrefix(tag, "v")): []byte("another platform"),
	}
	assets["checksums.txt"] = checksums(assets)
	return assets
}

// fakeGitHub serves release downloads under /download/<tag>/<name> and the
// latest-release API response under /api/latest.
type fakeGitHub struct {
	server *httptest.Server

	mu        sync.Mutex
	assets    map[string][]byte
	latest    string
	apiStatus int
	compact   bool
	requests  []string
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{assets: map[string][]byte{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHub) publish(tag string, assets map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, body := range assets {
		f.assets[tag+"/"+name] = body
	}
}

func (f *fakeGitHub) setLatest(tag string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.latest = tag
}

// failAPI makes the latest-release API answer with status.
func (f *fakeGitHub) failAPI(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.apiStatus = status
}

// compactAPI makes the latest-release API answer without indentation.
func (f *fakeGitHub) compactAPI() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.compact = true
}

func (f *fakeGitHub) downloadURL() string { return f.server.URL + "/download" }

func (f *fakeGitHub) apiURL() string { return f.server.URL + "/api/latest" }

// requested reports whether the server saw a request for path.
func (f *fakeGitHub) requested(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		if r == path {
			return true
		}
	}
	return false
}

func (f *fakeGitHub) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case r.URL.Path == "/api/latest":
		if f.apiStatus != 0 {
			http.Error(w, `{"message":"API rate limit exceeded"}`, f.apiStatus)
			return
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			http.Error(w, "missing Accept header", http.StatusNotAcceptable)
			return
		}
		// Keys come out sorted, so the release notes, with a decoy tag in
		// them, precede the real tag_name.
		doc := map[string]any{
			"author":     map[string]any{"login": "octocat", "id": 1},
			"body":       `Notes with a decoy, "tag_name": "v9.9.9", inside.`,
			"draft":      false,
			"html_url":   "https://github.com/akhilkinnera01/douse/releases/tag/" + f.latest,
			"id":         2,
			"prerelease": false,
		}
		if f.latest != "" {
			doc["tag_name"] = f.latest
			doc["name"] = "douse " + f.latest
		}
		var body []byte
		var err error
		if f.compact {
			body, err = json.Marshal(doc)
		} else {
			body, err = json.MarshalIndent(doc, "", "  ")
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(body)
	case strings.HasPrefix(r.URL.Path, "/download/"):
		body, ok := f.assets[strings.TrimPrefix(r.URL.Path, "/download/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	default:
		http.NotFound(w, r)
	}
}

// cosignCall is one line of the fake cosign's log.
type cosignCall struct {
	Args   []string `json:"args"`
	Bundle string   `json:"bundle"`
	Blob   string   `json:"blob"`
}

func readCosignLog(t *testing.T, path string) []cosignCall {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls []cosignCall
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var c cosignCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("cosign log line %q: %v", line, err)
		}
		calls = append(calls, c)
	}
	return calls
}

// wantCosignCall checks that the installer asked cosign to verify the served
// checksums.txt with the served bundle against the release workflow identity.
func wantCosignCall(t *testing.T, calls []cosignCall, tag string, bundle, blob []byte) {
	t.Helper()
	if len(calls) != 1 {
		t.Fatalf("cosign ran %d times, want once", len(calls))
	}
	c := calls[0]
	if len(c.Args) != 8 || c.Args[0] != "verify-blob" || c.Args[1] != "--bundle" ||
		c.Args[3] != "--certificate-identity" || c.Args[5] != "--certificate-oidc-issuer" {
		t.Fatalf("cosign arguments = %q", c.Args)
	}
	if want := "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/" + tag; c.Args[4] != want {
		t.Errorf("certificate identity = %q, want %q", c.Args[4], want)
	}
	if want := "https://token.actions.githubusercontent.com"; c.Args[6] != want {
		t.Errorf("certificate issuer = %q, want %q", c.Args[6], want)
	}
	if c.Bundle != string(bundle) {
		t.Errorf("cosign got bundle %q, want the served bundle", c.Bundle)
	}
	if c.Blob != string(blob) {
		t.Errorf("cosign verified %q, want the served checksums.txt", c.Blob)
	}
}

func wantContains(t *testing.T, output string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(output, part) {
			t.Errorf("output lacks %q:\n%s", part, output)
		}
	}
}

func wantNotContains(t *testing.T, output string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if strings.Contains(output, part) {
			t.Errorf("output has %q:\n%s", part, output)
		}
	}
}

// runVersion runs an installed binary's "version" command.
func runVersion(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command(path, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("%s version: %v\n%s", path, err, out)
	}
	return strings.TrimSpace(string(out))
}

// dirNames lists a directory, or nothing when it does not exist.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
