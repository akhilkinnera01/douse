package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

func TestSingleflightPanicDoesNotLeakStackTrace(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()
	tgz := buildTestTarball(t, "panic-pkg", "1.0.0", nil, map[string]string{"index.js": "module.exports = 1;\n"})
	reg.addPackage(&mockPackage{
		name:   "panic-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/panic-pkg/-/panic-pkg-1.0.0.tgz", tgzBytes: tgz},
		},
	})

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL: reg.srv.URL,
		Store:       st,
		Engine:      policy.NewEngine(policy.DefaultOptions()),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.inspectTarball = func(io.Reader, tarball.Limits) (*tarball.Result, error) {
		panic("simulated analyzer crash")
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/panic-pkg/-/panic-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d (%s)", resp.StatusCode, string(body))
	}
	text := string(body)
	if strings.Contains(text, "goroutine ") || strings.Contains(text, "simulated analyzer crash") || strings.Contains(text, ".go:") {
		t.Fatalf("502 response leaked panic details or stack trace: %s", text)
	}
	if !strings.Contains(text, "internal proxy error") {
		t.Fatalf("expected clean generic 502 message, got: %s", text)
	}
}

func TestBudgetRefusalIncludesMaxInFlightHint(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()
	tgz := buildTestTarball(t, "heavy-pkg", "1.0.0", nil, map[string]string{"index.js": strings.Repeat("var x = 1;\n", 500)})
	reg.addPackage(&mockPackage{
		name:   "heavy-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/heavy-pkg/-/heavy-pkg-1.0.0.tgz", tgzBytes: tgz},
		},
	})

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:      reg.srv.URL,
		Store:            st,
		Engine:           policy.NewEngine(policy.DefaultOptions()),
		MaxInFlightBytes: 2 << 20, // deliberately tiny to force budget refusal
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/heavy-pkg/-/heavy-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on budget refusal, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "--max-inflight-mb") {
		t.Fatalf("expected --max-inflight-mb hint in 502 body, got: %s", string(body))
	}
}

func TestNewServerCleansUpStaleTempFiles(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}

	staleInspection := filepath.Join(dir, ".inspection-stale.tgz")
	staleModules := filepath.Join(dir, "capgate-modules-stale")
	freshInspection := filepath.Join(dir, ".inspection-fresh.tgz")
	unrelated := filepath.Join(dir, "keep-me.txt")

	for _, p := range []string{staleInspection, staleModules, freshInspection, unrelated} {
		if err := os.WriteFile(p, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, p := range []string{staleInspection, staleModules, unrelated} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := NewServer(Config{
		UpstreamURL: "http://127.0.0.1:1",
		Store:       st,
		Engine:      policy.NewEngine(policy.DefaultOptions()),
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(staleInspection); !os.IsNotExist(err) {
		t.Fatalf("expected stale .inspection-*.tgz to be removed")
	}
	if _, err := os.Stat(staleModules); !os.IsNotExist(err) {
		t.Fatalf("expected stale capgate-modules-* to be removed")
	}
	if _, err := os.Stat(freshInspection); err != nil {
		t.Fatalf("expected fresh .inspection-*.tgz to be preserved: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("expected unrelated file to be preserved: %v", err)
	}
}
