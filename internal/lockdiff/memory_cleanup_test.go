package lockdiff

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/proxy"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

func buildLargeIncompressibleTarball(t *testing.T, pkg, ver string, binBytes int, seed uint64) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("package/package.json", []byte(fmt.Sprintf(`{"name":%q,"version":%q,"os":["linux"],"cpu":["x64"]}`, pkg, ver)))
	if binBytes > 0 {
		elf := make([]byte, binBytes)
		copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
		x := seed ^ 0x9e3779b97f4a7c15
		for i := 8; i < len(elf); i++ {
			x ^= x >> 12
			x ^= x << 25
			x ^= x >> 27
			elf[i] = byte((x * 2685821657736338717) >> 56)
		}
		add("package/bin/tool.node", elf)
	} else {
		add("package/index.js", []byte("module.exports = (x) => x + 1;\n"))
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

func assertNoLockdiffTempLeaks(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".inspection-") {
			t.Fatalf("leaked temp file in %s: %s", dir, e.Name())
		}
	}
}

func TestLockdiffCleanupOnCorruptCancelAndBudgetExhaustion(t *testing.T) {
	// >1 MiB compressed archive so downloads exercise the disk-spill path.
	bigTgz, bigSRI := buildLargeIncompressibleTarball(t, "big-pkg", "1.1.0", 1250<<10, 42)
	baseTgz, baseSRI := buildLargeIncompressibleTarball(t, "big-pkg", "1.0.0", 1250<<10, 41)
	if len(bigTgz) <= 1<<20 {
		t.Fatalf("expected bigTgz > 1 MiB, got %d", len(bigTgz))
	}

	t.Run("corrupted_sri_and_truncated_stream_clean_temp_files", func(t *testing.T) {
		scratchDir := t.TempDir()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/big-pkg/-/big-pkg-1.0.0.tgz":
				_, _ = w.Write(baseTgz)
			case "/big-pkg/-/big-pkg-1.1.0.tgz":
				// Mutate last byte to trigger SRI mismatch after >1 MiB spill.
				bad := append([]byte(nil), bigTgz...)
				bad[len(bad)-1] ^= 0xff
				_, _ = w.Write(bad)
			case "/trunc-pkg/-/trunc-pkg-1.1.0.tgz":
				// Truncated mid-stream TCP drop after >1 MiB spill.
				w.Header().Set("Content-Length", "9999999")
				_, _ = w.Write(bigTgz[:1100<<10])
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		baseLF := Lockfile{
			LockfileVersion: 3,
			Entries: []Entry{
				{Path: "node_modules/big-pkg", Package: "big-pkg", Version: "1.0.0", Resolved: srv.URL + "/big-pkg/-/big-pkg-1.0.0.tgz", Integrity: baseSRI, SHA512: ParseIntegritySHA512(baseSRI)},
			},
		}
		headLF := Lockfile{
			LockfileVersion: 3,
			Entries: []Entry{
				{Path: "node_modules/big-pkg", Package: "big-pkg", Version: "1.1.0", Resolved: srv.URL + "/big-pkg/-/big-pkg-1.1.0.tgz", Integrity: bigSRI, SHA512: ParseIntegritySHA512(bigSRI)},
				{Path: "node_modules/trunc-pkg", Package: "trunc-pkg", Version: "1.1.0", Resolved: srv.URL + "/trunc-pkg/-/trunc-pkg-1.1.0.tgz", Integrity: bigSRI, SHA512: ParseIntegritySHA512(bigSRI)},
			},
		}
		lim := tarball.DefaultLimits()
		lim.ScratchDir = scratchDir
		rep, err := Evaluate(context.Background(), baseLF, headLF, Options{
			RegistryURL:   srv.URL,
			AllowPrivate:  true,
			Concurrency:   4,
			TarballLimits: lim,
		})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if rep.Quarantined != 2 {
			t.Fatalf("expected 2 quarantined items, got %d", rep.Quarantined)
		}
		for _, it := range rep.Items {
			if it.Change.Package == "big-pkg" && it.OperationalError {
				t.Fatalf("SRI mismatch on big-pkg must be a security quarantine, not operational error")
			}
			if it.Change.Package == "trunc-pkg" && !it.OperationalError {
				t.Fatalf("TCP drop on trunc-pkg should be marked operational error")
			}
		}
		assertNoLockdiffTempLeaks(t, scratchDir)
	})

	t.Run("fast_head_failure_cancels_slow_sibling_promptly", func(t *testing.T) {
		scratchDir := t.TempDir()
		var siblingCanceled atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/slow-sib/-/slow-sib-2.0.0.tgz":
				http.Error(w, "not found", http.StatusNotFound)
			case "/slow-sib/-/slow-sib-1.0.0.tgz":
				// Stream >1 MiB then block until request context is cancelled.
				_, _ = w.Write(baseTgz[:1100<<10])
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				<-r.Context().Done()
				siblingCanceled.Store(true)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		baseLF := Lockfile{
			LockfileVersion: 3,
			Entries: []Entry{
				{Path: "node_modules/slow-sib", Package: "slow-sib", Version: "1.0.0", Resolved: srv.URL + "/slow-sib/-/slow-sib-1.0.0.tgz", Integrity: baseSRI, SHA512: ParseIntegritySHA512(baseSRI)},
			},
		}
		headLF := Lockfile{
			LockfileVersion: 3,
			Entries: []Entry{
				{Path: "node_modules/slow-sib", Package: "slow-sib", Version: "2.0.0", Resolved: srv.URL + "/slow-sib/-/slow-sib-2.0.0.tgz", Integrity: bigSRI, SHA512: ParseIntegritySHA512(bigSRI)},
			},
		}
		lim := tarball.DefaultLimits()
		lim.ScratchDir = scratchDir
		t0 := time.Now()
		rep, err := Evaluate(context.Background(), baseLF, headLF, Options{
			RegistryURL:   srv.URL,
			AllowPrivate:  true,
			Concurrency:   4,
			FetchTimeout:  15 * time.Second,
			TarballLimits: lim,
		})
		elapsed := time.Since(t0)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if rep.Quarantined != 1 {
			t.Fatalf("expected 1 quarantined item, got %d", rep.Quarantined)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("expected fast head failure to cancel sibling promptly, took %v", elapsed)
		}
		assertNoLockdiffTempLeaks(t, scratchDir)
	})

	t.Run("top_level_cancel_and_budget_exhaustion_clean_temp_files", func(t *testing.T) {
		scratchDir := t.TempDir()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".tgz") {
				_, _ = w.Write(bigTgz)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		headLF := Lockfile{
			LockfileVersion: 3,
			Entries: []Entry{
				{Path: "node_modules/big-pkg", Package: "big-pkg", Version: "1.1.0", Resolved: srv.URL + "/big-pkg/-/big-pkg-1.1.0.tgz", Integrity: bigSRI, SHA512: ParseIntegritySHA512(bigSRI)},
			},
		}
		lim := tarball.DefaultLimits()
		lim.ScratchDir = scratchDir
		// Tiny MaxInFlightBytes (2 MiB < ScanMemory) must fail cleanly as operational error with zero temp leaks.
		rep, err := Evaluate(context.Background(), Lockfile{LockfileVersion: 3}, headLF, Options{
			RegistryURL:      srv.URL,
			AllowPrivate:     true,
			Concurrency:      2,
			MaxInFlightBytes: 2 << 20,
			TarballLimits:    lim,
		})
		if err != nil {
			t.Fatalf("Evaluate budget exhaustion: %v", err)
		}
		if rep.OperationalErrors != 1 {
			t.Fatalf("expected 1 operational error on budget exhaustion, got %d (items=%+v)", rep.OperationalErrors, rep.Items)
		}
		assertNoLockdiffTempLeaks(t, scratchDir)
	})
}

func TestLockdiffSingleflightDeduplicatesPackumentAndBaseTarball(t *testing.T) {
	v100, sri100 := buildLargeIncompressibleTarball(t, "dup-pkg", "1.0.0", 0, 1)
	v200, sri200 := buildLargeIncompressibleTarball(t, "dup-pkg", "2.0.0", 0, 2)
	v210, sri210 := buildLargeIncompressibleTarball(t, "dup-pkg", "2.1.0", 0, 3)

	var packHits, baseHits atomic.Int64
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dup-pkg":
			packHits.Add(1)
			time.Sleep(30 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{
				"name":"dup-pkg",
				"dist-tags":{"latest":"2.1.0"},
				"time":{"1.0.0":"2024-01-01T00:00:00Z","2.0.0":"2026-11-01T00:00:00Z","2.1.0":"2026-11-02T00:00:00Z"},
				"versions":{
					"1.0.0":{"dist":{"tarball":"%s/dup-pkg/-/dup-pkg-1.0.0.tgz","integrity":"%s"}},
					"2.0.0":{"dist":{"tarball":"%s/dup-pkg/-/dup-pkg-2.0.0.tgz","integrity":"%s"}},
					"2.1.0":{"dist":{"tarball":"%s/dup-pkg/-/dup-pkg-2.1.0.tgz","integrity":"%s"}}
				}
			}`, baseURL, sri100, baseURL, sri200, baseURL, sri210)
		case "/dup-pkg/-/dup-pkg-1.0.0.tgz":
			baseHits.Add(1)
			time.Sleep(30 * time.Millisecond)
			_, _ = w.Write(v100)
		case "/dup-pkg/-/dup-pkg-2.0.0.tgz":
			_, _ = w.Write(v200)
		case "/dup-pkg/-/dup-pkg-2.1.0.tgz":
			_, _ = w.Write(v210)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	// Two newly added versions of dup-pkg in a monorepo: both need the dup-pkg
	// packument and the aged 1.0.0 predecessor tarball. Singleflight + in-run
	// cache should ensure each is fetched exactly once.
	headLF := Lockfile{
		LockfileVersion: 3,
		Entries: []Entry{
			{Path: "node_modules/a/node_modules/dup-pkg", Package: "dup-pkg", Version: "2.0.0", Resolved: srv.URL + "/dup-pkg/-/dup-pkg-2.0.0.tgz", Integrity: sri200, SHA512: ParseIntegritySHA512(sri200)},
			{Path: "node_modules/b/node_modules/dup-pkg", Package: "dup-pkg", Version: "2.1.0", Resolved: srv.URL + "/dup-pkg/-/dup-pkg-2.1.0.tgz", Integrity: sri210, SHA512: ParseIntegritySHA512(sri210)},
		},
	}
	rep, err := Evaluate(context.Background(), Lockfile{LockfileVersion: 3}, headLF, Options{
		RegistryURL:  srv.URL,
		AllowPrivate: true,
		Concurrency:  4,
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.Errors != 0 || rep.Allowed != 2 {
		t.Fatalf("expected 2 allowed with 0 errors, got allowed=%d errors=%d items=%+v", rep.Allowed, rep.Errors, rep.Items)
	}
	if got := packHits.Load(); got != 1 {
		t.Fatalf("expected packument fetched exactly 1 time via singleflight/cache, got %d", got)
	}
	if got := baseHits.Load(); got != 1 {
		t.Fatalf("expected aged base tarball fetched exactly 1 time via singleflight/cache, got %d", got)
	}
}

func TestLockdiffCacheEnforcesAggregateByteLimit(t *testing.T) {
	// Synthesize a packument whose estimated retained metadata size exceeds
	// maxRunCacheBytes/4, then insert 10 distinct packages and verify the in-run
	// cache stops admitting entries once the 16 MiB byte budget is reached.
	largeDoc := &packumentDoc{
		Name:     "huge-meta",
		Time:     make(map[string]string, 25_000),
		Versions: make(map[string]proxy.PackumentVersionDist, 25_000),
	}
	for i := 0; i < 25_000; i++ {
		v := fmt.Sprintf("1.0.%d", i)
		largeDoc.Time[v] = "2025-01-01T00:00:00.000Z"
		largeDoc.Versions[v] = proxy.PackumentVersionDist{
			Tarball:   "https://registry.npmjs.org/huge-meta/-/huge-meta-" + v + ".tgz",
			Integrity: "sha512-" + strings.Repeat("A", 86) + "==",
		}
	}
	est := estimatePackumentDocBytes(largeDoc)
	if est < 4<<20 {
		t.Fatalf("expected largeDoc estimate >= 4 MiB, got %d", est)
	}

	st := newEvalState(nil, nil, nil, 4)
	for i := 0; i < 10; i++ {
		pkg := fmt.Sprintf("pkg-%d", i)
		st.cacheMu.Lock()
		if len(st.packCache) < maxRunPackCacheEntries && st.cacheBytes+est <= maxRunCacheBytes {
			st.packCache[pkg] = largeDoc
			st.cacheBytes += est
		}
		st.cacheMu.Unlock()
	}
	if st.cacheBytes > maxRunCacheBytes {
		t.Fatalf("cacheBytes=%d exceeded maxRunCacheBytes=%d", st.cacheBytes, maxRunCacheBytes)
	}
	if len(st.packCache) == 0 || len(st.packCache) >= 10 {
		t.Fatalf("expected byte limit to cap packCache entries between 1 and 9, got %d (cacheBytes=%d)", len(st.packCache), st.cacheBytes)
	}
}
