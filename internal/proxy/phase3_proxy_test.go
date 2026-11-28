package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/store"
)

// TestCG06_ScopedSingleflightAndSameOriginTarballAuth verifies that:
// 1. Same-origin Authorization headers are forwarded on private registry tarball downloads.
// 2. Concurrent requests with different Authorization tokens do not share a singleflight key.
func TestCG06_ScopedSingleflightAndSameOriginTarballAuth(t *testing.T) {
	tgz := buildTestTarball(t, "priv-pkg", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 42;\n",
	})

	var tgzFetches atomic.Int64
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer tenant-a" && auth != "Bearer tenant-b" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/priv-pkg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "priv-pkg",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "priv-pkg",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/priv-pkg/-/priv-pkg-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/priv-pkg/-/priv-pkg-1.0.0.tgz":
			tgzFetches.Add(1)
			time.Sleep(25 * time.Millisecond)
			_, _ = w.Write(tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Verify distinct flight keys for distinct tenants (CG-06).
	kA := srv.tarballFlightKey("tarball", "priv-pkg", "1.0.0", "sha512-abc", authScopeHash(http.Header{"Authorization": {"Bearer tenant-a"}}))
	kB := srv.tarballFlightKey("tarball", "priv-pkg", "1.0.0", "sha512-abc", authScopeHash(http.Header{"Authorization": {"Bearer tenant-b"}}))
	if kA == kB {
		t.Fatalf("CG-06: expected distinct singleflight keys for different Authorization scopes")
	}

	// Verify same-origin Authorization succeeds for both tenants concurrently,
	// while an unauthenticated caller is rejected (401 -> 502).
	var wg sync.WaitGroup
	for _, tok := range []string{"Bearer tenant-a", "Bearer tenant-b"} {
		wg.Add(1)
		go func(auth string) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, ts.URL+"/priv-pkg/-/priv-pkg-1.0.0.tgz", nil)
			req.Header.Set("Authorization", auth)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("request with %s: %v", auth, err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("CG-06: expected 200 OK for same-origin authenticated tarball fetch (%s), got %d", auth, resp.StatusCode)
			}
		}(tok)
	}
	wg.Wait()

	reqUnauth, _ := http.NewRequest(http.MethodGet, ts.URL+"/priv-pkg/-/priv-pkg-1.0.0.tgz", nil)
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode == http.StatusOK {
		t.Fatalf("CG-06: unauthenticated caller must not receive private package")
	}
}

func TestCG13_ByteBudgetBackpressureAndCancellation(t *testing.T) {
	b := newByteBudget(100)
	rel1, err := b.Acquire(context.Background(), 60)
	if err != nil {
		t.Fatal(err)
	}
	if b.InUse() != 60 {
		t.Fatalf("expected InUse=60, got %d", b.InUse())
	}

	// Acquiring 50 more must block and respect context cancellation.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := b.Acquire(ctx, 50); err == nil {
		t.Fatalf("CG-13: expected context timeout when byte budget exceeded")
	}

	// Releasing rel1 unblocks the waiting acquirer.
	rel1()
	rel2, err := b.Acquire(context.Background(), 50)
	if err != nil {
		t.Fatalf("expected acquire after release to succeed: %v", err)
	}
	rel2()
	if b.InUse() != 0 {
		t.Fatalf("expected InUse=0 after release, got %d", b.InUse())
	}
}

func TestCG14_PackumentCacheEnforcesByteBudget(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          "https://registry.npmjs.org",
		Store:                st,
		MaxPackCacheBytes:    2048,
		PackumentTTL:         time.Minute,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 20; i++ {
		meta := &packumentMeta{
			name:     "pkg",
			distTags: map[string]string{"latest": "1.0.0"},
			versions: map[string]versionMeta{
				"1.0.0": {
					version:    "1.0.0",
					tarballURL: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
					integrity:  "sha512-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa==",
				},
			},
		}
		srv.putPackumentCache("pkg-"+string(rune('a'+i)), meta)
	}

	srv.packMu.RLock()
	bytesUsed := srv.packCacheBytes
	entries := len(srv.packCache)
	srv.packMu.RUnlock()

	if bytesUsed > 2048 {
		t.Fatalf("CG-14: packCacheBytes=%d exceeded MaxPackCacheBytes=2048", bytesUsed)
	}
	if entries >= 20 {
		t.Fatalf("CG-14: expected eviction under 2048-byte budget, still have %d entries", entries)
	}
}
