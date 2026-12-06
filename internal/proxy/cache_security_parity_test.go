package proxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/store"
)

func buildManifestlessTarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for rel, content := range files {
		hdr := &tar.Header{
			Name: "package/" + rel,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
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

func doAuthGet(t *testing.T, rawURL, auth string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// TestWarmCacheEnforcesArchiveDownloadAuthParity verifies Finding #1: on a
// registry that permits metadata reads separately from archive downloads, cold
// and warm cache hits must return identical authorization outcomes for
// authorized users, metadata-only users, anonymous callers, and revoked tokens.
func TestWarmCacheEnforcesArchiveDownloadAuthParity(t *testing.T) {
	tgz := buildTestTarball(t, "priv-archive", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 'confidential-inert-fixture';\n",
	})

	var userARevoked atomic.Bool
	var archiveGETs atomic.Int64
	var archiveHEADs atomic.Int64

	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/priv-archive":
			// Metadata is readable by User A, User B, and anonymous callers.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "priv-archive",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "priv-archive",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/priv-archive/-/priv-archive-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/priv-archive/-/priv-archive-1.0.0.tgz":
			auth := r.Header.Get("Authorization")
			if auth == "" {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if auth != "Bearer user-a" || userARevoked.Load() {
				http.Error(w, "archive download forbidden", http.StatusForbidden)
				return
			}
			if r.Method == http.MethodHead {
				archiveHEADs.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				return
			}
			archiveGETs.Add(1)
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

	tgzURL := ts.URL + "/priv-archive/-/priv-archive-1.0.0.tgz"

	// Cold cache: User B (metadata-only token) and User C (anonymous) are denied.
	coldBStatus, coldBBody := doAuthGet(t, tgzURL, "Bearer user-b")
	if coldBStatus != http.StatusBadGateway || !strings.Contains(string(coldBBody), "403") {
		t.Fatalf("cold User B: status=%d body=%s, want 502 (upstream 403)", coldBStatus, coldBBody)
	}
	coldCStatus, coldCBody := doAuthGet(t, tgzURL, "")
	if coldCStatus != http.StatusBadGateway || !strings.Contains(string(coldCBody), "401") {
		t.Fatalf("cold anonymous User C: status=%d body=%s, want 502 (upstream 401)", coldCStatus, coldCBody)
	}

	// Cold cache: User A succeeds and populates shared CAS with AuthGated=true.
	coldAStatus, coldABody := doAuthGet(t, tgzURL, "Bearer user-a")
	if coldAStatus != http.StatusOK || !bytes.Equal(coldABody, tgz) {
		t.Fatalf("cold User A: status=%d len=%d, want 200 exact tarball", coldAStatus, len(coldABody))
	}
	if archiveGETs.Load() != 1 {
		t.Fatalf("expected 1 upstream archive GET after cold User A, got %d", archiveGETs.Load())
	}

	// Warm cache: User A succeeds from CAS using HEAD auth verification (0 extra GETs).
	warmAStatus, warmABody := doAuthGet(t, tgzURL, "Bearer user-a")
	if warmAStatus != http.StatusOK || !bytes.Equal(warmABody, tgz) {
		t.Fatalf("warm User A: status=%d len=%d, want 200 exact tarball", warmAStatus, len(warmABody))
	}
	if archiveGETs.Load() != 1 {
		t.Fatalf("warm User A should not re-download tarball body; GETs=%d, want 1", archiveGETs.Load())
	}
	if archiveHEADs.Load() != 1 {
		t.Fatalf("warm User A should verify entitlement via HEAD; HEADs=%d, want 1", archiveHEADs.Load())
	}
	if got := srv.Metrics().CacheHits; got != 1 {
		t.Fatalf("CacheHits = %d, want 1", got)
	}

	// Warm cache: User B (different token) must get the exact same denial as cold cache.
	warmBStatus, warmBBody := doAuthGet(t, tgzURL, "Bearer user-b")
	if warmBStatus != coldBStatus || !strings.Contains(string(warmBBody), "403") {
		t.Fatalf("warm User B: status=%d body=%s, want cold parity %d (upstream 403)", warmBStatus, warmBBody, coldBStatus)
	}
	if bytes.Contains(warmBBody, []byte("confidential-inert-fixture")) {
		t.Fatalf("warm User B response leaked cached archive bytes")
	}

	// Warm cache: anonymous User C must also be denied because the cached artifact is AuthGated.
	warmCStatus, warmCBody := doAuthGet(t, tgzURL, "")
	if warmCStatus != coldCStatus || !strings.Contains(string(warmCBody), "401") {
		t.Fatalf("warm anonymous User C: status=%d body=%s, want cold parity %d (upstream 401)", warmCStatus, warmCBody, coldCStatus)
	}
	if bytes.Contains(warmCBody, []byte("confidential-inert-fixture")) {
		t.Fatalf("warm anonymous User C response leaked cached archive bytes")
	}

	// Token revocation: once User A is revoked upstream, warm cache immediately denies User A.
	userARevoked.Store(true)
	revokedStatus, revokedBody := doAuthGet(t, tgzURL, "Bearer user-a")
	if revokedStatus != http.StatusBadGateway || !strings.Contains(string(revokedBody), "403") {
		t.Fatalf("revoked User A on warm cache: status=%d body=%s, want 502 (upstream 403)", revokedStatus, revokedBody)
	}
}

func TestWarmCachePublicNPMAuthTypeNoBogusHeadProbe(t *testing.T) {
	tgz := buildTestTarball(t, "pub-npm-hdr", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 1;\n",
	})
	var headCount atomic.Int64
	var getCount atomic.Int64
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pub-npm-hdr":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "pub-npm-hdr",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "pub-npm-hdr",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz":
			if r.Method == http.MethodHead {
				headCount.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			getCount.Add(1)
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

	doReq := func(authHeader string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil)
		if err != nil {
			t.Fatal(err)
		}
		// npm always sends Npm-Auth-Type even on anonymous public requests.
		req.Header.Set("Npm-Auth-Type", "web")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Cold + warm anonymous requests with Npm-Auth-Type: web must not mark the
	// artifact AuthGated or trigger upstream HEAD probes on warm CAS hits.
	if code := doReq(""); code != http.StatusOK {
		t.Fatalf("cold public status=%d, want 200", code)
	}
	if code := doReq(""); code != http.StatusOK {
		t.Fatalf("warm public status=%d, want 200", code)
	}
	if getCount.Load() != 1 || headCount.Load() != 0 {
		t.Fatalf("expected 1 GET and 0 HEAD probes for anonymous Npm-Auth-Type: web, got GET=%d HEAD=%d", getCount.Load(), headCount.Load())
	}

	// An authenticated request with Authorization + Npm-Auth-Type MUST still verify via HEAD.
	if code := doReq("Bearer real-token"); code != http.StatusOK {
		t.Fatalf("warm authenticated status=%d, want 200", code)
	}
	if headCount.Load() != 1 {
		t.Fatalf("expected 1 HEAD probe when Authorization header is present, got %d", headCount.Load())
	}
}

func TestDiskConditionalPackumentCacheAndAuthIsolation(t *testing.T) {
	tgzV1 := buildTestTarball(t, "cond-pack", "1.0.0", nil, map[string]string{"index.js": "exports.v=1;\n"})
	tgzV2 := buildTestTarball(t, "cond-pack", "1.0.1", nil, map[string]string{"index.js": "exports.v=2;\n"})

	var curETag atomic.Value
	curETag.Store(`W/"v1"`)
	var full200s atomic.Int64
	var full304s atomic.Int64
	var abbr200s atomic.Int64
	var abbr304s atomic.Int64
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cond-pack":
			etag := curETag.Load().(string)
			isAbbr := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "install-v1")
			if r.Header.Get("Authorization") == "" && r.Header.Get("If-None-Match") == etag {
				if isAbbr {
					abbr304s.Add(1)
				} else {
					full304s.Add(1)
				}
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			if isAbbr {
				abbr200s.Add(1)
			} else {
				full200s.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", etag)
			versions := map[string]any{
				"1.0.0": map[string]any{
					"name": "cond-pack", "version": "1.0.0",
					"dist": map[string]string{"tarball": reg.URL + "/cond-pack/-/cond-pack-1.0.0.tgz", "integrity": sriSHA512(tgzV1)},
				},
			}
			times := map[string]string{"1.0.0": "2020-01-01T00:00:00Z"}
			latest := "1.0.0"
			if etag == `W/"v2"` {
				versions["1.0.1"] = map[string]any{
					"name": "cond-pack", "version": "1.0.1",
					"dist": map[string]string{"tarball": reg.URL + "/cond-pack/-/cond-pack-1.0.1.tgz", "integrity": sriSHA512(tgzV2)},
				}
				times["1.0.1"] = "2020-02-01T00:00:00Z"
				latest = "1.0.1"
			}
			doc := map[string]any{"name": "cond-pack", "dist-tags": map[string]string{"latest": latest}, "versions": versions}
			if !isAbbr {
				doc["time"] = times
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/cond-pack/-/cond-pack-1.0.0.tgz":
			_, _ = w.Write(tgzV1)
		case "/cond-pack/-/cond-pack-1.0.1.tgz":
			_, _ = w.Write(tgzV2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()

	dataDir := t.TempDir()
	newServer := func() *Server {
		t.Helper()
		st, err := store.New(dataDir)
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
		return srv
	}

	// 1. Fresh Server #1: downloads full + abbreviated packument (200 OK) and caches with ETag.
	s1 := newServer()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack", nil)
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	w := httptest.NewRecorder()
	s1.ServeHTTP(w, req)
	if w.Code != http.StatusOK || abbr200s.Load() != 1 {
		t.Fatalf("s1 abbr packument: code=%d abbr200s=%d", w.Code, abbr200s.Load())
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack/-/cond-pack-1.0.0.tgz", nil)
	w = httptest.NewRecorder()
	s1.ServeHTTP(w, req)
	if w.Code != http.StatusOK || full200s.Load() != 1 {
		t.Fatalf("s1 tarball: code=%d full200s=%d", w.Code, full200s.Load())
	}

	// 2. Fresh Server #2 (simulating a new ephemeral `douse run` sharing dataDir):
	//    Both abbreviated packument and full security packument MUST revalidate via 304!
	s2 := newServer()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack", nil)
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	w = httptest.NewRecorder()
	s2.ServeHTTP(w, req)
	if w.Code != http.StatusOK || abbr304s.Load() != 1 || w.Header().Get("X-Douse-Packument-Cache") != "REVALIDATED" {
		t.Fatalf("s2 abbr revalidation failed: code=%d abbr304s=%d hdr=%q", w.Code, abbr304s.Load(), w.Header().Get("X-Douse-Packument-Cache"))
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack/-/cond-pack-1.0.0.tgz", nil)
	w = httptest.NewRecorder()
	s2.ServeHTTP(w, req)
	if w.Code != http.StatusOK || full304s.Load() != 1 || full200s.Load() != 1 {
		t.Fatalf("s2 full security revalidation failed: code=%d full304s=%d full200s=%d", w.Code, full304s.Load(), full200s.Load())
	}

	// 3. Authenticated request MUST bypass disk cache (never send anonymous ETag or share disk cache).
	s3 := newServer()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack/-/cond-pack-1.0.0.tgz", nil)
	req.Header.Set("Authorization", "Bearer tenant-secret")
	w = httptest.NewRecorder()
	s3.ServeHTTP(w, req)
	if w.Code != http.StatusOK || full200s.Load() != 2 || full304s.Load() != 1 {
		t.Fatalf("authenticated request must bypass anonymous disk packument cache: code=%d full200s=%d full304s=%d", w.Code, full200s.Load(), full304s.Load())
	}

	// 4. Upstream publishes 1.0.1 (ETag changes to W/"v2"): fresh Server #4 gets 200 OK immediately (zero staleness).
	curETag.Store(`W/"v2"`)
	s4 := newServer()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cond-pack/-/cond-pack-1.0.1.tgz", nil)
	w = httptest.NewRecorder()
	s4.ServeHTTP(w, req)
	if w.Code != http.StatusOK || full200s.Load() != 3 {
		t.Fatalf("new upstream ETag must refresh immediately: code=%d full200s=%d", w.Code, full200s.Load())
	}
}

func TestWarmCacheAuthFallbackHead405AndPresignedRedirect(t *testing.T) {
	tgz := buildTestTarball(t, "fallback-auth", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 7;\n",
	})

	t.Run("HEAD_405_falls_back_to_GET_range", func(t *testing.T) {
		var rangeProbes atomic.Int64
		var fullGETs atomic.Int64
		var reg *httptest.Server
		reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/fallback-auth":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":      "fallback-auth",
					"dist-tags": map[string]string{"latest": "1.0.0"},
					"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
					"versions": map[string]any{
						"1.0.0": map[string]any{
							"name":    "fallback-auth",
							"version": "1.0.0",
							"dist": map[string]string{
								"tarball":   reg.URL + "/fallback-auth/-/fallback-auth-1.0.0.tgz",
								"integrity": sriSHA512(tgz),
							},
						},
					},
				})
			case "/fallback-auth/-/fallback-auth-1.0.0.tgz":
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if r.Header.Get("Authorization") != "Bearer allowed" {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				if r.Header.Get("Range") == "bytes=0-0" {
					rangeProbes.Add(1)
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(tgz[:1])
					return
				}
				fullGETs.Add(1)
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

		u := ts.URL + "/fallback-auth/-/fallback-auth-1.0.0.tgz"
		if stCode, body := doAuthGet(t, u, "Bearer allowed"); stCode != http.StatusOK || !bytes.Equal(body, tgz) {
			t.Fatalf("cold allowed: status=%d len=%d", stCode, len(body))
		}
		if stCode, body := doAuthGet(t, u, "Bearer allowed"); stCode != http.StatusOK || !bytes.Equal(body, tgz) {
			t.Fatalf("warm allowed via Range fallback: status=%d len=%d", stCode, len(body))
		}
		if fullGETs.Load() != 1 || rangeProbes.Load() != 1 {
			t.Fatalf("fullGETs=%d rangeProbes=%d, want 1 and 1", fullGETs.Load(), rangeProbes.Load())
		}
		if stCode, _ := doAuthGet(t, u, "Bearer denied"); stCode != http.StatusBadGateway {
			t.Fatalf("warm denied via Range fallback: status=%d, want 502", stCode)
		}
	})

	t.Run("HEAD_403_on_presigned_GET_only_redirect", func(t *testing.T) {
		var rangeProbes atomic.Int64
		var reg *httptest.Server
		reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/fallback-auth":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":      "fallback-auth",
					"dist-tags": map[string]string{"latest": "1.0.0"},
					"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
					"versions": map[string]any{
						"1.0.0": map[string]any{
							"name":    "fallback-auth",
							"version": "1.0.0",
							"dist": map[string]string{
								"tarball":   reg.URL + "/fallback-auth/-/fallback-auth-1.0.0.tgz",
								"integrity": sriSHA512(tgz),
							},
						},
					},
				})
			case "/fallback-auth/-/fallback-auth-1.0.0.tgz":
				if r.Header.Get("Authorization") != "Bearer allowed" {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				http.Redirect(w, r, reg.URL+"/signed/fallback-auth-1.0.0.tgz?X-Amz-Signature=valid", http.StatusFound)
			case "/signed/fallback-auth-1.0.0.tgz":
				if r.URL.Query().Get("X-Amz-Signature") != "valid" || r.Method == http.MethodHead {
					http.Error(w, "signature mismatch for HEAD", http.StatusForbidden)
					return
				}
				if r.Header.Get("Range") == "bytes=0-0" {
					rangeProbes.Add(1)
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(tgz[:1])
					return
				}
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

		u := ts.URL + "/fallback-auth/-/fallback-auth-1.0.0.tgz"
		if stCode, body := doAuthGet(t, u, "Bearer allowed"); stCode != http.StatusOK || !bytes.Equal(body, tgz) {
			t.Fatalf("cold presigned: status=%d len=%d", stCode, len(body))
		}
		if stCode, body := doAuthGet(t, u, "Bearer allowed"); stCode != http.StatusOK || !bytes.Equal(body, tgz) {
			t.Fatalf("warm presigned: status=%d len=%d", stCode, len(body))
		}
		if rangeProbes.Load() != 1 {
			t.Fatalf("expected 1 GET Range fallback probe after presigned HEAD 403, got %d", rangeProbes.Load())
		}
		if stCode, _ := doAuthGet(t, u, "Bearer denied"); stCode != http.StatusBadGateway {
			t.Fatalf("warm denied before presigned redirect: status=%d, want 502", stCode)
		}
	})
}

func TestWarmCacheVerifyWarmCacheAuthOption(t *testing.T) {
	tgz := buildTestTarball(t, "flipped-private", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 9;\n",
	})
	var lockedDown atomic.Bool
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flipped-private":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "flipped-private",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "flipped-private",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/flipped-private/-/flipped-private-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/flipped-private/-/flipped-private-1.0.0.tgz":
			if lockedDown.Load() {
				http.Error(w, "now private", http.StatusForbidden)
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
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
		VerifyWarmCacheAuth:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	u := ts.URL + "/flipped-private/-/flipped-private-1.0.0.tgz"
	if stCode, _ := doAuthGet(t, u, ""); stCode != http.StatusOK {
		t.Fatalf("initial public download status=%d, want 200", stCode)
	}
	lockedDown.Store(true)
	if stCode, body := doAuthGet(t, u, ""); stCode != http.StatusBadGateway || !strings.Contains(string(body), "403") {
		t.Fatalf("locked-down anonymous warm hit with VerifyWarmCacheAuth: status=%d body=%s, want 502 (upstream 403)", stCode, body)
	}
}

// TestWarmCacheManifestIdentityParity verifies Finding #4: warm CAS hits under
// FailClosed enforce embedded package.json name/version parity with cold
// downloads, reject manifestless archives cached under FailOpen, and refresh
// legacy fingerprints from older AnalyzerVersions.
func TestWarmCacheManifestIdentityParity(t *testing.T) {
	pkgATgz := buildTestTarball(t, "pkg-a", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 'a';\n",
	})
	manifestlessTgz := buildManifestlessTarball(t, map[string]string{
		"index.js": "module.exports = 'no-manifest';\n",
	})

	reg := newMockRegistry()
	defer reg.close()
	reg.addPackage(&mockPackage{
		name:   "pkg-a",
		latest: "2.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/pkg-a/-/pkg-a-1.0.0.tgz", tgzBytes: pkgATgz},
			// Version mismatch: metadata says 2.0.0 but archive embeds 1.0.0.
			"2.0.0": {tarballPath: "/pkg-a/-/pkg-a-2.0.0.tgz", tgzBytes: pkgATgz},
		},
	})
	reg.addPackage(&mockPackage{
		name:   "pkg-b",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			// Name mismatch: metadata says pkg-b@1.0.0 but archive embeds pkg-a@1.0.0.
			"1.0.0": {tarballPath: "/pkg-b/-/pkg-b-1.0.0.tgz", tgzBytes: pkgATgz},
		},
	})
	reg.addPackage(&mockPackage{
		name:   "no-manifest",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/no-manifest/-/no-manifest-1.0.0.tgz", tgzBytes: manifestlessTgz},
		},
	})

	// 1. Cold baseline parity: pkg-b@1.0.0 and pkg-a@2.0.0 both fail 502 on a cold store.
	coldStore, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	coldSrv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: coldStore, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	coldTS := httptest.NewServer(coldSrv)
	defer coldTS.Close()

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/pkg-b/-/pkg-b-1.0.0.tgz", "manifest identity check failed"},
		{"/pkg-a/-/pkg-a-2.0.0.tgz", "manifest identity check failed"},
	} {
		stCode, body := doAuthGet(t, coldTS.URL+tc.path, "")
		if stCode != http.StatusBadGateway || !strings.Contains(string(body), tc.want) {
			t.Fatalf("cold %s: status=%d body=%s, want 502 %q", tc.path, stCode, body, tc.want)
		}
	}

	// 2. Warm parity: populate CAS via valid pkg-a@1.0.0, then verify warm hits.
	warmStore, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	warmSrv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: warmStore, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	warmTS := httptest.NewServer(warmSrv)
	defer warmTS.Close()

	if stCode, body := doAuthGet(t, warmTS.URL+"/pkg-a/-/pkg-a-1.0.0.tgz", ""); stCode != http.StatusOK || !bytes.Equal(body, pkgATgz) {
		t.Fatalf("cold pkg-a@1.0.0: status=%d len=%d, want 200", stCode, len(body))
	}
	// Warm hit for matching identity pkg-a@1.0.0 succeeds from CAS.
	if stCode, body := doAuthGet(t, warmTS.URL+"/pkg-a/-/pkg-a-1.0.0.tgz", ""); stCode != http.StatusOK || !bytes.Equal(body, pkgATgz) {
		t.Fatalf("warm pkg-a@1.0.0: status=%d len=%d, want 200", stCode, len(body))
	}
	if warmSrv.Metrics().CacheHits != 1 {
		t.Fatalf("expected CacheHits=1 for warm pkg-a@1.0.0, got %d", warmSrv.Metrics().CacheHits)
	}
	// Warm hits for mismatched identities sharing pkg-a@1.0.0's SHA-512 must fail 502.
	for _, path := range []string{"/pkg-b/-/pkg-b-1.0.0.tgz", "/pkg-a/-/pkg-a-2.0.0.tgz"} {
		stCode, body := doAuthGet(t, warmTS.URL+path, "")
		if stCode != http.StatusBadGateway || !strings.Contains(string(body), "manifest identity check failed") {
			t.Fatalf("warm %s: status=%d body=%s, want 502 manifest identity check failed", path, stCode, body)
		}
	}

	// 3. Manifestless tarball cached under FailOpen must fail 502 when requested under FailClosed.
	sharedStore, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	openSrv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: sharedStore, FailMode: FailOpen})
	if err != nil {
		t.Fatal(err)
	}
	openTS := httptest.NewServer(openSrv)
	if stCode, _ := doAuthGet(t, openTS.URL+"/no-manifest/-/no-manifest-1.0.0.tgz", ""); stCode != http.StatusOK {
		openTS.Close()
		t.Fatalf("FailOpen no-manifest: status=%d, want 200", stCode)
	}
	openTS.Close()

	closedSrv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: sharedStore, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	closedTS := httptest.NewServer(closedSrv)
	defer closedTS.Close()
	if stCode, body := doAuthGet(t, closedTS.URL+"/no-manifest/-/no-manifest-1.0.0.tgz", ""); stCode != http.StatusBadGateway || !strings.Contains(string(body), "missing required package.json") {
		t.Fatalf("FailClosed warm hit on FailOpen-cached manifestless tarball: status=%d body=%s, want 502 missing package.json", stCode, body)
	}

	// 4. Legacy AnalyzerVersion=16 entry without manifest fields is invalidated and fails 502.
	legacyStore, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	shaA := store.SHA512Hex(pkgATgz)
	if _, err := legacyStore.PutTarball(shaA, pkgATgz); err != nil {
		t.Fatal(err)
	}
	if err := legacyStore.PutFingerprint(model.Fingerprint{
		AnalyzerVersion: capability.AnalyzerVersion - 1,
		Package:         "pkg-a",
		Version:         "1.0.0",
		SHA512:          shaA,
	}); err != nil {
		t.Fatal(err)
	}
	legacySrv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: legacyStore, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	legacyTS := httptest.NewServer(legacySrv)
	defer legacyTS.Close()
	if stCode, body := doAuthGet(t, legacyTS.URL+"/pkg-b/-/pkg-b-1.0.0.tgz", ""); stCode != http.StatusBadGateway || !strings.Contains(string(body), "manifest identity check failed") {
		t.Fatalf("legacy AnalyzerVersion mismatched pkg-b: status=%d body=%s, want 502 manifest identity check failed", stCode, body)
	}
}

func TestLockfilePrewarmCoalescingAndPrivacy(t *testing.T) {
	pkgs := []string{"pub-a", "pub-b", "pub-c", "pub-d"}
	tarballs := make(map[string][]byte, len(pkgs))
	for _, p := range pkgs {
		tarballs[p] = buildTestTarball(t, p, "1.0.0", nil, map[string]string{"index.js": "module.exports = 1;\n"})
	}

	var (
		regMu       sync.Mutex
		regPaths    []string
		pack304s    atomic.Int32
		osvBatch    atomic.Int32
		osvQuery    atomic.Int32
		osvPrivate  atomic.Int32
		osvSeenPkgs sync.Map
	)

	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regMu.Lock()
		regPaths = append(regPaths, r.URL.Path)
		regMu.Unlock()
		for _, p := range pkgs {
			switch r.URL.Path {
			case "/" + p:
				etag := `W/"` + p + `-v1"`
				if r.Header.Get("If-None-Match") == etag {
					pack304s.Add(1)
					w.Header().Set("ETag", etag)
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("ETag", etag)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":      p,
					"dist-tags": map[string]string{"latest": "1.0.0"},
					"versions": map[string]any{
						"1.0.0": map[string]any{
							"name":    p,
							"version": "1.0.0",
							"dist": map[string]string{
								"tarball":   reg.URL + "/" + p + "/-/" + p + "-1.0.0.tgz",
								"integrity": sriSHA512(tarballs[p]),
							},
						},
					},
					"time": map[string]string{"1.0.0": "2020-01-01T00:00:00Z"},
				})
				return
			case "/" + p + "/-/" + p + "-1.0.0.tgz":
				_, _ = w.Write(tarballs[p])
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer reg.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
			osvBatch.Add(1)
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.Name, "private") {
					osvPrivate.Add(1)
				}
				osvSeenPkgs.Store(q.Package.Name+"@"+q.Version, true)
				results[i] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		osvQuery.Add(1)
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer osvSrv.Close()

	// Write a package-lock.json mixing 4 public packages + 1 private registry package.
	lockDir := t.TempDir()
	lockPath := filepath.Join(lockDir, "package-lock.json")
	lockPackages := map[string]any{
		"": map[string]any{"name": "demo", "version": "1.0.0"},
		"node_modules/@corp/private-secret": map[string]any{
			"version":  "2.0.0",
			"resolved": "https://private.corp.invalid/@corp/private-secret/-/private-secret-2.0.0.tgz",
		},
	}
	for _, p := range pkgs {
		lockPackages["node_modules/"+p] = map[string]any{
			"version":  "1.0.0",
			"resolved": reg.URL + "/" + p + "/-/" + p + "-1.0.0.tgz",
		}
	}
	lockRaw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": lockPackages})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, lockRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Prime CAS + anonymous disk packument cache via Server #1 (no lockfile prewarm).
	dataDir := t.TempDir()
	st1, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st1,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		w := httptest.NewRecorder()
		s1.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+p+"/-/"+p+"-1.0.0.tgz", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("prime %s failed: %d", p, w.Code)
		}
	}
	_ = s1.Shutdown(context.Background())

	// Server #2 with LockfilePath: must NOT fire before any request arrives.
	st2, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st2,
		OSVClient:            osv.NewClient(osv.Options{BaseURL: osvSrv.URL, Timeout: 2 * time.Second}),
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		LockfilePath:         lockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if osvBatch.Load() != 0 || pack304s.Load() != 0 {
		t.Fatalf("prewarm fired with zero incoming requests: osvBatch=%d pack304s=%d", osvBatch.Load(), pack304s.Load())
	}

	// Send requests for all 4 public packages; first anonymous request triggers
	// pre-warm, coalescing all 4 OSV checks into 1 /v1/querybatch and revalidating
	// all 4 disk-cached packuments via 304 without ever leaking the private package.
	for _, p := range pkgs {
		w := httptest.NewRecorder()
		s2.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+p+"/-/"+p+"-1.0.0.tgz", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("warm %s failed: %d", p, w.Code)
		}
	}
	_ = s2.Shutdown(context.Background())

	if osvPrivate.Load() != 0 {
		t.Fatalf("prewarm leaked private package to OSV (%d times)", osvPrivate.Load())
	}
	regMu.Lock()
	for _, p := range regPaths {
		if strings.Contains(p, "private-secret") {
			regMu.Unlock()
			t.Fatalf("prewarm leaked private package to upstream registry: %s", p)
		}
	}
	regMu.Unlock()
	if pack304s.Load() < int32(len(pkgs)) {
		t.Fatalf("expected >=%d conditional 304 revalidations, got %d", len(pkgs), pack304s.Load())
	}
	if osvBatch.Load() != 1 {
		t.Fatalf("expected 1 coalesced /v1/querybatch call from lockfile prewarm, got batch=%d query=%d", osvBatch.Load(), osvQuery.Load())
	}
	for _, p := range pkgs {
		if _, ok := osvSeenPkgs.Load(p + "@1.0.0"); !ok {
			t.Fatalf("expected %s@1.0.0 to be checked via /v1/querybatch", p)
		}
	}
}
