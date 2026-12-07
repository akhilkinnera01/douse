package proxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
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
	sha512Hex := store.SHA512Hex(tgz)
	var headCount atomic.Int64
	var getCount atomic.Int64
	var packCount atomic.Int64
	var headRejectAnon atomic.Bool
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pub-npm-hdr":
			packCount.Add(1)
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
				if headRejectAnon.Load() && r.Header.Get("Authorization") == "" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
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

	dataDir := t.TempDir()
	newSrv := func(verifyWarm bool) (*Server, *httptest.Server) {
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
			VerifyWarmCacheAuth:  verifyWarm,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv, httptest.NewServer(srv)
	}

	srv, ts := newSrv(false)
	defer ts.Close()

	doReq := func(baseURL string, extraHeaders map[string]string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, baseURL+"/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil)
		if err != nil {
			t.Fatal(err)
		}
		// npm always sends Npm-Auth-Type even on anonymous public requests.
		req.Header.Set("Npm-Auth-Type", "web")
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Cold + warm anonymous requests with Npm-Auth-Type: web must NOT mark
	//    the artifact AuthGated or trigger upstream HEAD probes on warm CAS hits.
	if code := doReq(ts.URL, nil); code != http.StatusOK {
		t.Fatalf("cold public status=%d, want 200", code)
	}
	fp, err := srv.cfg.Store.GetFingerprint(sha512Hex)
	if err != nil {
		t.Fatalf("GetFingerprint: %v", err)
	}
	if fp.AuthGated {
		t.Fatal("anonymous public artifact with Npm-Auth-Type: web must not be marked AuthGated")
	}
	if code := doReq(ts.URL, nil); code != http.StatusOK {
		t.Fatalf("warm public status=%d, want 200", code)
	}
	if getCount.Load() != 1 || headCount.Load() != 0 {
		t.Fatalf("expected 1 GET and 0 HEAD probes for anonymous Npm-Auth-Type: web, got GET=%d HEAD=%d", getCount.Load(), headCount.Load())
	}

	// 2. Real credentials (Authorization, Cookie, Npm-Otp, Proxy-Authorization)
	//    MUST still enforce verifyTarballDownloadAuth (HEAD) AND isolate packument cache.
	packsBeforeCreds := packCount.Load()
	for i, tc := range []struct {
		hdr string
		val string
	}{
		{"Authorization", "Bearer real-token"},
		{"Cookie", "npm_session=abc"},
		{"Npm-Otp", "123456"},
		{"Proxy-Authorization", "Basic dXNlcjpwYXNz"},
	} {
		if code := doReq(ts.URL, map[string]string{tc.hdr: tc.val}); code != http.StatusOK {
			t.Fatalf("warm credentialed (%s) status=%d, want 200", tc.hdr, code)
		}
		if got := headCount.Load(); got != int64(i+1) {
			t.Fatalf("expected HEAD count=%d after %s request, got %d", i+1, tc.hdr, got)
		}
		if got := packCount.Load(); got != packsBeforeCreds+int64(i+1) {
			t.Fatalf("expected isolated packument fetch for %s (count=%d), got %d", tc.hdr, packsBeforeCreds+int64(i+1), got)
		}
	}

	// 3. --verify-warm-cache-auth continues to enforce HEAD probes even for
	//    anonymous Npm-Auth-Type: web requests.
	headRejectAnon.Store(true)
	_, strictTS := newSrv(true)
	defer strictTS.Close()
	headsBeforeStrict := headCount.Load()
	if code := doReq(strictTS.URL, nil); code != http.StatusBadGateway {
		t.Fatalf("VerifyWarmCacheAuth anonymous status=%d, want 502 (upstream 403)", code)
	}
	if headCount.Load() != headsBeforeStrict+1 {
		t.Fatalf("expected VerifyWarmCacheAuth to issue HEAD probe, got delta=%d", headCount.Load()-headsBeforeStrict)
	}

	// 4. Existing AuthGated=true fingerprint continues to enforce HEAD probes
	//    even for anonymous Npm-Auth-Type: web requests without VerifyWarmCacheAuth.
	fp.AuthGated = true
	if err := srv.cfg.Store.PutFingerprint(*fp); err != nil {
		t.Fatalf("PutFingerprint(AuthGated=true): %v", err)
	}
	headsBeforeGated := headCount.Load()
	if code := doReq(ts.URL, nil); code != http.StatusBadGateway {
		t.Fatalf("AuthGated anonymous status=%d, want 502 (upstream 403)", code)
	}
	if headCount.Load() != headsBeforeGated+1 {
		t.Fatalf("expected AuthGated artifact to issue HEAD probe, got delta=%d", headCount.Load()-headsBeforeGated)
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
