package proxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

type mockHostRoundTripper struct {
	hosts map[string]http.Handler
}

func (m mockHostRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	h, ok := m.hosts[strings.ToLower(r.URL.Hostname())]
	if !ok {
		return nil, io.EOF
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

func TestWarmCachePublicNPMAuthTypeNoBogusHeadProbe(t *testing.T) {
	pubTgz := buildTestTarball(t, "pub-npm-hdr", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 1;\n",
	})
	pubSHA := store.SHA512Hex(pubTgz)

	offOriginTgz := buildTestTarball(t, "off-origin-pkg", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 2;\n",
	})
	offOriginSHA := store.SHA512Hex(offOriginTgz)

	var headCount atomic.Int64
	var getCount atomic.Int64
	var packCount atomic.Int64
	var headRejectAnon atomic.Bool

	var offHeadCount atomic.Int64
	var offGetCount atomic.Int64
	var offRevoked atomic.Bool

	npmHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
							"tarball":   "https://registry.npmjs.org/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz",
							"integrity": sriSHA512(pubTgz),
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
			_, _ = w.Write(pubTgz)
		case "/off-origin-pkg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "off-origin-pkg",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "off-origin-pkg",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   "https://cdn.custom-tarballs.example/off-origin-pkg/-/off-origin-pkg-1.0.0.tgz",
							"integrity": sriSHA512(offOriginTgz),
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	cdnHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/off-origin-pkg/-/off-origin-pkg-1.0.0.tgz" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodHead {
			offHeadCount.Add(1)
			if offRevoked.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if offRevoked.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		offGetCount.Add(1)
		_, _ = w.Write(offOriginTgz)
	})

	mockClient := &http.Client{
		Transport: mockHostRoundTripper{
			hosts: map[string]http.Handler{
				"registry.npmjs.org":          npmHandler,
				"cdn.custom-tarballs.example": cdnHandler,
			},
		},
	}

	dataDir := t.TempDir()
	newSrv := func(verifyWarm bool) (*Server, *httptest.Server) {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL:         "https://registry.npmjs.org",
			AllowedTarballHosts: []string{"cdn.custom-tarballs.example"},
			HTTPClient:          mockClient,
			Store:               st,
			FailMode:            FailClosed,
			VerifyWarmCacheAuth: verifyWarm,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv, httptest.NewServer(srv)
	}

	srv, ts := newSrv(false)
	defer ts.Close()

	doReq := func(baseURL, reqPath string, extraHeaders map[string]string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, baseURL+reqPath, nil)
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

	// 1. Canonical public npm + canonical public tarball URL: cold + warm
	//    anonymous requests with Npm-Auth-Type: web must NOT mark the artifact
	//    AuthGated or trigger upstream HEAD probes on warm CAS hits.
	if code := doReq(ts.URL, "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil); code != http.StatusOK {
		t.Fatalf("cold public status=%d, want 200", code)
	}
	fp, err := srv.cfg.Store.GetFingerprint(pubSHA)
	if err != nil {
		t.Fatalf("GetFingerprint: %v", err)
	}
	if fp.AuthGated {
		t.Fatal("canonical public npm artifact with Npm-Auth-Type: web must not be marked AuthGated")
	}
	if code := doReq(ts.URL, "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil); code != http.StatusOK {
		t.Fatalf("warm public status=%d, want 200", code)
	}
	if getCount.Load() != 1 || headCount.Load() != 0 {
		t.Fatalf("expected 1 GET and 0 HEAD probes for canonical public Npm-Auth-Type: web, got GET=%d HEAD=%d", getCount.Load(), headCount.Load())
	}

	// 2. Non-canonical / off-origin tarball host referenced from canonical npm
	//    packument MUST remain AuthGated and enforce HEAD re-verification on
	//    warm hits even for anonymous Npm-Auth-Type: web requests.
	if code := doReq(ts.URL, "/off-origin-pkg/-/off-origin-pkg-1.0.0.tgz", nil); code != http.StatusOK {
		t.Fatalf("cold off-origin tarball status=%d, want 200", code)
	}
	offFP, err := srv.cfg.Store.GetFingerprint(offOriginSHA)
	if err != nil {
		t.Fatalf("GetFingerprint(off-origin): %v", err)
	}
	if !offFP.AuthGated {
		t.Fatal("off-origin tarball URL must remain AuthGated even on canonical public npm upstream")
	}
	offRevoked.Store(true)
	if code := doReq(ts.URL, "/off-origin-pkg/-/off-origin-pkg-1.0.0.tgz", nil); code != http.StatusBadGateway {
		t.Fatalf("revoked off-origin warm hit status=%d, want 502 (upstream 403)", code)
	}
	if offGetCount.Load() != 1 || offHeadCount.Load() != 1 {
		t.Fatalf("expected 1 cold GET and 1 warm HEAD verification on off-origin tarball, got GET=%d HEAD=%d", offGetCount.Load(), offHeadCount.Load())
	}

	// 3. Real credentials (Authorization, Cookie, Npm-Otp, Proxy-Authorization)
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
		if code := doReq(ts.URL, "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", map[string]string{tc.hdr: tc.val}); code != http.StatusOK {
			t.Fatalf("warm credentialed (%s) status=%d, want 200", tc.hdr, code)
		}
		if got := headCount.Load(); got != int64(i+1) {
			t.Fatalf("expected HEAD count=%d after %s request, got %d", i+1, tc.hdr, got)
		}
		if got := packCount.Load(); got != packsBeforeCreds+int64(i+1) {
			t.Fatalf("expected isolated packument fetch for %s (count=%d), got %d", tc.hdr, packsBeforeCreds+int64(i+1), got)
		}
	}

	// 4. --verify-warm-cache-auth continues to enforce HEAD probes even for
	//    anonymous Npm-Auth-Type: web requests.
	headRejectAnon.Store(true)
	_, strictTS := newSrv(true)
	defer strictTS.Close()
	headsBeforeStrict := headCount.Load()
	if code := doReq(strictTS.URL, "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil); code != http.StatusBadGateway {
		t.Fatalf("VerifyWarmCacheAuth anonymous status=%d, want 502 (upstream 403)", code)
	}
	if headCount.Load() != headsBeforeStrict+1 {
		t.Fatalf("expected VerifyWarmCacheAuth to issue HEAD probe, got delta=%d", headCount.Load()-headsBeforeStrict)
	}

	// 5. Existing AuthGated=true fingerprint continues to enforce HEAD probes
	//    even for anonymous Npm-Auth-Type: web requests without VerifyWarmCacheAuth.
	fp.AuthGated = true
	if err := srv.cfg.Store.PutFingerprint(*fp); err != nil {
		t.Fatalf("PutFingerprint(AuthGated=true): %v", err)
	}
	headsBeforeGated := headCount.Load()
	if code := doReq(ts.URL, "/pub-npm-hdr/-/pub-npm-hdr-1.0.0.tgz", nil); code != http.StatusBadGateway {
		t.Fatalf("AuthGated anonymous status=%d, want 502 (upstream 403)", code)
	}
	if headCount.Load() != headsBeforeGated+1 {
		t.Fatalf("expected AuthGated artifact to issue HEAD probe, got delta=%d", headCount.Load()-headsBeforeGated)
	}
}

// TestWarmCacheCustomUpstreamRevocationNotBypassed verifies that custom/private
// upstreams do NOT receive the canonical public npm Npm-Auth-Type relaxation:
// if a custom registry exposes public metadata but revokes tarball download
// permission after a cold fill (e.g. from npm sending Npm-Auth-Type: web),
// subsequent warm cache hits MUST still verify download authorization and fail
// closed with 502 (upstream 403) rather than serving cached bytes.
func TestWarmCacheCustomUpstreamRevocationNotBypassed(t *testing.T) {
	tgz := buildTestTarball(t, "custom-revoked", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 'custom-secret';\n",
	})
	sha512Hex := store.SHA512Hex(tgz)

	var tarballRevoked atomic.Bool
	var headCount atomic.Int64
	var getCount atomic.Int64
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/custom-revoked":
			// Metadata remains publicly readable even after tarball download is revoked.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "custom-revoked",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "custom-revoked",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/custom-revoked/-/custom-revoked-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/custom-revoked/-/custom-revoked-1.0.0.tgz":
			if r.Method == http.MethodHead {
				headCount.Add(1)
				if tarballRevoked.Load() {
					http.Error(w, "tarball download revoked", http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			if tarballRevoked.Load() {
				http.Error(w, "tarball download revoked", http.StatusForbidden)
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
		VerifyWarmCacheAuth:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doGet := func(sendAuthType bool) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/custom-revoked/-/custom-revoked-1.0.0.tgz", nil)
		if err != nil {
			t.Fatal(err)
		}
		if sendAuthType {
			req.Header.Set("Npm-Auth-Type", "web")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, body
	}

	// Cold fill via custom upstream with npm's Npm-Auth-Type: web header succeeds
	// and MUST mark the cached fingerprint AuthGated=true.
	if code, _ := doGet(true); code != http.StatusOK {
		t.Fatalf("cold custom upstream download status=%d, want 200", code)
	}
	fp, err := st.GetFingerprint(sha512Hex)
	if err != nil {
		t.Fatalf("GetFingerprint: %v", err)
	}
	if !fp.AuthGated {
		t.Fatal("custom upstream artifact fetched with Npm-Auth-Type: web must be marked AuthGated=true")
	}

	// Custom registry revokes tarball downloads while keeping metadata public.
	tarballRevoked.Store(true)

	// Warm request with Npm-Auth-Type: web MUST be denied via HEAD check.
	code, body := doGet(true)
	if code != http.StatusBadGateway || !strings.Contains(string(body), "403") {
		t.Fatalf("revoked custom upstream warm hit (with Npm-Auth-Type): status=%d body=%s, want 502 (upstream 403)", code, string(body))
	}
	if bytes.Contains(body, []byte("custom-secret")) {
		t.Fatal("revoked custom upstream response leaked cached tarball bytes")
	}

	// Even a completely headerless anonymous warm request MUST be denied because
	// the cached fingerprint is AuthGated=true.
	codeAnon, bodyAnon := doGet(false)
	if codeAnon != http.StatusBadGateway || !strings.Contains(string(bodyAnon), "403") {
		t.Fatalf("revoked custom upstream warm hit (headerless): status=%d body=%s, want 502 (upstream 403)", codeAnon, string(bodyAnon))
	}
	if getCount.Load() != 1 || headCount.Load() != 2 {
		t.Fatalf("expected 1 cold GET and 2 warm HEAD revocation checks, got GET=%d HEAD=%d", getCount.Load(), headCount.Load())
	}
}

func TestDiskConditionalPackumentCacheCanonicalPublicOnlyAndIntegrity(t *testing.T) {
	tgzV1 := buildTestTarball(t, "cond-pack", "1.0.0", nil, map[string]string{"index.js": "exports.v=1;\n"})
	tgzV2 := buildTestTarball(t, "cond-pack", "2.0.0", nil, map[string]string{"index.js": "exports.v=2;\n"})
	sriV1 := sriSHA512(tgzV1)
	sriV2 := sriSHA512(tgzV2)
	pubTimeV1 := time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	pubTimeV2 := time.Now().Add(-5 * 24 * time.Hour).UTC().Format(time.RFC3339)

	var curVersion atomic.Int32
	curVersion.Store(1)
	var unsolicited304 atomic.Bool
	var full200s, full304s, abbr200s, abbr304s atomic.Int64
	var authIfNoneMatchSeen atomic.Int64

	npmHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cond-pack":
			if r.Header.Get("Authorization") != "" && r.Header.Get("If-None-Match") != "" {
				authIfNoneMatchSeen.Add(1)
			}
			if unsolicited304.Load() {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			isAbbr := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "install-v1")
			ver := curVersion.Load()
			etag := `W/"full-v1"`
			if isAbbr {
				etag = `W/"abbr-v1"`
			}
			if ver == 2 {
				etag = `W/"full-v2"`
				if isAbbr {
					etag = `W/"abbr-v2"`
				}
			}
			if r.Header.Get("If-None-Match") == etag {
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
				w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
			} else {
				full200s.Add(1)
				w.Header().Set("Content-Type", "application/json")
			}
			w.Header().Set("ETag", etag)
			versions := map[string]any{
				"1.0.0": map[string]any{
					"name":    "cond-pack",
					"version": "1.0.0",
					"dist": map[string]string{
						"tarball":   "https://registry.npmjs.org/cond-pack/-/cond-pack-1.0.0.tgz",
						"integrity": sriV1,
					},
				},
			}
			latest := "1.0.0"
			times := map[string]string{"1.0.0": pubTimeV1}
			if ver == 2 {
				latest = "2.0.0"
				times["2.0.0"] = pubTimeV2
				versions["2.0.0"] = map[string]any{
					"name":    "cond-pack",
					"version": "2.0.0",
					"dist": map[string]string{
						"tarball":   "https://registry.npmjs.org/cond-pack/-/cond-pack-2.0.0.tgz",
						"integrity": sriV2,
					},
				}
			}
			doc := map[string]any{
				"name":      "cond-pack",
				"dist-tags": map[string]string{"latest": latest},
				"versions":  versions,
			}
			if !isAbbr {
				doc["time"] = times
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/cond-pack/-/cond-pack-1.0.0.tgz":
			_, _ = w.Write(tgzV1)
		case "/cond-pack/-/cond-pack-2.0.0.tgz":
			_, _ = w.Write(tgzV2)
		case "/bad-json-pack":
			w.Header().Set("ETag", `W/"bad-json-v1"`)
			w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
			_, _ = w.Write([]byte(`{"name":"bad-json-pack","broken":`))
		default:
			http.NotFound(w, r)
		}
	})

	mockClient := &http.Client{
		Transport: mockHostRoundTripper{
			hosts: map[string]http.Handler{"registry.npmjs.org": npmHandler},
		},
	}

	dataDir := t.TempDir()
	newPublicSrv := func() (*Server, *httptest.Server) {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL: "https://registry.npmjs.org",
			HTTPClient:  mockClient,
			Store:       st,
			FailMode:    FailClosed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv, httptest.NewServer(srv)
	}

	// 1. Cold process populates canonical public disk packument cache (both abbr and full meta).
	_, ts1 := newPublicSrv()
	reqAbbr, _ := http.NewRequest(http.MethodGet, ts1.URL+"/cond-pack", nil)
	reqAbbr.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	reqAbbr.Header.Set("Npm-Auth-Type", "web")
	resp, err := http.DefaultClient.Do(reqAbbr)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cold abbrev packument failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	reqTgz, _ := http.NewRequest(http.MethodGet, ts1.URL+"/cond-pack/-/cond-pack-1.0.0.tgz", nil)
	reqTgz.Header.Set("Npm-Auth-Type", "web")
	resp, err = http.DefaultClient.Do(reqTgz)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cold tarball failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ts1.Close()

	if full200s.Load() != 1 || abbr200s.Load() != 1 || full304s.Load() != 0 || abbr304s.Load() != 0 {
		t.Fatalf("unexpected cold counts: full200=%d abbr200=%d full304=%d abbr304=%d", full200s.Load(), abbr200s.Load(), full304s.Load(), abbr304s.Load())
	}

	// 2. Fresh process (empty in-memory caches) revalidates via If-None-Match -> 304 Not Modified!
	//    Verify X-Douse-Packument-Cache=REVALIDATED and live baseURL rewriting on abbreviated 304.
	_, ts2 := newPublicSrv()

	reqAbbr2, _ := http.NewRequest(http.MethodGet, ts2.URL+"/cond-pack", nil)
	reqAbbr2.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	reqAbbr2.Header.Set("Npm-Auth-Type", "web")
	resp, err = http.DefaultClient.Do(reqAbbr2)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("warm abbrev packument failed: err=%v resp=%v", err, resp)
	}
	bodyAbbr2, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get("X-Douse-Packument-Cache") != "REVALIDATED" {
		t.Fatalf("expected X-Douse-Packument-Cache=REVALIDATED on disk 304, got %q", resp.Header.Get("X-Douse-Packument-Cache"))
	}
	if !strings.Contains(string(bodyAbbr2), ts2.URL+"/cond-pack/-/cond-pack-1.0.0.tgz") {
		t.Fatalf("revalidated abbrev response must rewrite tarball URL to live baseURL %s, got: %s", ts2.URL, string(bodyAbbr2))
	}

	reqTgz2, _ := http.NewRequest(http.MethodGet, ts2.URL+"/cond-pack/-/cond-pack-1.0.0.tgz", nil)
	reqTgz2.Header.Set("Npm-Auth-Type", "web")
	resp, err = http.DefaultClient.Do(reqTgz2)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("warm tarball failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ts2.Close()

	if full304s.Load() != 1 || abbr304s.Load() != 1 || full200s.Load() != 1 || abbr200s.Load() != 1 {
		t.Fatalf("expected 304 revalidation on fresh process: full200=%d full304=%d abbr200=%d abbr304=%d",
			full200s.Load(), full304s.Load(), abbr200s.Load(), abbr304s.Load())
	}

	// 3. Upstream publishes v2.0.0 with new ETag -> fresh process gets 200 OK,
	//    updates disk cache (both full & abbrev), and serves v2.0.0 immediately.
	//    Then a subsequent fresh process with v2.0.0 quarantined revalidates
	//    via 304 and MUST actively rewrite dist-tags.latest from 2.0.0 -> 1.0.0.
	curVersion.Store(2)
	_, ts3 := newPublicSrv()
	reqAbbr3, _ := http.NewRequest(http.MethodGet, ts3.URL+"/cond-pack", nil)
	reqAbbr3.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp, err = http.DefaultClient.Do(reqAbbr3)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("v2.0.0 abbrev fetch after ETag change failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	reqTgz3, _ := http.NewRequest(http.MethodGet, ts3.URL+"/cond-pack/-/cond-pack-2.0.0.tgz", nil)
	reqTgz3.Header.Set("Npm-Auth-Type", "web")
	resp, err = http.DefaultClient.Do(reqTgz3)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("v2.0.0 fetch after ETag change failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ts3.Close()
	if full200s.Load() != 2 || abbr200s.Load() != 2 {
		t.Fatalf("expected full200s=2 abbr200s=2 after upstream ETag change, got full=%d abbr=%d", full200s.Load(), abbr200s.Load())
	}

	srvQuar, tsQuar := newPublicSrv()
	srvQuar.markQuarantined("cond-pack", "2.0.0", store.SHA512Hex(tgzV2))
	reqAbbrQuar, _ := http.NewRequest(http.MethodGet, tsQuar.URL+"/cond-pack", nil)
	reqAbbrQuar.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp, err = http.DefaultClient.Do(reqAbbrQuar)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("quarantined 304 abbrev packument failed: err=%v resp=%v", err, resp)
	}
	bodyQuar, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tsQuar.Close()
	if resp.Header.Get("X-Douse-Packument-Cache") != "REVALIDATED" || abbr304s.Load() != 2 {
		t.Fatalf("expected 304 REVALIDATED with live quarantine rewrite, header=%q abbr304s=%d", resp.Header.Get("X-Douse-Packument-Cache"), abbr304s.Load())
	}
	var decodedQuar map[string]any
	if err := json.Unmarshal(bodyQuar, &decodedQuar); err != nil {
		t.Fatalf("decode quarantined 304 response: %v", err)
	}
	dtQuar, _ := decodedQuar["dist-tags"].(map[string]any)
	if dtQuar == nil || dtQuar["latest"] != "1.0.0" {
		t.Fatalf("live quarantine mark on 2.0.0 must rewrite dist-tags.latest to 1.0.0 even on 304, got dist-tags=%v", dtQuar)
	}

	// 3b. Full packument request while 2.0.0 is quarantined must rewrite the
	//     response dist-tags.latest to 1.0.0 WITHOUT poisoning the upstream
	//     dist-tags.latest ("2.0.0") persisted in the disk meta cache.
	quarFullDir := t.TempDir()
	stQF, err := store.New(quarFullDir)
	if err != nil {
		t.Fatal(err)
	}
	srvQF, err := NewServer(Config{
		UpstreamURL: "https://registry.npmjs.org",
		HTTPClient:  mockClient,
		Store:       stQF,
		FailMode:    FailClosed,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvQF.markQuarantined("cond-pack", "2.0.0", store.SHA512Hex(tgzV2))
	tsQF := httptest.NewServer(srvQF)
	reqFullQ, _ := http.NewRequest(http.MethodGet, tsQF.URL+"/cond-pack", nil)
	reqFullQ.Header.Set("Accept", "application/json")
	resp, err = http.DefaultClient.Do(reqFullQ)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("quarantined full packument failed: err=%v resp=%v", err, resp)
	}
	bodyFullQ, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tsQF.Close()
	var decodedFullQ map[string]any
	if err := json.Unmarshal(bodyFullQ, &decodedFullQ); err != nil {
		t.Fatalf("decode quarantined full response: %v", err)
	}
	dtFullQ, _ := decodedFullQ["dist-tags"].(map[string]any)
	if dtFullQ == nil || dtFullQ["latest"] != "1.0.0" {
		t.Fatalf("expected rewritten dist-tags.latest=1.0.0 on full response, got %v", dtFullQ)
	}
	cachedFullQ, err := stQF.GetPackumentMeta("https://registry.npmjs.org", "cond-pack")
	if err != nil {
		t.Fatalf("GetPackumentMeta after full fetch: %v", err)
	}
	if cachedFullQ.DistTags["latest"] != "2.0.0" {
		t.Fatalf("disk meta cache must retain authentic upstream dist-tags.latest=2.0.0, got %q", cachedFullQ.DistTags["latest"])
	}

	// 3c. Malformed upstream 200 OK JSON with ETag must fail closed (502) and
	//     NEVER be written to the disk abbrev packument cache.
	_, tsBad := newPublicSrv()
	reqBad, _ := http.NewRequest(http.MethodGet, tsBad.URL+"/bad-json-pack", nil)
	reqBad.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp, err = http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("malformed packument request err: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tsBad.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("malformed upstream packument status=%d, want 502", resp.StatusCode)
	}
	stCheck, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := stCheck.GetPackumentAbbrev("https://registry.npmjs.org", "bad-json-pack"); ok {
		t.Fatal("malformed upstream packument must never be persisted to disk cache")
	}

	// 4. Authenticated request to canonical public npm MUST NOT read or write disk cache.
	_, ts4 := newPublicSrv()
	reqAuth, _ := http.NewRequest(http.MethodGet, ts4.URL+"/cond-pack/-/cond-pack-2.0.0.tgz", nil)
	reqAuth.Header.Set("Authorization", "Bearer private-token")
	resp, err = http.DefaultClient.Do(reqAuth)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("auth request failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ts4.Close()
	if authIfNoneMatchSeen.Load() != 0 {
		t.Fatalf("authenticated request must never send disk-cached If-None-Match, got %d", authIfNoneMatchSeen.Load())
	}

	// 5. Corrupt disk meta file -> fresh process falls back cleanly to 200 OK.
	packRoot := filepath.Join(dataDir, "packuments", "meta")
	corrupted := 0
	_ = filepath.WalkDir(packRoot, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".json.gz") {
			if wErr := os.WriteFile(p, []byte("corrupt-gzip"), 0o600); wErr == nil {
				corrupted++
			}
		}
		return nil
	})
	if corrupted == 0 {
		t.Fatal("expected at least one cached meta file on disk to corrupt")
	}
	full200BeforeCorrupt := full200s.Load()
	_, ts5 := newPublicSrv()
	reqCorrupt, _ := http.NewRequest(http.MethodGet, ts5.URL+"/cond-pack/-/cond-pack-2.0.0.tgz", nil)
	resp, err = http.DefaultClient.Do(reqCorrupt)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("corrupt disk cache fallback failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ts5.Close()
	if full200s.Load() != full200BeforeCorrupt+1 {
		t.Fatalf("expected clean 200 fallback after disk cache corruption, got delta=%d", full200s.Load()-full200BeforeCorrupt)
	}

	// 6. Unsolicited 304 without disk entry fails closed (502).
	unsolicitedDir := t.TempDir()
	stU, err := store.New(unsolicitedDir)
	if err != nil {
		t.Fatal(err)
	}
	srvU, err := NewServer(Config{
		UpstreamURL: "https://registry.npmjs.org",
		HTTPClient:  mockClient,
		Store:       stU,
		FailMode:    FailClosed,
	})
	if err != nil {
		t.Fatal(err)
	}
	tsU := httptest.NewServer(srvU)
	defer tsU.Close()
	unsolicited304.Store(true)
	resp, err = http.Get(tsU.URL + "/cond-pack/-/cond-pack-2.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("unsolicited 304 status=%d, want 502", resp.StatusCode)
	}
	unsolicited304.Store(false)

	// 7. Custom/private upstream MUST NEVER write or read disk packument cache
	//    even for anonymous requests returning an ETag.
	privTgz := buildTestTarball(t, "priv-pack", "1.0.0", nil, map[string]string{"index.js": "exports.p=1;\n"})
	privSRI := sriSHA512(privTgz)
	var customIfNoneMatch atomic.Int64
	var customReg *httptest.Server
	customReg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			customIfNoneMatch.Add(1)
		}
		switch r.URL.Path {
		case "/priv-pack":
			w.Header().Set("ETag", `W/"custom-v1"`)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "priv-pack",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": pubTimeV1},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "priv-pack",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   customReg.URL + "/priv-pack/-/priv-pack-1.0.0.tgz",
							"integrity": privSRI,
						},
					},
				},
			})
		case "/priv-pack/-/priv-pack-1.0.0.tgz":
			_, _ = w.Write(privTgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer customReg.Close()

	customDir := t.TempDir()
	for attempt := range 2 {
		stC, err := store.New(customDir)
		if err != nil {
			t.Fatal(err)
		}
		srvC, err := NewServer(Config{
			UpstreamURL:          customReg.URL,
			Store:                stC,
			FailMode:             FailClosed,
			AllowPrivateUpstream: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		tsC := httptest.NewServer(srvC)
		reqC, _ := http.NewRequest(http.MethodGet, tsC.URL+"/priv-pack", nil)
		reqC.Header.Set("Accept", "application/vnd.npm.install-v1+json")
		resp, err := http.DefaultClient.Do(reqC)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("custom attempt %d packument failed: err=%v resp=%v", attempt, err, resp)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		resp, err = http.Get(tsC.URL + "/priv-pack/-/priv-pack-1.0.0.tgz")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("custom attempt %d tarball failed: err=%v resp=%v", attempt, err, resp)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		tsC.Close()
	}
	if customIfNoneMatch.Load() != 0 {
		t.Fatalf("custom upstream must never send disk-cached If-None-Match, got %d", customIfNoneMatch.Load())
	}
	if _, err := os.Stat(filepath.Join(customDir, "packuments")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("custom upstream must never create disk packuments cache dir, stat err=%v", err)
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
