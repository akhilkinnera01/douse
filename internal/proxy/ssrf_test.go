package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/store"
)

func TestEgressGuardBlocksSSRFTargets(t *testing.T) {
	t.Parallel()

	upstream, err := url.Parse("https://registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	guard := newEgressGuard(upstream, false, nil)

	blockedIPs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.10",
		"169.254.169.254",
		"fe80::1",
		"100.64.0.1",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"224.0.0.1",
	}
	for _, raw := range blockedIPs {
		addr := netip.MustParseAddr(raw)
		if err := guard.checkAddr(addr); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("checkAddr(%s) = %v, want ErrSSRFBlocked", raw, err)
		}
	}

	// Public unicast IP must be permitted.
	if err := guard.checkAddr(netip.MustParseAddr("104.16.25.34")); err != nil {
		t.Errorf("public IP unexpectedly blocked: %v", err)
	}

	blockedURLs := []string{
		"http://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",             // HTTP downgrade when upstream is HTTPS
		"file:///etc/passwd",                                        // non-HTTP scheme
		"https://user:pass@registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",  // embedded userinfo
		"https://169.254.169.254/latest/meta-data/",                 // metadata IP
		"https://evil.attacker.example/pkg/-/pkg-1.0.0.tgz",         // disallowed tarball host
	}
	for _, raw := range blockedURLs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if err := guard.validateURL(u, true); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("validateURL(%q) = %v, want ErrSSRFBlocked", raw, err)
		}
	}

	allowedURLs := []string{
		"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
		"https://cdn.npmjs.org/lodash/-/lodash-4.17.21.tgz",
		"https://static.npmjs.com/lodash/-/lodash-4.17.21.tgz",
	}
	for _, raw := range allowedURLs {
		u, _ := url.Parse(raw)
		if err := guard.validateURL(u, true); err != nil {
			t.Errorf("validateURL(%q) unexpectedly blocked: %v", raw, err)
		}
	}

	// Even with AllowPrivateUpstream=true, cloud metadata (169.254.169.254 / fe80::1)
	// and plaintext HTTP (when upstream is HTTPS) MUST remain blocked.
	privGuard := newEgressGuard(upstream, true, nil)
	if err := privGuard.checkAddr(netip.MustParseAddr("169.254.169.254")); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("AllowPrivateUpstream must still block 169.254.169.254, got %v", err)
	}
	if err := privGuard.checkAddr(netip.MustParseAddr("fe80::1")); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("AllowPrivateUpstream must still block fe80::1, got %v", err)
	}
	if err := privGuard.checkAddr(netip.MustParseAddr("10.1.2.3")); err != nil {
		t.Errorf("AllowPrivateUpstream should permit RFC1918 10.1.2.3, got %v", err)
	}
	uHTTP, _ := url.Parse("http://registry.npmjs.org/pkg.tgz")
	if err := privGuard.validateURL(uHTTP, true); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("AllowPrivateUpstream with HTTPS upstream must still block http://, got %v", err)
	}
}

func TestProxyBlocksRedirectToDisallowedHost(t *testing.T) {
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			http.Redirect(w, r, "http://evil.attacker.example/payload.tgz", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"name": "redir-pkg",
			"dist-tags": {"latest": "1.0.0"},
			"versions": {
				"1.0.0": {
					"name": "redir-pkg",
					"version": "1.0.0",
					"dist": {
						"tarball": "`+reg.URL+`/redir-pkg/-/redir-pkg-1.0.0.tgz",
						"shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					}
				}
			}
		}`)
	}))
	defer reg.Close()

	_, _, ts := newTestProxy(t, reg.URL)
	resp, err := http.Get(ts.URL + "/redir-pkg/-/redir-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "SSRF guard") {
		t.Fatalf("redirect to disallowed host status=%d body=%s, want 502 SSRF guard", resp.StatusCode, body)
	}
}

func TestProxyRejectsSSRFPackumentTarballURL(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"name": "ssrf-pkg",
			"dist-tags": {"latest": "1.0.0"},
			"versions": {
				"1.0.0": {
					"name": "ssrf-pkg",
					"version": "1.0.0",
					"dist": {
						"tarball": "http://169.254.169.254/latest/meta-data/ssrf-pkg-1.0.0.tgz",
						"shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					}
				}
			}
		}`)
	}))
	defer reg.Close()

	_, _, ts := newTestProxy(t, reg.URL)
	resp, err := http.Get(ts.URL + "/ssrf-pkg/-/ssrf-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body=%s)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "SSRF guard") {
		t.Fatalf("expected SSRF guard error in response body, got: %s", body)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store on error")
	}
}

func TestProxyRejectsMissingIntegrityInFailClosedMode(t *testing.T) {
	tgz := buildTestTarball(t, "no-sri-pkg", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 1;\n",
	})

	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(tgz)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"name": "no-sri-pkg",
			"dist-tags": {"latest": "1.0.0"},
			"versions": {
				"1.0.0": {
					"name": "no-sri-pkg",
					"version": "1.0.0",
					"dist": {
						"tarball": "`+reg.URL+`/no-sri-pkg/-/no-sri-pkg-1.0.0.tgz"
					}
				}
			}
		}`)
	}))
	defer reg.Close()

	// FailClosed (default) must reject integrity-less tarballs.
	_, stClosed, tsClosed := newTestProxy(t, reg.URL)
	resp, err := http.Get(tsClosed.URL + "/no-sri-pkg/-/no-sri-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("FailClosed status = %d, want 502 (body=%s)", resp.StatusCode, body)
	}
	if has, _ := stClosed.HasTarball(store.SHA512Hex(tgz)); has {
		t.Fatalf("unverified tarball must never be cached")
	}

	// FailOpen permits missing integrity for legacy/broken mirrors.
	stOpen, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srvOpen, err := NewServer(Config{
		UpstreamURL: reg.URL,
		Store:       stOpen,
		FailMode:    FailOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	tsOpen := httptest.NewServer(srvOpen)
	defer tsOpen.Close()

	respOpen, err := http.Get(tsOpen.URL + "/no-sri-pkg/-/no-sri-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := io.ReadAll(respOpen.Body)
	respOpen.Body.Close()
	if respOpen.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, tgz) {
		t.Fatalf("FailOpen status=%d len=%d, want 200 len=%d", respOpen.StatusCode, len(gotBytes), len(tgz))
	}
}

func TestSingleflightDetachesLeaderContextCancellation(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()

	tgz := buildTestTarball(t, "detach-pkg", "1.0.0", nil, map[string]string{
		"index.js": "export const v = 1;\n",
	})
	reg.addPackage(&mockPackage{
		name:   "detach-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/detach-pkg/-/detach-pkg-1.0.0.tgz", tgzBytes: tgz},
		},
	})

	started := make(chan struct{})
	release := make(chan struct{})
	orig := reg.srv.Config.Handler
	var once sync.Once
	reg.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			once.Do(func() { close(started) })
			<-release
		}
		orig.ServeHTTP(w, r)
	})

	_, _, ts := newTestProxy(t, reg.srv.URL)

	// Warm packument so both clients hit tarball singleflight directly.
	pResp, err := http.Get(ts.URL + "/detach-pkg")
	if err != nil {
		t.Fatal(err)
	}
	pResp.Body.Close()

	// Client 1 starts the singleflight leader and cancels mid-flight.
	ctx1, cancel1 := context.WithCancel(context.Background())
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, ts.URL+"/detach-pkg/-/detach-pkg-1.0.0.tgz", nil)
	done1 := make(chan error, 1)
	go func() {
		r, err := http.DefaultClient.Do(req1)
		if r != nil {
			r.Body.Close()
		}
		done1 <- err
	}()

	<-started

	// Client 2 coalesces onto the same in-flight singleflight call.
	type res2 struct {
		code int
		body []byte
		err  error
	}
	done2 := make(chan res2, 1)
	go func() {
		r, err := http.Get(ts.URL + "/detach-pkg/-/detach-pkg-1.0.0.tgz")
		if err != nil {
			done2 <- res2{err: err}
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		done2 <- res2{code: r.StatusCode, body: b}
	}()

	time.Sleep(30 * time.Millisecond)
	cancel1()
	<-done1
	close(release)

	r2 := <-done2
	if r2.err != nil {
		t.Fatalf("coalesced client 2 failed after leader cancel: %v", r2.err)
	}
	if r2.code != http.StatusOK || !bytes.Equal(r2.body, tgz) {
		t.Fatalf("client 2 got status=%d len=%d, want 200 len=%d", r2.code, len(r2.body), len(tgz))
	}
}
