package proxy

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
)

func startTestConnectProxy(t *testing.T, targetAddr string) (proxyURL string, connectCount *atomic.Int64, lastProxyAuth *atomic.Value) {
	t.Helper()
	var count atomic.Int64
	var authVal atomic.Value
	authVal.Store("")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
				return
			}
			count.Add(1)
			authVal.Store(r.Header.Get("Proxy-Authorization"))

			upstreamConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upstreamConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = upstreamConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(upstreamConn, clientConn)
				if tc, ok := upstreamConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(clientConn, upstreamConn)
				if tc, ok := clientConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			wg.Wait()
			_ = upstreamConn.Close()
			_ = clientConn.Close()
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return "http://" + ln.Addr().String(), &count, &authVal
}

func TestEgressClientHonorsHTTPSProxyAndPreservesSSRF(t *testing.T) {
	var originProxyAuth atomic.Value
	originProxyAuth.Store("")
	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		switch r.URL.Path {
		case "/ok-pkg":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"ok-pkg"}`)
		case "/redir-evil":
			http.Redirect(w, r, "https://evil.attacker.example/pkg.tgz", http.StatusFound)
		case "/redir-http":
			http.Redirect(w, r, "http://registry.npmjs.org/pkg.tgz", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer originSrv.Close()

	originURL, err := url.Parse(originSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyBase, connectCount, lastProxyAuth := startTestConnectProxy(t, originURL.Host)
	proxyWithCreds := strings.Replace(proxyBase, "http://", "http://corpuser:corppass@", 1)

	t.Setenv("HTTPS_PROXY", proxyWithCreds)
	t.Setenv("NO_PROXY", "")

	upstream, err := url.Parse("https://registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	// allowPrivate=false AND allowLoopback=false: direct loopback/private dials
	// are blocked, while the configured corporate proxy hop on 127.0.0.1 works.
	g := newEgressGuard(upstream, false, nil)
	g.testTLSConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // test-only: local TLS fixture serves registry.npmjs.org
	}
	client := g.newHTTPClient(10 * time.Second)

	// 1. Allowed HTTPS target succeeds via CONNECT tunnel with Proxy-Authorization.
	resp, err := client.Get("https://registry.npmjs.org/ok-pkg")
	if err != nil {
		t.Fatalf("proxied HTTPS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok-pkg"`) {
		t.Fatalf("unexpected proxied response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if connectCount.Load() < 1 {
		t.Fatalf("expected request to traverse CONNECT proxy, count=%d", connectCount.Load())
	}
	wantProxyAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("corpuser:corppass"))
	if got := lastProxyAuth.Load().(string); got != wantProxyAuth {
		t.Fatalf("proxy auth header = %q, want %q", got, wantProxyAuth)
	}
	if gotOriginAuth := originProxyAuth.Load().(string); gotOriginAuth != "" {
		t.Fatalf("Proxy-Authorization must not be forwarded to origin over CONNECT, got %q", gotOriginAuth)
	}

	// 2. Redirect to disallowed host is STILL blocked by SSRF guard.
	if r, err := client.Get("https://registry.npmjs.org/redir-evil"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected redirect to disallowed host to be blocked by SSRF guard")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on disallowed redirect, got %v", err)
	}

	// 3. Redirect HTTPS -> HTTP downgrade is STILL blocked by SSRF guard.
	if r, err := client.Get("https://registry.npmjs.org/redir-http"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected HTTPS->HTTP redirect downgrade to be blocked by SSRF guard")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on HTTPS->HTTP downgrade, got %v", err)
	}

	// 4. Target literal cloud metadata IP is STILL blocked BEFORE contacting proxy.
	beforeMeta := connectCount.Load()
	if r, err := client.Get("https://169.254.169.254/latest/meta-data/"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected metadata target URL to be blocked")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on metadata target, got %v", err)
	}
	if connectCount.Load() != beforeMeta {
		t.Fatal("blocked metadata target must never contact the upstream proxy")
	}

	// 5. Link-local/metadata HTTPS_PROXY itself is ALWAYS rejected.
	t.Setenv("HTTPS_PROXY", "http://169.254.169.254:80")
	if r, err := client.Get("https://registry.npmjs.org/ok-pkg"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected link-local HTTPS_PROXY to be blocked")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for link-local HTTPS_PROXY, got %v", err)
	}

	// 6. NO_PROXY matching the target bypasses the proxy and routes through direct
	//    transport (where loopback/private target IPs remain blocked).
	t.Setenv("HTTPS_PROXY", proxyWithCreds)
	t.Setenv("NO_PROXY", "registry.npmjs.org,10.0.0.0/8")
	beforeNoProxy := connectCount.Load()
	if r, err := client.Get("https://10.0.0.1/pkg"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected direct private target under NO_PROXY to be blocked")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for direct private target, got %v", err)
	}
	if connectCount.Load() != beforeNoProxy {
		t.Fatal("NO_PROXY target must not use CONNECT proxy")
	}

	// 7. Explicit UpstreamProxy="direct" ignores HTTPS_PROXY completely.
	directGuard := newEgressGuard(upstream, false, nil)
	directGuard.upstreamProxy = "direct"
	directClient := directGuard.newHTTPClient(2 * time.Second)
	beforeDirect := connectCount.Load()
	if r, err := directClient.Get("https://10.0.0.2/pkg"); err == nil {
		_ = r.Body.Close()
		t.Fatal("expected direct client to block private IP")
	} else if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for direct client, got %v", err)
	}
	if connectCount.Load() != beforeDirect {
		t.Fatal("UpstreamProxy=direct must ignore HTTPS_PROXY")
	}
}

func TestUpstreamProxyValidationAndSelfLoop(t *testing.T) {
	t.Parallel()

	validCases := []string{
		"",
		"direct",
		"DIRECT",
		"none",
		"http://10.0.0.5:3128",
		"http://user:pass@proxy.corp.internal:3128",
		"https://proxy.corp.internal:8443",
		"http://127.0.0.1:8888",
		"proxy.corp.internal:3128",
	}
	for _, raw := range validCases {
		if err := ValidateUpstreamProxy(raw); err != nil {
			t.Errorf("ValidateUpstreamProxy(%q) unexpected error: %v", raw, err)
		}
	}

	invalidCases := []string{
		"socks5://proxy.corp:1080",
		"file:///etc/passwd",
		"http://:3128",
		"http://proxy.corp:99999",
		"http://169.254.169.254:80",
		"http://[fe80::1]:3128",
		"http://0.0.0.0:3128",
		"http://224.0.0.1:3128",
		"http://[::ffff:169.254.169.254]:80",
	}
	for _, raw := range invalidCases {
		if err := ValidateUpstreamProxy(raw); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateUpstreamProxy(%q) = %v, want ErrSSRFBlocked", raw, err)
		}
	}

	// Credentials must be redacted in validation error messages.
	if err := ValidateUpstreamProxy("http://alice:supersecret@:3128"); err == nil {
		t.Fatal("expected error for empty proxy host")
	} else if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("proxy password leaked in validation error: %v", err)
	}

	// Self-proxy loop prevention in NewServer.
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, selfProxy := range []string{
		"http://127.0.0.1:4873",
		"http://localhost:4873",
		"http://[::1]:4873",
	} {
		_, err := NewServer(Config{
			UpstreamURL:   "https://registry.npmjs.org",
			ListenAddr:    "127.0.0.1:4873",
			Store:         st,
			UpstreamProxy: selfProxy,
		})
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("NewServer with self-loop UpstreamProxy=%q returned %v, want ErrSSRFBlocked", selfProxy, err)
		}
	}
}

func TestMatchesNoProxy(t *testing.T) {
	t.Parallel()

	cases := []struct {
		target  string
		noProxy string
		want    bool
	}{
		{"http://127.0.0.1:4873/pkg", "", true},
		{"http://localhost:4873/pkg", "", true},
		{"http://[::1]:4873/pkg", "", true},
		{"https://registry.npmjs.org/pkg", "", false},
		{"https://registry.npmjs.org/pkg", "*", true},
		{"https://registry.npmjs.org/pkg", "npmjs.org", true},
		{"https://registry.npmjs.org/pkg", ".npmjs.org", true},
		{"https://npmjs.org/pkg", ".npmjs.org", false},
		{"https://npmjs.org/pkg", "npmjs.org", true},
		{"https://registry.npmjs.org/pkg", "registry.npmjs.org:443", true},
		{"https://registry.npmjs.org/pkg", "registry.npmjs.org:8443", false},
		{"https://10.1.2.3/pkg", "10.0.0.0/8", true},
		{"https://192.168.1.5/pkg", "10.0.0.0/8,192.168.1.5", true},
		{"https://172.16.0.1/pkg", "10.0.0.0/8,192.168.1.5", false},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if got := matchesNoProxy(u, tc.noProxy); got != tc.want {
			t.Errorf("matchesNoProxy(%q, %q) = %v, want %v", tc.target, tc.noProxy, got, tc.want)
		}
	}
}

func TestProxyServerExplicitHTTPProxy(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()

	tgz := buildTestTarball(t, "via-proxy-pkg", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = () => 42;\n",
	})
	reg.addPackage(&mockPackage{
		name:   "via-proxy-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/via-proxy-pkg/-/via-proxy-pkg-1.0.0.tgz", tgzBytes: tgz},
		},
	})

	var forwarded atomic.Int64
	fwdProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, vals := range r.Header {
			for _, v := range vals {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer fwdProxy.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:   reg.srv.URL,
		Store:         st,
		UpstreamProxy: fwdProxy.URL,
		FailMode:      FailClosed,
	})
	if err != nil {
		t.Fatalf("NewServer with explicit UpstreamProxy failed: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/via-proxy-pkg/-/via-proxy-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatalf("GET tarball via explicit upstream proxy failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if forwarded.Load() < 2 {
		t.Fatalf("expected packument + tarball to route through explicit forward proxy, forwarded=%d", forwarded.Load())
	}
}

func TestEgressClientBlocksDisallowedHostThroughProxy(t *testing.T) {
	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "secret")
	}))
	defer originSrv.Close()

	originURL, err := url.Parse(originSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyBase, connectCount, _ := startTestConnectProxy(t, originURL.Host)

	upstream, err := url.Parse("https://registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewEgressHTTPClientWithProxy(upstream, false, nil, proxyBase, 5*time.Second)
	if err != nil {
		t.Fatalf("NewEgressHTTPClientWithProxy failed: %v", err)
	}

	// Internal or arbitrary non-allowlisted hostnames (e.g. from an untrusted
	// lockfile resolved URL passed to lockdiff) MUST be blocked before opening
	// a CONNECT tunnel through the corporate proxy.
	for _, target := range []string{
		"https://internal.corp.local/secret",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://evil.attacker.example/pkg.tgz",
	} {
		resp, err := client.Get(target)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected %s to be blocked by egress host allowlist", target)
		}
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("GET %s error = %v, want ErrSSRFBlocked", target, err)
		}
	}
	if connectCount.Load() != 0 {
		t.Fatalf("blocked non-allowlisted targets must never open a proxy CONNECT tunnel, got %d", connectCount.Load())
	}
}
