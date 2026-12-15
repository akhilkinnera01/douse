package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
)

func newRequestSourceTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = st
	cfg.AllowPrivateUpstream = true
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// A web page open in a browser on the machine can send requests to the
// proxy. Browsers mark them with Origin or Sec-Fetch-Site and package
// managers send neither, so every such request is refused before it does
// anything, while package managers, Node's fetch and an address typed into
// the browser still get through.
func TestRefusesRequestsFromWebPages(t *testing.T) {
	var hits atomic.Int64
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/demo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "demo",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"versions": map[string]any{"1.0.0": map[string]any{
					"name": "demo", "version": "1.0.0",
					"dist": map[string]string{"tarball": upstream.URL + "/demo/-/demo-1.0.0.tgz"},
				}},
			})
		case "/-/npm/v1/security/advisories/bulk":
			_, _ = io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	srv := newRequestSourceTestServer(t, Config{UpstreamURL: upstream.URL})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	send := func(method, path string, headers map[string]string) int {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"demo":["1.0.0"]}`)
		}
		req, err := http.NewRequest(method, ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	for _, page := range []struct {
		name    string
		headers map[string]string
	}{
		{"cross-site fetch", map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors"}},
		{"cross-site image", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}},
		{"page on another localhost port", map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "no-cors"}},
		{"same-origin page", map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{"sandboxed frame", map[string]string{"Origin": "null"}},
		{"browser without Fetch metadata", map[string]string{"Origin": "http://evil.example"}},
	} {
		for _, req := range []struct{ method, path string }{
			{http.MethodGet, "/demo"},
			{http.MethodGet, "/demo/-/demo-1.0.0.tgz"},
			{http.MethodPost, "/-/npm/v1/security/advisories/bulk"},
			{http.MethodGet, "/-/v1/search?text=demo"},
			{http.MethodGet, "/healthz"},
		} {
			if code := send(req.method, req.path, page.headers); code != http.StatusForbidden {
				t.Errorf("%s: %s %s got HTTP %d, want 403", page.name, req.method, req.path, code)
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("refused requests reached upstream %d times", n)
	}

	for _, client := range []struct {
		name    string
		headers map[string]string
	}{
		{"npm", map[string]string{"Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*", "Npm-Command": "install", "User-Agent": "npm/11.6.0 node/v24.11.0 linux x64 workspaces/false"}},
		{"Node fetch", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "cors", "User-Agent": "node"}},
		{"address typed into a browser", map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}},
	} {
		if code := send(http.MethodGet, "/demo", client.headers); code != http.StatusOK {
			t.Errorf("%s: packument request got HTTP %d, want 200", client.name, code)
		}
		if code := send(http.MethodPost, "/-/npm/v1/security/advisories/bulk", client.headers); code != http.StatusOK {
			t.Errorf("%s: audit request got HTTP %d, want 200", client.name, code)
		}
	}
}

// A page that rebinds its own DNS name to 127.0.0.1 reaches a loopback
// listener with that name as its Host and, since browsers send no Fetch
// metadata to such an address, with no other sign that a page sent it. A
// proxy on a loopback address answers only loopback names and the public
// base URL's host. One on other interfaces cannot know the names its clients
// use and answers any.
func TestLoopbackListenerAnswersOnlyLoopbackHostNames(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cfg      Config
		allowed  []string
		refused  []string
		rejected []string // malformed: 400
	}{
		{
			name: "default loopback address",
			cfg:  Config{},
			allowed: []string{
				"127.0.0.1:4873", "127.0.0.2:4873", "localhost:4873", "LOCALHOST:4873",
				"localhost.:4873", "localhost", "[::1]:4873", "[::ffff:127.0.0.1]:4873", "",
			},
			refused: []string{
				"rebind.evil.example:4873", "0.0.0.0:4873", "[::]:4873", "192.168.1.20:4873",
				"localhost.evil.example:4873", "evil.localhost:4873", "douse.internal",
			},
			rejected: []string{"localhost:", "localhost:99999", "evil.example/x"},
		},
		{
			name:    "loopback address with a public base URL",
			cfg:     Config{ListenAddr: "127.0.0.1:4873", PublicBaseURL: "https://douse.internal"},
			allowed: []string{"douse.internal", "DOUSE.INTERNAL:443", "127.0.0.1:4873"},
			refused: []string{"rebind.evil.example:4873", "other.internal"},
		},
		{
			name:    "IPv6 loopback address",
			cfg:     Config{ListenAddr: "[::1]:4873"},
			allowed: []string{"[::1]:4873", "localhost:4873"},
			refused: []string{"rebind.evil.example:4873"},
		},
		{
			name:    "localhost by name",
			cfg:     Config{ListenAddr: "localhost:4873"},
			allowed: []string{"localhost:4873", "127.0.0.1:4873"},
			refused: []string{"rebind.evil.example:4873"},
		},
		{
			name:    "all interfaces",
			cfg:     Config{ListenAddr: "0.0.0.0:4873"},
			allowed: []string{"rebind.evil.example:4873", "douse:4873", "192.168.1.20:4873", "127.0.0.1:4873"},
		},
		{
			name:    "all interfaces without a host",
			cfg:     Config{ListenAddr: ":4873"},
			allowed: []string{"rebind.evil.example:4873", "douse:4873"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRequestSourceTestServer(t, tc.cfg)
			status := func(host string) int {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/healthz", nil)
				req.Host = host
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				return rec.Code
			}
			for _, host := range tc.allowed {
				if code := status(host); code != http.StatusOK {
					t.Errorf("Host %q got HTTP %d, want 200", host, code)
				}
			}
			for _, host := range tc.refused {
				if code := status(host); code != http.StatusForbidden {
					t.Errorf("Host %q got HTTP %d, want 403", host, code)
				}
			}
			for _, host := range tc.rejected {
				if code := status(host); code != http.StatusBadRequest {
					t.Errorf("Host %q got HTTP %d, want 400", host, code)
				}
			}

			// Whatever the listener, a request a page made is refused.
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/healthz", nil)
			req.Header.Set("Origin", "https://evil.example")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("request with Origin got HTTP %d, want 403", rec.Code)
			}
		})
	}
}

// Every refused request is counted in the metrics, but a page can send them
// as fast as it likes, so they are logged at most once per interval, each
// line saying how many went unlogged before it.
func TestRefusedRequestsAreCountedAndLogged(t *testing.T) {
	var logs bytes.Buffer
	srv := newRequestSourceTestServer(t, Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	refuse := func() {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/demo", nil)
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got HTTP %d, want 403", rec.Code)
		}
	}
	lines := func() []string {
		return strings.FieldsFunc(logs.String(), func(r rune) bool { return r == '\n' })
	}

	for range 3 {
		refuse()
	}
	if got := lines(); len(got) != 1 || !strings.Contains(got[0], "unlogged_before=0") || !strings.Contains(got[0], "origin=https://evil.example") {
		t.Fatalf("three refusals in a row logged %q, want one line", got)
	}

	// Once the interval has passed, the next refusal is logged with the two
	// that were not.
	srv.foreign.mu.Lock()
	srv.foreign.nextLog = time.Now().Add(-time.Second)
	srv.foreign.mu.Unlock()
	refuse()
	if got := lines(); len(got) != 2 || !strings.Contains(got[1], "unlogged_before=2") {
		t.Fatalf("logged %q, want a second line counting two unlogged refusals", got)
	}

	if n := srv.Metrics().RefusedRequests; n != 4 {
		t.Fatalf("refused_requests = %d, want 4", n)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/metrics?format=prometheus", nil))
	if !strings.Contains(rec.Body.String(), "\ndouse_refused_requests_total 4\n") {
		t.Fatalf("prometheus metrics lack the refusal count:\n%s", rec.Body.String())
	}
}
