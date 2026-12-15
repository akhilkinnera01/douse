package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// getWithHeaders sends a GET with the given headers and returns the status
// and body.
func getWithHeaders(t *testing.T, rawURL string, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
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
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// The client packument path forwards headers that the proxy does not know
// upstream, but the packument caches were scoped only by the headers that npm
// sends credentials in. A registry that takes an API key in a header of its
// own therefore answered a request with the key under the anonymous scope, and
// a later request without the key got that answer from the caches: the
// rewritten packument from the response cache, and the metadata that a
// tarball request is evaluated against from the metadata cache. Such a header
// now scopes the packument caches.
func TestForwardedCredentialHeaderScopesThePackumentCaches(t *testing.T) {
	const apiKey = "X-Registry-Api-Key"
	tgz := buildTestTarball(t, "keyed-meta", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 'keyed-meta-fixture';\n",
	})
	var keylessPackuments atomic.Int64
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keyed-meta":
			// Only a request with the key may read the version list.
			if r.Header.Get(apiKey) != "secret" {
				keylessPackuments.Add(1)
				http.Error(w, "api key required", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "keyed-meta",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"time":      map[string]string{"1.0.0": time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    "keyed-meta",
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   reg.URL + "/keyed-meta/-/keyed-meta-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			})
		case "/keyed-meta/-/keyed-meta-1.0.0.tgz":
			_, _ = w.Write(tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()
	_, _, ts := newTestProxy(t, reg.URL)
	withKey := map[string]string{apiKey: "secret"}
	tgzURL := ts.URL + "/keyed-meta/-/keyed-meta-1.0.0.tgz"

	if status, body := getWithHeaders(t, ts.URL+"/keyed-meta", withKey); status != http.StatusOK || !strings.Contains(string(body), "keyed-meta-1.0.0.tgz") {
		t.Fatalf("packument with the key: %d %s, want 200 and the version list", status, body)
	}
	if status, body := getWithHeaders(t, tgzURL, nil); status == http.StatusOK {
		t.Errorf("a tarball request without the key was evaluated against the metadata that the key unlocked and got %d bytes", len(body))
	}
	if got := keylessPackuments.Load(); got != 1 {
		t.Errorf("packument requests without the key that reached the registry = %d after a tarball request without the key, want 1", got)
	}
	if status, body := getWithHeaders(t, ts.URL+"/keyed-meta", nil); status == http.StatusOK || strings.Contains(string(body), "keyed-meta-1.0.0.tgz") {
		t.Errorf("a packument request without the key got the packument that the key unlocked: %d %s", status, body)
	}
	if got := keylessPackuments.Load(); got != 2 {
		t.Errorf("packument requests without the key that reached the registry = %d after a packument request without the key, want 2", got)
	}
	// The metadata that the key unlocked still serves a request with the key.
	if status, body := getWithHeaders(t, tgzURL, withKey); status != http.StatusOK || !bytes.Equal(body, tgz) {
		t.Fatalf("tarball with the key: %d (%d bytes: %.200q), want 200 and the archive", status, len(body), body)
	}
}

// Headers that carry no credential, such as npm's session ID or the request
// IDs and trace context that proxies in front of douse add, stay out of the
// scope, so they do not split the caches.
func TestInertForwardedHeadersShareTheAnonymousScope(t *testing.T) {
	var hits atomic.Int64
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"name":"open-pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"open-pkg","version":"1.0.0","dist":{"tarball":"`+"http://"+r.Host+`/open-pkg/-/open-pkg-1.0.0.tgz"}}}}`)
	}))
	defer reg.Close()
	_, _, ts := newTestProxy(t, reg.URL)

	for i, headers := range []map[string]string{
		{"Npm-Session": "aaaa1111", "Npm-Command": "install", "Referer": "install open-pkg", "Pacote-Version": "18.0.0", "X-Request-Id": "req-1", "Traceparent": "00-11111111111111111111111111111111-2222222222222222-01"},
		{"Npm-Session": "bbbb2222", "Npm-Command": "ci", "Referer": "ci", "Pacote-Version": "18.0.0", "X-Request-Id": "req-2", "X-Forwarded-For": "10.0.0.7"},
	} {
		if status, body := getWithHeaders(t, ts.URL+"/open-pkg", headers); status != http.StatusOK {
			t.Fatalf("request %d: %d %s, want 200", i, status, body)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream packument requests = %d, want 1: inert headers must not split the cache", got)
	}
}

// The packument scope covers forwarded headers that may carry a credential
// and leaves out inert ones. The authentication scope that tarballs use is
// unchanged, since tarball fetches do not forward such headers.
func TestPackumentScopeCoversForwardedCredentialHeaders(t *testing.T) {
	const upstream = "https://registry.example.com"
	header := func(headers map[string]string) http.Header {
		h := http.Header{}
		for k, v := range headers {
			h.Set(k, v)
		}
		return h
	}
	scope := func(headers map[string]string) string {
		return packumentScopeHashForUpstream(upstream, header(headers))
	}
	inert := map[string]string{"Npm-Session": "s", "User-Agent": "npm/10", "X-B3-Traceid": "t", "Pacote-Req-Type": "packument", "Accept": "application/json", "Proxy-Connection": "keep-alive"}
	if got := scope(inert); got != "anon" {
		t.Fatalf("scope with inert headers only = %q, want anon", got)
	}
	if got := packCacheKeyForUpstream(upstream, "zod", header(inert)); got != "zod" {
		t.Fatalf("packument cache key with inert headers only = %q, want %q", got, "zod")
	}
	if got := scope(map[string]string{"X-Api-Key": "   "}); got != "anon" {
		t.Fatalf("scope with an empty header = %q, want anon", got)
	}
	keyA, keyB := scope(map[string]string{"X-Api-Key": "a"}), scope(map[string]string{"X-Api-Key": "b"})
	if keyA == "anon" || keyB == "anon" || keyA == keyB {
		t.Fatalf("scopes for two API keys = %q and %q, want two scopes other than anon", keyA, keyB)
	}
	if got := packCacheKeyForUpstream(upstream, "zod", header(map[string]string{"X-Api-Key": "a"})); got != "zod|auth:"+keyA {
		t.Fatalf("packument cache key with an API key header = %q, want %q", got, "zod|auth:"+keyA)
	}
	if got := scope(map[string]string{"X-Api-Key": "a", "Npm-Session": "other"}); got != keyA {
		t.Fatalf("an inert header changed the scope: %q, want %q", got, keyA)
	}
	// Headers that the proxy does not forward stay out as before.
	if got := scope(map[string]string{"Connection": "keep-alive", "Accept-Encoding": "gzip"}); got != "anon" {
		t.Fatalf("scope with headers that are not forwarded = %q, want anon", got)
	}
	// A request that sends no such header keeps its authentication scope, and
	// one that does gets another.
	bearer := map[string]string{"Authorization": "Bearer t", "Npm-Session": "s"}
	if got, want := scope(bearer), authScopeHashForUpstream(upstream, header(bearer)); got != want {
		t.Fatalf("packument scope of a bearer token = %q, want its authentication scope %q", got, want)
	}
	bearer["X-Api-Key"] = "a"
	if got, want := scope(bearer), authScopeHashForUpstream(upstream, header(bearer)); got == want || got == keyA {
		t.Fatalf("packument scope of a bearer token and an API key = %q, want a scope of its own", got)
	}
	// Tarball fetches forward only Authorization and Npm-Auth-Type, so an API
	// key header leaves their scope anonymous.
	if got := authScopeHashForUpstream(upstream, header(map[string]string{"X-Api-Key": "a"})); got != "anon" {
		t.Fatalf("authentication scope with an API key header = %q, want anon", got)
	}
}
