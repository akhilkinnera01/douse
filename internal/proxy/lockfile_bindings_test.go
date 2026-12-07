package proxy

import (
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/akhilkinnera01/douse/internal/store"
)

func TestIsCanonicalPublicNPMRegistry(t *testing.T) {
	valid := []string{
		"https://registry.npmjs.org",
		"https://registry.npmjs.org/",
		"HTTPS://REGISTRY.NPMJS.ORG/",
		"https://registry.npmjs.org:443",
		"https://registry.npmjs.org:443/",
		"  https://registry.npmjs.org/  ",
	}
	for _, raw := range valid {
		if !IsCanonicalPublicNPMRegistry(raw) {
			t.Errorf("IsCanonicalPublicNPMRegistry(%q) = false, want true", raw)
		}
	}

	invalid := []string{
		"",
		"http://registry.npmjs.org",
		"https://registry.npmjs.org:8443",
		"https://registry.npmjs.org/custom",
		"https://registry.npmjs.org/?foo=bar",
		"https://registry.npmjs.org/#frag",
		"https://user:pass@registry.npmjs.org/",
		"https://registry.yarnpkg.com/",
		"https://registry.npmjs.org.evil.test/",
		"http://127.0.0.1:4873",
	}
	for _, raw := range invalid {
		if IsCanonicalPublicNPMRegistry(raw) {
			t.Errorf("IsCanonicalPublicNPMRegistry(%q) = true, want false", raw)
		}
	}
}

func TestPublicLockfileBindingsCapAndServedPriority(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://127.0.0.1:41234"
	srv, err := NewServer(Config{
		UpstreamURL:     "https://REGISTRY.NPMJS.ORG/",
		PublicBaseURL:   base,
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fill packLockBindings to capacity to simulate huge monorepo packuments.
	srv.lockBindingsMu.Lock()
	srv.packLockBindings = make(map[[32]byte]struct{}, maxPackLockBindings)
	for i := range maxPackLockBindings {
		k := bindingKey("big-pkg", fmt.Sprintf("0.0.%d", i), "sha512-fake", fmt.Sprintf("%s/big-pkg/-/big-pkg-0.0.%d.tgz", base, i))
		srv.packLockBindings[k] = struct{}{}
	}
	srv.lockBindingsMu.Unlock()

	// Packument-level recording stops at capacity (fail-closed for unserved historical versions).
	unservedMeta := &packumentMeta{
		name: "later-pkg",
		versions: map[string]versionMeta{
			"1.0.0": {
				version:     "1.0.0",
				tarballFile: "later-pkg-1.0.0.tgz",
				tarballURL:  "https://registry.npmjs.org/later-pkg/-/later-pkg-1.0.0.tgz",
				integrity:   "sha512-laterhash",
			},
		},
	}
	srv.rememberPublicLockfileBindings(base, unservedMeta)
	if srv.PublicLockfileBinding("later-pkg", "1.0.0", "sha512-laterhash", base+"/later-pkg/-/later-pkg-1.0.0.tgz") {
		t.Fatal("packument binding should not bypass packLockBindings cap")
	}

	// Served tarball binding uses its dedicated bounded map and succeeds even after packument saturation.
	servedVM := unservedMeta.versions["1.0.0"]
	srv.rememberServedPublicLockfileBinding(base, "later-pkg", servedVM)
	if !srv.PublicLockfileBinding("later-pkg", "1.0.0", "sha512-laterhash", base+"/later-pkg/-/later-pkg-1.0.0.tgz") {
		t.Fatal("served public tarball binding was lost due to packument binding saturation")
	}

	// Non-canonical CDN tarball URL or non-SHA-512 integrity must still be rejected.
	srv.rememberServedPublicLockfileBinding(base, "cdn-pkg", versionMeta{
		version:     "1.0.0",
		tarballFile: "cdn-pkg-1.0.0.tgz",
		tarballURL:  "https://cdn.example.test/cdn-pkg-1.0.0.tgz",
		integrity:   "sha512-cdnhash",
	})
	if srv.PublicLockfileBinding("cdn-pkg", "1.0.0", "sha512-cdnhash", base+"/cdn-pkg/-/cdn-pkg-1.0.0.tgz") {
		t.Fatal("non-canonical CDN tarball must not be recorded as a public binding")
	}
	srv.rememberServedPublicLockfileBinding(base, "sha1-pkg", versionMeta{
		version:     "1.0.0",
		tarballFile: "sha1-pkg-1.0.0.tgz",
		tarballURL:  "https://registry.npmjs.org/sha1-pkg/-/sha1-pkg-1.0.0.tgz",
		integrity:   "sha1-weakhash",
	})
	if srv.PublicLockfileBinding("sha1-pkg", "1.0.0", "sha1-weakhash", base+"/sha1-pkg/-/sha1-pkg-1.0.0.tgz") {
		t.Fatal("non-sha512 integrity must not be recorded as a public binding")
	}
}

func TestIsAnonymousPublicRequest(t *testing.T) {
	const publicUpstream = "https://registry.npmjs.org"
	const customUpstream = "https://corp.registry.example"

	h := make(http.Header)
	h.Set("Npm-Auth-Type", "web")
	if !isAnonymousPublicRequest(h) {
		t.Fatal("Npm-Auth-Type alone must remain anonymous for public lockfile bindings")
	}
	if got := authScopeHashForUpstream(publicUpstream, h); got != "anon" {
		t.Fatalf("authScopeHashForUpstream(public, Npm-Auth-Type: web) = %q, want %q", got, "anon")
	}
	if got := packCacheKeyForUpstream(publicUpstream, "zod", h); got != "zod" {
		t.Fatalf("packCacheKeyForUpstream(public, Npm-Auth-Type: web) = %q, want %q", got, "zod")
	}
	if got := cloneAuthHeadersForUpstream(publicUpstream, h); got != nil {
		t.Fatalf("cloneAuthHeadersForUpstream(public, Npm-Auth-Type: web) = %v, want nil", got)
	}

	// Conservative behavior MUST be preserved for custom/private upstreams and
	// when no canonical public upstream context is provided.
	if got := authScopeHash(h); got == "anon" {
		t.Fatal("default authScopeHash(Npm-Auth-Type: web) must remain non-anon")
	}
	if got := authScopeHashForUpstream(customUpstream, h); got == "anon" {
		t.Fatal("custom upstream authScopeHashForUpstream(Npm-Auth-Type: web) must remain non-anon")
	}
	if got := packCacheKeyForUpstream(customUpstream, "zod", h); got == "zod" {
		t.Fatalf("custom upstream packCacheKeyForUpstream(Npm-Auth-Type: web) = %q, want auth-scoped key", got)
	}
	if cloned := cloneAuthHeadersForUpstream(customUpstream, h); cloned == nil || cloned.Get("Npm-Auth-Type") != "web" {
		t.Fatalf("custom upstream cloneAuthHeadersForUpstream(Npm-Auth-Type: web) = %v, want Npm-Auth-Type=web", cloned)
	}

	seenScopes := map[string]string{}
	for _, hdr := range []string{"Authorization", "Cookie", "Npm-Otp", "Proxy-Authorization"} {
		ch := h.Clone()
		ch.Set(hdr, "secret")
		if isAnonymousPublicRequest(ch) {
			t.Fatalf("header %s must disqualify anonymous public binding", hdr)
		}
		scope := authScopeHashForUpstream(publicUpstream, ch)
		if scope == "anon" {
			t.Fatalf("authScopeHashForUpstream(public, %s) = anon, want non-anon", hdr)
		}
		if prev, dup := seenScopes[scope]; dup {
			t.Fatalf("header %s collided with %s authScopeHash %q", hdr, prev, scope)
		}
		seenScopes[scope] = hdr
		if got := packCacheKeyForUpstream(publicUpstream, "zod", ch); got != "zod|auth:"+scope {
			t.Fatalf("packCacheKeyForUpstream(public, %s) = %q, want %q", hdr, got, "zod|auth:"+scope)
		}

		// Empty/whitespace first value followed by real credential value must
		// NOT bypass authentication detection (guards against multi-value smuggling).
		multi := make(http.Header)
		multi.Add(hdr, "   ")
		multi.Add(hdr, "secret")
		if isAnonymousPublicRequest(multi) {
			t.Fatalf("multi-value %s must not be classified anonymous", hdr)
		}
		if authScopeHashForUpstream(publicUpstream, multi) == "anon" {
			t.Fatalf("multi-value %s authScopeHash must not be anon", hdr)
		}
		if hdr == "Authorization" {
			cloned := cloneAuthHeadersForUpstream(publicUpstream, multi)
			if cloned == nil || cloned.Get("Authorization") != "secret" {
				t.Fatalf("cloneAuthHeadersForUpstream(public, multi-value Authorization) = %v, want Authorization=secret", cloned)
			}
		}
	}

	// Structured hashing must prevent delimiter collisions across header fields.
	h1 := http.Header{"Authorization": {"a|b"}}
	h2 := http.Header{"Authorization": {"a"}, "Npm-Auth-Type": {"b"}}
	if authScopeHashForUpstream(publicUpstream, h1) == authScopeHashForUpstream(publicUpstream, h2) {
		t.Fatalf("delimiter collision in authScopeHash: %q == %q", authScopeHashForUpstream(publicUpstream, h1), authScopeHashForUpstream(publicUpstream, h2))
	}
}

func TestPublicLockfileBindingsConcurrentRace(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://127.0.0.1:41235"
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		PublicBaseURL:   base,
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				pkg := fmt.Sprintf("pkg-%d-%d", id, i)
				vm := versionMeta{
					version:     "1.0.0",
					tarballFile: pkg + "-1.0.0.tgz",
					tarballURL:  "https://registry.npmjs.org/" + pkg + "/-/" + pkg + "-1.0.0.tgz",
					integrity:   "sha512-test",
				}
				srv.rememberPublicLockfileBindings(base, &packumentMeta{
					name:     pkg,
					versions: map[string]versionMeta{"1.0.0": vm},
				})
				srv.rememberServedPublicLockfileBinding(base, pkg, vm)
				_ = srv.PublicLockfileBinding(pkg, "1.0.0", "sha512-test", base+"/"+pkg+"/-/"+pkg+"-1.0.0.tgz")
			}
		}(g)
	}
	wg.Wait()
}
