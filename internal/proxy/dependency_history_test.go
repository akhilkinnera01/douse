package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

func TestNewRegistryDependencyHistory(t *testing.T) {
	const pkg = "parent-fixture"
	const dep = "dependency-fixture"
	for _, profile := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		for _, tc := range []struct {
			name             string
			age              time.Duration
			imported         bool
			balanced, strict model.DecisionKind
		}{
			{"recent-unused", time.Hour, false, model.DecisionQuarantine, model.DecisionQuarantine},
			{"established-unused", 7 * 24 * time.Hour, false, model.DecisionAllowWarn, model.DecisionQuarantine},
			{"established-used", 7 * 24 * time.Hour, true, model.DecisionAllowFastLane, model.DecisionAllowFastLane},
		} {
			t.Run(string(profile)+"/"+tc.name, func(t *testing.T) {
				want := tc.balanced
				if profile == policy.ProfileStrict {
					want = tc.strict
				}
				now := time.Now().UTC()
				source := "module.exports=1"
				if tc.imported {
					source = "module.exports=require('dependency-fixture/subpath')"
				}
				parent := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
					"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports=1"}), publishedAt: now.Add(-30 * 24 * time.Hour)},
					"1.0.1": {tgz: buildManifestTarball(t, map[string]any{"name": pkg, "version": "1.0.1", "dependencies": map[string]string{dep: "^1.0.0"}}, map[string]string{"index.js": source}), publishedAt: now},
				})
				// Return tarball URLs on the single origin used by the proxy.
				var upstream *httptest.Server
				upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/"+dep {
						json.NewEncoder(w).Encode(map[string]any{"versions": map[string]any{"1.0.0": map[string]any{}}, "time": map[string]string{"1.0.0": now.Add(-tc.age).Format(time.RFC3339)}})
						return
					}
					rr := httptest.NewRecorder()
					parent.Config.Handler.ServeHTTP(rr, r)
					w.WriteHeader(rr.Code)
					body := strings.ReplaceAll(rr.Body.String(), parent.URL, upstream.URL)
					w.Write([]byte(body))
				}))
				defer upstream.Close()
				_, st, ts := newOSVTestProxy(t, upstream.URL, profile, nil, nil)
				for range 2 {
					getTarball(t, ts, pkg, "1.0.1")
					ev := lastAuditFor(t, st, pkg, "1.0.1")
					if ev.Decision != want || !slices.Equal(ev.AddedRegistryDependencies, []string{dep}) || slices.Contains(ev.UnimportedDependencies, dep) == tc.imported {
						t.Fatalf("audit decision=%s added=%v unimported=%v reason=%s", ev.Decision, ev.AddedRegistryDependencies, ev.UnimportedDependencies, ev.Reason)
					}
				}
			})
		}
	}
}

// Replays mal-032. axios 1.14.1 changed nothing but package.json, adding
// plain-crypto-js@^4.2.1, whose postinstall carried the payload. A decoy
// 4.2.0 public for days made the dependency look established, and no code
// imports it. Balanced warns; strict holds the release.
func TestUnimportedDependencyIncidentReplay(t *testing.T) {
	const pkg = "axios"
	const dep = "plain-crypto-js"
	now := time.Now().UTC()
	code := map[string]string{"index.js": "module.exports=require('./lib/axios')", "lib/axios.js": "module.exports=function axios(){}"}
	manifest := func(version string, deps map[string]string) map[string]any {
		return map[string]any{"name": pkg, "version": version, "main": "index.js", "dependencies": deps}
	}
	parent := newTimedRegistry(t, pkg, "1.14.1", map[string]timedVersion{
		"1.14.0": {tgz: buildManifestTarball(t, manifest("1.14.0", map[string]string{"follow-redirects": "^1.15.6"}), code), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.14.1": {tgz: buildManifestTarball(t, manifest("1.14.1", map[string]string{"follow-redirects": "^1.15.6", dep: "^4.2.1"}), code), publishedAt: now.Add(-time.Hour)},
	})
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+dep {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": map[string]any{"4.2.0": map[string]any{}, "4.2.1": map[string]any{}},
				"time": map[string]string{
					"4.2.0": now.Add(-4 * 24 * time.Hour).Format(time.RFC3339),
					"4.2.1": now.Add(-2 * time.Hour).Format(time.RFC3339),
				},
			})
			return
		}
		rr := httptest.NewRecorder()
		parent.Config.Handler.ServeHTTP(rr, r)
		w.WriteHeader(rr.Code)
		_, _ = w.Write([]byte(strings.ReplaceAll(rr.Body.String(), parent.URL, upstream.URL)))
	}))
	defer upstream.Close()

	for _, tc := range []struct {
		profile  policy.Profile
		status   int
		decision model.DecisionKind
		reason   string
	}{
		{policy.ProfileBalanced, http.StatusOK, model.DecisionAllowWarn, "new registry dependencies without a static import: " + dep},
		{policy.ProfileStrict, http.StatusForbidden, model.DecisionQuarantine, "strict policy: new registry dependency without a static import (" + dep + ") requires SHA-512 approval"},
	} {
		t.Run(string(tc.profile), func(t *testing.T) {
			_, st, ts := newOSVTestProxy(t, upstream.URL, tc.profile, nil, nil)
			out := getTarball(t, ts, pkg, "1.14.1")
			served := model.DecisionKind(out.decision)
			if out.status == http.StatusForbidden {
				served = out.quarantine.Decision
			}
			ev := lastAuditFor(t, st, pkg, "1.14.1")
			if out.status != tc.status || served != tc.decision || ev.Decision != tc.decision || ev.Reason != tc.reason ||
				!slices.Equal(ev.AddedRegistryDependencies, []string{dep}) || !slices.Equal(ev.UnimportedDependencies, []string{dep}) {
				t.Fatalf("HTTP %d %s, audit %s (%s) added=%v unimported=%v; want HTTP %d %s (%s)",
					out.status, served, ev.Decision, ev.Reason, ev.AddedRegistryDependencies, ev.UnimportedDependencies, tc.status, tc.decision, tc.reason)
			}
		})
	}
}

func TestNewRegistryDependencyHistoryAllowsMoreThan32EstablishedDeps(t *testing.T) {
	const pkg = "framework-meta"
	const depCount = 40
	now := time.Now().UTC()

	deps := make(map[string]string, depCount)
	var src strings.Builder
	for i := range depCount {
		name := fmt.Sprintf("dep-%02d", i)
		deps[name] = "^1.0.0"
		fmt.Fprintf(&src, "require(%q);\n", name)
	}

	parent := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
		"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports=1"}), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: buildManifestTarball(t, map[string]any{"name": pkg, "version": "1.0.1", "dependencies": deps}, map[string]string{"index.js": src.String()}), publishedAt: now},
	})
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dep-") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": map[string]any{"1.0.0": map[string]any{}},
				"time":     map[string]string{"1.0.0": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)},
			})
			return
		}
		rr := httptest.NewRecorder()
		parent.Config.Handler.ServeHTTP(rr, r)
		w.WriteHeader(rr.Code)
		body := strings.ReplaceAll(rr.Body.String(), parent.URL, upstream.URL)
		_, _ = w.Write([]byte(body))
	}))
	defer upstream.Close()

	_, _, ts := newOSVTestProxy(t, upstream.URL, policy.ProfileBalanced, nil, nil)
	out := getTarball(t, ts, pkg, "1.0.1")
	if out.status != http.StatusOK || out.decision != string(model.DecisionAllowFastLane) {
		t.Fatalf("40 established deps got HTTP %d %q, want 200 ALLOW_FAST_LANE", out.status, out.decision)
	}
}

// dependencyFixtureUpstream serves parent-fixture, whose 1.0.1 adds a
// dependency on dependency-fixture that its code requires, and answers
// requests for the dependency's packument with dep.
func dependencyFixtureUpstream(t *testing.T, dep http.HandlerFunc) *httptest.Server {
	t.Helper()
	const pkg = "parent-fixture"
	now := time.Now().UTC()
	parent := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
		"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports=1"}), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: buildManifestTarball(t, map[string]any{"name": pkg, "version": "1.0.1", "dependencies": map[string]string{"dependency-fixture": "^1.0.0"}}, map[string]string{"index.js": "module.exports=require('dependency-fixture')"}), publishedAt: now},
	})
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dependency-fixture" {
			dep(w, r)
			return
		}
		rr := httptest.NewRecorder()
		parent.Config.Handler.ServeHTTP(rr, r)
		w.WriteHeader(rr.Code)
		_, _ = w.Write([]byte(strings.ReplaceAll(rr.Body.String(), parent.URL, upstream.URL)))
	}))
	t.Cleanup(upstream.Close)
	return upstream
}

// A client that sends no Accept header gets the abbreviated install-v1
// packument, which douse asks for on its behalf and which has no time map.
// That response used to fill the security metadata cache, so a dependency
// published an hour ago read as undated when douse checked the age of an
// upgrade's new dependencies, and the upgrade was let through with a warning
// instead of quarantined. No packument request may change that outcome.
func TestPackumentRequestCannotHideAYoungDependency(t *testing.T) {
	const pkg, dep = "parent-fixture", "dependency-fixture"
	published := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	var abbreviated atomic.Int32
	upstream := dependencyFixtureUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"name":      dep,
			"dist-tags": map[string]string{"latest": "1.0.0"},
			"versions":  map[string]any{"1.0.0": map[string]any{"name": dep, "version": "1.0.0"}},
		}
		// Like registry.npmjs.org, leave the time map out of the abbreviated view.
		if strings.Contains(r.Header.Get("Accept"), "install-v1") {
			abbreviated.Add(1)
			doc["modified"] = published
			w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
		} else {
			doc["time"] = map[string]string{"created": published, "modified": published, "1.0.0": published}
			w.Header().Set("Content-Type", "application/json")
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	for _, tc := range []struct {
		name        string
		accept      string
		abbreviated bool
	}{
		{"no Accept header", "", true},
		{"abbreviated Accept", "application/vnd.npm.install-v1+json", true},
		{"full Accept", "application/json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, st, ts := newOSVTestProxy(t, upstream.URL, policy.ProfileBalanced, nil, nil)
			req, err := http.NewRequest(http.MethodGet, ts.URL+"/"+dep, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			before := abbreviated.Load()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("packument request got HTTP %d", resp.StatusCode)
			}
			if got := abbreviated.Load() > before; got != tc.abbreviated {
				t.Fatalf("upstream sent the abbreviated view: %v, want %v", got, tc.abbreviated)
			}
			if meta, ok := srv.getPackumentCache(srv.packCacheKey(dep, req.Header)); ok && !meta.hasTimeMap {
				t.Fatal("a packument response without publish times was cached as security metadata")
			}

			out := getTarball(t, ts, pkg, "1.0.1")
			ev := lastAuditFor(t, st, pkg, "1.0.1")
			if out.status != http.StatusForbidden || ev.Decision != model.DecisionQuarantine || !slices.Equal(ev.YoungDependencies, []string{dep}) || len(ev.UnverifiedDependencies) != 0 {
				t.Fatalf("HTTP %d decision=%s young=%v unverified=%v reason=%s, want 403 QUARANTINE for the young dependency", out.status, ev.Decision, ev.YoungDependencies, ev.UnverifiedDependencies, ev.Reason)
			}
		})
	}
}

// The security lookup takes metadata from the cache only if it has publish
// times or douse requested the full document itself. An entry like the one an
// abbreviated response would leave is fetched again in full, while a registry
// that keeps no publish times at all is still asked only once.
func TestSecurityPackumentLookupUsesOnlyFullMetadata(t *testing.T) {
	const pkg = "lookup-fixture"
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		dated  bool
		cached *packumentMeta
	}{
		{"abbreviated entry in the cache", true, &packumentMeta{name: pkg, versions: map[string]versionMeta{"1.0.0": {version: "1.0.0"}}}},
		{"registry without publish times", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if accept := r.Header.Get("Accept"); accept != "application/json" {
					t.Errorf("security lookup sent Accept %q, want application/json", accept)
				}
				doc := map[string]any{"name": pkg, "versions": map[string]any{"1.0.0": map[string]any{"name": pkg, "version": "1.0.0"}}}
				if tc.dated {
					doc["time"] = map[string]string{"1.0.0": published.Format(time.RFC3339)}
				}
				_ = json.NewEncoder(w).Encode(doc)
			}))
			defer upstream.Close()
			srv, _, _ := newOSVTestProxy(t, upstream.URL, policy.ProfileBalanced, nil, nil)
			if tc.cached != nil {
				srv.putPackumentCache(srv.packCacheKey(pkg, nil), tc.cached)
			}
			for range 2 {
				meta, err := srv.getOrFetchPackument(context.Background(), pkg, http.Header{})
				if err != nil {
					t.Fatal(err)
				}
				if got := meta.versions["1.0.0"].publishedAt; tc.dated && !got.Equal(published) {
					t.Fatalf("1.0.0 published at %v, want %v", got, published)
				}
			}
			if n := requests.Load(); n != 1 {
				t.Fatalf("upstream got %d packument requests, want 1", n)
			}
		})
	}
}

// A new dependency whose registry sends no publish times has an unknown age,
// which counts as too young to trust, as it does for a continuity anchor.
// Only with missing timestamps allowed (--require-publish-timestamps=false,
// for registries without a time map) is the upgrade let through with a
// warning that the dependency's history is unverified.
func TestUndatedDependencyHistory(t *testing.T) {
	const pkg, dep = "parent-fixture", "dependency-fixture"
	upstream := dependencyFixtureUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":      dep,
			"dist-tags": map[string]string{"latest": "1.0.0"},
			"versions":  map[string]any{"1.0.0": map[string]any{"name": dep, "version": "1.0.0"}},
		})
	})
	for _, tc := range []struct {
		name         string
		allowMissing bool
		status       int
		decision     model.DecisionKind
		young        []string
		unverified   []string
	}{
		{"timestamps required", false, http.StatusForbidden, model.DecisionQuarantine, []string{dep}, nil},
		{"timestamps optional", true, http.StatusOK, model.DecisionAllowWarn, nil, []string{dep}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, st, ts := newOSVTestProxy(t, upstream.URL, policy.ProfileBalanced, nil, func(c *Config) {
				c.AllowMissingPublishTimestamps = tc.allowMissing
			})
			out := getTarball(t, ts, pkg, "1.0.1")
			ev := lastAuditFor(t, st, pkg, "1.0.1")
			if out.status != tc.status || ev.Decision != tc.decision || !slices.Equal(ev.YoungDependencies, tc.young) || !slices.Equal(ev.UnverifiedDependencies, tc.unverified) {
				t.Fatalf("HTTP %d decision=%s young=%v unverified=%v reason=%s, want HTTP %d %s young=%v unverified=%v",
					out.status, ev.Decision, ev.YoungDependencies, ev.UnverifiedDependencies, ev.Reason, tc.status, tc.decision, tc.young, tc.unverified)
			}
		})
	}
}
