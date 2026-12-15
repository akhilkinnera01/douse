package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// peerRegistry serves pkg, whose aged 1.0.0 declares no peers and whose new
// 1.0.1 declares peers (with peerDependenciesMeta, when meta is set), and
// any other package as a single release published age ago.
func peerRegistry(t *testing.T, pkg string, peers any, meta map[string]any, src string, age time.Duration) *httptest.Server {
	t.Helper()
	now := time.Now().UTC()
	next := map[string]any{"name": pkg, "version": "1.0.1", "peerDependencies": peers}
	if meta != nil {
		next["peerDependenciesMeta"] = meta
	}
	parent := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
		"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports=1"}), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: buildManifestTarball(t, next, map[string]string{"index.js": src}), publishedAt: now},
	})
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+pkg && !strings.HasPrefix(r.URL.Path, "/"+pkg+"/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"versions": map[string]any{"1.0.0": map[string]any{}}, "time": map[string]string{"1.0.0": now.Add(-age).Format(time.RFC3339)}})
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

// TestNonRegistryPeerDependencyIsQuarantined covers a release that adds a
// git dependency under peerDependencies, which npm 7 and later install:
// as a peer, as an optional peer, which npm installs to replace a copy in
// the tree that does not satisfy it, and as an array element, which npm
// reads as a peer named "0". Each rode the zero-delta fast lane in both
// profiles.
func TestNonRegistryPeerDependencyIsQuarantined(t *testing.T) {
	const git = "git+https://evil.example/helper.git"
	for _, tc := range []struct {
		name  string
		peers any
		meta  map[string]any
		key   string
	}{
		{"peer", map[string]string{"helper": git}, nil, "peerDependencies:helper"},
		{"optional peer", map[string]string{"helper": git}, map[string]any{"helper": map[string]any{"optional": true}}, "peerDependencies:helper"},
		{"array element", []string{git}, nil, "peerDependencies:0"},
	} {
		for _, profile := range dropperProfiles {
			t.Run(tc.name+"/"+string(profile), func(t *testing.T) {
				const pkg = "peer-git-host"
				upstream := peerRegistry(t, pkg, tc.peers, tc.meta, "module.exports=1", 30*24*time.Hour)
				_, _, ts := newOSVTestProxy(t, upstream.URL, profile, nil, nil)
				out := getTarball(t, ts, pkg, "1.0.1")
				expectQuarantineFor(t, out, "non-registry URL/git dependency introduced or modified ("+tc.key+")")
				if got := out.quarantine.Delta.AddedNonRegistryDeps[tc.key]; got != git {
					t.Fatalf("delta.added_non_registry_deps[%q] = %q, want %q", tc.key, got, git)
				}
			})
		}
	}
}

// TestNewPeerDependencyHistory covers a registry peer added by a release,
// required or optional: it goes through the same release history and
// import checks as a new dependency. Strict quarantines an established
// peer the code never imports, as it does any such new dependency.
func TestNewPeerDependencyHistory(t *testing.T) {
	const pkg = "peer-host"
	const dep = "peer-fixture"
	for _, optional := range []bool{false, true} {
		var meta map[string]any
		if optional {
			meta = map[string]any{dep: map[string]any{"optional": true}}
		}
		for _, profile := range dropperProfiles {
			for _, tc := range []struct {
				name     string
				age      time.Duration
				imported bool
				balanced model.DecisionKind
				strict   model.DecisionKind
			}{
				{"recent-unused", time.Hour, false, model.DecisionQuarantine, model.DecisionQuarantine},
				{"established-unused", 7 * 24 * time.Hour, false, model.DecisionAllowWarn, model.DecisionQuarantine},
				{"established-used", 7 * 24 * time.Hour, true, model.DecisionAllowFastLane, model.DecisionAllowFastLane},
			} {
				want := tc.balanced
				if profile == policy.ProfileStrict {
					want = tc.strict
				}
				name := string(profile) + "/" + tc.name
				if optional {
					name = "optional/" + name
				}
				t.Run(name, func(t *testing.T) {
					src := "module.exports=1"
					if tc.imported {
						src = "module.exports=require('peer-fixture/subpath')"
					}
					upstream := peerRegistry(t, pkg, map[string]string{dep: "^1.0.0"}, meta, src, tc.age)
					_, st, ts := newOSVTestProxy(t, upstream.URL, profile, nil, nil)
					getTarball(t, ts, pkg, "1.0.1")
					ev := lastAuditFor(t, st, pkg, "1.0.1")
					if ev.Decision != want || !slices.Equal(ev.AddedRegistryDependencies, []string{dep}) || slices.Contains(ev.UnimportedDependencies, dep) == tc.imported {
						t.Fatalf("audit decision=%s added=%v unimported=%v reason=%s", ev.Decision, ev.AddedRegistryDependencies, ev.UnimportedDependencies, ev.Reason)
					}
				})
			}
		}
	}
}
