package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
