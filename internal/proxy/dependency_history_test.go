package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

func TestNewRegistryDependencyHistory(t *testing.T) {
	const pkg = "parent-fixture"
	const dep = "dependency-fixture"
	for _, profile := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		for _, tc := range []struct {
			name     string
			age      time.Duration
			imported bool
			decision model.DecisionKind
		}{
			{"recent-unused", time.Hour, false, model.DecisionQuarantine},
			{"established-unused", 7 * 24 * time.Hour, false, model.DecisionAllowWarn},
			{"established-used", 7 * 24 * time.Hour, true, model.DecisionAllowFastLane},
		} {
			t.Run(string(profile)+"/"+tc.name, func(t *testing.T) {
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
					if ev.Decision != tc.decision || !slices.Equal(ev.AddedRegistryDependencies, []string{dep}) || slices.Contains(ev.UnimportedDependencies, dep) == tc.imported {
						t.Fatalf("audit decision=%s added=%v unimported=%v reason=%s", ev.Decision, ev.AddedRegistryDependencies, ev.UnimportedDependencies, ev.Reason)
					}
				}
			})
		}
	}
}
