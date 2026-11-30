package proxy

import (
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

// TestUnverifiedHistoryIsRecordedApartFromBrandNew checks that a dropper
// release judged without a baseline says why. A brand-new package, one with
// no release public for 72h, is recorded with baseline source "none". A
// package with an aged older release that could not be verified is recorded
// as "unverified" and its reason carries its own note, so the audit log tells
// the two apart.
func TestUnverifiedHistoryIsRecordedApartFromBrandNew(t *testing.T) {
	now := time.Now()
	for payloadName, payload := range dropperPayloads {
		brandNew := map[string]struct {
			upstream, pkg, target string
		}{}
		pkg := "zq-fresh-" + payloadName
		brandNew["single release"] = struct{ upstream, pkg, target string }{newTimedRegistry(t, pkg, "1.0.0", map[string]timedVersion{
			"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": payload}), publishedAt: now.Add(-1 * time.Hour)},
		}).URL, pkg, "1.0.0"}
		pkg = "dlx-young-only"
		brandNew["young releases only"] = struct{ upstream, pkg, target string }{newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
			"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = 1;\n"}), publishedAt: now.Add(-5 * time.Hour)},
			"1.0.1": {tgz: buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{"index.js": payload}), publishedAt: now.Add(-1 * time.Hour)},
		}).URL, pkg, "1.0.1"}
		histories := unverifiableHistories(t, payload)

		for _, profile := range dropperProfiles {
			for name, h := range brandNew {
				t.Run("brand-new/"+name+"/"+payloadName+"/"+string(profile), func(t *testing.T) {
					_, st, ts := newOSVTestProxy(t, h.upstream, profile, nil, nil)
					out := getTarball(t, ts, h.pkg, h.target)
					expectQuarantineFor(t, out, "brand-new package contains a download-and-execute pattern")
					if strings.Contains(out.quarantine.Reason, "unverified history") || out.quarantine.Delta.Established {
						t.Fatalf("brand-new package described as having a history: %q", out.quarantine.Reason)
					}
					if ev := lastAuditFor(t, st, h.pkg, h.target); ev.BaselineSource != "none" {
						t.Fatalf("baseline source %q, want none", ev.BaselineSource)
					}
				})
			}
			for name, h := range histories {
				t.Run("unverified/"+name+"/"+payloadName+"/"+string(profile), func(t *testing.T) {
					_, st, ts := newOSVTestProxy(t, h.upstream, profile, nil, nil)
					out := getTarball(t, ts, h.pkg, h.target)
					expectQuarantineFor(t, out, "download-and-execute pattern introduced")
					if !strings.Contains(out.quarantine.Reason, "unverified history") || strings.Contains(out.quarantine.Reason, "brand-new") {
						t.Fatalf("reason %q should name the unverified history and not call the package brand-new", out.quarantine.Reason)
					}
					if ev := lastAuditFor(t, st, h.pkg, h.target); ev.BaselineSource != "unverified" {
						t.Fatalf("baseline source %q, want unverified", ev.BaselineSource)
					}
				})
			}
		}
	}
}

// TestUnverifiedHistoryNamesItselfInEveryVerdict checks verdicts other than
// a dropper quarantine for a package whose aged release's tarball is gone, so
// nothing can be verified: each is recorded as "unverified", on a cold cache
// and again on a cache hit, and says so in its reason.
func TestUnverifiedHistoryNamesItselfInEveryVerdict(t *testing.T) {
	now := time.Now()
	httpsBody := `const https = require("https"); module.exports = (u) => https.get(u);` + "\n"
	cases := []struct {
		name     string
		body     string
		profile  policy.Profile
		decision model.DecisionKind
		want     string
	}{
		{"clean", "module.exports = 1;\n", policy.ProfileBalanced, model.DecisionAllowFastLane, "no verified baseline"},
		{"clean", "module.exports = 1;\n", policy.ProfileStrict, model.DecisionAllowFastLane, "no verified baseline"},
		{"https", httpsBody, policy.ProfileBalanced, model.DecisionAllowWarn, "unverified history"},
		{"https", httpsBody, policy.ProfileStrict, model.DecisionQuarantine, "unverified history"},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/"+string(tc.profile), func(t *testing.T) {
			pkg := "unverified-" + tc.name
			reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
				"1.0.0": {tgz: nil, publishedAt: now.Add(-30 * 24 * time.Hour)},
				"1.0.1": {tgz: buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{"index.js": "module.exports = 1;\n"}), publishedAt: now.Add(-3 * time.Hour)},
				"1.0.2": {tgz: buildTestTarball(t, pkg, "1.0.2", nil, map[string]string{"index.js": tc.body}), publishedAt: now.Add(-1 * time.Hour)},
			})
			_, st, ts := newOSVTestProxy(t, reg.URL, tc.profile, nil, nil)
			requests := 2
			if tc.decision == model.DecisionQuarantine {
				requests = 1
			}
			for i := 0; i < requests; i++ {
				out := getTarball(t, ts, pkg, "1.0.2")
				if tc.decision == model.DecisionQuarantine {
					expectQuarantineFor(t, out, tc.want)
				} else {
					expectAllowed(t, out, tc.decision)
				}
				ev := lastAuditFor(t, st, pkg, "1.0.2")
				if ev.BaselineSource != "unverified" || !strings.Contains(ev.Reason, tc.want) {
					t.Fatalf("request %d: baseline source %q, reason %q; want unverified and %q", i+1, ev.BaselineSource, ev.Reason, tc.want)
				}
				if ev.CacheHit != (i == 1) {
					t.Fatalf("request %d: cache_hit %v", i+1, ev.CacheHit)
				}
			}
		})
	}
}
