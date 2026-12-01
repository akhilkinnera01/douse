package eval

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/flowdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

// The capability-reuse mirrors pass through a real proxy: served on the
// fast lane without the flow diff, quarantined under enforce, and the
// benign control is served either way.
func TestFlowReplayMirrors(t *testing.T) {
	for _, mode := range []flowdiff.Mode{flowdiff.ModeOff, flowdiff.ModeShadow, flowdiff.ModeWarn, flowdiff.ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			rep, err := RunProxyReplay(context.Background(), ReplayOptions{Profile: policy.ProfileBalanced, FlowDiff: mode})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.AllPassed || rep.ErrorCount != 0 {
				t.Fatalf("replay failed:\n%s", FormatReplayMarkdown(rep))
			}
			wantDetected := 7
			if mode == flowdiff.ModeEnforce {
				wantDetected = 10
			}
			if rep.IncidentTotal != 10 || rep.BenignTotal != 6 || rep.IncidentDetected != wantDetected || rep.BenignAllowed != 6 {
				t.Fatalf("incident %d/%d, benign %d/%d", rep.IncidentDetected, rep.IncidentTotal, rep.BenignAllowed, rep.BenignTotal)
			}
			seen := 0
			for _, c := range rep.Cases {
				if !strings.HasPrefix(c.ID, "flow-") {
					continue
				}
				seen++
				wantQuarantine := mode == flowdiff.ModeEnforce && c.ID != "flow-benign-docs-link"
				if got := c.Decision == model.DecisionQuarantine; got != wantQuarantine {
					t.Fatalf("%s: decision %s (%s)", c.ID, c.Decision, c.Reason)
				}
				if wantQuarantine {
					if c.HTTPStatus != http.StatusForbidden || !strings.HasPrefix(c.Reason, "flowdiff: ") {
						t.Fatalf("%s: status %d reason %q", c.ID, c.HTTPStatus, c.Reason)
					}
				} else if mode == flowdiff.ModeWarn && c.ID != "flow-benign-docs-link" {
					if c.Decision != model.DecisionAllowWarn {
						t.Fatalf("%s: expected warning, got %s", c.ID, c.Decision)
					}
				} else if c.Decision != model.DecisionAllowFastLane {
					t.Fatalf("%s: want fast lane, got %s (%s)", c.ID, c.Decision, c.Reason)
				}
			}
			if seen != 4 {
				t.Fatalf("saw %d flow cases", seen)
			}
		})
	}
	// Without a mode the replay is the published suite, unchanged.
	rep, err := RunProxyReplay(context.Background(), ReplayOptions{Profile: policy.ProfileBalanced})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Cases {
		if strings.HasPrefix(c.ID, "flow-") {
			t.Fatalf("flow mirror %s ran without a mode", c.ID)
		}
	}
}
