package eval

import (
	"context"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/policy"
)

func TestRunProxyReplayBalancedAndStrict(t *testing.T) {
	for _, prof := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		t.Run(string(prof), func(t *testing.T) {
			rep, err := RunProxyReplay(context.Background(), ReplayOptions{Profile: prof})
			if err != nil {
				t.Fatalf("RunProxyReplay(%s): %v", prof, err)
			}
			if !rep.AllPassed {
				t.Fatalf("RunProxyReplay(%s) failed:\n%s", prof, FormatReplayMarkdown(rep))
			}
			if rep.ErrorCount != 0 {
				t.Fatalf("ErrorCount = %d, want 0", rep.ErrorCount)
			}
			if rep.IncidentDetected != rep.IncidentTotal || rep.IncidentTotal < 7 {
				t.Fatalf("IncidentDetected = %d/%d, want all >= 7 incidents blocked", rep.IncidentDetected, rep.IncidentTotal)
			}
			if rep.BenignFalsePositives != 0 || rep.BenignAllowed != rep.BenignTotal {
				t.Fatalf("BenignAllowed = %d/%d (FP=%d), want 0 FPs", rep.BenignAllowed, rep.BenignTotal, rep.BenignFalsePositives)
			}
			if rep.WarmCacheHits != rep.WarmCacheExpected {
				t.Fatalf("WarmCacheHits = %d/%d, want 100%% CAS parity", rep.WarmCacheHits, rep.WarmCacheExpected)
			}
			if !rep.AuditChainValid || rep.AuditChainedEvents < rep.TotalCases {
				t.Fatalf("AuditChainValid=%v events=%d, want valid with >= %d events", rep.AuditChainValid, rep.AuditChainedEvents, rep.TotalCases)
			}
			md := FormatReplayMarkdown(rep)
			if !strings.Contains(md, "incident-solana-web3js-2024") || !strings.Contains(md, "incident-shai-hulud-tinycolor-2025") {
				t.Fatalf("markdown report missing expected incident IDs:\n%s", md)
			}
		})
	}
}
