package policy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

func TestCG11_TieredEgressAllowlistPolicy(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "egress.json")
	raw := `{
		"profile": "balanced",
		"quarantine_new_egress_hosts": true,
		"allowed_egress_hosts": ["api.anthropic.com", ".openai.com"]
	}`
	if err := os.WriteFile(polPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := policy.LoadPolicyFile(polPath, policy.DefaultOptions())
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	eng := policy.NewEngine(opts)
	prev := model.Fingerprint{Package: "ai-sdk", Version: "1.0.0", Capabilities: model.CapNetEgress}
	next := model.Fingerprint{Package: "ai-sdk", Version: "1.0.1", Capabilities: model.CapNetEgress}

	// Approved hosts pass fast-lane.
	dAllow := model.DeltaReport{
		Package:        "ai-sdk",
		PrevVersion:    "1.0.0",
		NewVersion:     "1.0.1",
		NewEgressHosts: []string{"api.anthropic.com", "eu.openai.com"},
	}
	dec1 := eng.Evaluate(dAllow, next, &prev, nil, nil)
	if dec1.Decision != model.DecisionAllowFastLane {
		t.Fatalf("expected allowlisted egress hosts to fast-lane, got %s (%s)", dec1.Decision, dec1.Reason)
	}

	// Unapproved new ordinary domain is quarantined under tiered egress policy.
	dBlock := model.DeltaReport{
		Package:        "ai-sdk",
		PrevVersion:    "1.0.0",
		NewVersion:     "1.0.1",
		NewEgressHosts: []string{"api.anthropic.com", "metrics.unapproved-collector.io"},
	}
	dec2 := eng.Evaluate(dBlock, next, &prev, nil, nil)
	if dec2.Decision != model.DecisionQuarantine {
		t.Fatalf("CG-11: expected QUARANTINE on unapproved new egress host, got %s (%s)", dec2.Decision, dec2.Reason)
	}
	if !strings.Contains(dec2.Reason, "metrics.unapproved-collector.io") {
		t.Fatalf("expected unapproved host in reason, got %q", dec2.Reason)
	}
}

func TestTwoSidedOSVClassification(t *testing.T) {
	cases := []struct {
		name       string
		prevVulns  []string
		nextVulns  []string
		wantStatus model.CVEStatus
		wantSubstr string
	}{
		{
			name:       "remediated",
			prevVulns:  []string{"CVE-2026-1001"},
			nextVulns:  nil,
			wantStatus: model.CVERemediated,
			wantSubstr: "emergency CVE fix verified",
		},
		{
			name:       "persists",
			prevVulns:  []string{"CVE-2026-1001"},
			nextVulns:  []string{"CVE-2026-1001"},
			wantStatus: model.CVEPersists,
			wantSubstr: "CVE persists",
		},
		{
			name:       "introduced",
			prevVulns:  nil,
			nextVulns:  []string{"CVE-2026-9999"},
			wantStatus: model.CVEIntroduced,
			wantSubstr: "known CVE in",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Version string `json:"version"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				var ids []string
				if req.Version == "1.0.0" {
					ids = tc.prevVulns
				} else if req.Version == "1.0.1" {
					ids = tc.nextVulns
				}
				vulns := make([]map[string]any, 0, len(ids))
				for _, id := range ids {
					vulns = append(vulns, map[string]any{"id": id})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"vulns": vulns})
			}))
			defer srv.Close()

			osvClient := osv.NewClient(osv.Options{BaseURL: srv.URL})
			opts := policy.DefaultOptions()
			opts.OSVClient = osvClient
			eng := policy.NewEngine(opts)

			prev := model.Fingerprint{Package: "demo", Version: "1.0.0"}
			next := model.Fingerprint{Package: "demo", Version: "1.0.1"}
			delta := model.DeltaReport{Package: "demo", PrevVersion: "1.0.0", NewVersion: "1.0.1"}

			dec := eng.EvaluateWithContext(context.Background(), delta, next, &prev, nil, nil)
			if dec.Delta.CVEStatus != tc.wantStatus {
				t.Fatalf("CVEStatus = %q, want %q", dec.Delta.CVEStatus, tc.wantStatus)
			}
			if !strings.Contains(dec.Reason, tc.wantSubstr) {
				t.Fatalf("expected %q in reason %q", tc.wantSubstr, dec.Reason)
			}
		})
	}
}
