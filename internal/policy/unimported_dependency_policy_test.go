package policy

import (
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

// A release that adds a registry dependency no code imports warns in
// balanced. Strict, which needs an approval for any addition, quarantines it
// (mal-032: axios adding plain-crypto-js).
func TestEvaluate_UnimportedDependency(t *testing.T) {
	strictOpts, err := OptionsForProfile(ProfileStrict)
	if err != nil {
		t.Fatal(err)
	}
	auditStrict := strictOpts
	auditStrict.AuditOnly = true
	flagOnly := DefaultOptions()
	flagOnly.QuarantineOnAnyAddedCapability = true

	prev := &model.Fingerprint{Package: "axios", Version: "1.14.0", SHA512: "prevhash", Capabilities: model.CapNetEgress}
	next := model.Fingerprint{Package: "axios", Version: "1.14.1", SHA512: "nexthash", Capabilities: model.CapNetEgress}
	unimported := model.DeltaReport{
		AddedRegistryDependencies: []string{"follow-redirects", "plain-crypto-js"},
		UnimportedDependencies:    []string{"plain-crypto-js"},
	}
	imported := model.DeltaReport{AddedRegistryDependencies: []string{"follow-redirects"}}
	approval := &model.ApprovalRecord{Package: "axios", Version: "1.14.1", SHA512: "nexthash", ApprovedBy: "reviewer"}
	const strictReason = "strict policy: new registry dependency without a static import (plain-crypto-js) requires SHA-512 approval"

	for _, tc := range []struct {
		name     string
		opts     Options
		delta    model.DeltaReport
		approval *model.ApprovalRecord
		decision model.DecisionKind
		reason   string
	}{
		{"balanced", DefaultOptions(), unimported, nil, model.DecisionAllowWarn, "new registry dependencies without a static import: plain-crypto-js"},
		{"strict", strictOpts, unimported, nil, model.DecisionQuarantine, strictReason},
		{"policy file flag", flagOnly, unimported, nil, model.DecisionQuarantine, strictReason},
		{"strict audit-only", auditStrict, unimported, nil, model.DecisionAllowWarn, "[audit-only] would quarantine: " + strictReason},
		{"strict approved", strictOpts, unimported, approval, model.DecisionAllowApproved, ""},
		{"strict imported", strictOpts, imported, nil, model.DecisionAllowFastLane, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dec := NewEngine(tc.opts).Evaluate(tc.delta, next, prev, tc.approval, nil)
			if dec.Decision != tc.decision || (tc.reason != "" && dec.Reason != tc.reason) {
				t.Fatalf("got %s (%s), want %s (%s)", dec.Decision, dec.Reason, tc.decision, tc.reason)
			}
		})
	}
}
