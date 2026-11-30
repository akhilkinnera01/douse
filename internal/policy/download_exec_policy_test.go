package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

const dlxBits = model.CapDownloadExec | model.CapNetEgress | model.CapCodeExec

func dlxEngine(t *testing.T, p policy.Profile) *policy.Engine {
	t.Helper()
	opts, err := policy.OptionsForProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEngine(opts)
}

func dlxFingerprint(version string, caps model.Capability) model.Fingerprint {
	return model.Fingerprint{Package: "dlx-pkg", Version: version, SHA512: "sha-" + version, Capabilities: caps}
}

// TestDownloadExecAddedIsQuarantined checks that a newly added
// download-and-execute pattern quarantines in every enforcing profile, with
// a reason that says whether the package is brand-new, and is reported (not
// enforced) in audit-only mode.
func TestDownloadExecAddedIsQuarantined(t *testing.T) {
	shadowed := dlxFingerprint("1.0.0", model.CapNetEgress|model.CapCodeExec)
	clean := dlxFingerprint("1.0.0", 0)
	next := dlxFingerprint("1.0.1", dlxBits)
	cases := []struct {
		name  string
		prev  *model.Fingerprint
		delta model.DeltaReport
		want  string
	}{
		{"upgrade over network and exec code", &shadowed, model.DeltaReport{PrevVersion: "1.0.0", Added: model.CapDownloadExec}, "download-and-execute pattern introduced"},
		{"upgrade over a clean release", &clean, model.DeltaReport{PrevVersion: "1.0.0", Added: dlxBits}, "download-and-execute pattern introduced"},
		{"brand-new", nil, model.DeltaReport{Added: dlxBits}, "brand-new package contains a download-and-execute pattern"},
		{"no baseline, aged release exists", nil, model.DeltaReport{Added: dlxBits, Established: true}, "download-and-execute pattern introduced"},
	}
	for _, tc := range cases {
		for _, p := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
			t.Run(tc.name+"/"+string(p), func(t *testing.T) {
				dec := dlxEngine(t, p).Evaluate(tc.delta, next, tc.prev, nil, nil)
				if dec.Decision != model.DecisionQuarantine || !strings.Contains(dec.Reason, tc.want) {
					t.Fatalf("got %s (%s), want QUARANTINE with %q", dec.Decision, dec.Reason, tc.want)
				}
			})
		}
		t.Run(tc.name+"/audit-only", func(t *testing.T) {
			dec := dlxEngine(t, policy.ProfileAuditOnly).Evaluate(tc.delta, next, tc.prev, nil, nil)
			if dec.Decision != model.DecisionAllowWarn || !strings.Contains(dec.Reason, "[audit-only] would quarantine: ") || !strings.Contains(dec.Reason, tc.want) {
				t.Fatalf("got %s (%s), want an audit-only warning with %q", dec.Decision, dec.Reason, tc.want)
			}
		})
	}
}

// TestDownloadExecInheritedFastLanes keeps a pattern the baseline already had
// inherited: an update that adds nothing rides the fast lane in both
// profiles.
func TestDownloadExecInheritedFastLanes(t *testing.T) {
	prev := dlxFingerprint("1.0.0", dlxBits)
	next := dlxFingerprint("1.0.1", dlxBits)
	for _, p := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		dec := dlxEngine(t, p).Evaluate(model.DeltaReport{PrevVersion: "1.0.0"}, next, &prev, nil, nil)
		if dec.Decision != model.DecisionAllowFastLane {
			t.Fatalf("%s: got %s (%s), want ALLOW_FAST_LANE", p, dec.Decision, dec.Reason)
		}
	}
}

// TestDownloadExecApprovedBySHA512 checks that a reviewed release can be let
// through by its exact SHA-512, like any other quarantine.
func TestDownloadExecApprovedBySHA512(t *testing.T) {
	prev := dlxFingerprint("1.0.0", 0)
	next := dlxFingerprint("1.0.1", dlxBits)
	approval := &model.ApprovalRecord{Package: next.Package, Version: next.Version, SHA512: next.SHA512, ApprovedAt: time.Now()}
	dec := dlxEngine(t, policy.ProfileBalanced).Evaluate(model.DeltaReport{PrevVersion: "1.0.0", Added: dlxBits}, next, &prev, approval, nil)
	if dec.Decision != model.DecisionAllowApproved {
		t.Fatalf("got %s (%s), want ALLOW_APPROVED", dec.Decision, dec.Reason)
	}
}

// TestDownloadExecCanBeDeniedByName checks that a policy file can deny the
// capability by name, inherited or not.
func TestDownloadExecCanBeDeniedByName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.json")
	if err := os.WriteFile(path, []byte(`{"deny_capabilities": ["DOWNLOAD_EXEC"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := policy.LoadPolicyFile(path, policy.DefaultOptions())
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	prev := dlxFingerprint("1.0.0", dlxBits)
	next := dlxFingerprint("1.0.1", dlxBits)
	dec := policy.NewEngine(opts).Evaluate(model.DeltaReport{PrevVersion: "1.0.0"}, next, &prev, nil, nil)
	if dec.Decision != model.DecisionQuarantine || !strings.Contains(dec.Reason, "policy denies capability (DOWNLOAD_EXEC)") {
		t.Fatalf("got %s (%s), want the deny rule", dec.Decision, dec.Reason)
	}
}

// TestUnverifiedHistoryReasons checks that a verdict reached without a
// baseline for a package with an aged older release names its unverified
// history, whatever the verdict, and one for a brand-new package does not.
func TestUnverifiedHistoryReasons(t *testing.T) {
	net := dlxFingerprint("2.0.0", model.CapNetEgress)
	cases := []struct {
		name     string
		profile  policy.Profile
		next     model.Fingerprint
		added    model.Capability
		decision model.DecisionKind
		want     string
	}{
		{"warn", policy.ProfileBalanced, net, model.CapNetEgress, model.DecisionAllowWarn, "unverified history"},
		{"strict", policy.ProfileStrict, net, model.CapNetEgress, model.DecisionQuarantine, "unverified history"},
		{"dropper", policy.ProfileBalanced, dlxFingerprint("2.0.0", dlxBits), dlxBits, model.DecisionQuarantine, "unverified history"},
		{"audit-only dropper", policy.ProfileAuditOnly, dlxFingerprint("2.0.0", dlxBits), dlxBits, model.DecisionAllowWarn, "unverified history"},
		{"fast lane", policy.ProfileBalanced, dlxFingerprint("2.0.0", 0), 0, model.DecisionAllowFastLane, "no verified baseline"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := dlxEngine(t, tc.profile)
			dec := eng.Evaluate(model.DeltaReport{Added: tc.added, Established: true}, tc.next, nil, nil, nil)
			if dec.Decision != tc.decision || !strings.Contains(dec.Reason, tc.want) {
				t.Fatalf("got %s (%s), want %s with %q", dec.Decision, dec.Reason, tc.decision, tc.want)
			}
			if strings.Contains(dec.Reason, "brand-new") {
				t.Fatalf("reason %q calls a package with a history brand-new", dec.Reason)
			}
			brandNew := eng.Evaluate(model.DeltaReport{Added: tc.added}, tc.next, nil, nil, nil)
			if strings.Contains(brandNew.Reason, "unverified history") || strings.Contains(brandNew.Reason, "no verified baseline") {
				t.Fatalf("brand-new reason %q names an unverified history", brandNew.Reason)
			}
		})
	}
}
