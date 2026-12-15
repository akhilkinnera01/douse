package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

func TestStrictAndAuditOnlyProfiles(t *testing.T) {
	t.Parallel()

	prev := &model.Fingerprint{Package: "util-lib", Version: "1.0.0"}
	nextEnvOnly := model.Fingerprint{
		Package:      "util-lib",
		Version:      "1.0.1",
		SHA512:       "sha-env",
		Capabilities: model.CapEnvAccess,
	}
	delta := model.DeltaReport{Added: model.CapEnvAccess}

	// Balanced allows a single non-coupled capability with warning.
	balOpts, err := OptionsForProfile(ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	if dec := NewEngine(balOpts).Evaluate(delta, nextEnvOnly, prev, nil, nil); dec.Decision != model.DecisionAllowWarn {
		t.Fatalf("balanced decision = %s, want ALLOW_WARN", dec.Decision)
	}

	// Strict quarantines ANY added capability until explicitly SHA-512 approved.
	strictOpts, err := OptionsForProfile(ProfileStrict)
	if err != nil {
		t.Fatal(err)
	}
	if dec := NewEngine(strictOpts).Evaluate(delta, nextEnvOnly, prev, nil, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("strict decision = %s, want QUARANTINE", dec.Decision)
	}

	// Strict also quarantines brand-new packages with any sensitive capability.
	brandNewNet := model.Fingerprint{
		Package:      "brand-new-unique-pkg-xyz",
		Version:      "0.1.0",
		SHA512:       "sha-new",
		Capabilities: model.CapNetEgress,
	}
	if dec := NewEngine(strictOpts).Evaluate(model.DeltaReport{Added: model.CapNetEgress}, brandNewNet, nil, nil, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("strict brand-new net decision = %s, want QUARANTINE", dec.Decision)
	}

	// Audit-only downgrades quarantine triggers into ALLOW_WARN with [audit-only] reason.
	auditOpts, err := OptionsForProfile(ProfileAuditOnly)
	if err != nil {
		t.Fatal(err)
	}
	coupled := model.DeltaReport{Added: model.CapNetEgress, BehavioralCoupling: true}
	decAudit := NewEngine(auditOpts).Evaluate(coupled, nextEnvOnly, prev, nil, nil)
	if decAudit.Decision != model.DecisionAllowWarn || !strings.Contains(decAudit.Reason, "[audit-only]") {
		t.Fatalf("audit-only decision = %s (%q), want ALLOW_WARN with [audit-only]", decAudit.Decision, decAudit.Reason)
	}
}

func TestLoadPolicyFileBlocklistDenyCapsAndExpiringApprovals(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "douse.policy.json")
	content := `{
		"profile": "strict",
		"blocked_packages": ["event-stream", "evil-*", "bad-pkg@1.2.3"],
		"deny_capabilities": ["INSTALL_HOOK", "NATIVE_BINARY"],
		"max_slopsquat_distance": 2
	}`
	if err := os.WriteFile(policyPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	opts, err := LoadPolicyFile(policyPath, DefaultOptions())
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	fixedNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	opts.Now = func() time.Time { return fixedNow }
	engine := NewEngine(opts)

	// 1. Blocked package cannot be bypassed even by SHA-512 approval.
	blockedFP := model.Fingerprint{Package: "evil-helper", Version: "1.0.0", SHA512: "sha-evil"}
	approval := &model.ApprovalRecord{Package: "evil-helper", Version: "1.0.0", SHA512: "sha-evil"}
	if dec := engine.Evaluate(model.DeltaReport{}, blockedFP, &blockedFP, approval, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("blocked package decision = %s, want QUARANTINE", dec.Decision)
	}

	// 2. DenyCapabilities blocks even zero-delta updates holding denied capability.
	hookFP := model.Fingerprint{Package: "ok-pkg", Version: "1.0.1", SHA512: "sha-hook", Capabilities: model.CapInstallHook}
	prevHook := &model.Fingerprint{Package: "ok-pkg", Version: "1.0.0", Capabilities: model.CapInstallHook}
	if dec := engine.Evaluate(model.DeltaReport{Added: 0}, hookFP, prevHook, nil, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("denied capability decision = %s, want QUARANTINE", dec.Decision)
	}

	// 3. Valid non-expired approval unblocks; expired approval re-locks into QUARANTINE.
	future := fixedNow.Add(1 * time.Hour)
	validApp := &model.ApprovalRecord{Package: "ok-pkg", Version: "1.0.1", SHA512: "sha-hook", ExpiresAt: &future}
	if dec := engine.Evaluate(model.DeltaReport{Added: 0}, hookFP, prevHook, validApp, nil); dec.Decision != model.DecisionAllowApproved {
		t.Fatalf("non-expired approval decision = %s, want ALLOW_APPROVED", dec.Decision)
	}

	past := fixedNow.Add(-1 * time.Minute)
	expiredApp := &model.ApprovalRecord{Package: "ok-pkg", Version: "1.0.1", SHA512: "sha-hook", ExpiresAt: &past}
	if dec := engine.Evaluate(model.DeltaReport{Added: 0}, hookFP, prevHook, expiredApp, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("expired approval decision = %s, want QUARANTINE", dec.Decision)
	}

	// 4. Approval bound to a different version must NOT unlock ok-pkg@1.0.1.
	wrongVerApp := &model.ApprovalRecord{Package: "ok-pkg", Version: "1.0.0", SHA512: "sha-hook"}
	if dec := engine.Evaluate(model.DeltaReport{Added: 0}, hookFP, prevHook, wrongVerApp, nil); dec.Decision != model.DecisionQuarantine {
		t.Fatalf("version-mismatched approval decision = %s, want QUARANTINE", dec.Decision)
	}

	// 5. Trailing JSON tokens in policy file must be rejected.
	badPolicyPath := filepath.Join(dir, "trailing.policy.json")
	if err := os.WriteFile(badPolicyPath, []byte(`{"profile":"strict"}{"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(badPolicyPath, DefaultOptions()); err == nil {
		t.Fatalf("expected error on trailing JSON content in policy file")
	}
}

func TestEngineProfileFollowsPolicyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		body string
		base Profile
		want Profile
	}{
		{"file names strict", `{"profile":"strict"}`, ProfileBalanced, ProfileStrict},
		{"file names audit-only", `{"profile":"audit-only"}`, ProfileStrict, ProfileAuditOnly},
		{"file names no profile", `{"blocked_packages":["x"]}`, ProfileStrict, ProfileStrict},
	} {
		base, err := OptionsForProfile(tc.base)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := LoadPolicyFile(write(strings.ReplaceAll(tc.name, " ", "-")+".json", tc.body), base)
		if err != nil {
			t.Fatalf("%s: LoadPolicyFile: %v", tc.name, err)
		}
		if got := NewEngine(opts).Profile(); got != tc.want {
			t.Errorf("%s: Profile() = %q, want %q", tc.name, got, tc.want)
		}
	}
	var nilEngine *Engine
	if got := nilEngine.Profile(); got != ProfileBalanced {
		t.Errorf("nil engine Profile() = %q, want %q", got, ProfileBalanced)
	}
	if got := NewEngine(Options{}).Profile(); got != ProfileBalanced {
		t.Errorf("zero Options Profile() = %q, want %q", got, ProfileBalanced)
	}
}
