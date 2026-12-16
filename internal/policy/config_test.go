package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/jsonobj"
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

func TestParsePolicyFileRejectsCaseVariantAndDuplicateKeys(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		body    string
		wantDup bool
	}{
		{
			name: "hidden uppercase Profile after profile",
			body: `{"profile":"strict","Profile":"audit-only"}`,
		},
		{
			name: "standalone uppercase Profile",
			body: `{"Profile":"audit-only"}`,
		},
		{
			name: "case variant blocked_packages",
			body: `{"blocked_packages":["evil"],"Blocked_Packages":[]}`,
		},
		{
			name: "case variant flow_diff",
			body: `{"flow_diff":"enforce","FLOW_DIFF":"off"}`,
		},
		{
			name: "case variant bool switch",
			body: `{"quarantine_on_any_added_capability":true,"Quarantine_On_Any_Added_Capability":false}`,
		},
		{
			name:    "duplicate profile key",
			body:    `{"profile":"strict","profile":"audit-only"}`,
			wantDup: true,
		},
		{
			name:    "duplicate blocked_packages key",
			body:    `{"blocked_packages":["evil"],"blocked_packages":[]}`,
			wantDup: true,
		},
		{
			name: "top-level null",
			body: `null`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePolicyFile([]byte(tc.body), "policy.json", DefaultOptions())
			if err == nil {
				t.Fatalf("ParsePolicyFile(%s) succeeded, want error", tc.body)
			}
			if tc.wantDup && !errors.Is(err, jsonobj.ErrDuplicateKey) {
				t.Fatalf("ParsePolicyFile(%s) err = %v, want ErrDuplicateKey", tc.body, err)
			}
		})
	}

	opts, err := ParsePolicyFile([]byte(`{
		"profile":"strict",
		"blocked_packages":null,
		"max_slopsquat_distance":null,
		"quarantine_on_any_added_capability":null
	}`), "policy.json", DefaultOptions())
	if err != nil {
		t.Fatalf("ParsePolicyFile nullable fields: %v", err)
	}
	if opts.Profile != ProfileStrict || !opts.QuarantineOnAnyAddedCapability {
		t.Fatalf("unexpected opts from nullable fields: %+v", opts)
	}
}

func TestPolicyFileAuditOnlyPreservesStrictDetection(t *testing.T) {
	t.Parallel()

	opts, err := ParsePolicyFile([]byte(`{"profile":"strict","audit_only":true}`), "strict-audit.json", DefaultOptions())
	if err != nil {
		t.Fatalf("ParsePolicyFile: %v", err)
	}
	if opts.Profile != ProfileStrict || !opts.AuditOnly || !opts.QuarantineOnAnyAddedCapability || !opts.QuarantineBrandNewWithAnyCap || !opts.QuarantinePlatformBinaryRecompile {
		t.Fatalf("strict+audit_only must preserve strict switches: %+v", opts)
	}
	eng := NewEngine(opts)
	if !eng.AuditOnly() {
		t.Fatal("Engine.AuditOnly() = false, want true")
	}
	prev := &model.Fingerprint{Package: "util-lib", Version: "1.0.0"}
	next := model.Fingerprint{Package: "util-lib", Version: "1.0.1", SHA512: "sha-env", Capabilities: model.CapEnvAccess}
	dec := eng.Evaluate(model.DeltaReport{Added: model.CapEnvAccess}, next, prev, nil, nil)
	if dec.Decision != model.DecisionAllowWarn || !strings.HasPrefix(dec.Reason, "[audit-only] would quarantine:") {
		t.Fatalf("strict+audit_only decision = %s (%s), want ALLOW_WARN with [audit-only] would quarantine", dec.Decision, dec.Reason)
	}

	// Contradictory profile=audit-only with audit_only=false must be rejected.
	if _, err := ParsePolicyFile([]byte(`{"profile":"audit-only","audit_only":false}`), "bad-audit.json", DefaultOptions()); err == nil {
		t.Fatal("expected error for profile=audit-only with audit_only=false")
	}

	// HasStrictDetection tracks ProfileStrict explicitly, not individual capability switches.
	strictCustom, err := ParsePolicyFile([]byte(`{"profile":"strict","quarantine_platform_binary_recompile":false,"audit_only":true}`), "strict-custom.json", DefaultOptions())
	if err != nil {
		t.Fatalf("ParsePolicyFile strict custom: %v", err)
	}
	if !NewEngine(strictCustom).HasStrictDetection() {
		t.Fatal("strict policy with customized switch must still have HasStrictDetection() == true")
	}
	balAllSwitches, err := ParsePolicyFile([]byte(`{"profile":"balanced","quarantine_on_any_added_capability":true,"quarantine_brand_new_with_any_cap":true,"quarantine_platform_binary_recompile":true}`), "bal-switches.json", DefaultOptions())
	if err != nil {
		t.Fatalf("ParsePolicyFile balanced switches: %v", err)
	}
	if NewEngine(balAllSwitches).HasStrictDetection() {
		t.Fatal("balanced policy enabling capability switches must not flip HasStrictDetection() to true")
	}
}
