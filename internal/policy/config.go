package policy

import (
	"fmt"
	"os"
	"strings"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/model"
)

// Profile controls the overall strictness posture of the policy engine.
type Profile string

const (
	ProfileBalanced  Profile = "balanced"
	ProfileStrict    Profile = "strict"
	ProfileAuditOnly Profile = "audit-only"
)

// PolicyFile is the declarative JSON policy schema loaded via --policy.
type PolicyFile struct {
	Profile                           Profile  `json:"profile,omitempty"`
	AuditOnly                         *bool    `json:"audit_only,omitempty"`
	BlockedPackages                   []string `json:"blocked_packages,omitempty"`
	DenyCapabilities                  []string `json:"deny_capabilities,omitempty"`
	QuarantineOnAnyAddedCapability    *bool    `json:"quarantine_on_any_added_capability,omitempty"`
	QuarantineBrandNewWithAnyCap      *bool    `json:"quarantine_brand_new_with_any_cap,omitempty"`
	QuarantineNewEgressHosts          *bool    `json:"quarantine_new_egress_hosts,omitempty"`
	QuarantinePlatformBinaryRecompile *bool    `json:"quarantine_platform_binary_recompile,omitempty"`
	AllowYoungPlatformBinaryRecompile *bool    `json:"allow_young_platform_binary_recompile,omitempty"`
	AllowedEgressHosts                []string `json:"allowed_egress_hosts,omitempty"`
	MaxSlopsquatDistance              *int     `json:"max_slopsquat_distance,omitempty"`
	FlowDiff                          string   `json:"flow_diff,omitempty"`
}

// ParseProfile validates and normalizes a policy profile name.
func ParseProfile(raw string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ProfileBalanced):
		return ProfileBalanced, nil
	case string(ProfileStrict):
		return ProfileStrict, nil
	case string(ProfileAuditOnly):
		return ProfileAuditOnly, nil
	default:
		return "", fmt.Errorf("policy: invalid profile %q (want balanced, strict, or audit-only)", raw)
	}
}

// OptionsForProfile returns recommended Options for the named guardrail profile.
func OptionsForProfile(p Profile) (Options, error) {
	norm, err := ParseProfile(string(p))
	if err != nil {
		return Options{}, err
	}
	opts := DefaultOptions()
	opts.Profile = norm
	switch norm {
	case ProfileStrict:
		opts.QuarantineOnAnyAddedCapability = true
		opts.QuarantineBrandNewWithAnyCap = true
		opts.QuarantinePlatformBinaryRecompile = true
	case ProfileAuditOnly:
		opts.AuditOnly = true
	}
	return opts, nil
}

// LoadPolicyFile reads a JSON policy file and merges it onto base Options.
func LoadPolicyFile(path string, base Options) (Options, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Options{}, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return ParsePolicyFile(data, path, base)
}

// ParsePolicyFile parses data, the bytes of a JSON policy file, and merges
// it onto base Options. name names the file in errors. Keys match exactly
// (case-sensitively) and duplicate keys are rejected.
func ParsePolicyFile(data []byte, name string, base Options) (Options, error) {
	var pf PolicyFile
	dec := jsonobj.NewDecoder(data)
	null, err := dec.Object(func(key string) error {
		switch key {
		case "profile":
			var s string
			if err := dec.String(&s); err != nil {
				return err
			}
			pf.Profile = Profile(s)
			return nil
		case "audit_only":
			return dec.BoolPtr(&pf.AuditOnly)
		case "blocked_packages":
			return dec.StringSlice(&pf.BlockedPackages)
		case "deny_capabilities":
			return dec.StringSlice(&pf.DenyCapabilities)
		case "quarantine_on_any_added_capability":
			return dec.BoolPtr(&pf.QuarantineOnAnyAddedCapability)
		case "quarantine_brand_new_with_any_cap":
			return dec.BoolPtr(&pf.QuarantineBrandNewWithAnyCap)
		case "quarantine_new_egress_hosts":
			return dec.BoolPtr(&pf.QuarantineNewEgressHosts)
		case "quarantine_platform_binary_recompile":
			return dec.BoolPtr(&pf.QuarantinePlatformBinaryRecompile)
		case "allow_young_platform_binary_recompile":
			return dec.BoolPtr(&pf.AllowYoungPlatformBinaryRecompile)
		case "allowed_egress_hosts":
			return dec.StringSlice(&pf.AllowedEgressHosts)
		case "max_slopsquat_distance":
			return dec.IntPtr(&pf.MaxSlopsquatDistance)
		case "flow_diff":
			return dec.String(&pf.FlowDiff)
		default:
			return fmt.Errorf("unknown field %q", key)
		}
	})
	if err != nil {
		return Options{}, fmt.Errorf("policy: decode %s: %w", name, err)
	}
	if null {
		return Options{}, fmt.Errorf("policy: decode %s: expected a JSON object, found null", name)
	}
	// Reject trailing JSON documents or garbage bytes after the first object.
	if err := dec.End(); err != nil {
		return Options{}, fmt.Errorf("policy: unexpected trailing content in %s: %w", name, err)
	}

	opts := base
	if pf.Profile != "" {
		profOpts, err := OptionsForProfile(pf.Profile)
		if err != nil {
			return Options{}, err
		}
		profOpts.OSVClient = base.OSVClient
		profOpts.Now = base.Now
		opts = profOpts
	}
	if pf.AuditOnly != nil {
		if opts.Profile == ProfileAuditOnly && !*pf.AuditOnly {
			return Options{}, fmt.Errorf("policy: %s: profile %q conflicts with audit_only=false", name, ProfileAuditOnly)
		}
		opts.AuditOnly = *pf.AuditOnly
	}

	if len(pf.BlockedPackages) > 0 {
		for _, entry := range pf.BlockedPackages {
			if trimmed := strings.ToLower(strings.TrimSpace(entry)); trimmed != "" {
				opts.BlockedPackages = append(opts.BlockedPackages, trimmed)
			}
		}
	}

	for _, capName := range pf.DenyCapabilities {
		bit, err := model.ParseCapability(capName)
		if err != nil {
			return Options{}, fmt.Errorf("policy: deny_capabilities: %w", err)
		}
		opts.DenyCapabilities |= bit
	}

	if pf.QuarantineOnAnyAddedCapability != nil {
		opts.QuarantineOnAnyAddedCapability = *pf.QuarantineOnAnyAddedCapability
	}
	if pf.QuarantineBrandNewWithAnyCap != nil {
		opts.QuarantineBrandNewWithAnyCap = *pf.QuarantineBrandNewWithAnyCap
	}
	if pf.QuarantineNewEgressHosts != nil {
		opts.QuarantineNewEgressHosts = *pf.QuarantineNewEgressHosts
	}
	if pf.QuarantinePlatformBinaryRecompile != nil {
		opts.QuarantinePlatformBinaryRecompile = *pf.QuarantinePlatformBinaryRecompile
	}
	if pf.AllowYoungPlatformBinaryRecompile != nil {
		opts.AllowYoungPlatformBinaryRecompile = *pf.AllowYoungPlatformBinaryRecompile
	}
	for _, host := range pf.AllowedEgressHosts {
		if trimmed := strings.ToLower(strings.TrimSpace(host)); trimmed != "" {
			opts.AllowedEgressHosts = append(opts.AllowedEgressHosts, trimmed)
		}
	}
	if pf.MaxSlopsquatDistance != nil {
		opts.MaxSlopsquatDistance = *pf.MaxSlopsquatDistance
	}
	if pf.FlowDiff != "" {
		mode, err := flowdiff.ParseMode(pf.FlowDiff)
		if err != nil {
			return Options{}, fmt.Errorf("policy: flow_diff: %w", err)
		}
		opts.FlowDiff = mode
	}

	return opts, nil
}

func matchBlockedPackage(pkg, version string, patterns []string) (string, bool) {
	if len(patterns) == 0 {
		return "", false
	}
	normPkg := strings.ToLower(strings.TrimSpace(pkg))
	normSpec := normPkg + "@" + strings.ToLower(strings.TrimSpace(version))
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == normPkg || p == normSpec {
			return pat, true
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if prefix != "" && (strings.HasPrefix(normPkg, prefix) || strings.HasPrefix(normSpec, prefix)) {
				return pat, true
			}
		}
	}
	return "", false
}
