package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/model"
)

// digestRevision changes whenever digestInput changes shape, so a digest
// written by one revision never equals one written by another.
const digestRevision = 1

// digestInput lists the options that shape a verdict. The blocklist is left
// out: it only ever refuses the versions it names, so a reader of a verdict
// checks it live with IsBlocked instead, and a new entry does not make every
// other verdict look as if it had been reached under another policy. The
// OSV client, clock, and policy file Source metadata do not shape verdicts.
type digestInput struct {
	Revision                          int              `json:"revision"`
	Profile                           Profile          `json:"profile"`
	AuditOnly                         bool             `json:"audit_only"`
	QuarantineBrandNewWithInstallHook bool             `json:"quarantine_brand_new_with_install_hook"`
	QuarantineOnAnyAddedCapability    bool             `json:"quarantine_on_any_added_capability"`
	QuarantineBrandNewWithAnyCap      bool             `json:"quarantine_brand_new_with_any_cap"`
	QuarantineNewEgressHosts          bool             `json:"quarantine_new_egress_hosts"`
	QuarantinePlatformBinaryRecompile bool             `json:"quarantine_platform_binary_recompile"`
	AllowYoungPlatformBinaryRecompile bool             `json:"allow_young_platform_binary_recompile"`
	AllowedEgressHosts                []string         `json:"allowed_egress_hosts"`
	DenyCapabilities                  model.Capability `json:"deny_capabilities"`
	MaxSlopsquatDistance              int              `json:"max_slopsquat_distance"`
	FlowDiff                          flowdiff.Mode    `json:"flow_diff"`
}

// Digest returns a hex SHA-256 digest of the options that shape this
// engine's verdicts, so a verdict recorded under one policy can be told
// from one recorded under another. Two engines that reach the same verdicts
// on the same input get the same digest whatever order their allowed egress
// hosts were listed in. The blocklist is not part of it (see digestInput).
func (e *Engine) Digest() string {
	var opts Options
	if e != nil {
		opts = e.opts
	}
	hosts := make([]string, 0, len(opts.AllowedEgressHosts))
	for _, h := range opts.AllowedEgressHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	slop := opts.MaxSlopsquatDistance
	if slop == 0 {
		// NewEngine turns 0 into the default; an engine built without it
		// reaches the same verdicts as one built with it.
		slop = defaultMaxSlopsquatDistance
	}
	flow := opts.FlowDiff
	if flow == "" {
		flow = flowdiff.ModeShadow
	}
	raw, _ := json.Marshal(digestInput{
		Revision:                          digestRevision,
		Profile:                           opts.Profile,
		AuditOnly:                         opts.AuditOnly,
		QuarantineBrandNewWithInstallHook: opts.QuarantineBrandNewWithInstallHook,
		QuarantineOnAnyAddedCapability:    opts.QuarantineOnAnyAddedCapability,
		QuarantineBrandNewWithAnyCap:      opts.QuarantineBrandNewWithAnyCap,
		QuarantineNewEgressHosts:          opts.QuarantineNewEgressHosts,
		QuarantinePlatformBinaryRecompile: opts.QuarantinePlatformBinaryRecompile,
		AllowYoungPlatformBinaryRecompile: opts.AllowYoungPlatformBinaryRecompile,
		AllowedEgressHosts:                hosts,
		DenyCapabilities:                  opts.DenyCapabilities,
		MaxSlopsquatDistance:              slop,
		FlowDiff:                          flow,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
