// Package policy implements the capgate zero-wait capability-delta decision
// engine, evaluating static fingerprints, behavioral coupling, MCP rug-pull
// diffs, slopsquatting proximity, OSV emergency CVEs, and SHA-512 approvals.
package policy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
)

const (
	defaultMaxSlopsquatDistance = 2
	maxForensicEvidenceLines    = 5
	maxSnippetLen               = 80
)

// Options configures policy Engine behavior.
type Options struct {
	Profile                           Profile
	AuditOnly                         bool
	QuarantineBrandNewWithInstallHook bool
	QuarantineOnAnyAddedCapability    bool
	QuarantineBrandNewWithAnyCap      bool
	BlockedPackages                   []string
	DenyCapabilities                  model.Capability
	MaxSlopsquatDistance              int
	OSVClient                         *osv.Client
	Now                               func() time.Time
}

// DefaultOptions returns recommended production policy defaults.
func DefaultOptions() Options {
	return Options{
		Profile:                           ProfileBalanced,
		QuarantineBrandNewWithInstallHook: true,
		MaxSlopsquatDistance:              defaultMaxSlopsquatDistance,
	}
}

// Engine evaluates package capability deltas into deterministic policy verdicts.
type Engine struct {
	opts Options
}

// NewEngine constructs a Policy Engine from opts. If MaxSlopsquatDistance is 0,
// it defaults to 2; pass a negative value to disable slopsquatting checks.
func NewEngine(opts Options) *Engine {
	if opts.MaxSlopsquatDistance == 0 {
		opts.MaxSlopsquatDistance = defaultMaxSlopsquatDistance
	}
	return &Engine{opts: opts}
}

// Evaluate computes the policy verdict for next (optionally compared against prev).
func (e *Engine) Evaluate(
	delta model.DeltaReport,
	next model.Fingerprint,
	prev *model.Fingerprint,
	approval *model.ApprovalRecord,
	cves []string,
) model.PolicyDecision {
	return e.EvaluateWithContext(context.Background(), delta, next, prev, approval, cves)
}

// EvaluateWithContext computes the policy verdict, using ctx for any optional
// fail-open OSV lookup when cves is nil and OSVClient is configured.
func (e *Engine) EvaluateWithContext(
	ctx context.Context,
	delta model.DeltaReport,
	next model.Fingerprint,
	prev *model.Fingerprint,
	approval *model.ApprovalRecord,
	cves []string,
) model.PolicyDecision {
	if delta.Package == "" {
		delta.Package = next.Package
	}
	if delta.NewVersion == "" {
		delta.NewVersion = next.Version
	}
	if delta.NewSHA512 == "" {
		delta.NewSHA512 = next.SHA512
	}

	if prev == nil && delta.SlopsquatMatch == "" && e.opts.MaxSlopsquatDistance > 0 {
		if match, dist := CheckSlopsquat(next.Package, e.opts.MaxSlopsquatDistance); match != "" {
			delta.SlopsquatMatch = match
			delta.SlopsquatDist = dist
		}
	}

	if len(cves) == 0 && len(delta.CVEList) > 0 {
		cves = delta.CVEList
	} else if cves == nil && e.opts.OSVClient != nil && prev != nil && delta.Added == 0 {
		if queried, err := e.opts.OSVClient.QueryNPM(ctx, next.Package, prev.Version); err == nil && len(queried) > 0 {
			cves = queried
		}
	}
	if len(cves) > 0 && len(delta.CVEList) == 0 {
		delta.CVEList = append([]string(nil), cves...)
	}

	now := time.Now
	if e.opts.Now != nil {
		now = e.opts.Now
	}

	// 0. Explicit org blocklist always denies (cannot be bypassed by fast-lane,
	//    audit-only, or stale SHA-512 approvals).
	if pat, blocked := matchBlockedPackage(next.Package, next.Version, e.opts.BlockedPackages); blocked {
		return model.PolicyDecision{
			Decision: model.DecisionQuarantine,
			Reason:   fmt.Sprintf("package matches policy blocklist pattern %q", pat),
			ForensicLines: []string{
				fmt.Sprintf("package.json:1 — explicitly blocked by policy (%q) [%s@%s]", pat, next.Package, next.Version),
			},
			Delta: delta,
		}
	}

	// 1. Exact SHA-512 human approval override (honoring optional ExpiresAt TTL).
	if approvalMatches(approval, next, now()) {
		reason := fmt.Sprintf("approved via SHA-512 override (%s)", shortHash(next.SHA512))
		if approval.ApprovedBy != "" {
			reason = fmt.Sprintf("approved by %s via SHA-512 override (%s)", approval.ApprovedBy, shortHash(next.SHA512))
		}
		return model.PolicyDecision{
			Decision:      model.DecisionAllowApproved,
			Reason:        reason,
			ForensicLines: buildEvidenceLines(delta, next, false),
			Delta:         delta,
		}
	}

	// 2. Hard QUARANTINE rules (regardless of package age or Sigstore provenance).
	if reasons := e.quarantineReasons(delta, next, prev); len(reasons) > 0 {
		lines := buildEvidenceLines(delta, next, true)
		lines = append(lines, fmt.Sprintf("capgate approve %s@%s --sha512 %s", next.Package, next.Version, next.SHA512))
		if e.opts.AuditOnly {
			return model.PolicyDecision{
				Decision:      model.DecisionAllowWarn,
				Reason:        "[audit-only] would quarantine: " + strings.Join(reasons, "; "),
				ForensicLines: lines,
				Delta:         delta,
			}
		}
		return model.PolicyDecision{
			Decision:      model.DecisionQuarantine,
			Reason:        strings.Join(reasons, "; "),
			ForensicLines: lines,
			Delta:         delta,
		}
	}

	// 3. Zero-delta Fast Lane (0-minute instant allow).
	if delta.Added == 0 {
		reason := buildFastLaneReason(prev, cves)
		return model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Reason:   reason,
			Delta:    delta,
		}
	}

	// 4. Benign single / non-coupled capability addition.
	return model.PolicyDecision{
		Decision:      model.DecisionAllowWarn,
		Reason:        fmt.Sprintf("non-coupled capability addition (%s); allowed with warning", delta.Added.String()),
		ForensicLines: buildEvidenceLines(delta, next, false),
		Delta:         delta,
	}
}

func approvalMatches(approval *model.ApprovalRecord, next model.Fingerprint, now time.Time) bool {
	if approval == nil || next.SHA512 == "" || approval.SHA512 == "" {
		return false
	}
	if approval.IsExpired(now) {
		return false
	}
	if approval.SHA512 != next.SHA512 {
		return false
	}
	if approval.Package != "" && approval.Package != next.Package {
		return false
	}
	if approval.Version != "" && approval.Version != next.Version {
		return false
	}
	return true
}

// IsBlocked reports whether pkg@version matches any policy blocklist entry.
func (e *Engine) IsBlocked(pkg, version string) bool {
	if e == nil {
		return false
	}
	_, blocked := matchBlockedPackage(pkg, version, e.opts.BlockedPackages)
	return blocked
}

func (e *Engine) quarantineReasons(delta model.DeltaReport, next model.Fingerprint, prev *model.Fingerprint) []string {
	var reasons []string

	if denied := next.Capabilities & e.opts.DenyCapabilities; denied != 0 {
		reasons = append(reasons, fmt.Sprintf("policy denies capability (%s)", denied.String()))
	}
	if delta.BehavioralCoupling {
		reasons = append(reasons, "behavioral coupling detected (sensitive/env access paired with network egress or code execution)")
	}
	if delta.FileCouplingAdded {
		reasons = append(reasons, fmt.Sprintf("intra-file capability shadowing coupling introduced (%s)", strings.Join(delta.CoupledFilesAdded, ", ")))
	}
	if len(delta.NewSuspiciousEgress) > 0 {
		reasons = append(reasons, fmt.Sprintf("suspicious static egress destination introduced (%s)", strings.Join(delta.NewSuspiciousEgress, ", ")))
	}
	if len(delta.AddedNonRegistryDeps) > 0 {
		keys := make([]string, 0, len(delta.AddedNonRegistryDeps))
		for k := range delta.AddedNonRegistryDeps {
			keys = append(keys, k)
		}
		reasons = append(reasons, fmt.Sprintf("non-registry URL/git dependency introduced or modified (%s)", strings.Join(sortedStrings(keys), ", ")))
	}
	if delta.Added.Has(model.CapInstallHook) {
		reasons = append(reasons, "install lifecycle hook introduced")
	} else if len(delta.ScriptsChanged) > 0 {
		reasons = append(reasons, fmt.Sprintf("install lifecycle script modified (%s)", strings.Join(delta.ScriptsChanged, ", ")))
	}
	if delta.Added.Has(model.CapPhantomGyp) || (prev == nil && next.Capabilities.Has(model.CapPhantomGyp)) {
		reasons = append(reasons, "Phantom Gyp detected (binding.gyp triggers implicit native build execution)")
	}
	if delta.Added.Has(model.CapNativeBinary) || (prev == nil && next.Capabilities.Has(model.CapNativeBinary)) {
		reasons = append(reasons, "precompiled native binary (.node) introduced")
	}
	if delta.Added.Has(model.CapObfuscation) && next.Capabilities.Has(model.CapCodeExec) {
		reasons = append(reasons, "obfuscation added alongside code execution capability")
	}
	if delta.Added.Has(model.CapDynamicReflection) &&
		(next.Capabilities.HasAny(model.CapObfuscation|model.CapEnvAccess|model.CapSecretPaths|model.CapNetEgress|model.CapCodeExec) ||
			delta.Added.Has(model.CapObfuscation)) {
		reasons = append(reasons, "dynamic runtime reflection paired with obfuscation or sensitive capability")
	}
	if len(delta.MCPDiffs) > 0 {
		reasons = append(reasons, fmt.Sprintf("MCP rug-pull detected (%d suspicious artifact change(s))", len(delta.MCPDiffs)))
	}

	if prev == nil {
		if delta.SlopsquatMatch != "" {
			reasons = append(reasons, fmt.Sprintf("potential slopsquatting (%q is edit distance %d from %q)", next.Package, delta.SlopsquatDist, delta.SlopsquatMatch))
		}
		if e.opts.QuarantineBrandNewWithInstallHook && next.Capabilities.Has(model.CapInstallHook) && !delta.Added.Has(model.CapInstallHook) {
			reasons = append(reasons, "brand-new package defines install lifecycle hook")
		}
		if next.Capabilities.Has(model.CapEnvAccess|model.CapNetEgress) && !delta.BehavioralCoupling {
			reasons = append(reasons, "brand-new package combines environment access with network egress")
		}
		if e.opts.QuarantineBrandNewWithAnyCap && next.Capabilities != 0 && len(reasons) == 0 {
			reasons = append(reasons, fmt.Sprintf("strict policy: brand-new package declares sensitive capability (%s)", next.Capabilities.String()))
		}
	} else if e.opts.QuarantineOnAnyAddedCapability && delta.Added != 0 && len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("strict policy: newly added capability (%s) requires SHA-512 approval", delta.Added.String()))
	}

	return reasons
}

func buildFastLaneReason(prev *model.Fingerprint, cves []string) string {
	var base string
	if prev == nil {
		base = "zero-delta fast lane: brand-new package introduces no sensitive capabilities"
	} else {
		base = fmt.Sprintf("zero-delta fast lane: no new capabilities added vs %s", prev.Version)
	}
	if len(cves) > 0 {
		return fmt.Sprintf("%s (emergency CVE fix context: %s)", base, strings.Join(cves, ", "))
	}
	return base
}

func buildEvidenceLines(delta model.DeltaReport, next model.Fingerprint, includeContext bool) []string {
	var lines []string

	evidence := delta.AddedEvidence
	if len(evidence) == 0 {
		evidence = next.Evidence
	}

	for _, ev := range evidence {
		if len(lines) >= maxForensicEvidenceLines {
			break
		}
		lines = append(lines, formatEvidenceLine(ev))
	}

	for _, md := range delta.MCPDiffs {
		if len(lines) >= maxForensicEvidenceLines {
			break
		}
		snippet := ""
		if len(md.AddedLines) > 0 {
			snippet = truncate(md.AddedLines[0], maxSnippetLen)
		}
		src := md.Source
		if src == "" {
			src = "mcp"
		}
		if snippet != "" {
			lines = append(lines, fmt.Sprintf("%s:1 — %s [%s]", src, md.Detail, snippet))
		} else {
			lines = append(lines, fmt.Sprintf("%s:1 — %s", src, md.Detail))
		}
	}

	if includeContext && delta.SlopsquatMatch != "" && len(lines) < maxForensicEvidenceLines {
		lines = append(lines, fmt.Sprintf("package.json:1 — potential slopsquatting target %q (distance %d) [%s]", delta.SlopsquatMatch, delta.SlopsquatDist, next.Package))
	}

	return lines
}

func formatEvidenceLine(ev model.Evidence) string {
	file := ev.File
	if file == "" {
		file = "package.json"
	}
	line := ev.Line
	if line < 0 {
		line = 0
	}
	reason := ev.Reason
	if reason == "" {
		reason = ev.CapName
	}
	snippet := truncate(strings.TrimSpace(ev.Snippet), maxSnippetLen)
	if snippet == "" {
		return fmt.Sprintf("%s:%d — %s", file, line, reason)
	}
	return fmt.Sprintf("%s:%d — %s [%s]", file, line, reason, snippet)
}

func truncate(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
