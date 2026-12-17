// Package policy implements the douse capability-delta decision
// engine, evaluating static fingerprints, behavioral coupling, MCP rug-pull
// diffs, slopsquatting proximity, OSV malware and emergency CVE advisories,
// and SHA-512 approvals.
package policy

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
)

const (
	defaultMaxSlopsquatDistance = 2
	maxForensicEvidenceLines    = 5
	maxSnippetLen               = 80
	platformBinaryCooldown      = 72 * time.Hour
)

// Options configures policy Engine behavior.
type Options struct {
	Profile                           Profile
	AuditOnly                         bool
	QuarantineBrandNewWithInstallHook bool
	QuarantineOnAnyAddedCapability    bool
	QuarantineBrandNewWithAnyCap      bool
	QuarantineNewEgressHosts          bool
	QuarantinePlatformBinaryRecompile bool
	AllowYoungPlatformBinaryRecompile bool
	AllowedEgressHosts                []string
	BlockedPackages                   []string
	DenyCapabilities                  model.Capability
	MaxSlopsquatDistance              int
	OSVClient                         *osv.Client
	Now                               func() time.Time
	// FlowDiff is how flow findings take part in decisions; empty means
	// flowdiff.ModeShadow.
	FlowDiff flowdiff.Mode
	// Source names the policy file these options were read from, for
	// reports and logs. It takes no part in decisions. Nil means that no
	// policy file was read.
	Source *Source
}

// DefaultOptions returns recommended production policy defaults.
func DefaultOptions() Options {
	return Options{
		Profile:                           ProfileBalanced,
		QuarantineBrandNewWithInstallHook: true,
		MaxSlopsquatDistance:              defaultMaxSlopsquatDistance,
		FlowDiff:                          flowdiff.ModeShadow,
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

// Profile reports the guardrail profile the engine enforces: the one its
// policy file names, unless an explicit --profile replaced it. Commands that
// report a profile, or apply profile rules of their own, take it from here
// rather than from the --profile flag, whose default would hide the file's.
func (e *Engine) Profile() Profile {
	if e == nil || e.opts.Profile == "" {
		return ProfileBalanced
	}
	return e.opts.Profile
}

// AuditOnly reports whether capability-delta quarantines are downgraded to
// ALLOW_WARN without changing detection rules (blocklist and OSV malware
// advisories still quarantine).
func (e *Engine) AuditOnly() bool {
	return e != nil && e.opts.AuditOnly
}

// HasStrictDetection reports whether the engine uses strict detection rules.
func (e *Engine) HasStrictDetection() bool {
	return e != nil && e.opts.Profile == ProfileStrict
}

// Source returns where the policy file the engine enforces was read, or nil
// when the engine enforces a profile without a policy file.
func (e *Engine) Source() *Source {
	if e == nil || e.opts.Source == nil {
		return nil
	}
	src := *e.opts.Source
	return &src
}

// QuarantinesPlatformBinaryRecompile reports whether this policy quarantines
// same-path binary recompiles in pure OS+CPU platform-binary packages (e.g.
// strict profile).
func (e *Engine) QuarantinesPlatformBinaryRecompile() bool {
	return e != nil && e.opts.QuarantinePlatformBinaryRecompile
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

// EvaluateWithContext computes the policy verdict, using ctx for its OSV
// lookups, which fail open. With OSVClient configured, the engine looks
// next.Version up itself unless the caller already has (delta.OSVStatus is
// set, and that answer is used), so a malware advisory on next.Version is
// enforced whatever the delta. When cves is nil and next is a zero-delta
// update of prev, it also asks OSV about prev.Version to tell a remediated
// CVE from one that persists or is introduced.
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

	if prev == nil && !delta.Established && delta.SlopsquatMatch == "" && e.opts.MaxSlopsquatDistance > 0 {
		if match, dist := CheckSlopsquat(next.Package, e.opts.MaxSlopsquatDistance); match != "" {
			delta.SlopsquatMatch = match
			delta.SlopsquatDist = dist
		}
	}

	// Step 0b needs OSV's answer for next.Version whatever the delta.
	nextKnown := false
	if e.opts.OSVClient != nil {
		nextKnown = e.lookupTarget(ctx, &delta, next)
	}
	if len(cves) == 0 && len(delta.CVEList) > 0 {
		cves = delta.CVEList
	} else if cves == nil && e.opts.OSVClient != nil && !delta.OSVStatus.Skipped() &&
		delta.PrevOSVStatus == "" && prev != nil && delta.Added == 0 {
		// Two-sided OSV verification: compare prev.Version's and next.Version's
		// vulnerabilities (fail-open) so we distinguish CVE_REMEDIATED vs
		// CVE_PERSISTS vs CVE_INTRODUCED.
		prevCVEs, prevErr := e.opts.OSVClient.QueryNPM(ctx, next.Package, prev.Version)
		delta.PrevOSVStatus = model.OSVAnswered
		if prevErr != nil {
			delta.PrevOSVStatus = model.OSVUnavailable
		}
		nextCVEs := delta.NewVersionCVEs
		if prevErr == nil && len(prevCVEs) > 0 {
			cves = prevCVEs
		}
		switch {
		case prevErr == nil && nextKnown && len(prevCVEs) > 0 && len(nextCVEs) == 0:
			delta.CVEStatus = model.CVERemediated
		case prevErr == nil && nextKnown && len(prevCVEs) > 0 && len(nextCVEs) > 0:
			delta.CVEStatus = model.CVEPersists
		case prevErr == nil && nextKnown && len(prevCVEs) == 0 && len(nextCVEs) > 0:
			delta.CVEStatus = model.CVEIntroduced
		}
	}
	if len(cves) > 0 && len(delta.CVEList) == 0 {
		delta.CVEList = append([]string(nil), cves...)
	}
	e.enrichFlow(&delta, next, prev)

	now := time.Now
	if e.opts.Now != nil {
		now = e.opts.Now
	}

	// 0. Explicit org blocklist always denies (cannot be bypassed by fast-lane,
	//    audit-only, or stale SHA-512 approvals).
	if pat, blocked := matchBlockedPackage(next.Package, next.Version, e.opts.BlockedPackages); blocked {
		return model.PolicyDecision{
			Decision: model.DecisionQuarantine,
			Reason:   BlocklistReason(pat),
			ForensicLines: []string{
				fmt.Sprintf("package.json:1: explicitly blocked by policy (%q) [%s@%s]", pat, next.Package, next.Version),
			},
			Delta: delta,
		}
	}

	// 0b. An OSV malicious-package advisory (MAL-*) on this exact version
	//     always denies, like the blocklist: neither audit-only mode nor a
	//     SHA-512 approval overrides it. The advisory is a third-party finding
	//     about name@version that an approval usually predates, and a reviewer
	//     who approved the tarball's capabilities has not cleared it of malware.
	//     An advisory whose ID is too malformed to list still counts.
	if mal := delta.MalwareAdvisories; len(mal) > 0 || delta.MalwareOmitted > 0 {
		return model.PolicyDecision{
			Decision:      model.DecisionQuarantine,
			Reason:        fmt.Sprintf("OSV malware advisory %s flags this exact version as malicious", FormatAdvisoryIDs(mal, delta.MalwareOmitted)),
			ForensicLines: malwareForensicLines(mal, next),
			Delta:         delta,
		}
	}

	// 1. Exact SHA-512 human approval override (honoring optional ExpiresAt TTL).
	if approvalMatches(approval, next, now()) {
		return model.PolicyDecision{
			Decision:       model.DecisionAllowApproved,
			Reason:         ApprovedReason(approval, next.SHA512),
			ForensicLines:  buildEvidenceLines(delta, next, false),
			Delta:          delta,
			ApprovalSource: approval.Source,
		}
	}

	// 2. Hard QUARANTINE rules (regardless of package age or Sigstore provenance).
	flowQ, flowW := e.flowQuarantineFindings(delta), e.flowWarnFindings(delta)
	if reasons := e.quarantineReasons(delta, next, prev); len(reasons) > 0 || len(flowQ) > 0 {
		if len(flowQ) > 0 {
			reasons = append([]string{flowReason(flowQ)}, reasons...)
		}
		if unverifiedHistory(delta, prev) {
			reasons = append(reasons, unverifiedHistoryNote)
		}
		lines := withFlowEvidence(flowQ, buildEvidenceLines(delta, next, true))
		lines = append(lines, fmt.Sprintf("douse approve %s@%s --sha512 %s", next.Package, next.Version, next.SHA512))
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

	if len(delta.UnimportedDependencies) > 0 || len(delta.UnverifiedDependencies) > 0 {
		var warnings []string
		if len(delta.UnimportedDependencies) > 0 {
			warnings = append(warnings, "new registry dependencies without a static import: "+strings.Join(delta.UnimportedDependencies, ", "))
		}
		if len(delta.UnverifiedDependencies) > 0 {
			warnings = append(warnings, "dependency history unavailable: "+strings.Join(delta.UnverifiedDependencies, ", "))
		}
		if len(flowW) > 0 {
			warnings = append(warnings, flowReason(flowW))
		}
		if drift := manifestDriftReason(delta); drift != "" {
			warnings = append(warnings, drift)
		}
		return model.PolicyDecision{Decision: model.DecisionAllowWarn, Reason: strings.Join(warnings, "; "), Delta: delta, ForensicLines: withFlowEvidence(flowW, buildEvidenceLines(delta, next, false))}
	}
	drift := manifestDriftReason(delta)
	// 3. Zero-delta Fast Lane (0-minute instant allow).
	if delta.Added == 0 && !delta.FileCouplingAdded && len(flowW) == 0 && drift == "" {
		reason := buildFastLaneReason(prev, delta, cves)
		return model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Reason:   reason,
			Delta:    delta,
		}
	}

	// 4. Benign single / non-coupled capability addition or balanced-mode structural refactor warning.
	warnReason := fmt.Sprintf("non-coupled capability addition (%s); allowed with warning", delta.Added.String())
	if delta.Added == 0 && delta.FileCouplingAdded {
		warnReason = fmt.Sprintf("newly coupled file(s) on already-coupled package (%s); allowed with warning in balanced mode", strings.Join(delta.CoupledFilesAdded, ", "))
	}
	if len(flowW) > 0 {
		warnReason = flowWarnReason(flowW, delta, warnReason)
	}
	if drift != "" {
		if delta.Added == 0 && !delta.FileCouplingAdded && len(flowW) == 0 {
			warnReason = drift + "; allowed with warning"
		} else {
			warnReason += "; " + drift
		}
	}
	if unverifiedHistory(delta, prev) {
		warnReason += "; " + unverifiedHistoryNote
	}
	return model.PolicyDecision{
		Decision:      model.DecisionAllowWarn,
		Reason:        warnReason,
		ForensicLines: withFlowEvidence(flowW, buildEvidenceLines(delta, next, false)),
		Delta:         delta,
	}
}

// lookupTarget makes sure delta carries OSV's answer for next.Version. If the
// caller already looked it up (delta.OSVStatus set), that answer is kept;
// otherwise the engine asks OSV itself and records the result. It reports
// whether delta.NewVersionCVEs reflects a real answer.
func (e *Engine) lookupTarget(ctx context.Context, delta *model.DeltaReport, next model.Fingerprint) bool {
	if delta.OSVStatus == "" {
		adv, err := e.opts.OSVClient.Lookup(ctx, next.Package, next.Version)
		delta.MalwareAdvisories = adv.Malware
		delta.MalwareOmitted = adv.MalwareOmitted
		if err != nil {
			delta.OSVStatus = model.OSVUnavailable
			return false
		}
		delta.OSVStatus = model.OSVAnswered
		delta.NewVersionCVEs = adv.Vulns
		delta.NewCVEsOmitted = adv.VulnsOmitted
	}
	return delta.OSVStatus == model.OSVAnswered
}

// FormatAdvisoryIDs renders advisory IDs for a reason: the listed ones, then
// how many more OSV gave. With none listed, every ID OSV gave was invalid, and
// it says so instead (see osv.Advisories).
func FormatAdvisoryIDs(ids []string, omitted int) string {
	switch {
	case omitted == 0:
		return strings.Join(ids, ", ")
	case len(ids) > 0:
		return fmt.Sprintf("%s and %d more", strings.Join(ids, ", "), omitted)
	case omitted == 1:
		return osv.InvalidIDLabel
	default:
		return fmt.Sprintf("(%d invalid IDs)", omitted)
	}
}

func malwareForensicLines(ids []string, next model.Fingerprint) []string {
	lines := make([]string, 0, len(ids)+1)
	for _, id := range ids {
		if len(lines) >= maxForensicEvidenceLines {
			break
		}
		lines = append(lines, fmt.Sprintf("osv.dev/vulnerability/%s: OSV malware advisory lists %s@%s as malicious", id, next.Package, next.Version))
	}
	return append(lines, "SHA-512 approvals do not override a malware advisory; use a version without one")
}

// ApprovedReason is the reason of a release that approval allows, whose
// tarball has digest sha512: who approved it and the digest, and for a
// project approval the file and revision it was read from and when it
// expires, so that the reader knows which reviewed file to change to renew
// or revoke it.
func ApprovedReason(approval *model.ApprovalRecord, sha512 string) string {
	reason := fmt.Sprintf("approved via SHA-512 override (%s)", shortHash(sha512))
	if approval.ApprovedBy != "" {
		reason = fmt.Sprintf("approved by %s via SHA-512 override (%s)", approval.ApprovedBy, shortHash(sha512))
	}
	if approval.Source != "" {
		reason += " from project approvals in " + approval.Source
		if approval.ExpiresAt != nil {
			reason += ", expires " + approval.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	return reason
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
	_, blocked := e.BlockedBy(pkg, version)
	return blocked
}

// BlockedBy reports the first policy blocklist entry that pkg@version
// matches. An entry names releases by name and version alone, so a check
// that inspects no tarball, such as an offline lockfile review, applies it
// all the same.
func (e *Engine) BlockedBy(pkg, version string) (string, bool) {
	if e == nil {
		return "", false
	}
	return matchBlockedPackage(pkg, version, e.opts.BlockedPackages)
}

// BlocklistReason is the reason of a quarantine that blocklist entry pattern
// made.
func BlocklistReason(pattern string) string {
	return fmt.Sprintf("package matches policy blocklist pattern %q", pattern)
}

// IsBlocklistReason reports whether reason came from BlocklistReason (including
// when project-approval notes are appended after it).
func IsBlocklistReason(reason string) bool {
	return strings.HasPrefix(strings.TrimSpace(reason), "package matches policy blocklist pattern ")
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
		// First-ever intra-file coupling (PrevCoupledCount==0), any new coupled file
		// under strict mode, or any new coupled file paired with new egress/secrets/
		// obfuscation quarantines immediately. Pure internal CLI refactors on already-
		// coupled packages (PrevCoupledCount>0, no new egress/secrets/obfuscation)
		// emit ALLOW_WARN in balanced mode and QUARANTINE in strict mode.
		hasEscalatingSignal := delta.PrevCoupledCount == 0 ||
			e.opts.QuarantineOnAnyAddedCapability ||
			len(delta.NewEgressHosts) > 0 ||
			len(delta.NewSuspiciousEgress) > 0 ||
			delta.Added.HasAny(model.CapSecretPaths|model.CapObfuscation)
		if hasEscalatingSignal {
			reasons = append(reasons, fmt.Sprintf("intra-file capability shadowing coupling introduced (%s)", strings.Join(delta.CoupledFilesAdded, ", ")))
		}
	}
	if len(delta.NewSuspiciousEgress) > 0 {
		reasons = append(reasons, fmt.Sprintf("suspicious static egress destination introduced (%s)", strings.Join(delta.NewSuspiciousEgress, ", ")))
	}
	if e.opts.QuarantineNewEgressHosts && len(delta.NewEgressHosts) > 0 {
		if unapproved := unapprovedEgressHosts(delta.NewEgressHosts, e.opts.AllowedEgressHosts); len(unapproved) > 0 {
			reasons = append(reasons, fmt.Sprintf("unapproved new external egress destination(s) introduced (%s)", strings.Join(unapproved, ", ")))
		}
	}
	if len(delta.YoungDependencies) > 0 {
		reasons = append(reasons, "new registry dependency has no established release history: "+strings.Join(delta.YoungDependencies, ", "))
	}
	// A new dependency that no code in the release imports can still run:
	// from its own install scripts, as a linked bin, or through a load the
	// static import check cannot follow. Balanced warns; strict holds the
	// release for review like any other addition.
	if e.opts.QuarantineOnAnyAddedCapability && len(delta.UnimportedDependencies) > 0 {
		reasons = append(reasons, fmt.Sprintf("strict policy: new registry dependency without a static import (%s) requires SHA-512 approval", strings.Join(delta.UnimportedDependencies, ", ")))
	}
	if len(delta.AddedNonRegistryDeps) > 0 {
		keys := make([]string, 0, len(delta.AddedNonRegistryDeps))
		for k := range delta.AddedNonRegistryDeps {
			keys = append(keys, k)
		}
		reasons = append(reasons, fmt.Sprintf("non-registry URL/git dependency introduced or modified (%s)", strings.Join(sortedStrings(keys), ", ")))
	}
	if len(delta.ManifestConflicts) > 0 || delta.ManifestConflictsOmitted > 0 {
		reasons = append(reasons, fmt.Sprintf("registry manifest disagrees with the tarball's package.json on what npm installs, runs or links (%s)", manifestFieldList(delta.ManifestConflicts, delta.ManifestConflictsOmitted)))
	}
	if delta.Added.Has(model.CapInstallHook) {
		reasons = append(reasons, "install lifecycle hook introduced")
	} else if len(delta.ScriptsChanged) > 0 {
		reasons = append(reasons, fmt.Sprintf("install lifecycle script modified (%s)", strings.Join(delta.ScriptsChanged, ", ")))
	}
	if delta.Added.Has(model.CapPhantomGyp) || (prev == nil && next.Capabilities.Has(model.CapPhantomGyp)) {
		reasons = append(reasons, "Phantom Gyp detected (binding.gyp triggers implicit native build execution)")
	}
	if len(delta.ChangedBinaries) > 0 {
		if !delta.PlatformBinaryRecompile || e.opts.QuarantinePlatformBinaryRecompile || e.opts.QuarantineOnAnyAddedCapability {
			reasons = append(reasons, fmt.Sprintf("native or WebAssembly binary introduced or modified (%s)", strings.Join(delta.ChangedBinaries, ", ")))
		} else if !e.opts.AllowYoungPlatformBinaryRecompile {
			now := time.Now()
			if e.opts.Now != nil {
				now = e.opts.Now()
			}
			if next.PublishedAt.IsZero() || now.Sub(next.PublishedAt) < platformBinaryCooldown {
				reasons = append(reasons, fmt.Sprintf("platform binary recompiled in release younger than 72h (%s); approve with `douse approve` or override with --allow-young-platform-binary", strings.Join(delta.ChangedBinaries, ", ")))
			}
		}
	} else if delta.Added.Has(model.CapNativeBinary) || (prev == nil && next.Capabilities.Has(model.CapNativeBinary)) {
		reasons = append(reasons, "precompiled native binary (.node) introduced")
	}
	// Fetched content run as code lets a release become anything once it
	// runs, so a newly added pattern quarantines whatever else the package
	// already does. One the baseline already had is inherited.
	if delta.Added.Has(model.CapDownloadExec) {
		if prev == nil && !delta.Established {
			reasons = append(reasons, "brand-new package contains a download-and-execute pattern (fetched code is executed)")
		} else {
			reasons = append(reasons, "download-and-execute pattern introduced (fetched code is executed)")
		}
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

	// The slopsquatting and brand-new rules are for packages with no history.
	// A package with no baseline but an older release public for 72h is not
	// brand-new; its capabilities all count as added, so the strict
	// added-capability rule covers it instead.
	if prev == nil && !delta.Established {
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

// unverifiedHistoryNote explains a verdict reached without a baseline for a
// package that is not brand-new (see unverifiedHistory).
const unverifiedHistoryNote = "unverified history: older releases exist but none could be verified as a baseline, so every capability counts as added"

// unverifiedHistory reports whether a delta has no baseline although the
// package has an older release public for at least 72h. Its capabilities all
// count as added, as for a brand-new package, so its verdict says why.
func unverifiedHistory(delta model.DeltaReport, prev *model.Fingerprint) bool {
	return prev == nil && delta.Established
}

func buildFastLaneReason(prev *model.Fingerprint, delta model.DeltaReport, cves []string) string {
	var base string
	if unverifiedHistory(delta, prev) {
		base = "zero-delta fast lane: no verified baseline, and the package declares no sensitive capabilities"
	} else if prev == nil {
		base = "zero-delta fast lane: brand-new package introduces no sensitive capabilities"
	} else if delta.PlatformBinaryRecompile && len(delta.ChangedBinaries) > 0 {
		base = fmt.Sprintf("zero-delta fast lane: established platform-binary recompilation vs %s (%s)", prev.Version, strings.Join(delta.ChangedBinaries, ", "))
	} else {
		base = fmt.Sprintf("zero-delta fast lane: no new capabilities added vs %s", prev.Version)
	}
	switch delta.CVEStatus {
	case model.CVERemediated:
		return fmt.Sprintf("%s (emergency CVE fix verified: %s)", base, strings.Join(cves, ", "))
	case model.CVEPersists:
		return fmt.Sprintf("%s (warning: CVE persists in %s: %s)", base, delta.NewVersion, FormatAdvisoryIDs(delta.NewVersionCVEs, delta.NewCVEsOmitted))
	case model.CVEIntroduced:
		return fmt.Sprintf("%s (warning: known CVE in %s: %s)", base, delta.NewVersion, FormatAdvisoryIDs(delta.NewVersionCVEs, delta.NewCVEsOmitted))
	default:
		if len(cves) > 0 {
			return fmt.Sprintf("%s (emergency CVE fix context: %s)", base, strings.Join(cves, ", "))
		}
		return base
	}
}

func unapprovedEgressHosts(hosts, allowlist []string) []string {
	var out []string
	for _, h := range hosts {
		nh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if nh == "" || matchAllowedEgressHost(nh, allowlist) {
			continue
		}
		out = append(out, nh)
	}
	return sortedStrings(out)
}

func matchAllowedEgressHost(host string, allowlist []string) bool {
	for _, entry := range allowlist {
		pat := strings.ToLower(strings.TrimSpace(entry))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, ".") {
			if strings.HasSuffix(host, pat) || host == strings.TrimPrefix(pat, ".") {
				return true
			}
			continue
		}
		if host == pat {
			return true
		}
	}
	return false
}

func buildEvidenceLines(delta model.DeltaReport, next model.Fingerprint, includeContext bool) []string {
	lines := manifestEvidenceLines(delta.ManifestConflicts, "disagrees with", maxManifestEvidenceLines)

	// Keep the changed artifact ahead of generic evidence within the cap.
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
		// The artifact identity has no exact source line. Line 1 anchors
		// the file for display, not the location of the changed content.
		detail := md.Detail
		if md.Kind != "" {
			detail += fmt.Sprintf(" (MCP change: %s)", md.Kind)
		}
		detail += " (artifact-level evidence; exact line not recorded)"
		if snippet != "" {
			lines = append(lines, fmt.Sprintf("%s:1: %s [%s]", src, detail, snippet))
		} else {
			lines = append(lines, fmt.Sprintf("%s:1: %s", src, detail))
		}
	}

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

	if includeContext && delta.SlopsquatMatch != "" && len(lines) < maxForensicEvidenceLines {
		lines = append(lines, fmt.Sprintf("package.json:1: potential slopsquatting target %q (distance %d) [%s]", delta.SlopsquatMatch, delta.SlopsquatDist, next.Package))
	}

	room := min(maxManifestEvidenceLines, maxForensicEvidenceLines-len(lines))
	return append(lines, manifestEvidenceLines(delta.ManifestDrift, "differs from", room)...)
}

const (
	// maxManifestFields bounds the fields of the registry's manifest a
	// reason names; it counts the rest.
	maxManifestFields = 5
	// maxManifestEvidenceLines bounds the evidence lines each kind of
	// manifest difference takes, so that the capability evidence keeps
	// room.
	maxManifestEvidenceLines = 3
	// maxManifestValueLen bounds each value a manifest evidence line
	// quotes, so that both fit in a snippet (maxSnippetLen).
	maxManifestValueLen = 30
)

// manifestFieldList names the fields of manifest differences for a reason,
// then how many more there are.
func manifestFieldList(diffs []model.ManifestDiff, omitted int) string {
	fields := make([]string, 0, min(len(diffs), maxManifestFields))
	for i, d := range diffs {
		if i == maxManifestFields {
			omitted += len(diffs) - i
			break
		}
		fields = append(fields, d.Field)
	}
	switch {
	case omitted == 0:
		return strings.Join(fields, ", ")
	case len(fields) == 0:
		return fmt.Sprintf("%d fields", omitted)
	}
	return fmt.Sprintf("%s and %d more", strings.Join(fields, ", "), omitted)
}

// manifestDriftReason is the warning for the differences between the
// registry's manifest and the tarball's package.json that change nothing
// npm would install, run or link beyond what the tarball declares, or ""
// when there are none.
func manifestDriftReason(delta model.DeltaReport) string {
	if len(delta.ManifestDrift) == 0 && delta.ManifestDriftOmitted == 0 {
		return ""
	}
	return fmt.Sprintf("registry manifest differs from the tarball's package.json (%s)", manifestFieldList(delta.ManifestDrift, delta.ManifestDriftOmitted))
}

// manifestEvidenceLines describes up to max manifest differences, each with
// the registry's and the tarball's value.
func manifestEvidenceLines(diffs []model.ManifestDiff, verb string, max int) []string {
	var lines []string
	for _, d := range diffs {
		if len(lines) >= max {
			break
		}
		lines = append(lines, formatEvidenceLine(model.Evidence{
			File:    "package.json",
			Line:    1,
			Reason:  fmt.Sprintf("registry manifest %s the tarball on %s", verb, d.Field),
			Snippet: fmt.Sprintf("registry %s, tarball %s", manifestValue(d.Registry), manifestValue(d.Tarball)),
		}))
	}
	return lines
}

// manifestValue quotes a manifest value for an evidence line, clipped, or
// names its absence.
func manifestValue(v string) string {
	if v == "" {
		return "none"
	}
	if q := strconv.QuoteToASCII(v); len(q) <= maxManifestValueLen {
		return q
	}
	cut := 0
	for i := range v {
		if len(strconv.QuoteToASCII(v[:i]))+len("...") > maxManifestValueLen {
			break
		}
		cut = i
	}
	return strconv.QuoteToASCII(v[:cut]) + "..."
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
		return fmt.Sprintf("%s:%d: %s", file, line, reason)
	}
	return fmt.Sprintf("%s:%d: %s [%s]", file, line, reason, snippet)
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
