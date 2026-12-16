package proxy

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

// VerdictStanding says what Douse's records say about an artifact that npm
// installed without asking Douse.
type VerdictStanding string

const (
	// VerdictNone means Douse holds no verdict on these exact bytes: it never
	// judged them, only observed them as a predecessor, or judged other
	// bytes under the same name and version.
	VerdictNone VerdictStanding = "none"
	// VerdictCurrent means Douse let these exact bytes through under the
	// settings and analyzer of this run, with OSV's answer when OSV is on,
	// and nothing on record since refuses them. OSV is not asked again: an
	// advisory published since the verdict is not seen (douse scan asks).
	VerdictCurrent VerdictStanding = "current"
	// VerdictStale means the verdict on record does not speak for this run:
	// Douse let these exact bytes through under another policy, analyzer or
	// admission rules, without an answer from OSV, on an approval that is
	// gone, from a lockfile seed, or before Douse recorded what a verdict was
	// reached under; it quarantined them under different settings or without
	// recorded settings; or it refused them and an approval of the bytes has
	// been granted since.
	VerdictStale VerdictStanding = "stale"
	// VerdictRefused means Douse refuses these bytes under this run's settings:
	// the verdict was a quarantine under this run's policy or the approval it
	// rested on was revoked (and no local or project approval of the bytes
	// stands now, outside audit-only), a malware advisory is on record for
	// the version, or the version matches the blocklist of this run's policy.
	// A request through Douse judges them again.
	VerdictRefused VerdictStanding = "refused"
)

// RecordedVerdict is the verdict on record for an artifact and how it stands
// against the settings and state of this run.
type RecordedVerdict struct {
	Standing VerdictStanding
	// State is the trust state on record, empty when there is no record.
	State model.TrustState
	// Why says in a few words why the verdict is stale or refused, or why
	// there is none.
	Why string
	// DecidedAt is when the record was last written.
	DecidedAt time.Time
}

// RecordedVerdict reports what Douse's durable records say about the exact
// bytes (sha512Hex) of pkg@version, judged against this server's settings and
// the state on record now. It reads decisions.json, approvals.json, the
// malware marks this process holds and the policy blocklist; it asks OSV
// nothing and changes nothing.
func (s *Server) RecordedVerdict(pkg, version, sha512Hex string) RecordedVerdict {
	sha := strings.ToLower(strings.TrimSpace(sha512Hex))
	if s == nil || pkg == "" || version == "" {
		return RecordedVerdict{Standing: VerdictNone, Why: "no package identity"}
	}
	// The blocklist and a malware advisory refuse the version whatever its
	// bytes and whatever verdict is on record.
	if s.cfg.Engine.IsBlocked(pkg, version) {
		return RecordedVerdict{Standing: VerdictRefused, Why: "matches the policy blocklist"}
	}
	rec, err := s.cfg.Store.GetDecision(pkg, version)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return RecordedVerdict{Standing: VerdictNone, Why: "verdict records unreadable"}
	}
	if rec == nil {
		if s.hasMalwareMark(pkg, version) {
			return RecordedVerdict{Standing: VerdictRefused, Why: "malware advisory on record"}
		}
		return RecordedVerdict{Standing: VerdictNone, Why: "never judged"}
	}
	out := RecordedVerdict{State: rec.State, DecidedAt: rec.UpdatedAt}
	if rec.HasMalwareAdvisory() || s.hasMalwareMark(pkg, version) {
		out.Standing = VerdictRefused
		out.Why = "malware advisory on record"
		if ids := policy.FormatAdvisoryIDs(rec.MalwareAdvisories, rec.MalwareOmitted); ids != "" {
			out.Why += " (" + ids + ")"
		}
		return out
	}
	if sha == "" {
		out.Standing, out.Why = VerdictNone, "no SHA-512 integrity to match"
		return out
	}
	// A revocation of a version Douse never fetched names no bytes and
	// covers the version whatever its bytes.
	if rec.SHA512 != sha && (rec.SHA512 != "" || rec.State != model.TrustRevoked) {
		out.Standing, out.Why = VerdictNone, "the verdict on record covers other bytes"
		if rec.SHA512 == "" {
			out.Why = "the record names no SHA-512"
		}
		return out
	}
	switch rec.State {
	case model.TrustQuarantined, model.TrustRevoked:
		// An approval of these bytes granted after the refusal lets them
		// through on the next request (the blocklist and malware
		// advisories, which no approval lifts, were checked above).
		if s.approvalStands(pkg, version, sha) {
			out.Standing, out.Why = VerdictStale, "approved after the verdict on record and not judged since"
			return out
		}
		if rec.State == model.TrustRevoked {
			if s.cfg.Engine.AuditOnly() {
				out.Standing, out.Why = VerdictStale, "approval revoked (not enforced in audit-only)"
				return out
			}
			out.Standing, out.Why = VerdictRefused, "approval revoked"
			return out
		}
		if policy.IsBlocklistReason(rec.Reason) {
			out.Standing, out.Why = VerdictStale, "previously blocked by policy blocklist (no longer blocked under this policy)"
			return out
		}
		if s.cfg.Engine.AuditOnly() {
			out.Standing, out.Why = VerdictStale, "quarantined under enforcing settings (audit-only does not refuse)"
			return out
		}
		if rec.PolicyDigest == "" {
			out.Standing, out.Why = VerdictStale, "quarantined without recorded settings"
			return out
		}
		if rec.PolicyDigest != s.verdictDigest {
			out.Standing, out.Why = VerdictStale, "quarantined under other settings"
			return out
		}
		if rec.AnalyzerVersion != capability.AnalyzerVersion {
			out.Standing, out.Why = VerdictStale, fmt.Sprintf("quarantined with analyzer revision %d (now %d)", rec.AnalyzerVersion, capability.AnalyzerVersion)
			return out
		}
		out.Standing, out.Why = VerdictRefused, "quarantined"
		return out
	case model.TrustApproved:
		if !s.approvalStands(pkg, version, sha) {
			// When a standing approval is gone or expired, re-evaluate under
			// this run's settings rather than assuming an older historical
			// quarantine (possibly from another profile or analyzer) still holds.
			if rec.Quarantined {
				out.Standing, out.Why = VerdictStale, "previously quarantined; the approval it rested on is gone or expired"
				return out
			}
			out.Standing, out.Why = VerdictStale, "the approval it rested on is gone or expired"
			return out
		}
	case model.TrustAdmitted, model.TrustWarned:
	default:
		out.Standing, out.Why = VerdictNone, "observed only, never judged"
		return out
	}
	switch {
	case rec.BaselineSource == "lockfile_seed":
		out.Standing, out.Why = VerdictStale, "seeded from a lockfile, never judged"
	case rec.PolicyDigest == "":
		out.Standing, out.Why = VerdictStale, "recorded without the settings it was reached under"
	case rec.PolicyDigest != s.verdictDigest:
		out.Standing, out.Why = VerdictStale, "reached under another policy"
	case rec.AnalyzerVersion != capability.AnalyzerVersion:
		out.Standing, out.Why = VerdictStale, fmt.Sprintf("reached with analyzer revision %d (now %d)", rec.AnalyzerVersion, capability.AnalyzerVersion)
	case rec.State == model.TrustAdmitted && rec.TrustRules != trustRules:
		out.Standing, out.Why = VerdictStale, fmt.Sprintf("reached under admission rules revision %d (now %d)", rec.TrustRules, trustRules)
	case s.cfg.OSVClient != nil && rec.OSVStatus != model.OSVAnswered:
		out.Standing, out.Why = VerdictStale, "reached without an answer from OSV"
	default:
		out.Standing = VerdictCurrent
	}
	return out
}

// approvalStands reports whether a standing local or project SHA-512 approval
// for pkg@version covers sha, using the shared approval resolver.
func (s *Server) approvalStands(pkg, version, sha string) bool {
	return s.approvals.Approves(pkg, version, strings.ToLower(strings.TrimSpace(sha)))
}
