package proxy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/mcpdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/semver"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// MaxPredecessorBootstrapHops caps how many older releases a cold-cache
// predecessor walk checks before giving up. Shared by proxy and lockdiff.
const MaxPredecessorBootstrapHops = 4

const maxPredecessorBootstrapHops = MaxPredecessorBootstrapHops

// PredecessorMeta identifies a candidate or continuity-anchor release and its
// registry publish timestamp for shared baseline-selection helpers.
type PredecessorMeta struct {
	Version     string
	PublishedAt time.Time
}

// ensurePrevFingerprint finds the trusted baseline that targetVer is judged
// against and returns it with its baseline source and the status of its OSV
// malware lookup. With no baseline it returns nil, "none" and an empty status.
// A candidate with an OSV malware advisory is quarantined and skipped. When
// OSV gives no answer for a candidate, or for the continuity anchor it is
// verified against, and OSVFailMode is closed, the error is a
// *baselineOSVError, which callers must answer with 503 whatever FailMode
// says; see refuseUncheckedBaseline.
func (s *Server) ensurePrevFingerprint(
	ctx context.Context,
	pkg string,
	targetVer string,
	meta *packumentMeta,
	authHeaders http.Header,
	authScope string,
) (*model.Fingerprint, string, model.OSVStatus, error) {
	if meta != nil {
		w := &predecessorWalk{
			s:             s,
			pkg:           pkg,
			versions:      meta.versions,
			candidates:    listPreviousVersions(pkg, targetVer, meta.versions, s.isDisallowedBaseline),
			authHeaders:   authHeaders,
			authScope:     authScope,
			unavailable:   map[string]bool{},
			uninspectable: map[string]bool{},
			checked:       map[int]candidateCheck{},
		}
	walk:
		for i, prevMeta := range w.candidates {
			if w.unavailable[prevMeta.version] || w.uninspectable[prevMeta.version] {
				continue
			}
			switch c := w.check(ctx, i); c.step {
			case stepFound:
				return c.fp, c.src, c.osvStatus, nil
			case stepEnd:
				break walk
			case stepFail:
				return nil, "none", "", c.err
			}
		}
	}

	// Fallback: only consult strictly older locally trusted (ADMITTED/APPROVED)
	// baselines. Nothing can be verified here, so every candidate must pass the
	// exact same trust, approval-expiry, digest-consistency, analyzer, manifest
	// identity, and reverification checks as loadTrustedCachedFingerprint. Ineligible
	// candidates are skipped inside usable so an outdated or expired entry never
	// hides a valid older baseline. One that OSV has flagged as malware since it
	// was trusted is rejected as above, which drops it from the store's trusted
	// set, and the next older one is tried.
	var matchedFP *model.Fingerprint
	var matchedSrc string
	usable := func(rec model.DecisionRecord, fp *model.Fingerprint) bool {
		ver := rec.Version
		if ver == "" && fp != nil {
			ver = fp.Version
		}
		var pubAt time.Time
		if meta != nil {
			pubAt = meta.versions[ver].publishedAt
		}
		sha := ""
		if fp != nil {
			sha = fp.SHA512
		}
		cand, src, ok := s.trustedBaselineCandidate(pkg, ver, sha, rec, fp, pubAt)
		if !ok {
			return false
		}
		matchedFP = cand
		matchedSrc = src
		return true
	}
	for range maxPredecessorBootstrapHops {
		matchedFP = nil
		matchedSrc = ""
		prevFP, err := s.cfg.Store.GetTrustedPrevFingerprint(pkg, targetVer, usable)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				break
			}
			return nil, "none", "", err
		}
		if matchedFP != nil {
			prevFP = matchedFP
		}
		malID, osvStatus, err := s.baselineMalware(ctx, pkg, prevFP.Version)
		if err != nil {
			return nil, "none", "", err
		}
		if malID != "" {
			s.rejectMalwareBaseline(pkg, prevFP.Version, prevFP.SHA512, malID)
			continue
		}
		return prevFP, matchedSrc, osvStatus, nil
	}
	return nil, "none", "", nil
}

// predecessorWalk is one search for the baseline of a requested version. It
// checks the older releases newest first, at most maxPredecessorBootstrapHops
// of them, and keeps what it found about each, because a release can be
// needed twice: as a candidate, and as the continuity anchor that a newer
// candidate is verified against (anchorVouches).
type predecessorWalk struct {
	s           *Server
	pkg         string
	versions    map[string]versionMeta
	candidates  []versionMeta // the older releases that may serve, newest first
	authHeaders http.Header
	authScope   string
	// unavailable holds the versions whose tarball could not be fetched as a
	// continuity anchor. They are skipped as candidates and never picked as
	// anchors again.
	unavailable map[string]bool
	// uninspectable holds versions whose archive deterministically failed local
	// inspection (e.g. conflicting duplicate paths, limits, manifest mismatch).
	// Kept separate from unavailable so skipping a permanently uninspectable
	// release never weakens fail-closed handling of later transient fetch errors.
	uninspectable map[string]bool
	hops          int                    // candidates checked so far
	checked       map[int]candidateCheck // by index in candidates
}

// walkStep is what the walk does after checking a candidate.
type walkStep int

const (
	// stepNext: the candidate cannot serve as the baseline; try the next
	// older one.
	stepNext walkStep = iota
	// stepFound: the candidate is the baseline.
	stepFound
	// stepEnd: stop looking, and fall back to the stored trusted baselines.
	stepEnd
	// stepFail: the walk fails with the error of the check.
	stepFail
)

// candidateCheck is what the walk found when it checked a candidate.
type candidateCheck struct {
	step      walkStep
	fp        *model.Fingerprint // with stepFound, the baseline
	src       string             // with stepFound, its baseline source
	osvStatus model.OSVStatus    // with stepFound, the status of its OSV malware lookup
	err       error              // with stepFail
}

// check checks candidate i, counting it against maxPredecessorBootstrapHops,
// and ends the walk once those are used up. A candidate is checked once; when
// it is needed again, the walk reuses what it found.
func (w *predecessorWalk) check(ctx context.Context, i int) candidateCheck {
	if c, ok := w.checked[i]; ok {
		return c
	}
	if w.hops >= maxPredecessorBootstrapHops {
		return candidateCheck{step: stepEnd}
	}
	w.hops++
	c := w.checkCandidate(ctx, i)
	w.checked[i] = c
	return c
}

// checkCandidate decides whether candidate i can serve as the baseline: it
// reuses a stored trusted baseline, or fetches the release and verifies it
// (verifyPredecessorTrust), and records what it found in decisions.json.
func (w *predecessorWalk) checkCandidate(ctx context.Context, i int) candidateCheck {
	s, pkg, prevMeta := w.s, w.pkg, w.candidates[i]

	// 1. If this predecessor is already durably ADMITTED or APPROVED (non-expired)
	//    with a current cached fingerprint, reuse it immediately, unless an
	//    earlier version admitted it under rules that may not hold today
	//    (needsReverification) or OSV has flagged it as malware since it was
	//    trusted.
	if trustedFP, src, ok := s.loadTrustedCachedFingerprint(pkg, prevMeta.version, prevMeta.publishedAt); ok {
		malID, osvStatus, err := s.baselineMalware(ctx, pkg, prevMeta.version)
		if err != nil {
			return candidateCheck{step: stepFail, err: err}
		}
		if malID == "" {
			return candidateCheck{step: stepFound, fp: trustedFP, src: src, osvStatus: osvStatus}
		}
		s.rejectMalwareBaseline(pkg, prevMeta.version, trustedFP.SHA512, malID)
		return candidateCheck{step: stepNext}
	}

	// 2. Fetch and fingerprint the unseen predecessor (state = OBSERVED until verified).
	fp, err := s.fetchPredecessorFingerprint(ctx, pkg, prevMeta, w.authHeaders, w.authScope)
	if err != nil {
		s.metrics.prevFetchErrors.Add(1)
		if errors.Is(err, errPredecessorUninspectable) {
			// A predecessor that deterministically fails archive, manifest, or
			// analysis-limit inspection can never serve as a baseline; retrying
			// with 503 would stall npm for minutes. Skip it and check older
			// releases (or evaluate with no baseline if none qualifies, which is
			// strictly more conservative), without populating unavailable so a
			// later transient fetch error still fails closed.
			s.logger.Warn("predecessor archive could not be inspected; trying older releases", "pkg", pkg, "predecessor", prevMeta.version, "error", err)
			w.uninspectable[prevMeta.version] = true
			return candidateCheck{step: stepNext}
		}
		if len(w.unavailable) > 0 {
			// The walk only got this far because an anchor was
			// unavailable; a second failed download ends it without a
			// baseline rather than failing the request.
			s.logger.Warn("older predecessor unavailable; evaluating without a baseline", "pkg", pkg, "predecessor", prevMeta.version, "error", err)
			return candidateCheck{step: stepEnd}
		}
		return candidateCheck{step: stepFail, err: fmt.Errorf("fetch predecessor %s@%s: %w", pkg, prevMeta.version, err)}
	}

	// 3. Neither an approval nor a lockfile seed lifts an OSV malware
	//    advisory, just as neither does for the requested version: a
	//    baseline that holds the payload would let the next copy of it
	//    through as zero delta.
	malID, osvStatus, err := s.baselineMalware(ctx, pkg, prevMeta.version)
	if err != nil {
		return candidateCheck{step: stepFail, err: err}
	}
	if malID != "" {
		s.rejectMalwareBaseline(pkg, prevMeta.version, fp.SHA512, malID)
		return candidateCheck{step: stepNext}
	}

	// 4. CG-01 / Trust Bootstrap: verify whether prevMeta earns baseline trust
	//    via explicit SHA-512 approval, lockfile TOFU seed, standalone clean
	//    admission, or aged (>=72h) OSV-checked zero-escalation continuity.
	older := make([]versionMeta, 0, len(w.candidates)-i-1)
	for _, m := range w.candidates[i+1:] {
		if w.unavailable[m.version] || w.uninspectable[m.version] {
			continue
		}
		// Never treat a semver-newer prerelease (ordered after stable releases
		// by semver.Predecessors for a stable target) as an older anchor.
		if semver.Compare(m.version, prevMeta.version) >= 0 {
			continue
		}
		older = append(older, m)
	}
	anchorMeta := selectContinuityAnchor(prevMeta, older)
	admitted, hardQuarantine, srcOrReason, err := s.verifyPredecessorTrust(ctx, w, pkg, fp, osvStatus, anchorMeta, w.authHeaders, w.authScope)
	if errors.Is(err, errCandidateFlagged) {
		// A concurrent evaluation recorded a malware advisory for
		// the candidate after the walk asked OSV about it.
		s.logger.Warn("predecessor got a malware mark while it was verified; trying older releases", "pkg", pkg, "predecessor", prevMeta.version)
		return candidateCheck{step: stepNext}
	}
	if errors.Is(err, errAnchorUninspectable) {
		// The continuity anchor failed deterministic local inspection. Record
		// it in uninspectable (not unavailable) so this candidate is skipped
		// without relaxing fail-closed handling for later transient errors.
		s.metrics.prevFetchErrors.Add(1)
		s.logger.Warn("predecessor continuity anchor could not be inspected; trying older releases", "pkg", pkg, "predecessor", prevMeta.version, "error", err)
		_ = s.recordCandidate(model.DecisionRecord{
			Package: pkg,
			Version: prevMeta.version,
			SHA512:  fp.SHA512,
			State:   model.TrustObserved,
			Reason:  "predecessor bootstrap skipped: " + err.Error(),
		}, false)
		w.uninspectable[anchorMeta.version] = true
		return candidateCheck{step: stepNext}
	}
	if errors.Is(err, errYoungPredecessorUnverifiable) {
		// The anchor's tarball could not be fetched. Older candidates
		// can still serve: an aged low-capability release needs no
		// anchor at all, and a younger one can be checked against a
		// different anchor. Skip this anchor from here on and keep
		// walking; if nothing qualifies, the request is evaluated
		// without a baseline.
		s.metrics.prevFetchErrors.Add(1)
		s.logger.Warn("young predecessor could not be verified; trying older releases", "pkg", pkg, "predecessor", prevMeta.version, "error", err)
		_ = s.recordCandidate(model.DecisionRecord{
			Package: pkg,
			Version: prevMeta.version,
			SHA512:  fp.SHA512,
			State:   model.TrustObserved,
			Reason:  "predecessor bootstrap skipped: " + err.Error(),
		}, false)
		w.unavailable[anchorMeta.version] = true
		return candidateCheck{step: stepNext}
	}
	if err != nil {
		if isOSVRefusal(err) {
			// OSV did not answer for the continuity anchor and
			// osv-fail-mode is closed. That is a refusal, not a
			// predecessor that could not be verified, so it must not
			// end the walk without a baseline either.
			return candidateCheck{step: stepFail, err: err}
		}
		s.metrics.prevFetchErrors.Add(1)
		if len(w.unavailable) > 0 {
			s.logger.Warn("older predecessor could not be verified; evaluating without a baseline", "pkg", pkg, "predecessor", prevMeta.version, "error", err)
			return candidateCheck{step: stepEnd}
		}
		return candidateCheck{step: stepFail, err: fmt.Errorf("verify predecessor %s@%s: %w", pkg, prevMeta.version, err)}
	}
	if admitted {
		return candidateCheck{step: stepFound, fp: fp, src: srcOrReason, osvStatus: osvStatus}
	}
	s.logger.Warn("rejected untrusted predecessor baseline", "pkg", pkg, "predecessor", prevMeta.version, "hard_quarantine", hardQuarantine, "reason", srcOrReason)
	if hardQuarantine {
		_ = s.recordCandidate(model.DecisionRecord{
			Package:     pkg,
			Version:     prevMeta.version,
			SHA512:      fp.SHA512,
			State:       model.TrustQuarantined,
			Quarantined: true,
			Reason:      predecessorRejectedPrefix + srcOrReason,
		}, false)
	} else {
		// Bootstrap could not prove continuity (e.g. missing aged anchor or
		// missing timestamps): leave as OBSERVED so legitimate packages are
		// never falsely poisoned as QUARANTINED in decisions.json.
		_ = s.recordCandidate(model.DecisionRecord{
			Package: pkg,
			Version: prevMeta.version,
			SHA512:  fp.SHA512,
			State:   model.TrustObserved,
			Reason:  "predecessor bootstrap skipped: " + srcOrReason,
		}, false)
	}
	return candidateCheck{step: stepNext}
}

// Reasons recorded for rejected predecessors. store.PurgeBootstrapQuarantines
// reads them back from decisions.json, and so does the store's migration of
// malware quarantines recorded before the advisories had a field of their own.
const (
	predecessorRejectedPrefix = "predecessor baseline rejected: "
	malwareAdvisoryReason     = "OSV malware advisory"
)

// rejectMalwareBaseline quarantines a baseline candidate that OSV flags as
// malware, in memory and durably, the same way the walk records any other
// hard-rejected predecessor, and records the advisory OSV named. No approval
// lifts that quarantine, so the candidate is skipped from then on instead of
// being rejected again on every request. A candidate that already holds a
// malware mark, recorded by a concurrent evaluation or kept while OSV gives
// no answer (see baselineMalware), keeps its record as it is.
func (s *Server) rejectMalwareBaseline(pkg, version, sha512Hex, malID string) {
	unlock := s.lockVersion(pkg, version)
	defer unlock()
	if s.hasMalwareMark(pkg, version) {
		return
	}
	reason := malwareAdvisoryReason + " " + malID
	s.logger.Warn("rejected untrusted predecessor baseline", "pkg", pkg, "predecessor", version, "hard_quarantine", true, "reason", reason)
	s.markMalwareQuarantined(pkg, version, sha512Hex)
	ids, omitted := []string{malID}, 0
	if malID == osv.InvalidIDLabel {
		ids, omitted = nil, 1
	}
	_ = s.cfg.Store.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           pkg,
		Version:           version,
		SHA512:            sha512Hex,
		State:             model.TrustQuarantined,
		Quarantined:       true,
		Reason:            predecessorRejectedPrefix + reason,
		MalwareAdvisories: ids,
		MalwareOmitted:    omitted,
	})
}

// errCandidateFlagged means a baseline candidate holds a malware mark, which a
// concurrent evaluation recorded after the walk asked OSV about it. The walk
// skips the candidate.
var errCandidateFlagged = errors.New("baseline candidate has an OSV malware advisory on record")

// recordCandidate writes the walk's decision about a baseline candidate to
// decisions.json, and puts a QUARANTINED candidate in the quarantine set. It
// holds the version lock, so the write cannot fall between a concurrent
// evaluation's check for a malware mark and its own writes, and it leaves a
// candidate with a malware mark as it is: trusting it (ADMITTED or APPROVED)
// fails with errCandidateFlagged, which the walk must answer by skipping the
// candidate, and any other record would say less than the malware quarantine
// on record. With ifAbsent the record is written only if the version has
// none. Other write errors are ignored, as the walk always has: its records
// cache what it found, and it checks again on the next request.
func (s *Server) recordCandidate(rec model.DecisionRecord, ifAbsent bool) error {
	unlock := s.lockVersion(rec.Package, rec.Version)
	defer unlock()
	if s.hasMalwareMark(rec.Package, rec.Version) {
		if rec.State.IsTrustedBaseline() {
			return errCandidateFlagged
		}
		return nil
	}
	if ifAbsent {
		if existing, err := s.cfg.Store.GetDecision(rec.Package, rec.Version); err == nil && existing != nil {
			return nil
		}
	}
	if rec.State == model.TrustQuarantined {
		s.markQuarantined(rec.Package, rec.Version, rec.SHA512)
	}
	if err := s.cfg.Store.PutDecision(rec); errors.Is(err, store.ErrMalwareOnRecord) {
		// The advisory is on record without a mark: rebuild the mark.
		s.markMalwareQuarantined(rec.Package, rec.Version, rec.SHA512)
		return errCandidateFlagged
	}
	return nil
}

// approvesBaseline reports whether a standing local or project approval covers
// the exact bytes (sha512Hex) of pkg@version, using the shared approval resolver.
func (s *Server) approvesBaseline(pkg, version, sha512Hex string) bool {
	sha := strings.ToLower(strings.TrimSpace(sha512Hex))
	if sha == "" {
		return false
	}
	return s.approvals.Approves(pkg, version, sha)
}

// isDisallowedBaseline reports whether pkg@version may not serve as a
// baseline: it is quarantined, blocked or revoked, or it was only allowed with
// a warning and has no SHA-512 approval.
func (s *Server) isDisallowedBaseline(p, v, h string) bool {
	if s.isVersionQuarantined(p, v, h) || s.cfg.Engine.IsBlocked(p, v) {
		return true
	}
	if rec, err := s.cfg.Store.GetDecision(p, v); err == nil && rec != nil {
		if rec.State == model.TrustRevoked || rec.State == model.TrustWarned {
			// WARNED versions are never allowed to act as a trusted baseline
			// unless explicitly approved for these exact bytes via SHA-512 override.
			targetSHA := strings.ToLower(strings.TrimSpace(h))
			if targetSHA == "" {
				targetSHA = strings.ToLower(strings.TrimSpace(rec.SHA512))
			}
			if rec.State == model.TrustWarned &&
				(rec.SHA512 == "" || strings.EqualFold(strings.TrimSpace(rec.SHA512), targetSHA)) &&
				s.approvesBaseline(p, v, targetSHA) {
				return false
			}
			return true
		}
		if rec.State == model.TrustQuarantined {
			return s.isVersionQuarantined(p, v, rec.SHA512)
		}
	}
	return false
}

// hasAgedRelease reports whether pkg has a release older than targetVer that
// has been public for at least continuityWindow and may serve as a baseline.
// When missing publish timestamps are allowed, a release without one counts,
// since a registry that sends no publish times would otherwise have every
// package it serves judged as brand-new; otherwise an unknown publish time
// never counts. A request left without a baseline is treated as a brand-new
// package only when this is false: a package that has been public for 72h is
// not brand-new just because no baseline could be verified.
//
// A release with an OSV malware advisory does not count. The predecessor walk
// quarantines such a release when it reaches it, but it stops after
// maxPredecessorBootstrapHops releases and skips one whose tarball cannot be
// downloaded, so it may never have looked at it. Releases are checked newest
// first, so repeated requests ask OSV about the same release and its cache
// answers. At most maxAgedReleaseLookups releases are looked up; if all of
// them are flagged, the answer is false, the stricter one.
//
// The lookups go through baselineMalware and follow OSVFailMode as the
// baseline checks do. With osv-fail-mode open, a release that OSV cannot
// answer for counts, as it would without OSV. With closed, the first such
// release ends the search with a *baselineOSVError, which the evaluation
// paths answer with 503; that is the only error returned.
func (s *Server) hasAgedRelease(ctx context.Context, pkg, targetVer string, meta *packumentMeta) (bool, error) {
	if meta == nil {
		return false, nil
	}
	var aged []string
	for ver, vm := range meta.versions {
		if ver == targetVer || semver.Compare(ver, targetVer) >= 0 {
			continue
		}
		if publishedOutsideWindow(vm.publishedAt) ||
			(vm.publishedAt.IsZero() && s.cfg.AllowMissingPublishTimestamps) {
			aged = append(aged, ver)
		}
	}
	slices.SortFunc(aged, func(a, b string) int { return cmp.Or(semver.Compare(b, a), strings.Compare(a, b)) })
	looked := 0
	for _, ver := range aged {
		if s.isDisallowedBaseline(pkg, ver, "") {
			continue
		}
		if looked == maxAgedReleaseLookups {
			break
		}
		looked++
		malID, _, err := s.baselineMalware(ctx, pkg, ver)
		if err != nil {
			return false, err
		}
		if malID == "" {
			return true, nil
		}
	}
	return false, nil
}

// BaselineUnverified is the baseline source recorded for a request judged
// without a baseline although hasAgedRelease found an aged older release: the
// package has a history, but none of it could be verified. A brand-new
// package is recorded as "none", so the audit log and lockdiff report tell the
// two apart.
const BaselineUnverified = "unverified"

const baselineUnverified = BaselineUnverified

// MaxAgedReleaseLookups caps the OSV lookups hasAgedRelease makes for one
// request. Only a release with a malware advisory sends it on to the next
// one, so a package would need that many flagged releases in a row to reach
// the cap, and each lookup can take up to the OSV client's timeout.
const MaxAgedReleaseLookups = 4

const maxAgedReleaseLookups = MaxAgedReleaseLookups

// loadTrustedCachedFingerprint returns the stored fingerprint of pkg@version if
// its stored decision lets it serve as a baseline without being verified
// again. publishedAt is the packument's publish time for version.
func (s *Server) loadTrustedCachedFingerprint(pkg, version string, publishedAt time.Time) (*model.Fingerprint, string, bool) {
	rec, err := s.cfg.Store.GetDecision(pkg, version)
	if err != nil || rec == nil || !rec.State.IsTrustedBaseline() {
		return nil, "", false
	}
	prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, version)
	if err != nil || prevSHA == "" {
		return nil, "", false
	}
	prevFP, err := s.cfg.Store.GetFingerprint(prevSHA)
	if err != nil {
		return nil, "", false
	}
	return s.trustedBaselineCandidate(pkg, version, prevSHA, *rec, prevFP, publishedAt)
}

// trustedBaselineCandidate enforces the shared baseline-eligibility checks for
// both the primary predecessor walk and the stored-baseline fallback: trust
// state, malware absence, exact SHA-512 consistency between index/decision/
// fingerprint, standing approval validity, disallow/blocklist checks, analyzer
// compatibility, fail-closed manifest identity, and admission-rule reverification.
func (s *Server) trustedBaselineCandidate(pkg, version, expectedSHA512 string, rec model.DecisionRecord, fp *model.Fingerprint, publishedAt time.Time) (*model.Fingerprint, string, bool) {
	if fp == nil || !rec.State.IsTrustedBaseline() || rec.HasMalwareAdvisory() {
		return nil, "", false
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(expectedSHA512))
	fpSHA := strings.ToLower(strings.TrimSpace(fp.SHA512))
	if expectedSHA == "" {
		expectedSHA = fpSHA
	}
	if expectedSHA == "" || fpSHA == "" || fpSHA != expectedSHA {
		return nil, "", false
	}
	recSHA := strings.ToLower(strings.TrimSpace(rec.SHA512))
	if recSHA != "" && recSHA != expectedSHA {
		return nil, "", false
	}
	src := "cached_admitted"
	if rec.State == model.TrustApproved {
		// Re-check that approval for these exact bytes has not expired or been revoked.
		if !s.approvesBaseline(pkg, version, expectedSHA) {
			return nil, "", false
		}
		src = "cached_approved"
	} else if rec.BaselineSource == "lockfile_seed" {
		src = "lockfile_seed"
	}
	if s.isDisallowedBaseline(pkg, version, expectedSHA) {
		return nil, "", false
	}
	if !s.fingerprintUsable(fp) {
		return nil, "", false
	}
	if s.cfg.FailMode == FailClosed && validateManifestIdentityFields(pkg, version, fp.HasManifest, fp.ManifestName, fp.ManifestVersion) != nil {
		return nil, "", false
	}
	cp := withPublishTime(*fp, publishedAt)
	if s.needsReverification(rec, &cp) {
		return nil, "", false
	}
	cp.Package = pkg
	cp.Version = version
	cp.SHA512 = expectedSHA
	return &cp, src, true
}

// withPublishTime returns fp with publishedAt, the packument's publish time for
// its version, when the stored fingerprint has none. The time is stored when a
// release is first inspected and is missing if its registry sent no time map
// then. Without this, such a release would stay of unknown age even once the
// packument shows that it is 72h old: an ADMITTED record of it from before
// trust rules revision 1 would be verified again, and one with no older release
// to verify against would drop to OBSERVED for good. A stored time is kept.
func withPublishTime(fp model.Fingerprint, publishedAt time.Time) model.Fingerprint {
	if fp.PublishedAt.IsZero() {
		fp.PublishedAt = publishedAt
	}
	return fp
}

// trustRules is the revision of the admission rules this version applies, and
// is stored on every ADMITTED record it writes. Revision 1 is the first that
// checks a release younger than 72h against an aged anchor before trusting it.
// Revision 2 is the first that, with missing publish timestamps allowed, lets
// an anchor without a publish time vouch only if it is a trusted baseline
// (anchorVouches). Revision 3 reverifies DownloadExec baselines. Revision 4
// reverifies legacy native-binary admissions against current binary-history
// rules and requires an answered OSV lookup for aged genesis platform binaries.
const trustRules = 4

// needsReverification reports whether a stored ADMITTED record must be
// verified again before it may serve as a baseline; fp is the release's
// fingerprint with its publish time. A record that the current rules might
// not have written is verified like a predecessor seen for the first time
// while the release is younger than 72h, or of unknown age; a record that
// passes is rewritten under the current revision, so this happens once. From
// 72h on the current rules admit a clean low-capability release on its own,
// so the old record grants nothing they would not. Approvals are re-checked
// separately and lockfile seeds are trust roots the operator chose, so
// neither is affected.
//
// Versions before revision 1 admitted a low-capability release on its own
// however new it was, and a release that then got the fast lane against it
// was admitted in turn, so such a record is verified again whether or not
// missing timestamps are allowed. Versions before revision 2 let copies of a
// payload without publish times vouch for one another when missing
// timestamps were allowed, so while they are allowed a revision 1 record is
// verified again too, unless its release was judged without a baseline or
// against an approved release, which no copy can have vouched for. With
// timestamps required, revisions 1 and 2 admit the same releases, so a
// revision 1 record is trusted as before; one written while missing
// timestamps were allowed keeps its trust if they are required later.
func (s *Server) needsReverification(rec model.DecisionRecord, fp *model.Fingerprint) bool {
	if rec.State != model.TrustAdmitted || rec.BaselineSource == "lockfile_seed" {
		return false
	}
	if rec.BaselineSource == "aged_platform_binary_genesis" && s.cfg.Engine.QuarantinesPlatformBinaryRecompile() {
		return true
	}
	if rec.TrustRules < 3 && fp.Capabilities.Has(model.CapDownloadExec) {
		return true
	}
	if rec.TrustRules < 4 && fp.Capabilities.Has(model.CapNativeBinary) {
		return true
	}
	if publishedOutsideWindow(fp.PublishedAt) {
		return false
	}
	switch {
	case rec.TrustRules < 1:
		return true
	case rec.TrustRules < 2:
		return s.cfg.AllowMissingPublishTimestamps &&
			rec.BaselineSource != "none" && rec.BaselineSource != "cached_approved"
	}
	return false
}

func (s *Server) fetchPredecessorFingerprint(
	ctx context.Context,
	pkg string,
	prevMeta versionMeta,
	authHeaders http.Header,
	authScope string,
) (*model.Fingerprint, error) {
	if prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, prevMeta.version); err == nil && prevSHA != "" {
		if prevFP, err := s.cfg.Store.GetFingerprint(prevSHA); err == nil && s.fingerprintUsable(prevFP) {
			if s.cfg.FailMode != FailClosed || validateManifestIdentityFields(pkg, prevMeta.version, prevFP.HasManifest, prevFP.ManifestName, prevFP.ManifestVersion) == nil {
				cp := withPublishTime(*prevFP, prevMeta.publishedAt)
				cp.Package = pkg
				cp.Version = prevMeta.version
				return &cp, nil
			}
		}
	}
	if prevMeta.tarballURL == "" {
		return nil, fmt.Errorf("missing upstream tarball URL for predecessor %s@%s", pkg, prevMeta.version)
	}
	if err := s.validateTarballURL(prevMeta.tarballURL); err != nil {
		return nil, fmt.Errorf("disallowed predecessor tarball URL for %s@%s: %w", pkg, prevMeta.version, err)
	}
	key := s.tarballFlightKey("prev", pkg, prevMeta.version, prevMeta.integrity+"|"+prevMeta.shasum, authScope)
	val, err, _ := s.sf.Do(key, func() (any, error) {
		if prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, prevMeta.version); err == nil && prevSHA != "" {
			if prevFP, err := s.cfg.Store.GetFingerprint(prevSHA); err == nil && s.fingerprintUsable(prevFP) {
				if s.cfg.FailMode != FailClosed || validateManifestIdentityFields(pkg, prevMeta.version, prevFP.HasManifest, prevFP.ManifestName, prevFP.ManifestVersion) == nil {
					cp := withPublishTime(*prevFP, prevMeta.publishedAt)
					cp.Package = pkg
					cp.Version = prevMeta.version
					return &cp, nil
				}
			}
		}
		sfCtx, cancel := detachContextWithTimeout(ctx, s.cfg.UpstreamTimeout)
		defer cancel()

		maxComp := s.cfg.TarballLimits.MaxCompressedBytes
		if maxComp <= 0 {
			maxComp = tarball.DefaultMaxCompressedBytes
		}
		// As on the primary path, deferred calls give back the download
		// reservation and the fetch slot if the download panics; the explicit
		// calls below give them back as soon as it is done.
		if err := s.inspectionRefusal(prevMeta.integrity); err != nil {
			return (*model.Fingerprint)(nil), fmt.Errorf("%w: %w", errPredecessorUninspectable, err)
		}
		// Bound temporary files through evaluation. Predecessors have independent
		// slots so a target waiting for its baseline can always make progress.
		select {
		case s.prevStages <- struct{}{}:
			defer func() { <-s.prevStages }()
		case <-sfCtx.Done():
			return (*model.Fingerprint)(nil), &httpStatusError{code: http.StatusServiceUnavailable, msg: "inspection queue saturated"}
		}
		releasePrev, err := s.acquireFetchSlot(sfCtx)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		defer releasePrev()

		s.metrics.upstreamFetches.Add(1)
		s.telemetry.predecessorTarballFetches.Add(1)
		archive, err := s.fetchUpstreamTarballStaged(sfCtx, pkg, prevMeta, authHeaders, maxComp)
		releasePrev()
		if err != nil {
			if errors.Is(err, ErrTarballTooLarge) {
				return (*model.Fingerprint)(nil), fmt.Errorf("%w: %w", errPredecessorUninspectable, err)
			}
			return (*model.Fingerprint)(nil), err
		}
		defer archive.Close()
		s.telemetry.tarballUpstreamBytes.Add(archive.Size())
		sha512Hex := archive.SHA512Hex()
		releaseInspect, err := s.reserveInspectionStaged(sfCtx, pkg, prevMeta.version, sha512Hex, archive)
		if err != nil {
			var httpErr *httpStatusError
			if errors.As(err, &httpErr) && httpErr.code == http.StatusUnprocessableEntity {
				return (*model.Fingerprint)(nil), fmt.Errorf("%w: %w", errPredecessorUninspectable, err)
			}
			return (*model.Fingerprint)(nil), err
		}
		defer releaseInspect()
		res, err := s.inspectTarball(archive.Reader(), s.cfg.TarballLimits)
		if err != nil {
			if inspectionFailureStatus(err) == http.StatusUnprocessableEntity {
				return (*model.Fingerprint)(nil), fmt.Errorf("%w: %w", errPredecessorUninspectable, err)
			}
			return (*model.Fingerprint)(nil), err
		}
		if s.cfg.FailMode == FailClosed {
			if err := validateTarballManifestIdentity(pkg, prevMeta.version, res); err != nil {
				return (*model.Fingerprint)(nil), fmt.Errorf("%w: predecessor manifest identity mismatch for %s@%s: %w", errPredecessorUninspectable, pkg, prevMeta.version, err)
			}
		}
		fp, err := s.fingerprintFromTarballResult(pkg, prevMeta.version, sha512Hex, res)
		if err != nil {
			s.rememberLimit(sha512Hex, err)
			return (*model.Fingerprint)(nil), fmt.Errorf("%w: %w", errPredecessorUninspectable, err)
		}
		fp.PublishedAt = prevMeta.publishedAt
		if s.requiresWarmTarballAuth(pkg, prevMeta, authScope) {
			fp.AuthGated = true
		}
		_ = s.cfg.Store.PutFingerprint(fp)
		// Mark OBSERVED only: inspecting a tarball never grants baseline trust.
		_ = s.recordCandidate(model.DecisionRecord{
			Package: pkg,
			Version: prevMeta.version,
			SHA512:  sha512Hex,
			State:   model.TrustObserved,
			Reason:  "observed as candidate predecessor",
		}, true)
		return &fp, nil
	})
	if err != nil {
		return nil, err
	}
	fp, ok := val.(*model.Fingerprint)
	if !ok || fp == nil {
		return nil, fmt.Errorf("empty predecessor fingerprint for %s@%s", pkg, prevMeta.version)
	}
	return fp, nil
}

// verifyPredecessorTrust enforces an explicit trust-root state machine on cold caches:
//  0. The policy blocklist, which no approval or seed lifts -> hard quarantine,
//     as for the requested version (ensurePrevFingerprint has already rejected
//     a predecessor with an OSV malware advisory)
//  1. Explicit non-expired SHA-512 approval -> TrustApproved ("cached_approved")
//  2. Lockfile TOFU seed matching exact SHA-512 -> TrustAdmitted ("lockfile_seed")
//  3. Remaining hard disqualifiers -> hard quarantine (suspicious static egress
//     sink, non-registry deps)
//  4. Established capability-bearing packages (ENV+NET, SECRET_PATHS, NATIVE_BINARY,
//     PHANTOM_GYP, INSTALL_HOOK, CODE_EXEC+OBFUSCATION, DYNAMIC_REFLECTION+OBFUSCATION) ->
//     require aged (>=72h) OSV-clean zero-escalation continuity against an older anchor release.
//  5. Clean low-capability predecessors -> TrustAdmitted ("standalone_clean"); one
//     younger than 72h, of unknown age, or holding a download-and-execute pattern
//     must first earn ALLOW_FAST_LANE against a continuity anchor.
//
// Without publish times, an anchor that the predecessor passes against must
// also be a trusted baseline before it vouches for it (anchorVouches). w is
// the walk that fp is a candidate of, which checks the anchor; with a nil w,
// such an anchor never vouches.
//
// osvStatus is the status of fp's own OSV malware lookup. A young predecessor
// is judged by the policy engine against its anchor, and the engine takes
// that status instead of looking fp up again.
//
// Returns (admitted, hardQuarantine, baselineSourceOrReason, err). err is
// errCandidateFlagged when a concurrent evaluation recorded a malware
// advisory for fp before it could be trusted.
func (s *Server) verifyPredecessorTrust(
	ctx context.Context,
	w *predecessorWalk,
	pkg string,
	fp *model.Fingerprint,
	osvStatus model.OSVStatus,
	anchorMeta *versionMeta,
	authHeaders http.Header,
	authScope string,
) (bool, bool, string, error) {
	// 0. Neither an approval nor a lockfile seed lifts the blocklist, just as
	//    neither does for the requested version. Blocked versions never get
	//    here as candidates; the check stays as a backstop.
	if s.cfg.Engine.IsBlocked(pkg, fp.Version) {
		return false, true, "matches policy blocklist", nil
	}

	// 1. Explicit SHA-512 approval promotes predecessor directly to APPROVED.
	if approval := s.approvals.Covering(pkg, fp.Version, fp.SHA512); approval != nil {
		reason := "approved predecessor via SHA-512 override"
		if approval.Source != "" {
			reason += " from project approvals in " + approval.Source
		}
		if err := s.recordCandidate(model.DecisionRecord{
			Package:        pkg,
			Version:        fp.Version,
			SHA512:         fp.SHA512,
			State:          model.TrustApproved,
			BaselineSource: "cached_approved",
			Reason:         reason,
		}, false); err != nil {
			return false, false, "", err
		}
		return true, false, "cached_approved", nil
	}

	// 2. Lockfile TOFU seed matching exact SHA-512 (populated via `douse seed --lockfile`).
	if existing, err := s.cfg.Store.GetDecision(pkg, fp.Version); err == nil && existing != nil {
		if existing.State == model.TrustAdmitted && existing.BaselineSource == "lockfile_seed" &&
			existing.SHA512 != "" && existing.SHA512 == fp.SHA512 {
			return true, false, "lockfile_seed", nil
		}
	}

	// 3. Remaining hard disqualifiers for an unapproved unseen predecessor.
	if reason, bad := PredecessorHasHardDisqualifier(fp); bad {
		return false, true, reason, nil
	}

	// 4. Capabilities that legitimately persist across releases in major libraries
	//    (e.g. ENV+NET in axios, SECRET_PATHS in AWS SDK credential providers,
	//    NATIVE_BINARY/PHANTOM_GYP/INSTALL_HOOK in sharp/esbuild/better-sqlite3,
	//    CODE_EXEC+OBFUSCATION in lodash/zod) require zero-delta continuity against
	//    an aged (>=72h) OSV-clean anchor release before the unseen predecessor can
	//    be trusted. Brand-new or newly-introduced binding.gyp / hooks / binaries
	//    still quarantine immediately.
	needsContinuity := PredecessorNeedsContinuity(fp)
	if !needsContinuity {
		// A low-capability predecessor that is still inside the 72h window (or
		// whose age is unknown) has had no time to be caught by OSV or the
		// community. Admitting it on its own would let an attacker publish the
		// same payload twice and have the first copy vouch for the second, so it
		// must first earn ALLOW_FAST_LANE against a continuity anchor.
		//
		// That is not always the verdict it would get if it were requested
		// directly, which compares it with the baseline its own walk finds,
		// usually the release just before it. Anything it adds over the anchor
		// keeps it out, which is what stops a repeated payload, but a
		// capability the anchor already had does not count against it, even
		// if a release in between dropped it. With an aged 1.0.0 that makes
		// network calls, a young 1.0.1 that does not and a young 1.0.2 that
		// does again, 1.0.2 requested directly gets ALLOW_WARN against 1.0.1
		// (QUARANTINE under strict), yet it is admitted here as the baseline
		// for 1.0.3.
		//
		// With publish timestamps (the default) the anchor has itself been
		// public for at least 72h, so no burst of rapid copies can supply it.
		// selectContinuityAnchor prefers a release at least 72h older than the
		// predecessor; when there is none it takes the oldest older release,
		// which loadContinuityAnchor accepts only if it is 72h old itself. When
		// missing timestamps are allowed and a version has none, the anchor is
		// next older release. Undated anchors must earn trust themselves.
		if !publishedOutsideWindow(fp.PublishedAt) || fp.Capabilities.Has(model.CapDownloadExec) {
			age := "is younger than 72h"
			if fp.PublishedAt.IsZero() {
				age = "has no publish time"
			} else if publishedOutsideWindow(fp.PublishedAt) {
				age = "holds a download-and-execute pattern"
			}
			if anchorMeta == nil {
				return false, false, fmt.Sprintf("predecessor %s %s and has no older release to verify against", fp.Version, age), nil
			}
			anchorFP, _, reason, err := s.loadContinuityAnchor(ctx, pkg, fp, anchorMeta, authHeaders, authScope)
			if isOSVRefusal(err) {
				// OSV did not answer for the anchor and osv-fail-mode is
				// closed. Wrapped like a failed download, the walk would
				// skip the anchor as unavailable and judge the request
				// against an older release instead of refusing it.
				return false, false, "", err
			}
			if err != nil {
				if errors.Is(err, errPredecessorUninspectable) {
					return false, false, "", fmt.Errorf("%w: continuity anchor %s: %w", errAnchorUninspectable, anchorMeta.version, err)
				}
				return false, false, "", fmt.Errorf("%w: continuity anchor %s: %v", errYoungPredecessorUnverifiable, anchorMeta.version, err)
			}
			if anchorFP == nil {
				// A refused anchor only means this predecessor cannot be
				// verified; even an anchor with a malware advisory says
				// nothing against it. Leave it OBSERVED rather than
				// quarantining a release that may be clean. The flagged
				// anchor is quarantined itself if the walk reaches it.
				return false, false, reason, nil
			}
			next := *fp
			delta := ComputeFullDelta(anchorFP, &next)
			if err := s.checkDependencyHistory(ctx, &delta, &next, authHeaders); err != nil {
				return false, false, "", err
			}
			// With OSV enabled, the walk has already asked about fp: OSV
			// listed no malware advisory or, with osv-fail-mode open, did not
			// answer, and fp is then judged as it would be without OSV.
			// Passing that status spares the engine a second lookup, and a
			// non-nil empty CVE list skips the engine's CVE lookups: CVE
			// status never changes whether a delta qualifies for the fast lane.
			delta.OSVStatus = osvStatus
			verdict := s.cfg.Engine.EvaluateWithContext(ctx, delta, next, anchorFP, nil, []string{})
			if verdict.Decision != model.DecisionAllowFastLane {
				return false, false, fmt.Sprintf("predecessor %s %s and would get %s against anchor %s (%s)", fp.Version, age, verdict.Decision, anchorFP.Version, verdict.Reason), nil
			}
			why, err := s.anchorVouches(ctx, w, fp, anchorMeta, anchorFP)
			if err != nil {
				return false, false, "", err
			}
			if why != "" {
				return false, false, why, nil
			}
		}
		if err := s.recordCandidate(model.DecisionRecord{
			Package:        pkg,
			Version:        fp.Version,
			SHA512:         fp.SHA512,
			State:          model.TrustAdmitted,
			BaselineSource: "standalone_clean",
			Reason:         "predecessor passed standalone baseline check",
			TrustRules:     trustRules,
		}, false); err != nil {
			return false, false, "", err
		}
		return true, false, "standalone_clean", nil
	}

	if anchorMeta == nil {
		// Consistent with anchorVouches (where an aged first release of a
		// native-binary package anchors on age alone), a pure OS+CPU
		// PlatformBinaryPackage that IS the package's genesis release (no
		// strictly older version exists in the registry, so it never escalated
		// from a binary-free release) and has been public >= 72h with an
		// answered, malware-free OSV lookup can serve as a baseline for
		// subsequent same-path recompiles when policy allows
		// PlatformBinaryRecompile (e.g. balanced mode for two-release native
		// toolchains like @typescript/typescript-linux-x64). When OSV is
		// disabled or unavailable, never grant durable genesis trust from the
		// absence of an advisory answer.
		if fp.PlatformBinaryPackage && publishedOutsideWindow(fp.PublishedAt) &&
			osvStatus == model.OSVAnswered &&
			w != nil && !hasStrictlyOlderVersion(w.versions, fp.Version) &&
			!s.cfg.Engine.QuarantinesPlatformBinaryRecompile() {
			if err := s.recordCandidate(model.DecisionRecord{
				Package:        pkg,
				Version:        fp.Version,
				SHA512:         fp.SHA512,
				State:          model.TrustAdmitted,
				BaselineSource: "aged_platform_binary_genesis",
				Reason:         fmt.Sprintf("predecessor is aged (>=72h) genesis pure platform-binary release (%s)", fp.Version),
				TrustRules:     trustRules,
			}, false); err != nil {
				return false, false, "", err
			}
			return true, false, "aged_platform_binary_genesis", nil
		}
		return false, false, "unapproved predecessor holds sensitive capabilities without older continuity anchor", nil
	}
	anchorFP, hard, reason, err := s.loadContinuityAnchor(ctx, pkg, fp, anchorMeta, authHeaders, authScope)
	if err != nil {
		// An OSV refusal under osv-fail-mode closed is answered with 503
		// whatever FailMode says, so --fail-mode open must not turn it into
		// an unavailable anchor.
		if isOSVRefusal(err) {
			return false, false, "", err
		}
		if errors.Is(err, errPredecessorUninspectable) {
			return false, false, "", fmt.Errorf("%w: continuity anchor %s: %w", errAnchorUninspectable, anchorMeta.version, err)
		}
		if s.cfg.FailMode == FailClosed {
			return false, false, "", err
		}
		return false, false, "older continuity anchor unavailable", nil
	}
	if anchorFP == nil {
		return false, hard, reason, nil
	}

	// fp can be shared with other requests through the predecessor
	// singleflight, and ComputeFullDelta writes to the fingerprint it is
	// given, so compare a copy.
	next := *fp
	anchorDelta := ComputeFullDelta(anchorFP, &next)
	if err := s.checkDependencyHistory(ctx, &anchorDelta, &next, authHeaders); err != nil {
		return false, false, "", err
	}
	if AnchorDeltaEscalates(anchorDelta) {
		return false, true, fmt.Sprintf("unreviewed capability escalation vs %s (%s)", anchorFP.Version, anchorDelta.Added.String()), nil
	}
	// Apply the policy engine (including flowdiff findings, DenyCapabilities,
	// and QuarantineNewEgressHosts) to the sensitive predecessor as well so a
	// two-step publish cannot smuggle a new destination past flow_diff enforce.
	anchorDelta.OSVStatus = osvStatus
	verdict := s.cfg.Engine.EvaluateWithContext(ctx, anchorDelta, next, anchorFP, nil, []string{})
	if verdict.Decision != model.DecisionAllowFastLane {
		return false, verdict.Decision == model.DecisionQuarantine, fmt.Sprintf("predecessor %s would get %s against anchor %s (%s)", fp.Version, verdict.Decision, anchorFP.Version, verdict.Reason), nil
	}
	why, err := s.anchorVouches(ctx, w, fp, anchorMeta, anchorFP)
	if err != nil {
		return false, false, "", err
	}
	if why != "" {
		return false, false, why, nil
	}

	admitReason := fmt.Sprintf("predecessor verified zero-delta continuity vs aged anchor %s", anchorFP.Version)
	if s.anchorNeedsTrust(fp, anchorMeta) {
		admitReason = fmt.Sprintf("predecessor verified zero-delta continuity vs trusted anchor %s", anchorFP.Version)
	}
	if err := s.recordCandidate(model.DecisionRecord{
		Package:        pkg,
		Version:        fp.Version,
		SHA512:         fp.SHA512,
		State:          model.TrustAdmitted,
		BaselineSource: "aged_anchor_verified",
		Reason:         admitReason,
		TrustRules:     trustRules,
	}, false); err != nil {
		return false, false, "", err
	}
	return true, false, "aged_anchor_verified", nil
}

// errYoungPredecessorUnverifiable means a predecessor inside the 72h window
// could not be checked because its continuity anchor could not be fetched.
// The bootstrap then skips that anchor and keeps walking older releases
// instead of failing the request, and falls back to no baseline if none
// qualifies.
var errYoungPredecessorUnverifiable = errors.New("young predecessor could not be verified against an older release")

// errPredecessorUninspectable wraps deterministic local archive, manifest, or
// analysis-limit failures on a predecessor tarball (as opposed to transient
// upstream, OSV, budget-saturation, or disk I/O errors). The predecessor walk
// skips deterministically uninspectable predecessors rather than failing the
// target install with HTTP 503 retries.
var errPredecessorUninspectable = errors.New("predecessor archive could not be inspected")

// errAnchorUninspectable wraps errPredecessorUninspectable when encountered on
// a continuity anchor so the walk records the anchor in w.uninspectable instead
// of w.unavailable and preserves fail-closed handling for later transient errors.
var errAnchorUninspectable = errors.New("predecessor continuity anchor could not be inspected")

// ContinuityWindow is how long a release must have been public before it can
// anchor trust on its own: long enough for OSV and the community to flag it.
const ContinuityWindow = 72 * time.Hour

// PublishedOutsideWindowAt reports whether publishedAt is known to be at least
// ContinuityWindow before now. An unknown publish time counts as inside the
// window.
func PublishedOutsideWindowAt(publishedAt, now time.Time) bool {
	return !publishedAt.IsZero() && now.Sub(publishedAt) >= ContinuityWindow
}

// publishedOutsideWindow reports whether a release is known to have been
// public for at least continuityWindow. An unknown publish time counts as
// inside the window.
func publishedOutsideWindow(publishedAt time.Time) bool {
	return PublishedOutsideWindowAt(publishedAt, time.Now())
}

// PredecessorHasHardDisqualifier reports whether an unapproved unseen
// predecessor carries a disqualifying static artifact (suspicious egress sink
// or non-registry dependency).
func PredecessorHasHardDisqualifier(fp *model.Fingerprint) (string, bool) {
	if fp == nil {
		return "", false
	}
	if len(fp.SuspiciousEgress) > 0 {
		return "contains suspicious static egress sink", true
	}
	if len(fp.NonRegistryDeps) > 0 {
		return "contains non-registry URL/git dependency", true
	}
	return "", false
}

// PredecessorNeedsContinuity reports whether an unapproved unseen predecessor
// carries sensitive capabilities that require zero-delta continuity against an
// older aged anchor before it may serve as a baseline.
func PredecessorNeedsContinuity(fp *model.Fingerprint) bool {
	if fp == nil {
		return false
	}
	return (fp.Capabilities.HasAny(model.CapEnvAccess|model.CapSecretPaths) &&
		fp.Capabilities.HasAny(model.CapNetEgress|model.CapCodeExec)) ||
		fp.Capabilities.Has(model.CapSecretPaths) ||
		fp.Capabilities.Has(model.CapNativeBinary) ||
		fp.Capabilities.Has(model.CapPhantomGyp) ||
		fp.Capabilities.Has(model.CapInstallHook) ||
		fp.Capabilities.Has(model.CapCodeExec|model.CapObfuscation) ||
		fp.Capabilities.Has(model.CapDynamicReflection|model.CapObfuscation)
}

// AnchorAcceptableAge enforces the publish-timestamp and 72h continuity-window
// check shared by proxy and lockdiff when vetting a continuity anchor.
func AnchorAcceptableAge(prevPublishedAt, anchorPublishedAt, now time.Time, allowMissing bool) (bool, string) {
	if !allowMissing && (prevPublishedAt.IsZero() || anchorPublishedAt.IsZero()) {
		return false, "publish timestamps unavailable (missing timestamps are not allowed)"
	}
	if !prevPublishedAt.IsZero() && !anchorPublishedAt.IsZero() {
		gap := prevPublishedAt.Sub(anchorPublishedAt)
		anchorAge := now.Sub(anchorPublishedAt)
		if gap < ContinuityWindow && anchorAge < ContinuityWindow {
			return false, "continuity anchor is younger than 72h age window"
		}
	}
	return true, ""
}

// AnchorDeltaEscalates reports whether a sensitive predecessor escalated over
// its continuity anchor in any capability, script, binary, dependency, egress,
// or MCP dimension.
func AnchorDeltaEscalates(delta model.DeltaReport) bool {
	changedBinaryBlocks := len(delta.ChangedBinaries) != 0 && !delta.PlatformBinaryRecompile
	return len(delta.YoungDependencies)+len(delta.UnimportedDependencies)+len(delta.UnverifiedDependencies) > 0 ||
		changedBinaryBlocks || delta.Added != 0 || delta.BehavioralCoupling || delta.FileCouplingAdded ||
		len(delta.NewSuspiciousEgress) > 0 || len(delta.AddedNonRegistryDeps) > 0 ||
		len(delta.MCPDiffs) > 0 || len(delta.ScriptsChanged) > 0
}

// HasStrictlyOlderVersion reports whether any version in versions sorts
// strictly before target under SemVer precedence.
func HasStrictlyOlderVersion(versions []string, target string) bool {
	for _, ver := range versions {
		if semver.Compare(ver, target) < 0 {
			return true
		}
	}
	return false
}

// NativeBinaryHistoryTargets selects the prior releases that must already carry
// CapNativeBinary for an unapproved aged native-binary anchor to vouch for a
// successor (preventing sameelf3 binary laundering over a binary-free history).
func NativeBinaryHistoryTargets(anchor *model.Fingerprint, older []PredecessorMeta, now time.Time) []PredecessorMeta {
	if len(older) == 0 {
		return nil
	}
	sorted := slices.Clone(older)
	slices.SortFunc(sorted, func(a, b PredecessorMeta) int {
		return cmp.Or(semver.Compare(b.Version, a.Version), strings.Compare(a.Version, b.Version))
	})
	var toCheck []PredecessorMeta
	if anchor != nil && anchor.PlatformBinaryPackage {
		earliest := sorted[len(sorted)-1]
		for idx := len(sorted) - 1; idx >= 0; idx-- {
			if semver.IsStable(sorted[idx].Version) && PublishedOutsideWindowAt(sorted[idx].PublishedAt, now) {
				earliest = sorted[idx]
				break
			}
		}
		toCheck = append(toCheck, earliest)
		if sorted[0].Version != earliest.Version {
			toCheck = append(toCheck, sorted[0])
		}
		return toCheck
	}
	toCheck = append(toCheck, sorted[len(sorted)-1])
	limit := min(len(sorted)-1, MaxPredecessorBootstrapHops-1)
	for idx := 0; idx < limit; idx++ {
		toCheck = append(toCheck, sorted[idx])
	}
	return toCheck
}

func hasStrictlyOlderVersion(versions map[string]versionMeta, target string) bool {
	for _, vm := range versions {
		if semver.Compare(vm.version, target) < 0 {
			return true
		}
	}
	return false
}

// loadContinuityAnchor fetches and vets the older release that an unseen
// predecessor is verified against. It refuses anchors that are too close in
// time to the predecessor, that lack timestamps when timestamps are required,
// or that carry an OSV malware advisory. A nil fingerprint with a nil error
// means the anchor was refused for the returned reason; a non-nil error means
// it could not be fetched, and the caller decides what that costs, or that
// OSV did not answer for it. An anchor it returns can refuse a predecessor
// that escalates against it; to vouch for one that passes, it may also have
// to be a trusted baseline (anchorVouches).
//
// The malware lookup goes through baselineMalware and follows OSVFailMode.
// With osv-fail-mode open, an anchor that OSV cannot answer for is used, as
// it would be without OSV. With closed, the error is a *baselineOSVError,
// which callers must pass on so the request is answered with 503 whatever
// FailMode says, never treat as an anchor that could not be fetched.
func (s *Server) loadContinuityAnchor(
	ctx context.Context,
	pkg string,
	fp *model.Fingerprint,
	anchorMeta *versionMeta,
	authHeaders http.Header,
	authScope string,
) (*model.Fingerprint, bool, string, error) {
	if ok, reason := AnchorAcceptableAge(fp.PublishedAt, anchorMeta.publishedAt, time.Now(), s.cfg.AllowMissingPublishTimestamps); !ok {
		if reason == "continuity anchor is younger than 72h age window" {
			return nil, false, fmt.Sprintf("continuity anchor %s is younger than 72h age window", anchorMeta.version), nil
		}
		return nil, false, reason, nil
	}

	anchorFP, err := s.fetchPredecessorFingerprint(ctx, pkg, *anchorMeta, authHeaders, authScope)
	if err != nil {
		return nil, false, "", err
	}
	malID, _, err := s.baselineMalware(ctx, pkg, anchorFP.Version)
	if err != nil {
		return nil, false, "", err
	}
	if malID != "" {
		return nil, true, fmt.Sprintf("continuity anchor %s has OSV malware advisory %s", anchorFP.Version, malID), nil
	}
	return anchorFP, false, "", nil
}

// anchorVouches returns why anchorMeta, the continuity anchor that fp has just
// passed against, may not vouch for fp, or "" if it may. When missing publish
// timestamps are allowed and fp or the anchor has no publish time, nothing
// shows that the anchor was public before a burst of copies of fp's payload:
// a release without a time is anchored on the next older release, so three
// copies in a row used to vouch for one another (issue #44). Such an anchor
// vouches only if its own publish time shows that it has been public for
// 72h, or if it is a trusted baseline itself: approved, seeded from a
// lockfile or admitted earlier, or admitted now because it passes against an
// anchor that vouches for it in turn. The walk checks the anchor as it checks
// any candidate, which counts against maxPredecessorBootstrapHops, so a chain
// is followed at most that far. The error is an OSV refusal from a release in
// the anchor's chain, which ends the walk (see ensurePrevFingerprint).
func (s *Server) anchorVouches(ctx context.Context, w *predecessorWalk, fp *model.Fingerprint, anchorMeta *versionMeta, anchor *model.Fingerprint) (string, error) {
	if anchor.Capabilities.Has(model.CapDownloadExec) {
		// Only an aged first release can start a chain on age alone. Inspect
		// the complete version list: an unavailable or disallowed older
		// release still means that this is not the first release.
		if w != nil && len(w.versions) > 0 && publishedOutsideWindow(anchorMeta.publishedAt) {
			first := true
			for version := range w.versions {
				if semver.Compare(version, anchorMeta.version) < 0 {
					first = false
					break
				}
			}
			if first {
				return "", nil
			}
		}
	} else if anchor.Capabilities.Has(model.CapNativeBinary) && !s.anchorNeedsTrust(fp, anchorMeta) {
		// Prevent an unapproved aged release from introducing a native binary
		// into a previously binary-free package and vouching for later copies
		// on age alone (even across multiple repeated releases such as
		// sameelf3), while still allowing packages that have shipped native
		// binaries since their earliest release (e.g. sharp, esbuild) to
		// recompile across releases.
		if w == nil || len(w.versions) == 0 {
			return "", nil
		}
		if _, _, ok := s.loadTrustedCachedFingerprint(w.pkg, anchorMeta.version, anchorMeta.publishedAt); ok {
			return "", nil
		}
		if s.approvals.Approves(w.pkg, anchorMeta.version, anchor.SHA512) {
			return "", nil
		}
		var older []PredecessorMeta
		for _, vm := range w.versions {
			if semver.Compare(vm.version, anchorMeta.version) < 0 {
				older = append(older, PredecessorMeta{Version: vm.version, PublishedAt: vm.publishedAt})
			}
		}
		if len(older) == 0 {
			// Aged first release of a native-binary package can anchor on age alone.
			return "", nil
		}
		targets := NativeBinaryHistoryTargets(anchor, older, time.Now())
		toCheck := make([]versionMeta, 0, len(targets))
		for _, target := range targets {
			toCheck = append(toCheck, w.versions[target.Version])
		}
		if len(toCheck) == 2 && anchor.PlatformBinaryPackage {
			type priorRes struct {
				prior versionMeta
				fp    *model.Fingerprint
				err   error
			}
			results := make([]priorRes, 2)
			var wg sync.WaitGroup
			for idx, prior := range toCheck {
				wg.Add(1)
				go func(i int, p versionMeta) {
					defer wg.Done()
					pfp, perr := s.fetchPredecessorFingerprint(ctx, w.pkg, p, w.authHeaders, w.authScope)
					results[i] = priorRes{prior: p, fp: pfp, err: perr}
				}(idx, prior)
			}
			wg.Wait()
			for _, r := range results {
				if r.err != nil {
					if isOSVRefusal(r.err) {
						return "", r.err
					}
					return fmt.Sprintf("continuity anchor %s holds native binary and prior release %s could not be verified", anchorMeta.version, r.prior.version), nil
				}
				if !r.fp.Capabilities.Has(model.CapNativeBinary) {
					return fmt.Sprintf("continuity anchor %s introduced native binary over binary-free release %s and is not a trusted baseline", anchorMeta.version, r.prior.version), nil
				}
			}
			return "", nil
		}
		for _, prior := range toCheck {
			prevFP, err := s.fetchPredecessorFingerprint(ctx, w.pkg, prior, w.authHeaders, w.authScope)
			if err != nil {
				if isOSVRefusal(err) {
					return "", err
				}
				return fmt.Sprintf("continuity anchor %s holds native binary and prior release %s could not be verified", anchorMeta.version, prior.version), nil
			}
			if !prevFP.Capabilities.Has(model.CapNativeBinary) {
				return fmt.Sprintf("continuity anchor %s introduced native binary over binary-free release %s and is not a trusted baseline", anchorMeta.version, prior.version), nil
			}
		}
		return "", nil
	} else if !s.anchorNeedsTrust(fp, anchorMeta) {
		return "", nil
	}
	age := "has no publish time"
	if !anchorMeta.publishedAt.IsZero() {
		age = "is younger than 72h"
	}
	why := fmt.Sprintf("continuity anchor %s %s and is not a trusted baseline", anchorMeta.version, age)
	if w == nil {
		return why, nil
	}
	j := slices.IndexFunc(w.candidates, func(m versionMeta) bool { return m.version == anchorMeta.version })
	if j < 0 {
		return why, nil
	}
	if _, ok := w.checked[j]; !ok && w.hops >= maxPredecessorBootstrapHops {
		return fmt.Sprintf("continuity anchor %s %s and was not checked: the walk checks at most %d releases", anchorMeta.version, age, maxPredecessorBootstrapHops), nil
	}
	switch c := w.check(ctx, j); {
	case c.step == stepFound:
		return "", nil
	case c.step == stepFail && isOSVRefusal(c.err):
		return "", c.err
	}
	return why, nil
}

// anchorNeedsTrust reports whether anchorMeta must be a trusted baseline to
// vouch for fp; see anchorVouches.
func (s *Server) anchorNeedsTrust(fp *model.Fingerprint, anchorMeta *versionMeta) bool {
	return s.cfg.AllowMissingPublishTimestamps &&
		(fp.PublishedAt.IsZero() || anchorMeta.publishedAt.IsZero()) &&
		!publishedOutsideWindow(anchorMeta.publishedAt)
}

// SelectContinuityAnchor chooses an older release to verify that an unseen
// predecessor did not introduce sensitive capabilities in a rapid-fire burst.
// When npm publish timestamps are available, it prefers the newest candidate
// published at least 72h earlier than prev (falling back to the oldest
// candidate if all older releases are within 72h).
func SelectContinuityAnchor(prev PredecessorMeta, older []PredecessorMeta) (PredecessorMeta, bool) {
	if len(older) == 0 {
		return PredecessorMeta{}, false
	}
	if prev.PublishedAt.IsZero() {
		return older[0], true
	}
	for idx := range older {
		pub := older[idx].PublishedAt
		if !pub.IsZero() && prev.PublishedAt.Sub(pub) >= ContinuityWindow {
			return older[idx], true
		}
	}
	return older[len(older)-1], true
}

func selectContinuityAnchor(prevMeta versionMeta, older []versionMeta) *versionMeta {
	if len(older) == 0 {
		return nil
	}
	refs := make([]PredecessorMeta, len(older))
	for i, m := range older {
		refs[i] = PredecessorMeta{Version: m.version, PublishedAt: m.publishedAt}
	}
	chosen, ok := SelectContinuityAnchor(PredecessorMeta{Version: prevMeta.version, PublishedAt: prevMeta.publishedAt}, refs)
	if !ok {
		return nil
	}
	for i := range older {
		if older[i].version == chosen.Version {
			am := older[i]
			return &am
		}
	}
	return nil
}

// enrichWarnedFlowBaseline supplies a flowdiff-only baseline when no trusted
// predecessor exists (prevFP == nil) because the prior release was installed
// through the proxy with ALLOW_WARN (TrustWarned). Keeping TrustWarned out of
// capability baselines prevents multi-release capability creep, while still
// diffing its FlowSummary prevents a Tier 1 new destination in a later release
// from escaping flow_diff=enforce with only a warning.
func (s *Server) enrichWarnedFlowBaseline(delta *model.DeltaReport, next model.Fingerprint, prevFP *model.Fingerprint, meta *packumentMeta) {
	if prevFP != nil || s.skipFlowSummary() || s.cfg.Engine == nil || delta == nil || delta.FlowBaseline != "" {
		return
	}
	warned := s.findWarnedFlowBaseline(next.Package, next.Version, meta)
	if warned == nil {
		return
	}
	s.cfg.Engine.EnrichFlow(delta, next, warned)
}

func (s *Server) findWarnedFlowBaseline(pkg, targetVer string, meta *packumentMeta) *model.Fingerprint {
	decisions, err := s.cfg.Store.ListDecisions()
	if err != nil {
		return nil
	}
	var bestRec *model.DecisionRecord
	for i := range decisions {
		rec := &decisions[i]
		if rec.Package != pkg || rec.State != model.TrustWarned || rec.HasMalwareAdvisory() {
			continue
		}
		if rec.Version == "" || rec.Version == targetVer || semver.Compare(rec.Version, targetVer) >= 0 {
			continue
		}
		if s.isVersionQuarantined(pkg, rec.Version, rec.SHA512) || s.cfg.Engine.IsBlocked(pkg, rec.Version) {
			continue
		}
		if bestRec == nil || semver.Compare(rec.Version, bestRec.Version) > 0 {
			bestRec = rec
		}
	}
	if bestRec == nil {
		return nil
	}
	sha := bestRec.SHA512
	if sha == "" {
		sha, err = s.cfg.Store.GetVersionSHA512(pkg, bestRec.Version)
		if err != nil || sha == "" {
			return nil
		}
	}
	fp, err := s.cfg.Store.GetFingerprint(sha)
	if err != nil || !s.fingerprintUsable(fp) || fp.Flow == nil {
		return nil
	}
	if s.cfg.FailMode == FailClosed && validateManifestIdentityFields(pkg, bestRec.Version, fp.HasManifest, fp.ManifestName, fp.ManifestVersion) != nil {
		return nil
	}
	cp := *fp
	if meta != nil {
		cp = withPublishTime(cp, meta.versions[bestRec.Version].publishedAt)
	}
	cp.Package = pkg
	cp.Version = bestRec.Version
	return &cp
}

// ComputeFullDelta computes the capability delta between an optional prev
// fingerprint and next, runs MCP/skill artifact rug-pull diffing, and updates
// next.Capabilities, delta.Added, delta.AddedEvidence, and delta.MCPDiffs.
func ComputeFullDelta(prev *model.Fingerprint, next *model.Fingerprint) model.DeltaReport {
	delta := capability.ComputeDelta(prev, *next)

	var prevArtifacts []model.MCPArtifact
	if prev != nil {
		prevArtifacts = prev.MCPArtifacts
	}
	if diffs := mcpdiff.DiffArtifacts(prevArtifacts, next.MCPArtifacts); len(diffs) > 0 {
		delta.MCPDiffs = diffs
		delta.Added |= model.CapMCPRugPull
		next.Capabilities |= model.CapMCPRugPull
		for _, md := range diffs {
			file := md.Source
			if file == "" {
				file = "mcp"
			}
			snippet := ""
			if len(md.AddedLines) > 0 {
				snippet = md.AddedLines[0]
			}
			delta.AddedEvidence = append(delta.AddedEvidence, model.Evidence{
				Capability: model.CapMCPRugPull,
				CapName:    model.CapMCPRugPull.String(),
				File:       file,
				Line:       1,
				Snippet:    snippet,
				Reason:     md.Detail,
			})
		}
	}

	return delta
}
