package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// targetAdvisories is OSV's answer, or the lack of one, for the exact
// package version being evaluated.
type targetAdvisories struct {
	status model.OSVStatus
	adv    osv.Advisories
	err    error
}

// startTargetLookup asks OSV about pkg@version in the background so the
// lookup overlaps the download and baseline work; receive from the channel
// once to get the answer. The channel is buffered, so returning early never
// strands the goroutine, and the OSV client's own timeout bounds it.
func (s *Server) startTargetLookup(ctx context.Context, pkg, version string) <-chan targetAdvisories {
	ch := make(chan targetAdvisories, 1)
	if s.cfg.OSVClient == nil {
		ch <- targetAdvisories{status: model.OSVDisabled}
		return ch
	}
	s.telemetry.osvTargetLookups.Add(1)
	// A client that hangs up must not turn into "OSV unavailable".
	ctx = context.WithoutCancel(ctx)
	go func() {
		adv, err := s.cfg.OSVClient.Lookup(ctx, pkg, version)
		if err != nil {
			ch <- targetAdvisories{status: model.OSVUnavailable, adv: adv, err: err}
			return
		}
		ch <- targetAdvisories{status: model.OSVAnswered, adv: adv}
	}()
	return ch
}

// baselineMalware asks OSV about an older release that the verdict for the
// requested version depends on and returns the first malware advisory it
// lists ("" if none) with the status of the lookup. That is a release about
// to serve as the baseline, which is never trusted when flagged, whatever its
// approval, lockfile seed or cached trust state; the continuity anchor that
// an unseen candidate is verified against (loadContinuityAnchor); or an aged
// release that keeps a package without a baseline from being judged
// brand-new (hasAgedRelease).
//
// The lookup ignores the client's cancellation, as the requested version's
// own lookup does, so a client that hangs up cannot turn into "OSV
// unavailable"; the OSV client's timeout still bounds it. A failed lookup is
// counted in osv_lookup_errors and logged. With OSVFailMode closed it returns
// a *baselineOSVError, which the evaluation paths answer with 503. With
// OSVFailMode open the release is used as it would be without OSV, and a
// baseline's "unavailable" status is recorded in the audit event.
//
// A release with a malware mark is flagged whenever OSV gives no answer for
// it, failed or turned off, as the requested version is (evaluateTarget): it
// returns the advisory on record, and never the 503, since nothing is left
// to decide. The walk passes over a marked release before it gets here, so
// this is for a mark that a concurrent evaluation recorded meanwhile.
func (s *Server) baselineMalware(ctx context.Context, pkg, version string) (string, model.OSVStatus, error) {
	if s.cfg.OSVClient == nil {
		if s.hasMalwareMark(pkg, version) {
			return s.recordedMalwareID(pkg, version), model.OSVDisabled, nil
		}
		return "", model.OSVDisabled, nil
	}
	s.telemetry.osvBaselineLookups.Add(1)
	osvBaseStart := time.Now()
	malID, _, err := s.cfg.OSVClient.HasMalwareAdvisory(context.WithoutCancel(ctx), pkg, version)
	addElapsedNs(&s.telemetry.osvBaselineWaitNs, osvBaseStart)
	return s.finishBaselineMalware(pkg, version, baselineOSVResult{
		malID:     malID,
		osvStatus: model.OSVAnswered,
		err:       err,
	})
}

type baselineOSVResult struct {
	malID     string
	osvStatus model.OSVStatus
	err       error
}

// startBaselineMalware overlaps an older release's OSV malware lookup with
// downloading and inspecting its tarball so target and predecessor OSV lookups
// coalesce into the same /v1/querybatch request. Errors are logged and counted
// only when finishBaselineMalware consumes the result after the tarball succeeds.
func (s *Server) startBaselineMalware(ctx context.Context, pkg, version string) <-chan baselineOSVResult {
	ch := make(chan baselineOSVResult, 1)
	if s.cfg.OSVClient == nil {
		if s.hasMalwareMark(pkg, version) {
			ch <- baselineOSVResult{malID: s.recordedMalwareID(pkg, version), osvStatus: model.OSVDisabled}
		} else {
			ch <- baselineOSVResult{osvStatus: model.OSVDisabled}
		}
		return ch
	}
	s.telemetry.osvBaselineLookups.Add(1)
	bgCtx := context.WithoutCancel(ctx)
	go func() {
		osvBaseStart := time.Now()
		malID, _, err := s.cfg.OSVClient.HasMalwareAdvisory(bgCtx, pkg, version)
		addElapsedNs(&s.telemetry.osvBaselineWaitNs, osvBaseStart)
		ch <- baselineOSVResult{malID: malID, osvStatus: model.OSVAnswered, err: err}
	}()
	return ch
}

func (s *Server) finishBaselineMalware(pkg, version string, res baselineOSVResult) (string, model.OSVStatus, error) {
	if res.err != nil {
		s.metrics.osvLookupErrors.Add(1)
		s.logger.Warn("OSV advisory lookup failed for an older release", "pkg", pkg, "release", version, "osv_fail_mode", s.cfg.OSVFailMode, "error", res.err)
		if res.malID != "" {
			return res.malID, model.OSVUnavailable, nil
		}
		if s.hasMalwareMark(pkg, version) {
			return s.recordedMalwareID(pkg, version), model.OSVUnavailable, nil
		}
		if s.cfg.OSVFailMode == FailClosed {
			return "", model.OSVUnavailable, &baselineOSVError{pkg: pkg, version: version, err: res.err}
		}
		return "", model.OSVUnavailable, nil
	}
	return res.malID, res.osvStatus, nil
}

// baselineOSVError means OSV did not answer for an older release that the
// verdict depends on (see baselineMalware) while OSVFailMode is closed. The
// evaluation paths answer it with 503 whatever FailMode says, as they do when
// the requested version's own lookup fails, so it must not be handled like
// other predecessor failures.
type baselineOSVError struct {
	pkg     string
	version string
	err     error
}

func (e *baselineOSVError) Error() string {
	return fmt.Sprintf("OSV advisory lookup failed for %s@%s: %v", e.pkg, e.version, e.err)
}

func (e *baselineOSVError) Unwrap() error { return e.err }

// isOSVRefusal reports whether err is, or wraps, a *baselineOSVError.
func isOSVRefusal(err error) bool {
	var be *baselineOSVError
	return errors.As(err, &be)
}

// refuseUncheckedBaseline turns a *baselineOSVError from ensurePrevFingerprint
// or hasAgedRelease into the 503 for the requested version and returns nil
// for any other error. Like a failed lookup for the requested version, the
// refusal writes no audit event or durable decision, because nothing was
// decided. The cause is logged where the lookup failed and kept out of the
// response body.
func refuseUncheckedBaseline(pkg, version string, err error) error {
	var be *baselineOSVError
	if !errors.As(err, &be) {
		return nil
	}
	return &httpStatusError{
		code: http.StatusServiceUnavailable,
		msg:  fmt.Sprintf("OSV advisory lookup failed for %s@%s while evaluating %s@%s (osv-fail-mode closed)", be.pkg, be.version, pkg, version),
	}
}

// applyTargetAdvisories copies OSV's answer for the requested version onto
// delta, where the policy engine quarantines any malware advisory. When OSV
// did not answer, osv_status "unavailable" is recorded and, with OSVFailMode
// closed, the request is refused with 503 rather than decided without OSV.
// A 503 writes no audit event or durable decision, like the predecessor
// fail-closed path, because nothing was decided. The cause is logged here and
// kept out of the response body, which would otherwise carry the OSV
// endpoint and the client's error text to whoever asked.
func (s *Server) applyTargetAdvisories(pkg, version string, res targetAdvisories, delta *model.DeltaReport) error {
	delta.OSVStatus = res.status
	switch res.status {
	case model.OSVAnswered:
		delta.MalwareAdvisories = res.adv.Malware
		delta.MalwareOmitted = res.adv.MalwareOmitted
		delta.NewVersionCVEs = res.adv.Vulns
		delta.NewCVEsOmitted = res.adv.VulnsOmitted
	case model.OSVUnavailable:
		s.metrics.osvLookupErrors.Add(1)
		s.logger.Warn("OSV advisory lookup failed", "pkg", pkg, "version", version, "osv_fail_mode", s.cfg.OSVFailMode, "error", res.err)
		if len(res.adv.Malware) > 0 || res.adv.MalwareOmitted > 0 {
			delta.MalwareAdvisories = res.adv.Malware
			delta.MalwareOmitted = res.adv.MalwareOmitted
			return nil
		}
		if s.cfg.OSVFailMode == FailClosed {
			return &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("OSV advisory lookup failed for %s@%s (osv-fail-mode closed)", pkg, version),
			}
		}
	}
	return nil
}

// evaluateTarget decides on the requested version. A version with a recorded
// malware quarantine stays refused while this evaluation has no answer from
// OSV for it, during an outage under osv-fail-mode open or with OSV turned
// off: kept is then true and the decision is the quarantine, without asking
// the policy engine. The engine would judge the version as if OSV had never
// flagged it, so an approval would let it through and a release that is
// zero-delta against its baseline would be admitted and could serve as a
// baseline itself. With kept true the caller records the audit event only,
// and leaves the durable decision and the quarantine set as they are. Only an
// answer from OSV that lists no advisory for the version lets the engine
// decide again.
func (s *Server) evaluateTarget(ctx context.Context, delta model.DeltaReport, next model.Fingerprint, prev *model.Fingerprint, approval *model.ApprovalRecord) (decision model.PolicyDecision, kept bool) {
	if delta.OSVStatus != model.OSVAnswered && s.hasMalwareMark(next.Package, next.Version) {
		return s.keptMalwareQuarantine(delta, next), true
	}
	return s.cfg.Engine.EvaluateWithContext(ctx, delta, next, prev, approval, nil), false
}

// keptMalwareQuarantine is the decision for a version whose malware
// quarantine stands because OSV gave no answer for it. The delta keeps the
// status of this evaluation's lookup and lists no advisory in
// MalwareAdvisories, since OSV listed none this time; MalwareOnRecord and
// OnRecordOmitted list the advisories on record, which the reason names, and
// the audit event records them. A mark with no advisory on record, such as
// one rebuilt from the audit log, counts as one advisory not listed, so the
// event still marks the version for the next restart from the audit log.
// The forensic lines say what clears the mark: an answered lookup or an
// operator's douse clear-malware-mark.
func (s *Server) keptMalwareQuarantine(delta model.DeltaReport, next model.Fingerprint) model.PolicyDecision {
	if delta.Package == "" {
		delta.Package = next.Package
	}
	if delta.NewVersion == "" {
		delta.NewVersion = next.Version
	}
	if delta.NewSHA512 == "" {
		delta.NewSHA512 = next.SHA512
	}
	advisory := malwareAdvisoryReason
	ids, omitted := s.recordedMalware(next.Package, next.Version)
	if len(ids) > 0 || omitted > 0 {
		advisory += " " + policy.FormatAdvisoryIDs(ids, omitted)
	} else {
		omitted = 1
	}
	delta.MalwareOnRecord, delta.OnRecordOmitted = ids, omitted
	why := fmt.Sprintf("OSV did not answer this time (osv_status %s)", delta.OSVStatus)
	if delta.OSVStatus == model.OSVDisabled {
		why = "OSV lookups are off (osv_status disabled)"
	}
	s.logger.Warn("keeping a recorded malware quarantine while OSV gives no answer", "pkg", next.Package, "version", next.Version, "osv_status", delta.OSVStatus)
	return model.PolicyDecision{
		Decision: model.DecisionQuarantine,
		Reason:   fmt.Sprintf("%s recorded for this exact version still applies: %s", advisory, why),
		ForensicLines: []string{
			fmt.Sprintf("%s@%s stays quarantined until an OSV lookup for it is answered without a malware advisory; OSV's query API leaves withdrawn advisories out, so the first answer OSV gives after the advisory is withdrawn clears the mark", next.Package, next.Version),
			fmt.Sprintf("an operator who has checked the advisory can clear the mark with douse clear-malware-mark %s@%s --reason \"...\" and then restart douse", next.Package, next.Version),
			"SHA-512 approvals and policy files do not clear the mark; use a version without a malware advisory",
		},
		Delta: delta,
	}
}

// unrecordedAdvisoryLabel stands for the advisory of a malware mark that
// decisions.json holds no advisory for, such as a mark rebuilt from the
// audit log.
const unrecordedAdvisoryLabel = "(ID not recorded)"

// recordedMalwareID returns the first malware advisory on record for
// pkg@version: its first ID, osv.InvalidIDLabel when none of its IDs was
// valid, or unrecordedAdvisoryLabel when none is on record.
func (s *Server) recordedMalwareID(pkg, version string) string {
	ids, omitted := s.recordedMalware(pkg, version)
	switch {
	case len(ids) > 0:
		return ids[0]
	case omitted > 0:
		return osv.InvalidIDLabel
	}
	return unrecordedAdvisoryLabel
}

// recordedMalware returns the malware advisories on record for pkg@version in
// decisions.json and the count of those not listed, or nil and 0 if none is
// on record.
func (s *Server) recordedMalware(pkg, version string) (ids []string, omitted int) {
	rec, err := s.cfg.Store.GetDecision(pkg, version)
	if err != nil || rec == nil || !rec.HasMalwareAdvisory() {
		return nil, 0
	}
	return rec.MalwareAdvisories, rec.MalwareOmitted
}
