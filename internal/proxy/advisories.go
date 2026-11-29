package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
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
	// A client that hangs up must not turn into "OSV unavailable".
	ctx = context.WithoutCancel(ctx)
	go func() {
		adv, err := s.cfg.OSVClient.Lookup(ctx, pkg, version)
		if err != nil {
			ch <- targetAdvisories{status: model.OSVUnavailable, err: err}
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
func (s *Server) baselineMalware(ctx context.Context, pkg, version string) (string, model.OSVStatus, error) {
	if s.cfg.OSVClient == nil {
		return "", model.OSVDisabled, nil
	}
	malID, _, err := s.cfg.OSVClient.HasMalwareAdvisory(context.WithoutCancel(ctx), pkg, version)
	if err != nil {
		s.metrics.osvLookupErrors.Add(1)
		s.logger.Warn("OSV advisory lookup failed for an older release", "pkg", pkg, "release", version, "osv_fail_mode", s.cfg.OSVFailMode, "error", err)
		if s.cfg.OSVFailMode == FailClosed {
			return "", model.OSVUnavailable, &baselineOSVError{pkg: pkg, version: version, err: err}
		}
		return "", model.OSVUnavailable, nil
	}
	return malID, model.OSVAnswered, nil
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
		if s.cfg.OSVFailMode == FailClosed {
			return &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("OSV advisory lookup failed for %s@%s (osv-fail-mode closed)", pkg, version),
			}
		}
	}
	return nil
}
