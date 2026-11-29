package proxy

import (
	"context"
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

// applyTargetAdvisories copies OSV's answer for the requested version onto
// delta, where the policy engine quarantines any malware advisory. When OSV
// did not answer, osv_status "unavailable" is recorded and, with OSVFailMode
// closed, the request is refused with 503 rather than decided without OSV.
// A 503 writes no audit event or durable decision, like the predecessor
// fail-closed path, because nothing was decided.
func (s *Server) applyTargetAdvisories(pkg, version string, res targetAdvisories, delta *model.DeltaReport) error {
	delta.OSVStatus = res.status
	switch res.status {
	case model.OSVAnswered:
		delta.MalwareAdvisories = res.adv.Malware
		delta.NewVersionCVEs = res.adv.Vulns
	case model.OSVUnavailable:
		s.metrics.osvLookupErrors.Add(1)
		s.logger.Warn("OSV advisory lookup failed", "pkg", pkg, "version", version, "osv_fail_mode", s.cfg.OSVFailMode, "error", res.err)
		if s.cfg.OSVFailMode == FailClosed {
			return &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("OSV advisory lookup failed for %s@%s (osv-fail-mode closed): %v", pkg, version, res.err),
			}
		}
	}
	return nil
}
