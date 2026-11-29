package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

func (s *Server) seedQuarantineState() error {
	// Primary source of truth: durable decisions.json (survives audit rotation
	// and preserves Quarantined=true across temporary approvals).
	decisions, err := s.cfg.Store.ListDecisions()
	if err != nil {
		return err
	}
	s.quarMu.Lock()
	for _, rec := range decisions {
		if rec.Package == "" || rec.Version == "" {
			continue
		}
		if rec.Quarantined || rec.State.IsDisallowedBaseline() {
			s.quarantined[rec.Package+"@"+rec.Version] = rec.SHA512
		}
	}
	s.quarMu.Unlock()

	// Backwards-compatible fallback for legacy data dirs populated before decisions.json:
	// only seed quarantine entries not already tracked in decisions.json.
	if len(decisions) == 0 {
		events, auditErr := s.cfg.Store.QueryAudit(0)
		if auditErr != nil {
			return auditErr
		}
		s.quarMu.Lock()
		for _, ev := range events {
			if ev.Package == "" || ev.NewVersion == "" {
				continue
			}
			key := ev.Package + "@" + ev.NewVersion
			if ev.Decision == model.DecisionQuarantine {
				s.quarantined[key] = ev.SHA512
			}
		}
		s.quarMu.Unlock()
	}
	return nil
}

func (s *Server) recordDurableDecision(pkg, version, sha512Hex string, decision model.PolicyDecision, baselineSource string) {
	var state model.TrustState
	quarantined := false
	switch decision.Decision {
	case model.DecisionQuarantine:
		state = model.TrustQuarantined
		quarantined = true
	case model.DecisionAllowApproved:
		state = model.TrustApproved
	case model.DecisionAllowWarn:
		// Never promote an unapproved WARN to a trusted ADMITTED baseline;
		// prevents slow multi-release capability creep without explicit approval.
		state = model.TrustWarned
	default:
		state = model.TrustAdmitted
	}
	rules := 0
	if state == model.TrustAdmitted {
		rules = trustRules
	}
	if err := s.cfg.Store.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        version,
		SHA512:         sha512Hex,
		State:          state,
		BaselineSource: baselineSource,
		Quarantined:    quarantined,
		Reason:         decision.Reason,
		TrustRules:     rules,
	}); err != nil {
		s.logger.Warn("failed to persist durable decision", "pkg", pkg, "version", version, "error", err)
	}
}

func (s *Server) isVersionQuarantined(pkg, version, sha512Hex string) bool {
	key := pkg + "@" + version
	s.quarMu.RLock()
	qSHA, ok := s.quarantined[key]
	s.quarMu.RUnlock()
	if !ok {
		return false
	}

	targetSHA := sha512Hex
	if targetSHA == "" {
		targetSHA = qSHA
	}
	if approval, err := s.cfg.Store.GetApproval(pkg, version); err == nil && approval != nil {
		if !approval.IsExpired(time.Now()) && targetSHA != "" && approval.SHA512 == targetSHA &&
			(approval.Version == "" || approval.Version == version) {
			// Do not delete from s.quarantined: if the approval later expires or is
			// revoked, packument dist-tags.latest fallback re-engages immediately.
			return false
		}
	}
	return true
}

func (s *Server) updateQuarantineState(pkg, version, sha512Hex string, decision model.DecisionKind) {
	switch decision {
	case model.DecisionQuarantine:
		s.markQuarantined(pkg, version, sha512Hex)
	case model.DecisionAllowApproved:
		// Keep any recorded quarantine entry intact so expiry/revocation restores
		// packument downgrade protection automatically.
	default:
		s.clearQuarantined(pkg, version)
	}
}

func (s *Server) markQuarantined(pkg, version, sha512Hex string) {
	s.quarMu.Lock()
	s.quarantined[pkg+"@"+version] = sha512Hex
	s.quarMu.Unlock()
	s.decisionEpoch.Add(1)
}

func (s *Server) clearQuarantined(pkg, version string) {
	s.quarMu.Lock()
	_, existed := s.quarantined[pkg+"@"+version]
	delete(s.quarantined, pkg+"@"+version)
	s.quarMu.Unlock()
	if existed {
		s.decisionEpoch.Add(1)
	}
}

// recordAudit appends the audit event for decision. baselineOSV is the status
// of the baseline's own OSV malware lookup and is recorded only when there is
// a baseline.
func (s *Server) recordAudit(decision model.PolicyDecision, prevFP *model.Fingerprint, baselineSource string, baselineOSV model.OSVStatus, cacheHit bool) error {
	baseSHA := ""
	if prevFP != nil {
		baseSHA = prevFP.SHA512
	} else {
		baselineOSV = ""
	}
	if baselineSource == "" {
		baselineSource = "none"
	}
	return s.cfg.Store.AppendAudit(model.AuditEvent{
		Timestamp:         time.Now().UTC(),
		Package:           decision.Delta.Package,
		PrevVersion:       decision.Delta.PrevVersion,
		BaselineSHA512:    baseSHA,
		BaselineSource:    baselineSource,
		NewVersion:        decision.Delta.NewVersion,
		SHA512:            decision.Delta.NewSHA512,
		Decision:          decision.Decision,
		AddedCaps:         decision.Delta.Added.List(),
		Reason:            decision.Reason,
		MalwareAdvisories: decision.Delta.MalwareAdvisories,
		NewVersionCVEs:    decision.Delta.NewVersionCVEs,
		OSVStatus:         decision.Delta.OSVStatus,
		BaselineOSVStatus: baselineOSV,
		LatencyMs:         decision.Delta.LatencyMs,
		CacheHit:          cacheHit,
	})
}

func (s *Server) incrementDecisionMetric(d model.DecisionKind) {
	switch d {
	case model.DecisionAllowFastLane:
		s.metrics.fastLaneAllows.Add(1)
	case model.DecisionAllowWarn:
		s.metrics.warns.Add(1)
	case model.DecisionAllowApproved:
		s.metrics.approvals.Add(1)
	case model.DecisionQuarantine:
		s.metrics.quarantines.Add(1)
	}
}

func (s *Server) writeTarballResponse(w http.ResponseWriter, r *http.Request, res tarballEvalResult) {
	if res.decision.Decision == model.DecisionQuarantine {
		summary := strings.Join(res.decision.ForensicLines, "\n")
		payload := QuarantineResponse{
			Error: fmt.Sprintf(
				"capgate quarantined %s@%s: %s\n%s",
				res.decision.Delta.Package,
				res.decision.Delta.NewVersion,
				res.decision.Reason,
				summary,
			),
			Decision:      res.decision.Decision,
			Package:       res.decision.Delta.Package,
			Version:       res.decision.Delta.NewVersion,
			SHA512:        res.decision.Delta.NewSHA512,
			Reason:        res.decision.Reason,
			ForensicLines: res.decision.ForensicLines,
			Summary:       summary,
			Delta:         res.decision.Delta,
		}
		writeJSON(w, http.StatusForbidden, payload)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Capgate-Decision", string(res.decision.Decision))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(res.data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(res.data)
	}
}
