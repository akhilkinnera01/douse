package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// quarantineEntry is a version in the in-memory quarantine set. A matching
// SHA-512 approval normally lifts the quarantine for the packument rewrite and
// the baseline walk, but not when malware is set: the policy engine refuses a
// version with an OSV malware advisory whatever its approval, so advertising
// it as latest or trusting it as a baseline would contradict the engine.
type quarantineEntry struct {
	sha512  string
	malware bool
}

// isMalwareQuarantineReason reports whether a durable decision's reason is
// that of a malware quarantine: the engine's verdict for a flagged version, or
// the rejection of a flagged baseline. A predecessor refused because its
// continuity anchor was flagged does not count; the anchor is the flagged one.
func isMalwareQuarantineReason(reason string) bool {
	reason = strings.TrimPrefix(reason, predecessorRejectedPrefix)
	return strings.HasPrefix(reason, malwareAdvisoryReason+" ")
}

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
			s.quarantined[rec.Package+"@"+rec.Version] = quarantineEntry{
				sha512:  rec.SHA512,
				malware: rec.State == model.TrustQuarantined && isMalwareQuarantineReason(rec.Reason),
			}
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
				s.quarantined[key] = quarantineEntry{sha512: ev.SHA512, malware: len(ev.MalwareAdvisories) > 0 || ev.MalwareOmitted > 0}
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
	entry, ok := s.quarantined[key]
	s.quarMu.RUnlock()
	if !ok {
		return false
	}
	// The engine refuses a version with a malware advisory or a blocklist
	// match whatever its approval, so the approval does not lift those
	// quarantines here either. The blocklist is read live, so removing a
	// pattern lets the approval count again.
	if entry.malware || s.cfg.Engine.IsBlocked(pkg, version) {
		return true
	}

	targetSHA := sha512Hex
	if targetSHA == "" {
		targetSHA = entry.sha512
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

func (s *Server) updateQuarantineState(pkg, version, sha512Hex string, decision model.PolicyDecision) {
	switch decision.Decision {
	case model.DecisionQuarantine:
		if len(decision.Delta.MalwareAdvisories) > 0 || decision.Delta.MalwareOmitted > 0 {
			s.markMalwareQuarantined(pkg, version, sha512Hex)
		} else {
			s.markQuarantined(pkg, version, sha512Hex)
		}
	case model.DecisionAllowApproved:
		// Keep any recorded quarantine entry intact so expiry/revocation restores
		// packument downgrade protection automatically. The approval was
		// honored, so OSV listed no malware advisory this time; drop the mark
		// that kept the approval from lifting the quarantine, as the durable
		// decision now records the approval instead.
		s.liftMalwareMark(pkg, version)
	default:
		s.clearQuarantined(pkg, version)
	}
}

// markQuarantined adds pkg@version to the quarantine set, where a matching
// approval lifts it, and replaces any malware mark the version had.
func (s *Server) markQuarantined(pkg, version, sha512Hex string) {
	s.setQuarantined(pkg, version, quarantineEntry{sha512: sha512Hex})
}

// markMalwareQuarantined adds pkg@version to the quarantine set for an OSV
// malware advisory, which no approval lifts.
func (s *Server) markMalwareQuarantined(pkg, version, sha512Hex string) {
	s.setQuarantined(pkg, version, quarantineEntry{sha512: sha512Hex, malware: true})
}

// setQuarantined records entry for pkg@version and moves the decision epoch,
// which invalidates rewritten packuments, only when the entry changed, so a
// version refused again and again does not keep flushing the packument cache.
func (s *Server) setQuarantined(pkg, version string, entry quarantineEntry) {
	key := pkg + "@" + version
	s.quarMu.Lock()
	old, existed := s.quarantined[key]
	s.quarantined[key] = entry
	s.quarMu.Unlock()
	if !existed || old != entry {
		s.decisionEpoch.Add(1)
	}
}

func (s *Server) liftMalwareMark(pkg, version string) {
	key := pkg + "@" + version
	s.quarMu.Lock()
	entry, ok := s.quarantined[key]
	lifted := ok && entry.malware
	if lifted {
		entry.malware = false
		s.quarantined[key] = entry
	}
	s.quarMu.Unlock()
	if lifted {
		s.decisionEpoch.Add(1)
	}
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
		MalwareOmitted:    decision.Delta.MalwareOmitted,
		NewVersionCVEs:    decision.Delta.NewVersionCVEs,
		NewCVEsOmitted:    decision.Delta.NewCVEsOmitted,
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
