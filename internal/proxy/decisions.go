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
// it as latest or trusting it as a baseline would contradict the engine. The
// malware mark stays until OSV answers for the version without an advisory;
// see evaluateTarget and updateQuarantineState. A restart rebuilds it from the
// malware advisories on record in decisions.json, which every write keeps.
type quarantineEntry struct {
	sha512  string
	malware bool
}

func (s *Server) seedQuarantineState() error {
	// Primary source of truth: durable decisions.json (survives audit rotation
	// and preserves Quarantined=true across temporary approvals). A malware
	// advisory on record marks the version whatever its state: a revocation
	// or a blocklist verdict replaces the state but keeps the advisory.
	decisions, err := s.cfg.Store.ListDecisions()
	if err != nil {
		return err
	}
	s.quarMu.Lock()
	for _, rec := range decisions {
		if rec.Package == "" || rec.Version == "" {
			continue
		}
		if rec.Quarantined || rec.State.IsDisallowedBaseline() || rec.HasMalwareAdvisory() {
			s.quarantined[rec.Package+"@"+rec.Version] = quarantineEntry{
				sha512:  rec.SHA512,
				malware: rec.HasMalwareAdvisory(),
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
	// A verdict reached without an answer from OSV for this version knows
	// nothing about its malware advisory, so it must not replace the malware
	// quarantine on record, which a restart rebuilds the mark from.
	if decision.Delta.OSVStatus != model.OSVAnswered && s.hasMalwareMark(pkg, version) {
		return
	}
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
	rec := model.DecisionRecord{
		Package:        pkg,
		Version:        version,
		SHA512:         sha512Hex,
		State:          state,
		BaselineSource: baselineSource,
		Quarantined:    quarantined,
		Reason:         decision.Reason,
		TrustRules:     rules,
	}
	var err error
	if decision.Delta.OSVStatus == model.OSVAnswered {
		// OSV's answer for this exact version sets the malware advisories on
		// record, or clears them when it lists none. That holds whatever the
		// verdict names: the blocklist, checked before malware, still leaves
		// the advisory on record for when the pattern is removed.
		rec.MalwareAdvisories = decision.Delta.MalwareAdvisories
		rec.MalwareOmitted = decision.Delta.MalwareOmitted
		err = s.cfg.Store.PutDecisionAfterOSVAnswer(rec)
	} else {
		err = s.cfg.Store.PutDecision(rec)
	}
	if err != nil {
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

// updateQuarantineState applies the verdict for pkg@version to the
// quarantine set. A malware mark is lifted or cleared only by a verdict
// reached with an answer from OSV for this version, which then listed no
// advisory: during an OSV outage under osv-fail-mode open, or with OSV turned
// off, the verdict knows nothing about the advisory and the mark stays. The
// evaluation paths do not even ask the engine about such a version
// (evaluateTarget), so this guards a mark that a concurrent evaluation
// recorded meanwhile.
func (s *Server) updateQuarantineState(pkg, version, sha512Hex string, decision model.PolicyDecision) {
	answered := decision.Delta.OSVStatus == model.OSVAnswered
	malware := len(decision.Delta.MalwareAdvisories) > 0 || decision.Delta.MalwareOmitted > 0
	s.changeQuarantine(pkg, version, func(old quarantineEntry, existed bool) (quarantineEntry, bool) {
		switch {
		case existed && old.malware && !answered:
			return old, true
		case decision.Decision == model.DecisionQuarantine:
			return quarantineEntry{sha512: sha512Hex, malware: malware}, true
		case decision.Decision == model.DecisionAllowApproved:
			// Keep the entry so that expiry or revocation of the approval
			// restores the packument downgrade protection at once. A malware
			// mark gets here only when OSV answered without an advisory, so
			// the approval lifts the quarantine from now on.
			old.malware = false
			return old, existed
		default:
			return quarantineEntry{}, false
		}
	})
}

// hasMalwareMark reports whether pkg@version holds a malware quarantine.
func (s *Server) hasMalwareMark(pkg, version string) bool {
	s.quarMu.RLock()
	defer s.quarMu.RUnlock()
	return s.quarantined[pkg+"@"+version].malware
}

// markQuarantined adds pkg@version to the quarantine set, where a matching
// approval lifts it, and replaces any malware mark the version had.
func (s *Server) markQuarantined(pkg, version, sha512Hex string) {
	s.changeQuarantine(pkg, version, func(quarantineEntry, bool) (quarantineEntry, bool) {
		return quarantineEntry{sha512: sha512Hex}, true
	})
}

// markMalwareQuarantined adds pkg@version to the quarantine set for an OSV
// malware advisory, which no approval lifts.
func (s *Server) markMalwareQuarantined(pkg, version, sha512Hex string) {
	s.changeQuarantine(pkg, version, func(quarantineEntry, bool) (quarantineEntry, bool) {
		return quarantineEntry{sha512: sha512Hex, malware: true}, true
	})
}

// changeQuarantine replaces the quarantine entry of pkg@version with what
// change returns for the current one (keep false removes it), under one lock
// so that no other update falls between reading and writing the entry. It
// moves the decision epoch, which invalidates rewritten packuments, only when
// the entry changed, so a version refused again and again does not keep
// flushing the packument cache.
func (s *Server) changeQuarantine(pkg, version string, change func(old quarantineEntry, existed bool) (entry quarantineEntry, keep bool)) {
	key := pkg + "@" + version
	s.quarMu.Lock()
	old, existed := s.quarantined[key]
	entry, keep := change(old, existed)
	if keep {
		s.quarantined[key] = entry
	} else {
		delete(s.quarantined, key)
	}
	s.quarMu.Unlock()
	if keep != existed || (keep && entry != old) {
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
