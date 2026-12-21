package proxy

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/hints"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

var tarballStreamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// quarantineEntry is a version in the in-memory quarantine set. A matching
// SHA-512 approval normally lifts the quarantine for the packument rewrite and
// the baseline walk, but not when malware is set: the policy engine refuses a
// version with an OSV malware advisory whatever its approval, so advertising
// it as latest or trusting it as a baseline would contradict the engine. The
// malware mark stays until OSV answers for the version without an advisory;
// see evaluateTarget and updateQuarantineState. A restart rebuilds it from the
// malware advisories on record in decisions.json, which every write keeps, or
// from the retained audit log when its decision record is missing or was
// written before the audit log recorded the mark. A commit rebuilds a mark
// that decisions.json lists and this process lacks (markFromRecord), such as
// one that another douse on the same data directory recorded.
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
	// The server has not started serving yet. A record is authoritative for
	// the events logged before it was written, including a record whose
	// advisory was explicitly cleared, and a record with an advisory marks its
	// version already. A malware mark that the audit log recorded after a
	// record without an advisory was written is one that decisions.json did
	// not take (see decideTarget): the replay starts from that record as from
	// a cleared mark, and rebuilds the mark from the events after it.
	recorded := make(map[string]bool, len(decisions))
	writtenAt := map[string]time.Time{}
	cleared := map[string]bool{}
	for _, rec := range decisions {
		key := rec.Package + "@" + rec.Version
		if rec.HasMalwareAdvisory() || rec.UpdatedAt.IsZero() {
			recorded[key] = true
		} else {
			writtenAt[key] = rec.UpdatedAt
			cleared[key] = true
		}
		s.seedDecision(rec)
	}

	rebuilt := map[string]model.DecisionRecord{}
	legacy := map[string]quarantineEntry{}
	err = s.cfg.Store.WalkAudit(func(ev model.AuditEvent) {
		if ev.Package == "" || ev.NewVersion == "" {
			return
		}
		key := ev.Package + "@" + ev.NewVersion
		if recorded[key] {
			return
		}
		if at, ok := writtenAt[key]; ok && !ev.Timestamp.After(at) {
			return
		}
		clears := ev.Decision == model.DecisionMalwareMarkCleared ||
			(ev.OSVStatus == model.OSVAnswered && len(ev.MalwareAdvisories) == 0 && ev.MalwareOmitted == 0)
		if ev.Decision == model.DecisionQuarantine {
			prev, marked := rebuilt[key]
			if auditKeepsMalwareMark(ev, marked, cleared[key]) {
				rebuilt[key] = rebuiltMalwareRecord(ev, prev)
				delete(cleared, key)
			} else {
				delete(rebuilt, key)
			}
		}
		if clears {
			cleared[key] = true
			if ev.Decision != model.DecisionQuarantine {
				delete(rebuilt, key)
			}
		}
		// Preserve the legacy quarantine set for data directories without a ledger.
		if len(decisions) == 0 && ev.Decision == model.DecisionQuarantine {
			legacy[key] = quarantineEntry{sha512: ev.SHA512}
		}
	})
	if err != nil {
		return err
	}
	for key, entry := range legacy {
		s.quarantined[key] = entry
	}
	for _, rec := range rebuilt {
		s.seedDecision(rec)
	}
	// Keep recovered marks in memory even if a fail-open startup cannot
	// persist them. A decision written during replay wins on disk and in memory.
	current, err := s.cfg.Store.RestoreMissingMalwareDecisions(rebuilt)
	for _, rec := range current {
		s.seedDecision(rec)
	}
	return err
}

func (s *Server) seedDecision(rec model.DecisionRecord) {
	if rec.Package == "" || rec.Version == "" {
		return
	}
	key := rec.Package + "@" + rec.Version
	if rec.Quarantined || rec.State.IsDisallowedBaseline() || rec.HasMalwareAdvisory() {
		s.quarantined[key] = quarantineEntry{sha512: rec.SHA512, malware: rec.HasMalwareAdvisory()}
	} else {
		delete(s.quarantined, key)
	}
}

// auditKeepsMalwareMark reports whether the version of QUARANTINE event ev
// holds a malware mark after it, given whether it held one before and
// whether OSV answered for it without an advisory or an operator cleared the
// mark since it last held one: OSV listed a malware advisory for it, the
// quarantine was kept for the advisories on record, or OSV gave no answer
// and a mark it held stays. The last case covers kept refusals logged before
// they listed the advisories on record.
//
// A refusal kept with nothing on record still counts one advisory not
// listed (keptMalwareQuarantine), and so does one kept for a record that
// lists none by ID. After a clear, such a count comes from a douse that
// kept refusing with the mark it held until it restarted, so it does not
// mark the version again; a refusal that lists the advisories on record
// does.
func auditKeepsMalwareMark(ev model.AuditEvent, marked, cleared bool) bool {
	switch {
	case len(ev.MalwareAdvisories) > 0 || ev.MalwareOmitted > 0:
		return true
	case len(ev.MalwareOnRecord) > 0:
		return true
	case ev.OnRecordOmitted > 0:
		return !cleared
	}
	return marked && ev.OSVStatus != model.OSVAnswered
}

// rebuiltMalwareRecord returns the decisions.json record of the malware mark
// that QUARANTINE event ev leaves its version with, given the record rebuilt
// from the events before it (empty if none). Its advisories are those OSV
// listed in ev, else those ev lists as on record, else the ones rebuilt
// before, else as many as ev counts as not listed, at least one. Its
// UpdatedAt is ev's time, which the store compares with the time of a record
// that decisions.json holds for the version (RestoreMissingMalwareDecisions).
func rebuiltMalwareRecord(ev model.AuditEvent, prev model.DecisionRecord) model.DecisionRecord {
	ids, omitted := prev.MalwareAdvisories, prev.MalwareOmitted
	switch {
	case len(ev.MalwareAdvisories) > 0 || ev.MalwareOmitted > 0:
		ids, omitted = ev.MalwareAdvisories, ev.MalwareOmitted
	case len(ev.MalwareOnRecord) > 0:
		ids, omitted = ev.MalwareOnRecord, ev.OnRecordOmitted
	case len(ids) == 0 && omitted == 0:
		omitted = max(ev.OnRecordOmitted, 1)
	}
	return model.DecisionRecord{
		Package:           ev.Package,
		Version:           ev.NewVersion,
		SHA512:            ev.SHA512,
		State:             model.TrustQuarantined,
		Quarantined:       true,
		Reason:            fmt.Sprintf("%s %s recorded in the audit log, restored missing decision", malwareAdvisoryReason, policy.FormatAdvisoryIDs(ids, omitted)),
		MalwareAdvisories: ids,
		MalwareOmitted:    omitted,
		UpdatedAt:         ev.Timestamp,
	}
}

// versionLockStripes is how many locks the versions share; see lockVersion.
const versionLockStripes = 64

// lockVersion locks pkg@version against any other commit for it and returns
// the unlock function. A commit is a verdict's audit event, durable decision
// and quarantine entry (decideTarget), or a write of the predecessor walk
// about a baseline candidate (recordCandidate, rejectMalwareBaseline). Each
// checks for a malware mark under the lock, so no other commit can record or
// clear the mark between the check and the writes. The versions share a fixed
// set of locks, picked by a hash of pkg@version, so two versions may wait for
// each other. A caller that needs several takes them with lockVersions, in a
// fixed order, so they cannot deadlock. The store serializes its writes under
// locks of its own anyway, so the stripes add little waiting.
func (s *Server) lockVersion(pkg, version string) (unlock func()) {
	return s.lockVersions(pkg, version)
}

// lockVersions locks the given versions of pkg (see lockVersion) and returns
// the function that unlocks them. It takes their locks in the order of the
// stripes, a stripe that two of them share once, so two callers that need
// some of the same locks cannot deadlock.
func (s *Server) lockVersions(pkg string, versions ...string) (unlock func()) {
	stripes := make([]uint32, 0, len(versions))
	for _, version := range versions {
		h := fnv.New32a()
		_, _ = h.Write([]byte(pkg))
		_, _ = h.Write([]byte{'@'})
		_, _ = h.Write([]byte(version))
		stripes = append(stripes, h.Sum32()%versionLockStripes)
	}
	slices.Sort(stripes)
	stripes = slices.Compact(stripes)
	for _, i := range stripes {
		s.versionLocks[i].Lock()
	}
	return func() {
		for _, i := range slices.Backward(stripes) {
			s.versionLocks[i].Unlock()
		}
	}
}

// commitHooks are the test hooks of a commit, called with the package and
// version being committed.
type commitHooks struct {
	// beforeCommit runs once a verdict is reached and before the commit
	// takes the version lock.
	beforeCommit func(pkg, version string)
	// beforeDurableWrite runs in recordDurableDecision after the check for
	// a malware mark and before the write.
	beforeDurableWrite func(pkg, version string)
}

// decideTarget evaluates the requested version (see evaluateTarget) and
// commits the verdict: the audit event and, unless a recorded malware
// quarantine was kept, the durable decision and the quarantine entry. The
// evaluation runs without a lock; the commit holds the locks of the version
// and of its baseline, so no other verdict or walk write for either falls
// between the checks for a malware mark and these writes, and the audit log
// records the verdicts in the order they took effect. A verdict reached
// without an answer from OSV is kept as the malware quarantine when the
// version holds a malware mark by then: one that a concurrent evaluation
// recorded after this one checked for it, or one rebuilt here from a malware
// advisory that decisions.json lists, which another douse on the same data
// directory may have recorded. A verdict whose baseline holds a mark by then,
// recorded meanwhile or rebuilt from decisions.json where OSV gave no answer
// for the baseline, is a 503 with no audit event or durable decision, and the
// walk of the retry passes over that baseline. The verdict is recorded under
// next.SHA512, the digest of the requested version's tarball. With FailMode
// closed, a failed audit write, or a decisions.json that cannot be read for
// those checks, is returned as a 500 and nothing else is written. A verdict
// that decisions.json does not take is returned as a 500 too, after its audit
// event; a quarantine it reached still holds in this process.
//
// Another douse can still record an advisory after that check and before
// the durable write. The write of a verdict reached without an answer from
// OSV then refuses it (store.ErrMalwareOnRecord), and the verdict, already in
// the audit log, is replaced by the malware quarantine, which is logged after
// it.
func (s *Server) decideTarget(ctx context.Context, delta model.DeltaReport, next model.Fingerprint, prev *model.Fingerprint, approval approvals.Resolution, baselineSource string, baselineOSV model.OSVStatus, cacheHit, osvFromCache bool) (model.PolicyDecision, error) {
	pkg, version := next.Package, next.Version
	evalStart := time.Now()
	decision, kept := s.evaluateTarget(ctx, delta, next, prev, approval.Approval)
	addElapsedNs(&s.telemetry.policyEvalNs, evalStart)
	if s.hooks.beforeCommit != nil {
		s.hooks.beforeCommit(pkg, version)
	}
	locked := []string{version}
	if prev != nil {
		locked = append(locked, prev.Version)
	}
	unlock := s.lockVersions(pkg, locked...)
	defer unlock()
	// Rebuild the marks that decisions.json lists for the requested version
	// and its baseline, where OSV gave no answer for them (or answered clean
	// from cache) and this process holds none.
	cachedCleanTarget := !kept && osvFromCache && delta.OSVStatus == model.OSVAnswered && len(delta.MalwareAdvisories) == 0 && delta.MalwareOmitted == 0
	var unanswered []string
	if !kept && (delta.OSVStatus != model.OSVAnswered || cachedCleanTarget) {
		unanswered = append(unanswered, version)
	}
	if !kept && prev != nil && baselineOSV != model.OSVAnswered {
		unanswered = append(unanswered, prev.Version)
	}
	if err := s.markFromRecord(pkg, unanswered...); err != nil {
		s.logger.Error("failed to read the durable decisions for a verdict reached without an answer from OSV", "pkg", pkg, "version", version, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			return model.PolicyDecision{}, &httpStatusError{
				code: http.StatusInternalServerError,
				msg:  fmt.Sprintf("durable decisions for %s@%s could not be read (fail-closed)", pkg, version),
			}
		}
	}
	if cachedCleanTarget && s.hasMalwareMark(pkg, version) {
		if s.cfg.OSVClient != nil {
			s.cfg.OSVClient.Invalidate(pkg, version)
		}
		s.logger.Warn("a malware advisory was recorded for the version while a cached OSV answer was used; refusing stale cached verdict", "pkg", pkg, "version", version)
		return model.PolicyDecision{}, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("malware advisory recorded for %s@%s while a cached OSV answer was used; retry the request", pkg, version),
		}
	}
	if !kept && delta.OSVStatus != model.OSVAnswered && s.hasMalwareMark(pkg, version) {
		decision, kept = s.keptMalwareQuarantine(delta, next), true
	}
	decision = withApprovalNotes(decision, approval)
	if !kept && prev != nil && s.hasMalwareMark(pkg, prev.Version) {
		// The walk passes over a marked release, so the baseline got its
		// mark after the walk picked it. The verdict was reached against
		// malware: decide nothing and let the retry walk past it.
		s.logger.Warn("the baseline got a malware mark after the walk picked it; refusing the verdict reached against it", "pkg", pkg, "version", version, "baseline", prev.Version)
		return model.PolicyDecision{}, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("baseline %s@%s got a malware mark while %s@%s was evaluated against it; retry the request", pkg, prev.Version, pkg, version),
		}
	}
	auditStart := time.Now()
	err := s.recordAudit(decision, prev, baselineSource, baselineOSV, cacheHit)
	addElapsedNs(&s.telemetry.storeAuditWriteNs, auditStart)
	if err != nil {
		s.logger.Error("failed to append audit record", "pkg", pkg, "version", version, "error", err)
		if s.cfg.FailMode == FailClosed {
			return model.PolicyDecision{}, &httpStatusError{
				code: http.StatusInternalServerError,
				msg:  fmt.Sprintf("audit log write failed (fail-closed): %v", err),
			}
		}
	}
	if kept {
		return decision, nil
	}
	decStart := time.Now()
	err = s.recordDurableDecision(pkg, version, next.SHA512, decision, baselineSource)
	addElapsedNs(&s.telemetry.storeDecisionWriteNs, decStart)
	if errors.Is(err, store.ErrMalwareOnRecord) {
		s.logger.Warn("a malware advisory was recorded for the version while its verdict was committed; refusing the verdict", "pkg", pkg, "version", version, "decision", decision.Decision)
		s.markMalwareQuarantined(pkg, version, next.SHA512)
		if s.cfg.OSVClient != nil {
			s.cfg.OSVClient.Invalidate(pkg, version)
		}
		decision = withApprovalNotes(s.keptMalwareQuarantine(delta, next), approval)
		auditRetryStart := time.Now()
		err := s.recordAudit(decision, prev, baselineSource, baselineOSV, cacheHit)
		addElapsedNs(&s.telemetry.storeAuditWriteNs, auditRetryStart)
		if err != nil {
			s.logger.Error("failed to append audit record", "pkg", pkg, "version", version, "error", err)
			if s.cfg.FailMode == FailClosed {
				return model.PolicyDecision{}, &httpStatusError{
					code: http.StatusInternalServerError,
					msg:  fmt.Sprintf("audit log write failed (fail-closed): %v", err),
				}
			}
		}
		return decision, nil
	}
	if err != nil && s.cfg.FailMode == FailClosed {
		// The audit log has the verdict and decisions.json does not, so a
		// restart would not know it. Refuse the request, as for a failed
		// audit write. A quarantine still holds in this process, and nothing
		// that the verdict would lift is lifted.
		if decision.Decision == model.DecisionQuarantine {
			s.updateQuarantineState(pkg, version, next.SHA512, decision)
		}
		return model.PolicyDecision{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("durable decision write failed (fail-closed): %v", err),
		}
	}
	s.updateQuarantineState(pkg, version, next.SHA512, decision)
	return decision, nil
}

// withApprovalNotes adds to the reason of decision what the project
// approvals of the release say about it: why none of them covers the
// release, or that the one that covers it does not lift a quarantine (see
// approvals.Resolution.NotesFor).
func withApprovalNotes(decision model.PolicyDecision, approval approvals.Resolution) model.PolicyDecision {
	decision.Reason = approvals.WithNotes(decision.Reason, approval.NotesFor(decision.Decision))
	return decision
}

// recordDurableDecision writes the verdict for pkg@version to decisions.json.
// The caller holds the version lock (decideTarget). It returns
// store.ErrMalwareOnRecord, and writes nothing, for a verdict reached without
// an answer from OSV for a version that holds a malware mark or has an
// advisory on record: that verdict knew nothing of the advisory and must not
// stand. A verdict reached with OSV's answer is never refused that way, since
// an answer that lists an advisory makes the engine quarantine the version.
// Other write errors are logged and returned.
func (s *Server) recordDurableDecision(pkg, version, sha512Hex string, decision model.PolicyDecision, baselineSource string) error {
	// It must not replace the malware quarantine on record either, which a
	// restart rebuilds the mark from.
	answered := decision.Delta.OSVStatus == model.OSVAnswered
	if !answered && s.hasMalwareMark(pkg, version) {
		return store.ErrMalwareOnRecord
	}
	if s.hooks.beforeDurableWrite != nil {
		s.hooks.beforeDurableWrite(pkg, version)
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
		ApprovalSource: decision.ApprovalSource,
		TrustRules:     rules,
		PolicyDigest:   s.verdictDigest,
		// Every verdict judges a fingerprint of this analyzer revision: a
		// cold fetch analyzes with it, and a warm hit re-analyzes a cached
		// fingerprint of any other revision (fingerprintUsable).
		AnalyzerVersion: capability.AnalyzerVersion,
		OSVStatus:       decision.Delta.OSVStatus,
	}
	var err error
	if answered || len(decision.Delta.MalwareAdvisories) > 0 || decision.Delta.MalwareOmitted > 0 {
		// A completed page can establish a malware mark even if a later page fails.
		// OSV's answer for this exact version sets the malware advisories on
		// record, or clears them when it lists none. That holds whatever the
		// verdict names: the blocklist, checked before malware, still leaves
		// the advisory on record for when the pattern is removed.
		rec.MalwareAdvisories = decision.Delta.MalwareAdvisories
		rec.MalwareOmitted = decision.Delta.MalwareOmitted
		err = s.cfg.Store.PutDecisionAfterOSVAnswer(rec)
	} else {
		err = s.cfg.Store.PutDecisionUnlessMalware(rec)
	}
	if err != nil && !errors.Is(err, store.ErrMalwareOnRecord) {
		s.logger.Warn("failed to persist durable decision", "pkg", pkg, "version", version, "error", err)
	}
	return err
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
	// Do not delete from s.quarantined: if the approval later expires or is
	// revoked, packument dist-tags.latest fallback re-engages immediately.
	return !s.approvals.Approves(pkg, version, targetSHA)
}

// localApproval reads the approvals of the local ledger in st, where a
// release without one has none rather than an error.
func localApproval(st *store.Store) approvals.LocalLookup {
	return func(pkg, version string) (*model.ApprovalRecord, error) {
		rec, err := st.GetApproval(pkg, version)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return rec, err
	}
}

// updateQuarantineState applies the verdict for pkg@version to the
// quarantine set. A malware mark is lifted or cleared only by a verdict
// reached with an answer from OSV for this version, which then listed no
// advisory: during an OSV outage under osv-fail-mode open, or with OSV turned
// off, the verdict knows nothing about the advisory and the mark stays. The
// evaluation paths do not even ask the engine about such a version
// (evaluateTarget), and decideTarget keeps such a verdict as the malware
// quarantine under the version lock, so this only backs that up.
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

// markFromRecord rebuilds the malware marks of those of the given versions of
// pkg that decisions.json lists with an advisory and this process holds no
// mark for, such as one that another douse on the same data directory
// recorded. It reads decisions.json once, and not at all when every version
// holds a mark. The caller holds the version locks.
func (s *Server) markFromRecord(pkg string, versions ...string) error {
	missing := slices.DeleteFunc(slices.Clone(versions), func(v string) bool { return s.hasMalwareMark(pkg, v) })
	if len(missing) == 0 {
		return nil
	}
	recs, err := s.cfg.Store.GetDecisions(pkg, missing...)
	if err != nil {
		return err
	}
	for _, version := range missing {
		if rec, ok := recs[version]; ok && rec.HasMalwareAdvisory() {
			s.logger.Warn("rebuilt a malware mark from the advisory on record in decisions.json", "pkg", pkg, "version", version)
			s.markMalwareQuarantined(pkg, version, rec.SHA512)
			if s.cfg.OSVClient != nil {
				s.cfg.OSVClient.Invalidate(pkg, version)
			}
		}
	}
	return nil
}

// rebuildRecordedMarks rebuilds the malware marks of the versions of pkg that
// decisions.json lists with an advisory and this process holds no mark for,
// such as marks that another douse on the same data directory recorded.
// The versions are read again under their version locks (markFromRecord), so
// a verdict committed meanwhile is not undone. A rebuilt mark moves
// decisionEpoch.
func (s *Server) rebuildRecordedMarks(pkg string) error {
	versions, err := s.cfg.Store.MalwareAdvisoryVersions(pkg)
	if err != nil {
		return err
	}
	versions = slices.DeleteFunc(versions, func(v string) bool { return s.hasMalwareMark(pkg, v) })
	if len(versions) == 0 {
		return nil
	}
	unlock := s.lockVersions(pkg, versions...)
	defer unlock()
	return s.markFromRecord(pkg, versions...)
}

// markQuarantined adds pkg@version to the quarantine set, where a matching
// approval lifts it. A malware mark the version holds stays: no approval
// lifts that one.
func (s *Server) markQuarantined(pkg, version, sha512Hex string) {
	s.changeQuarantine(pkg, version, func(old quarantineEntry, existed bool) (quarantineEntry, bool) {
		return quarantineEntry{sha512: sha512Hex, malware: existed && old.malware}, true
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
// a baseline. A quarantine verdict already logged for the same artifact less
// than auditRepeatWindow ago is counted instead of logged again.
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
	flowBaseline := decision.Delta.FlowBaseline
	if flowBaseline != "partial" && flowBaseline != "unavailable" {
		flowBaseline = ""
	}
	var auditEvidence []string
	if (decision.Decision == model.DecisionQuarantine || decision.Decision == model.DecisionAllowWarn) && len(decision.ForensicLines) > 0 {
		auditEvidence = make([]string, 0, len(decision.ForensicLines))
		for _, line := range decision.ForensicLines {
			if strings.HasPrefix(line, "douse approve ") ||
				strings.HasPrefix(line, "SHA-512 approvals do not override ") {
				continue
			}
			auditEvidence = append(auditEvidence, line)
		}
	}
	return s.appendVerdictAudit(model.AuditEvent{
		FlowBaseline:              flowBaseline,
		Timestamp:                 time.Now().UTC(),
		Package:                   decision.Delta.Package,
		PrevVersion:               decision.Delta.PrevVersion,
		BaselineSHA512:            baseSHA,
		BaselineSource:            baselineSource,
		NewVersion:                decision.Delta.NewVersion,
		SHA512:                    decision.Delta.NewSHA512,
		Decision:                  decision.Decision,
		AddedCaps:                 decision.Delta.Added.List(),
		AddedRegistryDependencies: decision.Delta.AddedRegistryDependencies,
		YoungDependencies:         decision.Delta.YoungDependencies,
		UnimportedDependencies:    decision.Delta.UnimportedDependencies,
		UnverifiedDependencies:    decision.Delta.UnverifiedDependencies,
		Reason:                    decision.Reason,
		ApprovalSource:            decision.ApprovalSource,
		MalwareAdvisories:         decision.Delta.MalwareAdvisories,
		MalwareOmitted:            decision.Delta.MalwareOmitted,
		MalwareOnRecord:           decision.Delta.MalwareOnRecord,
		OnRecordOmitted:           decision.Delta.OnRecordOmitted,
		NewVersionCVEs:            decision.Delta.NewVersionCVEs,
		NewCVEsOmitted:            decision.Delta.NewCVEsOmitted,
		OSVStatus:                 decision.Delta.OSVStatus,
		BaselineOSVStatus:         baselineOSV,
		LatencyMs:                 decision.Delta.LatencyMs,
		CacheHit:                  cacheHit,
		FlowFindings:              decision.Delta.FlowAuditStrings(),
		Evidence:                  auditEvidence,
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

// forensicLines binds only the policy engine's final approval hint to the
// store. Keep the path out of audit evidence and shared proxy responses.
// A bounded run summary must never truncate a command to a different path.
func (s *Server) forensicLines(d model.PolicyDecision, maxBytes int) []string {
	lines := d.ForensicLines
	last := len(lines) - 1
	if last < 0 || !strings.HasPrefix(lines[last], "douse approve ") ||
		lines[last] != fmt.Sprintf("douse approve %s@%s --sha512 %s", d.Delta.Package, d.Delta.NewVersion, d.Delta.NewSHA512) {
		return lines
	}
	lines = slices.Clone(lines)
	var cmd string
	if s.hosts.loopback && !s.cfg.TrustProxyHeaders && (s.hosts.publicHost == "" || isLocalHostname(s.hosts.publicHost)) {
		cmd = hints.Approve(d.Delta.Package+"@"+d.Delta.NewVersion, d.Delta.NewSHA512, s.cfg.Store.BaseDir())
	}
	if cmd == "" || maxBytes > 0 && len(cmd) > maxBytes {
		cmd = "Ask the proxy operator to review this release in the proxy's data directory."
	}
	lines[last] = cmd
	return lines
}

func (s *Server) writeTarballResponse(w http.ResponseWriter, r *http.Request, res tarballEvalResult) error {
	if res.file != nil {
		defer res.file.Close()
	}
	if res.decision.Decision == model.DecisionQuarantine {
		lines := s.forensicLines(res.decision, 0)
		summary := strings.Join(lines, "\n")
		payload := QuarantineResponse{
			Error: fmt.Sprintf(
				"douse quarantined %s@%s: %s\n%s",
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
			ForensicLines: lines,
			Summary:       summary,
			Delta:         res.decision.Delta,
		}
		writeJSON(w, http.StatusForbidden, payload)
		return nil
	}

	deliverStart := time.Now()
	defer func() { addElapsedNs(&s.telemetry.tarballDeliverNs, deliverStart) }()

	f := res.file
	size := res.tarballSize
	if f == nil {
		var err error
		f, size, err = s.cfg.Store.OpenTarball(res.tarballSHA512)
		if err != nil {
			msg := fmt.Sprintf("cached tarball unavailable: %v", err)
			writeJSONError(w, http.StatusBadGateway, msg)
			return &httpStatusError{code: http.StatusBadGateway, msg: msg}
		}
		defer f.Close()
		if res.tarballSize > 0 && size != res.tarballSize {
			msg := "cached tarball size mismatch"
			writeJSONError(w, http.StatusBadGateway, msg)
			return &httpStatusError{code: http.StatusBadGateway, msg: msg}
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Douse-Decision", string(res.decision.Decision))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		bufPtr := tarballStreamBufPool.Get().(*[]byte)
		written, err := io.CopyBuffer(w, f, *bufPtr)
		tarballStreamBufPool.Put(bufPtr)
		if written > 0 {
			s.telemetry.tarballResponseBytes.Add(written)
		}
		if err != nil || (size > 0 && written != size) {
			msg := fmt.Sprintf("tarball delivery incomplete (%d/%d bytes)", written, size)
			if err != nil {
				msg = fmt.Sprintf("%s: %v", msg, err)
			}
			return &httpStatusError{code: http.StatusBadGateway, msg: msg}
		}
	}
	return nil
}
