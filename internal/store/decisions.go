package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
)

// ErrMalwareOnRecord is returned for a decision that would make a version
// with an OSV malware advisory on record a trusted baseline (ADMITTED or
// APPROVED), and by PutDecisionUnlessMalware for any decision about such a
// version. No approval, lockfile seed or admission lifts the advisory; only
// an answer from OSV that lists none clears it (PutDecisionAfterOSVAnswer).
var ErrMalwareOnRecord = errors.New("store: an OSV malware advisory is on record for this version")

// PutDecision atomically persists a durable security decision / trust-state
// record for pkg@version in decisions.json, independent of audit.jsonl rotation.
//
// The OSV malware advisories on record for the version stay as they are,
// under the same lock as the write, whatever the record says: a revocation,
// a verdict reached without an answer from OSV or the predecessor walk must
// not drop them. A record that carries advisories itself is refused; they are
// set only from OSV's answer, through PutDecisionAfterOSVAnswer.
func (s *Store) PutDecision(rec model.DecisionRecord) error {
	if rec.HasMalwareAdvisory() {
		return errOwnAdvisories
	}
	return s.putDecision(rec, keepAdvisories)
}

// PutDecisionUnlessMalware persists a verdict reached without an answer from
// OSV for the version, like PutDecision, unless a malware advisory is on
// record for it: then it writes nothing and returns ErrMalwareOnRecord,
// whatever state the record names. Such a verdict knew nothing of the
// advisory, so it must not stand. The check and the write hold the lock on
// decisions.json, so another process sharing the data directory cannot
// record an advisory in between.
func (s *Store) PutDecisionUnlessMalware(rec model.DecisionRecord) error {
	if rec.HasMalwareAdvisory() {
		return errOwnAdvisories
	}
	return s.putDecision(rec, refuseAdvisories)
}

// PutDecisionAfterOSVAnswer persists a decision reached with OSV's answer for
// this exact version. The malware advisories the record carries replace the
// ones on record, so an answer that lists none clears them: OSV's query API
// leaves withdrawn advisories out. Apart from ClearMalwareAdvisories, which
// an operator runs, this is the only write that sets or clears them.
func (s *Store) PutDecisionAfterOSVAnswer(rec model.DecisionRecord) error {
	return s.putDecision(rec, setAdvisories)
}

var errOwnAdvisories = errors.New("store: malware advisories are recorded only from an OSV answer; use PutDecisionAfterOSVAnswer")

// advisoryWrite is what a decision write does with the malware advisories on
// record for the version.
type advisoryWrite int

const (
	keepAdvisories   advisoryWrite = iota // PutDecision
	setAdvisories                         // PutDecisionAfterOSVAnswer
	refuseAdvisories                      // PutDecisionUnlessMalware
)

// ClearMalwareAdvisories clears the OSV malware advisories on record for
// pkg@version, for an operator who has checked them, and keeps the rest of
// the record, its state included; the reason of the audit event becomes the
// record's reason. Under the decisions lock it first appends the audit event
// that event returns for the record as it stands, so the audit log names
// exactly the advisories cleared, and it clears nothing if that append
// fails. It returns the record as it was before, or ErrNotFound when no
// advisory is on record for the version. An answer from OSV that still
// lists an advisory records it again.
func (s *Store) ClearMalwareAdvisories(pkg, version string, event func(rec model.DecisionRecord) model.AuditEvent) (model.DecisionRecord, error) {
	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()

	path := filepath.Join(s.baseDir, decisionsFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		return model.DecisionRecord{}, fmt.Errorf("store: lock decisions: %w", err)
	}
	defer unlock()

	decisions, err := s.ensureDecisionsLoadedLocked(path)
	if err != nil {
		return model.DecisionRecord{}, err
	}
	key := pkgVersionKey(pkg, version)
	rec, found := decisions[key]
	if !found || !rec.HasMalwareAdvisory() {
		return model.DecisionRecord{}, ErrNotFound
	}
	recCopy := cloneDecisionRecord(rec)
	ev := event(recCopy)
	// A reason that reads as a legacy malware reason would bring the
	// advisories back on the next load (see loadDecisionsLocked).
	if _, _, legacy := legacyMalwareAdvisories(ev.Reason); legacy {
		return model.DecisionRecord{}, errors.New("store: a reason for clearing malware advisories must not read as a malware quarantine reason")
	}
	if err := s.AppendAudit(ev); err != nil {
		return model.DecisionRecord{}, err
	}
	cleared := recCopy
	cleared.MalwareAdvisories, cleared.MalwareOmitted = nil, 0
	cleared.Reason = ev.Reason
	boundDecisionReason(&cleared)
	cleared.UpdatedAt = time.Now().UTC()
	decisions[key] = cleared
	if err := s.persistDecisionsLocked(path, []string{key}, []string{pkg}); err != nil {
		return model.DecisionRecord{}, fmt.Errorf("store: the audit log records the clearance, but decisions.json was not written: %w", err)
	}
	return recCopy, nil
}

type pendingDecisionWrite struct {
	rec  model.DecisionRecord
	mode advisoryWrite
	done chan error
}

func decisionRecordEquivalent(a, b model.DecisionRecord) bool {
	return a.Package == b.Package &&
		a.Version == b.Version &&
		a.SHA512 == b.SHA512 &&
		a.State == b.State &&
		a.BaselineSource == b.BaselineSource &&
		a.Quarantined == b.Quarantined &&
		a.Reason == b.Reason &&
		a.TrustRules == b.TrustRules &&
		a.MalwareOmitted == b.MalwareOmitted &&
		slices.Equal(a.MalwareAdvisories, b.MalwareAdvisories)
}

func (s *Store) putDecision(rec model.DecisionRecord, mode advisoryWrite) error {
	if strings.TrimSpace(rec.Package) == "" || strings.TrimSpace(rec.Version) == "" {
		return errors.New("store: decision package and version are required")
	}
	if rec.State == "" {
		return errors.New("store: decision trust state is required")
	}
	rec.SHA512 = strings.ToLower(strings.TrimSpace(rec.SHA512))
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	rec.MalwareAdvisories = slices.Clone(rec.MalwareAdvisories)
	boundDecisionReason(&rec)

	req := &pendingDecisionWrite{
		rec:  rec,
		mode: mode,
		done: make(chan error, 1),
	}
	s.decisionBatchMu.Lock()
	s.decisionQueue = append(s.decisionQueue, req)
	if s.decisionFlushing {
		s.decisionBatchMu.Unlock()
		return <-req.done
	}
	s.decisionFlushing = true
	s.decisionBatchMu.Unlock()

	for {
		s.decisionBatchMu.Lock()
		if len(s.decisionQueue) == 0 {
			s.decisionFlushing = false
			s.decisionBatchMu.Unlock()
			break
		}
		hook := s.testBeforeDecisionBatch
		s.decisionBatchMu.Unlock()
		if hook != nil {
			hook()
		}
		s.decisionBatchMu.Lock()
		if len(s.decisionQueue) == 0 {
			s.decisionFlushing = false
			s.decisionBatchMu.Unlock()
			break
		}
		batch := s.decisionQueue
		s.decisionQueue = nil
		s.decisionBatchMu.Unlock()

		errs := s.putDecisionBatch(batch)
		for i, item := range batch {
			item.done <- errs[i]
		}
	}
	return <-req.done
}

func (s *Store) putDecisionBatch(batch []*pendingDecisionWrite) []error {
	errs := make([]error, len(batch))

	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()

	path := filepath.Join(s.baseDir, decisionsFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		lockErr := fmt.Errorf("store: lock decisions: %w", err)
		for i := range errs {
			errs[i] = lockErr
		}
		return errs
	}
	defer unlock()

	decisions, err := s.ensureDecisionsLoadedLocked(path)
	if err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}

	var modifiedKeys []string
	var modifiedPkgs []string
	var modifiedIdx []int
	seenKey := make(map[string]struct{}, len(batch))

	for i, item := range batch {
		rec := item.rec
		key := pkgVersionKey(rec.Package, rec.Version)
		existing, found := decisions[key]
		switch item.mode {
		case keepAdvisories:
			rec.MalwareAdvisories = slices.Clone(existing.MalwareAdvisories)
			rec.MalwareOmitted = existing.MalwareOmitted
		case refuseAdvisories:
			if existing.HasMalwareAdvisory() {
				errs[i] = ErrMalwareOnRecord
				continue
			}
		}
		if rec.HasMalwareAdvisory() && rec.State.IsTrustedBaseline() {
			errs[i] = ErrMalwareOnRecord
			continue
		}
		// Preserve historical Quarantined flag when a quarantined version receives
		// a temporary approval override so expiry/revocation restores quarantine across restarts.
		if found && existing.Quarantined && rec.State == model.TrustApproved {
			rec.Quarantined = true
		}
		if rec.State == model.TrustQuarantined || rec.State == model.TrustRevoked {
			rec.Quarantined = true
		}
		_, dirty := seenKey[key]
		// Skip redundant full-file atomic rewrites on identical warm-hit decisions
		// ONLY when the key is already durable on disk (not mutated earlier in this
		// uncommitted batch). If an earlier request in this batch mutated key,
		// this caller depends on that mutation being persisted and MUST inherit
		// any persistDecisionsLocked failure.
		if !dirty && found && !existing.UpdatedAt.IsZero() && decisionRecordEquivalent(existing, rec) {
			continue
		}
		if dirty && found && decisionRecordEquivalent(existing, rec) {
			modifiedIdx = append(modifiedIdx, i)
			continue
		}
		decisions[key] = rec
		if !dirty {
			seenKey[key] = struct{}{}
			modifiedKeys = append(modifiedKeys, key)
			modifiedPkgs = append(modifiedPkgs, rec.Package)
		}
		modifiedIdx = append(modifiedIdx, i)
	}

	if len(modifiedKeys) == 0 {
		return errs
	}
	if err := s.persistDecisionsLocked(path, modifiedKeys, modifiedPkgs); err != nil {
		for _, idx := range modifiedIdx {
			errs[idx] = err
		}
	}
	return errs
}

// RestoreMissingMalwareDecisions writes the marks reconstructed from the audit
// log in one ledger write. A mark's UpdatedAt is when the audit log recorded
// it. A mark goes in for a version that decisions.json has no record for, and
// in place of a record without a malware advisory that was written before
// that time: such a record predates a verdict that decisions.json did not
// take. Every other record stays, and it returns those it kept, such as
// records another writer installed first, so the caller can use those
// decisions in its startup snapshot.
func (s *Store) RestoreMissingMalwareDecisions(rebuilt map[string]model.DecisionRecord) ([]model.DecisionRecord, error) {
	if len(rebuilt) == 0 {
		return nil, nil
	}
	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()
	path := filepath.Join(s.baseDir, decisionsFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		return nil, fmt.Errorf("store: lock decisions: %w", err)
	}
	defer unlock()
	decisions, err := s.ensureDecisionsLoadedLocked(path)
	if err != nil {
		return nil, err
	}
	var current []model.DecisionRecord
	var modifiedKeys []string
	var modifiedPkgs []string
	now := time.Now().UTC()
	for _, rec := range rebuilt {
		key := pkgVersionKey(rec.Package, rec.Version)
		if existing, ok := decisions[key]; ok && (existing.HasMalwareAdvisory() || existing.UpdatedAt.IsZero() || !existing.UpdatedAt.Before(rec.UpdatedAt)) {
			current = append(current, cloneDecisionRecord(existing))
			continue
		}
		if rec.Package == "" || rec.Version == "" || rec.State != model.TrustQuarantined || !rec.Quarantined || !rec.HasMalwareAdvisory() {
			return nil, errors.New("store: expected a quarantined version with a malware advisory")
		}
		rec = cloneDecisionRecord(rec)
		rec.UpdatedAt = now
		boundDecisionReason(&rec)
		decisions[key] = rec
		modifiedKeys = append(modifiedKeys, key)
		modifiedPkgs = append(modifiedPkgs, rec.Package)
	}
	if len(current) == len(rebuilt) {
		return current, nil
	}
	return current, s.persistDecisionsLocked(path, modifiedKeys, modifiedPkgs)
}

// GetDecision returns the durable decision record for pkg@version, or ErrNotFound.
func (s *Store) GetDecision(pkg, version string) (*model.DecisionRecord, error) {
	var cp model.DecisionRecord
	var ok bool
	err := s.withDecisionsRead(func(decisions map[string]model.DecisionRecord, _ map[string][]string) {
		if rec, found := decisions[pkgVersionKey(pkg, version)]; found {
			cp = cloneDecisionRecord(rec)
			ok = true
		}
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return &cp, nil
}

// GetDecisions returns the durable decision records that decisions.json holds
// for the given versions of pkg, keyed by version, from one read of the file.
// A version without a record is left out.
func (s *Store) GetDecisions(pkg string, versions ...string) (map[string]model.DecisionRecord, error) {
	out := make(map[string]model.DecisionRecord, len(versions))
	err := s.withDecisionsRead(func(decisions map[string]model.DecisionRecord, _ map[string][]string) {
		for _, version := range versions {
			if rec, ok := decisions[pkgVersionKey(pkg, version)]; ok {
				out[version] = cloneDecisionRecord(rec)
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MalwareAdvisoryVersions returns, in semver order, the versions of pkg that
// decisions.json lists with an OSV malware advisory, legacy reasons included.
// It checks the on-disk file metadata so it sees advisories that another
// douse sharing the data directory recorded, while serving repeated lookups
// from the stat-validated in-memory index in O(1).
func (s *Store) MalwareAdvisoryVersions(pkg string) ([]string, error) {
	var versions []string
	err := s.withDecisionsRead(func(_ map[string]model.DecisionRecord, malwareByPkg map[string][]string) {
		if list := malwareByPkg[pkg]; len(list) > 0 {
			versions = slices.Clone(list)
		}
	})
	if err != nil {
		return nil, err
	}
	return versions, nil
}

// ListDecisions returns all durable decision records sorted by package and version.
func (s *Store) ListDecisions() ([]model.DecisionRecord, error) {
	var out []model.DecisionRecord
	err := s.withDecisionsRead(func(decisions map[string]model.DecisionRecord, _ map[string][]string) {
		out = make([]model.DecisionRecord, 0, len(decisions))
		for _, rec := range decisions {
			out = append(out, cloneDecisionRecord(rec))
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return compareSemver(out[i].Version, out[j].Version) < 0
	})
	return out, nil
}

// MarkRevoked transitions pkg@version to REVOKED in the durable decision ledger
// so it can no longer serve as a trusted baseline or bypass quarantine. The
// OSV malware advisories on record stay (see PutDecision).
func (s *Store) MarkRevoked(pkg, version, reason string) error {
	sha := ""
	if existing, err := s.GetDecision(pkg, version); err == nil && existing != nil {
		sha = existing.SHA512
	} else if storedSHA, err := s.GetVersionSHA512(pkg, version); err == nil {
		sha = storedSHA
	}
	if reason == "" {
		reason = "approval revoked"
	}
	return s.PutDecision(model.DecisionRecord{
		Package:     pkg,
		Version:     version,
		SHA512:      sha,
		State:       model.TrustRevoked,
		Quarantined: true,
		Reason:      reason,
		UpdatedAt:   time.Now().UTC(),
	})
}

// PurgeBootstrapQuarantines migrates legacy decisions.json entries that marked
// unseen predecessors as QUARANTINED purely because of cold-cache bootstrap
// heuristic rejection ("predecessor baseline rejected: ..."), downgrading them
// to OBSERVED so legitimate packages (e.g. react, sharp, AWS SDK) can re-verify
// cleanly under the redesigned trust bootstrap without clearing true quarantines.
func (s *Store) PurgeBootstrapQuarantines() (int, error) {
	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()

	path := filepath.Join(s.baseDir, decisionsFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		return 0, fmt.Errorf("store: lock decisions for purge: %w", err)
	}
	defer unlock()

	decisions, err := s.ensureDecisionsLoadedLocked(path)
	if err != nil {
		return 0, err
	}
	var modifiedKeys []string
	var modifiedPkgs []string
	for k, rec := range decisions {
		if rec.State == model.TrustQuarantined && strings.HasPrefix(rec.Reason, "predecessor baseline rejected:") {
			// Preserve genuine escalation, blocklist and malware quarantines;
			// purge legacy capability-presence bootstrap rejections
			// (SECRET_PATHS, NATIVE_BINARY, INSTALL_HOOK, missing anchor).
			// A reason cut to MaxReasonBytes may have lost the words that
			// tell them apart, so its quarantine stays.
			if rec.HasMalwareAdvisory() || isTruncatedText(rec.Reason) ||
				strings.Contains(rec.Reason, "matches policy blocklist") ||
				strings.Contains(rec.Reason, "unreviewed capability escalation") ||
				strings.Contains(rec.Reason, "suspicious static egress") ||
				strings.Contains(rec.Reason, "OSV malware advisory") {
				continue
			}
			rec.State = model.TrustObserved
			rec.Quarantined = false
			rec.Reason = "migrated from legacy bootstrap rejection; awaiting re-verification"
			rec.UpdatedAt = time.Now().UTC()
			decisions[k] = rec
			modifiedKeys = append(modifiedKeys, k)
			modifiedPkgs = append(modifiedPkgs, rec.Package)
		}
	}
	if len(modifiedKeys) == 0 {
		return 0, nil
	}
	if err := s.persistDecisionsLocked(path, modifiedKeys, modifiedPkgs); err != nil {
		return 0, err
	}
	return len(modifiedKeys), nil
}

func cloneDecisionRecord(rec model.DecisionRecord) model.DecisionRecord {
	if len(rec.MalwareAdvisories) > 0 {
		rec.MalwareAdvisories = slices.Clone(rec.MalwareAdvisories)
	}
	return rec
}

func (s *Store) invalidateDecisionsCacheLocked() {
	s.decisionsStamp = fileStatStamp{}
	s.decisionsCache = nil
	s.decisionsEncoded = nil
	s.decisionsEncodedBytes = 0
	s.decisionsMalwareByPkg = nil
}

func buildMalwareByPkg(decisions map[string]model.DecisionRecord) map[string][]string {
	var byPkg map[string][]string
	for _, rec := range decisions {
		if rec.HasMalwareAdvisory() {
			if byPkg == nil {
				byPkg = make(map[string][]string, 4)
			}
			byPkg[rec.Package] = append(byPkg[rec.Package], rec.Version)
		}
	}
	for _, vers := range byPkg {
		sort.Slice(vers, func(i, j int) bool { return compareSemver(vers[i], vers[j]) < 0 })
	}
	return byPkg
}

func (s *Store) refreshMalwarePackagesLocked(modifiedKeys, pkgs []string) {
	if len(pkgs) == 0 {
		return
	}
	// Fast path: if none of the modified records carry a malware advisory and
	// none of the touched packages previously had one, no index scan is needed.
	anyAffected := false
	for _, k := range modifiedKeys {
		if rec, ok := s.decisionsCache[k]; ok && rec.HasMalwareAdvisory() {
			anyAffected = true
			break
		}
	}
	if !anyAffected {
		for _, p := range pkgs {
			if len(s.decisionsMalwareByPkg[p]) > 0 {
				anyAffected = true
				break
			}
		}
	}
	if !anyAffected {
		return
	}
	need := make(map[string]struct{}, len(pkgs))
	for _, p := range pkgs {
		need[p] = struct{}{}
		delete(s.decisionsMalwareByPkg, p)
	}
	for _, rec := range s.decisionsCache {
		if _, ok := need[rec.Package]; ok && rec.HasMalwareAdvisory() {
			if s.decisionsMalwareByPkg == nil {
				s.decisionsMalwareByPkg = make(map[string][]string, 4)
			}
			s.decisionsMalwareByPkg[rec.Package] = append(s.decisionsMalwareByPkg[rec.Package], rec.Version)
		}
	}
	for p := range need {
		if vers := s.decisionsMalwareByPkg[p]; len(vers) > 1 {
			sort.Slice(vers, func(i, j int) bool { return compareSemver(vers[i], vers[j]) < 0 })
		}
	}
}

func encodeDecisionEntry(key string, rec model.DecisionRecord) ([]byte, error) {
	kb, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	vb, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	entry := make([]byte, len(kb)+1+len(vb))
	copy(entry, kb)
	entry[len(kb)] = ':'
	copy(entry[len(kb)+1:], vb)
	return entry, nil
}

// persistDecisionsLocked updates the per-key encoded JSON cache for
// modifiedKeys, assembles compact JSON without re-marshaling untouched records,
// writes decisions.json atomically, and refreshes the stat stamp and malware index.
func (s *Store) persistDecisionsLocked(path string, modifiedKeys, modifiedPkgs []string) error {
	if s.decisionsEncoded == nil {
		s.decisionsEncoded = make(map[string][]byte, len(s.decisionsCache))
		s.decisionsEncodedBytes = 0
		for k, rec := range s.decisionsCache {
			entry, err := encodeDecisionEntry(k, rec)
			if err != nil {
				s.invalidateDecisionsCacheLocked()
				return fmt.Errorf("store: marshal decisions: %w", err)
			}
			s.decisionsEncoded[k] = entry
			s.decisionsEncodedBytes += len(entry)
		}
	} else {
		for _, k := range modifiedKeys {
			rec, ok := s.decisionsCache[k]
			if !ok {
				if prev, existed := s.decisionsEncoded[k]; existed {
					s.decisionsEncodedBytes -= len(prev)
					delete(s.decisionsEncoded, k)
				}
				continue
			}
			entry, err := encodeDecisionEntry(k, rec)
			if err != nil {
				s.invalidateDecisionsCacheLocked()
				return fmt.Errorf("store: marshal decisions: %w", err)
			}
			if prev, existed := s.decisionsEncoded[k]; existed {
				s.decisionsEncodedBytes -= len(prev)
			}
			s.decisionsEncoded[k] = entry
			s.decisionsEncodedBytes += len(entry)
		}
	}

	var data []byte
	if len(s.decisionsEncoded) == 0 {
		data = []byte("{}")
	} else {
		total := 2 + s.decisionsEncodedBytes + (len(s.decisionsEncoded) - 1)
		data = make([]byte, 0, total)
		keys := make([]string, 0, len(s.decisionsEncoded))
		for k := range s.decisionsEncoded {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		data = append(data, '{')
		for i, k := range keys {
			if i > 0 {
				data = append(data, ',')
			}
			data = append(data, s.decisionsEncoded[k]...)
		}
		data = append(data, '}')
	}

	writeFn := s.writeFileDurable
	if s.testWriteDecisionsHook != nil {
		writeFn = s.testWriteDecisionsHook
	}
	if err := writeFn(path, data, filePerm); err != nil {
		s.invalidateDecisionsCacheLocked()
		return err
	}
	s.refreshMalwarePackagesLocked(modifiedKeys, modifiedPkgs)
	if fi, statErr := os.Stat(path); statErr == nil {
		s.decisionsStamp = fileStatStamp{valid: true, exists: true, info: fi}
	} else {
		s.decisionsStamp = fileStatStamp{}
	}
	return nil
}

func (s *Store) ensureDecisionsLoadedLocked(path string) (map[string]model.DecisionRecord, error) {
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("store: stat decisions: %w", statErr)
	}
	if s.decisionsStamp.matches(fi, statErr) {
		if s.decisionsCache == nil {
			s.decisionsCache = make(map[string]model.DecisionRecord)
		}
		return s.decisionsCache, nil
	}
	if errors.Is(statErr, os.ErrNotExist) {
		s.decisionsCache = make(map[string]model.DecisionRecord)
		s.decisionsEncoded = nil
		s.decisionsEncodedBytes = 0
		s.decisionsMalwareByPkg = nil
		s.decisionsStamp = fileStatStamp{valid: true, exists: false}
		return s.decisionsCache, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.decisionsCache = make(map[string]model.DecisionRecord)
		s.decisionsEncoded = nil
		s.decisionsEncodedBytes = 0
		s.decisionsMalwareByPkg = nil
		s.decisionsStamp = fileStatStamp{valid: true, exists: false}
		return s.decisionsCache, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read decisions: %w", err)
	}
	decisions, err := decodeDecisions(data)
	if err != nil {
		return nil, err
	}
	s.decisionsCache = decisions
	s.decisionsEncoded = nil
	s.decisionsEncodedBytes = 0
	s.decisionsMalwareByPkg = buildMalwareByPkg(decisions)
	s.decisionsStamp = fileStatStamp{valid: true, exists: true, info: fi}
	return decisions, nil
}

func (s *Store) withDecisionsRead(fn func(decisions map[string]model.DecisionRecord, malwareByPkg map[string][]string)) error {
	path := filepath.Join(s.baseDir, decisionsFile)
	s.decisionMu.RLock()
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		s.decisionMu.RUnlock()
		return fmt.Errorf("store: stat decisions: %w", statErr)
	}
	if s.decisionsStamp.matches(fi, statErr) {
		fn(s.decisionsCache, s.decisionsMalwareByPkg)
		s.decisionMu.RUnlock()
		return nil
	}
	s.decisionMu.RUnlock()

	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()
	decisions, err := s.ensureDecisionsLoadedLocked(path)
	if err != nil {
		return err
	}
	fn(decisions, s.decisionsMalwareByPkg)
	return nil
}

// decodeDecisions decodes the contents of decisions.json, reads the malware
// advisories of legacy records back from their reasons and cuts reasons
// written before they were bounded to MaxReasonBytes, so the next write of
// the file stores them cut. A reason of a predecessor rejected before then
// stays whole: PurgeBootstrapQuarantines reads it to decide whether the
// rejection stands.
func decodeDecisions(data []byte) (map[string]model.DecisionRecord, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]model.DecisionRecord), nil
	}
	var decisions map[string]model.DecisionRecord
	if err := json.Unmarshal(data, &decisions); err != nil {
		return nil, fmt.Errorf("store: decode decisions: %w", err)
	}
	if decisions == nil {
		decisions = make(map[string]model.DecisionRecord)
	}
	for key, rec := range decisions {
		if rec.State == model.TrustQuarantined && !rec.HasMalwareAdvisory() {
			if ids, omitted, ok := legacyMalwareAdvisories(rec.Reason); ok {
				rec.MalwareAdvisories, rec.MalwareOmitted = ids, omitted
				decisions[key] = rec
			}
		}
		if len(rec.Reason) > MaxReasonBytes && !strings.HasPrefix(rec.Reason, legacyRejectedPrefix) {
			boundDecisionReason(&rec)
			decisions[key] = rec
		}
	}
	return decisions, nil
}

// The reasons that QUARANTINED records written before malware_advisories
// existed give for an OSV malware advisory on the version itself: the policy
// engine's "OSV malware advisory <IDs> flags this exact version as malicious"
// and the predecessor walk's "predecessor baseline rejected: OSV malware
// advisory <ID>". loadDecisionsLocked reads the advisories back from them, so
// every reader and writer sees them in the record's own fields and the next
// write stores them there.
const (
	legacyRejectedPrefix = "predecessor baseline rejected: "
	legacyMalwarePrefix  = "OSV malware advisory "
	legacyMalwareSuffix  = " flags this exact version as malicious"
	legacyInvalidSuffix  = " invalid IDs)"
)

// legacyMalwareAdvisories returns the advisories that a legacy malware reason
// names, listed as the policy engine lists them: valid IDs, then "and N more";
// or "(invalid ID)" or "(N invalid IDs)" when none was valid. Anything else in
// the list, such as an ID that an older version took from OSV without
// validating it, counts as one advisory that is not listed, and so does a
// reason that names none, so a malware quarantine never reads as clean. A
// predecessor refused because its continuity anchor is flagged ("continuity
// anchor ... has OSV malware advisory ...") does not count: the anchor is the
// flagged one. Counts are capped at maxLegacyOmitted, and a reason with the
// malware prefix always reads as at least one advisory, so no count in a
// hand-edited decisions.json can wrap around and erase the mark.
func legacyMalwareAdvisories(reason string) (ids []string, omitted int, ok bool) {
	list, found := strings.CutPrefix(strings.TrimPrefix(reason, legacyRejectedPrefix), legacyMalwarePrefix)
	if !found {
		return nil, 0, false
	}
	list = strings.TrimSuffix(list, legacyMalwareSuffix)
	if head, tail, cut := strings.Cut(list, " and "); cut && strings.HasSuffix(tail, " more") {
		if n, err := strconv.Atoi(strings.TrimSuffix(tail, " more")); err == nil && n > 0 {
			list, omitted = head, min(n, maxLegacyOmitted)
		}
	}
	switch {
	case list == osv.InvalidIDLabel:
		omitted++
	case strings.HasPrefix(list, "(") && strings.HasSuffix(list, legacyInvalidSuffix):
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(list, "("), legacyInvalidSuffix))
		if err != nil || n < 1 {
			n = 1
		}
		omitted += min(n, maxLegacyOmitted)
	default:
		for _, id := range strings.Split(list, ", ") {
			if osv.ValidID(id) && len(ids) < osv.MaxListedIDs {
				ids = append(ids, id)
			} else {
				omitted++
			}
		}
	}
	omitted = min(omitted, maxLegacyOmitted)
	if len(ids) == 0 {
		omitted = max(omitted, 1)
	}
	return ids, omitted, true
}

// maxLegacyOmitted caps the count of advisories not listed that a legacy
// reason gives. No OSV answer comes near it; it only keeps an edited count
// such as "and 9223372036854775807 more" from overflowing into a negative
// count, which would read as no advisory at all.
const maxLegacyOmitted = 1 << 20
