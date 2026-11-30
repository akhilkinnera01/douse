package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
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

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return model.DecisionRecord{}, err
	}
	key := pkgVersionKey(pkg, version)
	rec, found := decisions[key]
	if !found || !rec.HasMalwareAdvisory() {
		return model.DecisionRecord{}, ErrNotFound
	}
	ev := event(rec)
	// A reason that reads as a legacy malware reason would bring the
	// advisories back on the next load (see loadDecisionsLocked).
	if _, _, legacy := legacyMalwareAdvisories(ev.Reason); legacy {
		return model.DecisionRecord{}, errors.New("store: a reason for clearing malware advisories must not read as a malware quarantine reason")
	}
	if err := s.AppendAudit(ev); err != nil {
		return model.DecisionRecord{}, err
	}
	cleared := rec
	cleared.MalwareAdvisories, cleared.MalwareOmitted = nil, 0
	cleared.Reason = ev.Reason
	cleared.UpdatedAt = time.Now().UTC()
	decisions[key] = cleared
	data, err := json.MarshalIndent(decisions, "", "  ")
	if err == nil {
		err = writeFileAtomic(path, data, filePerm)
	}
	if err != nil {
		return model.DecisionRecord{}, fmt.Errorf("store: the audit log records the clearance, but decisions.json was not written: %w", err)
	}
	return rec, nil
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

	s.decisionMu.Lock()
	defer s.decisionMu.Unlock()

	path := filepath.Join(s.baseDir, decisionsFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		return fmt.Errorf("store: lock decisions: %w", err)
	}
	defer unlock()

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return err
	}
	key := pkgVersionKey(rec.Package, rec.Version)
	existing, found := decisions[key]
	switch mode {
	case keepAdvisories:
		rec.MalwareAdvisories = existing.MalwareAdvisories
		rec.MalwareOmitted = existing.MalwareOmitted
	case refuseAdvisories:
		if existing.HasMalwareAdvisory() {
			return ErrMalwareOnRecord
		}
	}
	if rec.HasMalwareAdvisory() && rec.State.IsTrustedBaseline() {
		return ErrMalwareOnRecord
	}
	// Preserve historical Quarantined flag when a quarantined version receives
	// a temporary approval override so expiry/revocation restores quarantine across restarts.
	if found && existing.Quarantined && rec.State == model.TrustApproved {
		rec.Quarantined = true
	}
	if rec.State == model.TrustQuarantined || rec.State == model.TrustRevoked {
		rec.Quarantined = true
	}
	decisions[key] = rec

	data, err := json.MarshalIndent(decisions, "", "  ")
	if err != nil {
		return fmt.Errorf("store: marshal decisions: %w", err)
	}
	return writeFileAtomic(path, data, filePerm)
}

// RestoreMissingMalwareDecisions inserts the marks reconstructed from the audit
// log in one ledger write. It returns records another writer installed first,
// so the caller can use those decisions in its startup snapshot.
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
	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return nil, err
	}
	var current []model.DecisionRecord
	now := time.Now().UTC()
	for _, rec := range rebuilt {
		key := pkgVersionKey(rec.Package, rec.Version)
		if existing, ok := decisions[key]; ok {
			current = append(current, existing)
			continue
		}
		if rec.Package == "" || rec.Version == "" || rec.State != model.TrustQuarantined || !rec.Quarantined || !rec.HasMalwareAdvisory() {
			return nil, errors.New("store: expected a quarantined version with a malware advisory")
		}
		rec.UpdatedAt = now
		decisions[key] = rec
	}
	if len(current) == len(rebuilt) {
		return current, nil
	}
	data, err := json.MarshalIndent(decisions, "", "  ")
	if err != nil {
		return current, err
	}
	return current, writeFileAtomic(path, data, filePerm)
}

// GetDecision returns the durable decision record for pkg@version, or ErrNotFound.
func (s *Store) GetDecision(pkg, version string) (*model.DecisionRecord, error) {
	s.decisionMu.RLock()
	defer s.decisionMu.RUnlock()

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return nil, err
	}
	rec, ok := decisions[pkgVersionKey(pkg, version)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := rec
	return &cp, nil
}

// GetDecisions returns the durable decision records that decisions.json holds
// for the given versions of pkg, keyed by version, from one read of the file.
// A version without a record is left out.
func (s *Store) GetDecisions(pkg string, versions ...string) (map[string]model.DecisionRecord, error) {
	s.decisionMu.RLock()
	defer s.decisionMu.RUnlock()

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return nil, err
	}
	out := make(map[string]model.DecisionRecord, len(versions))
	for _, version := range versions {
		if rec, ok := decisions[pkgVersionKey(pkg, version)]; ok {
			out[version] = rec
		}
	}
	return out, nil
}

// MalwareAdvisoryVersions returns, in semver order, the versions of pkg that
// decisions.json lists with an OSV malware advisory, legacy reasons included.
// It reads the file as it is now, so it sees advisories that another capgate
// sharing the data directory recorded. A file that mentions no malware
// advisory at all is not decoded, so the check costs one read while no
// version on record has one.
func (s *Store) MalwareAdvisoryVersions(pkg string) ([]string, error) {
	s.decisionMu.RLock()
	defer s.decisionMu.RUnlock()

	data, err := s.readDecisionsLocked()
	if err != nil {
		return nil, err
	}
	// capgate writes every record with an advisory with a malware_advisories
	// field or, before those fields existed, with a reason that holds
	// legacyMalwarePrefix, and escapes neither.
	if !bytes.Contains(data, []byte(`"malware_advisories`)) && !bytes.Contains(data, []byte(legacyMalwarePrefix)) {
		return nil, nil
	}
	decisions, err := decodeDecisions(data)
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, rec := range decisions {
		if rec.Package == pkg && rec.HasMalwareAdvisory() {
			versions = append(versions, rec.Version)
		}
	}
	sort.Slice(versions, func(i, j int) bool { return compareSemver(versions[i], versions[j]) < 0 })
	return versions, nil
}

// ListDecisions returns all durable decision records sorted by package and version.
func (s *Store) ListDecisions() ([]model.DecisionRecord, error) {
	s.decisionMu.RLock()
	defer s.decisionMu.RUnlock()

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return nil, err
	}
	out := make([]model.DecisionRecord, 0, len(decisions))
	for _, rec := range decisions {
		out = append(out, rec)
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

	decisions, err := s.loadDecisionsLocked()
	if err != nil {
		return 0, err
	}
	purged := 0
	for k, rec := range decisions {
		if rec.State == model.TrustQuarantined && strings.HasPrefix(rec.Reason, "predecessor baseline rejected:") {
			// Preserve genuine escalation, blocklist and malware quarantines;
			// purge legacy capability-presence bootstrap rejections
			// (SECRET_PATHS, NATIVE_BINARY, INSTALL_HOOK, missing anchor).
			if rec.HasMalwareAdvisory() ||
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
			purged++
		}
	}
	if purged == 0 {
		return 0, nil
	}
	data, err := json.MarshalIndent(decisions, "", "  ")
	if err != nil {
		return 0, fmt.Errorf("store: marshal migrated decisions: %w", err)
	}
	if err := writeFileAtomic(path, data, filePerm); err != nil {
		return 0, err
	}
	return purged, nil
}

func (s *Store) loadDecisionsLocked() (map[string]model.DecisionRecord, error) {
	data, err := s.readDecisionsLocked()
	if err != nil {
		return nil, err
	}
	return decodeDecisions(data)
}

// readDecisionsLocked returns the contents of decisions.json, or nil when
// there is none.
func (s *Store) readDecisionsLocked() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.baseDir, decisionsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read decisions: %w", err)
	}
	return data, nil
}

// decodeDecisions decodes the contents of decisions.json and reads the
// malware advisories of legacy records back from their reasons.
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
		if rec.State != model.TrustQuarantined || rec.HasMalwareAdvisory() {
			continue
		}
		if ids, omitted, ok := legacyMalwareAdvisories(rec.Reason); ok {
			rec.MalwareAdvisories, rec.MalwareOmitted = ids, omitted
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
