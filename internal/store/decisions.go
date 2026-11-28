package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// PutDecision atomically persists a durable security decision / trust-state
// record for pkg@version in decisions.json, independent of audit.jsonl rotation.
func (s *Store) PutDecision(rec model.DecisionRecord) error {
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
	// Preserve historical Quarantined flag when a quarantined version receives
	// a temporary approval override so expiry/revocation restores quarantine across restarts.
	if existing, ok := decisions[key]; ok && existing.Quarantined && rec.State == model.TrustApproved {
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
// so it can no longer serve as a trusted baseline or bypass quarantine.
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

func (s *Store) loadDecisionsLocked() (map[string]model.DecisionRecord, error) {
	path := filepath.Join(s.baseDir, decisionsFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]model.DecisionRecord), nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read decisions: %w", err)
	}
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
	return decisions, nil
}
