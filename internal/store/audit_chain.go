package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	genesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"
	fileLockStaleAge = 30 * time.Second
	fileLockTimeout  = 5 * time.Second
)

// ErrAuditTampered is returned by VerifyAuditChain when a hash-chain mismatch
// indicates modification, reordering, or deletion of audit.jsonl entries.
var ErrAuditTampered = errors.New("store: audit log integrity check failed")

// AuditVerifyResult summarizes the cryptographic verification of audit.jsonl.
type AuditVerifyResult struct {
	Valid         bool   `json:"valid"`
	TotalEvents   int    `json:"total_events"`
	ChainedEvents int    `json:"chained_events"`
	LegacyEvents  int    `json:"legacy_events"`
	HeadHash      string `json:"head_hash,omitempty"`
}

func computeAuditEntryHash(ev model.AuditEvent) (string, error) {
	evCopy := ev
	evCopy.EntryHash = ""
	canonical, err := json.Marshal(evCopy)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(evCopy.PrevHash))
	h.Write([]byte{'|'})
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyAuditChain validates the SHA-256 hash chain across all retained audit
// files (rotated backups in oldest-to-newest order followed by audit.jsonl).
// Legacy unchained entries preceding the first chained entry are tolerated,
// while any mismatch or missing hash after the chain starts fails verification.
func (s *Store) VerifyAuditChain() (AuditVerifyResult, error) {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()

	events, err := s.queryAuditLocked(0)
	if err != nil {
		return AuditVerifyResult{}, err
	}

	res := AuditVerifyResult{
		Valid:       true,
		TotalEvents: len(events),
	}

	var prevHash string
	chainStarted := false

	for idx, ev := range events {
		if ev.EntryHash == "" {
			if chainStarted {
				res.Valid = false
				return res, fmt.Errorf("%w: unchained entry at index %d after chain started", ErrAuditTampered, idx)
			}
			res.LegacyEvents++
			continue
		}

		expectedPrev := prevHash
		if !chainStarted {
			// When older rotated files were evicted by MaxAuditBackups, the earliest
			// retained entry may anchor to an evicted prior hash; otherwise it starts at genesis.
			expectedPrev = ev.PrevHash
			if expectedPrev == "" {
				res.Valid = false
				return res, fmt.Errorf("%w: entry %d missing prev_hash", ErrAuditTampered, idx)
			}
		} else if ev.PrevHash != expectedPrev {
			res.Valid = false
			return res, fmt.Errorf("%w: entry %d prev_hash mismatch (got %s, want %s)", ErrAuditTampered, idx, ev.PrevHash, expectedPrev)
		}

		wantHash, err := computeAuditEntryHash(ev)
		if err != nil {
			res.Valid = false
			return res, fmt.Errorf("store: hash audit entry %d: %w", idx, err)
		}
		if !strings.EqualFold(ev.EntryHash, wantHash) {
			res.Valid = false
			return res, fmt.Errorf("%w: entry %d entry_hash mismatch (got %s, want %s)", ErrAuditTampered, idx, ev.EntryHash, wantHash)
		}

		chainStarted = true
		prevHash = wantHash
		res.ChainedEvents++
		res.HeadHash = wantHash
	}

	return res, nil
}

// acquireFileLock creates an exclusive cross-platform lock file (<target>.lock)
// so concurrent CLI processes (e.g. `capgate approve` while `capgate start` runs)
// serialize read-modify-write JSON updates cleanly without external dependencies.
func acquireFileLock(targetPath string) (func(), error) {
	lockPath := targetPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), dirPerm); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(fileLockTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// Reclaim abandoned lock files left behind by a crashed process.
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > fileLockStaleAge {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("store: timed out waiting for lock %s", lockPath)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
