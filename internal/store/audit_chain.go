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

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	genesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// ErrAuditTampered is returned by VerifyAuditChain when a hash-chain mismatch
// indicates modification, reordering, or prefix deletion of audit.jsonl entries.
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
// When no rotated backups exist, the first chained entry MUST anchor to
// genesisAuditHash so silent prefix truncation of the active log is detected.
func (s *Store) VerifyAuditChain() (AuditVerifyResult, error) {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()

	events, err := s.queryAuditLocked(0)
	if err != nil {
		return AuditVerifyResult{}, err
	}

	hasRotatedBackups := s.hasRotatedAuditBackupsLocked()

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
			if ev.PrevHash == "" {
				res.Valid = false
				return res, fmt.Errorf("%w: entry %d missing prev_hash", ErrAuditTampered, idx)
			}
			// Without rotated backups, the chain MUST begin at genesisAuditHash;
			// accepting an arbitrary hash would hide prefix deletion.
			if !hasRotatedBackups && ev.PrevHash != genesisAuditHash {
				res.Valid = false
				return res, fmt.Errorf("%w: entry %d prev_hash %s does not anchor to genesis (possible prefix truncation)", ErrAuditTampered, idx, ev.PrevHash)
			}
			expectedPrev = ev.PrevHash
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

func (s *Store) hasRotatedAuditBackupsLocked() bool {
	if s.opts.MaxAuditBackups <= 0 {
		return false
	}
	activePath := filepath.Join(s.baseDir, auditFile)
	for i := 1; i <= s.opts.MaxAuditBackups; i++ {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", activePath, i)); err == nil {
			return true
		}
	}
	return false
}

// readLastAuditEventFromFile reads the final non-empty JSON line of an audit
// file by seeking backward from EOF in bounded chunks (O(1) per append, CG-10)
// and returns any I/O or JSON corruption error immediately (CG-05).
func readLastAuditEventFromFile(path string) (model.AuditEvent, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return model.AuditEvent{}, false, nil
	}
	if err != nil {
		return model.AuditEvent{}, false, fmt.Errorf("store: open audit tail %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return model.AuditEvent{}, false, fmt.Errorf("store: stat audit tail %s: %w", path, err)
	}
	size := info.Size()
	if size == 0 {
		return model.AuditEvent{}, false, nil
	}

	const maxTailWindow int64 = 1 << 20 // 1 MiB ceiling for a single audit line
	var window int64 = 4096
	for {
		if window > size {
			window = size
		}
		offset := size - window
		buf := make([]byte, window)
		if _, err := f.ReadAt(buf, offset); err != nil {
			return model.AuditEvent{}, false, fmt.Errorf("store: read audit tail %s: %w", path, err)
		}

		trimmed := strings.TrimRight(string(buf), " \t\r\n")
		if trimmed == "" {
			if offset == 0 {
				return model.AuditEvent{}, false, nil
			}
			if window >= maxTailWindow {
				return model.AuditEvent{}, false, fmt.Errorf("%w: audit tail exceeds %d bytes", ErrAuditTampered, maxTailWindow)
			}
			window *= 2
			continue
		}

		lastNL := strings.LastIndexByte(trimmed, '\n')
		if lastNL >= 0 {
			line := strings.TrimSpace(trimmed[lastNL+1:])
			var ev model.AuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				return model.AuditEvent{}, false, fmt.Errorf("%w: corrupt audit tail in %s: %v", ErrAuditTampered, path, err)
			}
			return ev, true, nil
		}
		if offset == 0 {
			line := strings.TrimSpace(trimmed)
			var ev model.AuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				return model.AuditEvent{}, false, fmt.Errorf("%w: corrupt audit tail in %s: %v", ErrAuditTampered, path, err)
			}
			return ev, true, nil
		}
		if window >= maxTailWindow {
			return model.AuditEvent{}, false, fmt.Errorf("%w: audit line exceeds %d bytes", ErrAuditTampered, maxTailWindow)
		}
		window *= 2
	}
}
