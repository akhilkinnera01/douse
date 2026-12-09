package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

const (
	genesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// ErrAuditTampered is returned by VerifyAuditChain when a hash-chain mismatch
// indicates modification, reordering, or prefix deletion of audit.jsonl entries.
var ErrAuditTampered = errors.New("store: audit log integrity check failed")

// AuditVerifyResult summarizes the cryptographic verification of audit.jsonl.
//
// Valid covers the retained events only. HistoryDropped reports that older
// events were deleted, which rotation does to keep the log within its limit.
// DroppedEvents is the number of deleted events rotation put on record, and
// UnrecordedDrop is set when the retained chain does not start where the
// newest record says the deleted history ended: the events were deleted by
// a version that wrote no record, by hand, or by tampering. OldestEvent is
// the timestamp of the oldest retained event, and TruncatedEvents counts the
// events whose text or lists the store cut to the line limit.
type AuditVerifyResult struct {
	Valid           bool      `json:"valid"`
	TotalEvents     int       `json:"total_events"`
	ChainedEvents   int       `json:"chained_events"`
	LegacyEvents    int       `json:"legacy_events"`
	HeadHash        string    `json:"head_hash,omitempty"`
	HistoryDropped  bool      `json:"history_dropped"`
	DroppedEvents   int       `json:"dropped_events"`
	UnrecordedDrop  bool      `json:"unrecorded_drop"`
	OldestEvent     time.Time `json:"oldest_event,omitzero"`
	TruncatedEvents int       `json:"truncated_events"`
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

// computeRawAuditEntryHash verifies an audit line directly from its raw JSON
// bytes by stripping the trailing ,"entry_hash":"<entryHash>" field. Because
// EntryHash is always emitted last by json.Marshal on model.AuditEvent, this
// allows this binary to cryptographically verify entries written by newer
// douse versions that add fields before entry_hash (forward-compatible
// rollback) while still detecting any single-byte modification anywhere on the
// line.
func computeRawAuditEntryHash(raw []byte, prevHash, entryHash string) (string, bool) {
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' || entryHash == "" {
		return "", false
	}
	suffix := `,"entry_hash":"` + entryHash + `"}`
	if !bytes.HasSuffix(raw, []byte(suffix)) {
		return "", false
	}
	stripped := make([]byte, 0, len(raw)-len(suffix)+1)
	stripped = append(stripped, raw[:len(raw)-len(suffix)]...)
	stripped = append(stripped, '}')
	if !validateStrippedAuditObject(stripped) {
		return "", false
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte{'|'})
	h.Write(stripped)
	return hex.EncodeToString(h.Sum(nil)), true
}

// validateStrippedAuditObject structurally verifies that stripped is a single
// valid JSON object with no duplicate top-level keys and no top-level
// "entry_hash" key, while permitting legitimate string values (such as a reason
// or package name) that happen to equal or contain "entry_hash".
func validateStrippedAuditObject(stripped []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(stripped))
	openTok, err := dec.Token()
	if err != nil {
		return false
	}
	if delim, ok := openTok.(json.Delim); !ok || delim != '{' {
		return false
	}
	seenKeys := make(map[string]struct{}, 16)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := keyTok.(string)
		if !ok || key == "entry_hash" {
			return false
		}
		if _, dup := seenKeys[key]; dup {
			return false
		}
		seenKeys[key] = struct{}{}

		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
	}
	closeTok, err := dec.Token()
	if err != nil {
		return false
	}
	if delim, ok := closeTok.(json.Delim); !ok || delim != '}' {
		return false
	}
	var trailing any
	return errors.Is(dec.Decode(&trailing), io.EOF)
}

// VerifyAuditChain validates the SHA-256 hash chain across all retained audit
// files (rotated backups in oldest-to-newest order followed by audit.jsonl).
// When no rotated backups exist, the first chained entry MUST anchor to
// genesisAuditHash so silent prefix truncation of the active log is detected,
// unless it is the record of a rotation that deleted the log before it.
// With backups, it reports whether the deleted history is on record (see
// AuditVerifyResult).
// It reads one line at a time, so its memory does not grow with the log. When
// it fails, the counts cover the events read before the failure.
// A log whose complete lines all verify but that ends in an incomplete line
// fails with ErrAuditTornTail rather than ErrAuditTampered.
func (s *Store) VerifyAuditChain() (AuditVerifyResult, error) {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()
	return s.verifyAuditChainLocked()
}

func (s *Store) verifyAuditChainLocked() (AuditVerifyResult, error) {
	hasRotatedBackups := s.hasRotatedAuditBackupsLocked()

	res := AuditVerifyResult{Valid: true}
	var prevHash, anchor string
	var lastDrop *model.AuditDrop
	chainStarted := false
	idx := -1

	err := s.walkAuditRawLocked(func(ev model.AuditEvent, raw []byte) error {
		idx++
		res.TotalEvents++
		if idx == 0 {
			res.OldestEvent = ev.Timestamp
		}
		if ev.EntryHash == "" {
			if chainStarted {
				return fmt.Errorf("%w: unchained entry at index %d after chain started", ErrAuditTampered, idx)
			}
			res.LegacyEvents++
			return nil
		}

		if !chainStarted {
			if ev.PrevHash == "" {
				return fmt.Errorf("%w: entry %d missing prev_hash", ErrAuditTampered, idx)
			}
			// Without rotated backups, the chain MUST begin at genesisAuditHash;
			// accepting an arbitrary hash would hide prefix deletion. A log
			// kept without backups instead starts again after each rotation
			// with the record of the log it deleted, chained to its last event.
			if !hasRotatedBackups && ev.PrevHash != genesisAuditHash && !recordsDeletedLog(ev) {
				return fmt.Errorf("%w: entry %d prev_hash %s does not anchor to genesis (possible prefix truncation)", ErrAuditTampered, idx, ev.PrevHash)
			}
			anchor = ev.PrevHash
		} else if ev.PrevHash != prevHash {
			return fmt.Errorf("%w: entry %d prev_hash mismatch (got %s, want %s)", ErrAuditTampered, idx, ev.PrevHash, prevHash)
		}

		// Always authenticate the exact serialized JSON line bytes rather than
		// re-marshaling the decoded struct, so injected unknown fields,
		// duplicate keys, and raw whitespace mutations are detected fail-closed
		// while preserving forward/backward schema compatibility.
		rawHash, ok := computeRawAuditEntryHash(raw, ev.PrevHash, ev.EntryHash)
		if !ok || ev.EntryHash != rawHash {
			return fmt.Errorf("%w: entry %d entry_hash mismatch (got %s, want %s)", ErrAuditTampered, idx, ev.EntryHash, rawHash)
		}

		chainStarted = true
		prevHash = rawHash
		res.ChainedEvents++
		res.HeadHash = rawHash
		if ev.Truncated {
			res.TruncatedEvents++
		}
		if ev.Decision == model.DecisionAuditHistoryDropped && ev.Dropped != nil {
			drop := *ev.Dropped
			lastDrop = &drop
		}
		return nil
	})
	if errors.Is(err, ErrAuditTampered) {
		res.Valid = false
		return res, err
	}
	var torn *tornAuditTailError
	if err != nil && !errors.As(err, &torn) {
		return AuditVerifyResult{}, err
	}
	if lastDrop != nil {
		res.HistoryDropped = true
		res.DroppedEvents = lastDrop.Total
	}
	if chainStarted && anchor != genesisAuditHash {
		res.HistoryDropped = true
		// The newest record names the last event it deleted, which the oldest
		// retained event chains to. A record that could not read that event
		// leaves the hash empty and is taken at its word.
		if lastDrop == nil || (lastDrop.LastHash != "" && lastDrop.LastHash != anchor) {
			res.UnrecordedDrop = true
		}
	}
	if torn != nil {
		// Every complete line verifies; only the incomplete one after them
		// is wrong.
		res.Valid = false
		return res, err
	}
	return res, nil
}

// recordsDeletedLog reports whether ev is the record a rotation without
// backups writes first in the new log: it chains to the last event of the
// log it deleted and names that event, unless it could not read it.
func recordsDeletedLog(ev model.AuditEvent) bool {
	if ev.Decision != model.DecisionAuditHistoryDropped || ev.Dropped == nil {
		return false
	}
	return ev.Dropped.LastHash == "" || ev.Dropped.LastHash == ev.PrevHash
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
// file by seeking backward from EOF in growing windows (O(1) per append for
// lines AppendAudit writes, CG-10) and returns any I/O or JSON corruption
// error immediately (CG-05). A line that older versions wrote longer than
// MaxAuditLineBytes is read whole, up to maxLegacyAuditLineBytes.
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

		trimmed := bytes.TrimRight(buf, " \t\r\n")
		if len(trimmed) > 0 {
			if lastNL := bytes.LastIndexByte(trimmed, '\n'); lastNL >= 0 || offset == 0 {
				line := bytes.TrimSpace(trimmed[lastNL+1:])
				var ev model.AuditEvent
				if err := json.Unmarshal(line, &ev); err != nil {
					return model.AuditEvent{}, false, corruptAuditTail(path, buf, offset, err)
				}
				return ev, true, nil
			}
		} else if offset == 0 {
			return model.AuditEvent{}, false, nil
		}
		if window >= maxLegacyAuditLineBytes {
			return model.AuditEvent{}, false, fmt.Errorf("store: the last audit line in %s exceeds %d bytes", path, maxLegacyAuditLineBytes)
		}
		window *= 2
	}
}
