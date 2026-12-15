package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// ErrAuditTornTail is returned when an audit file ends in an incomplete
// line, as a crash or a full disk during a write leaves it. It is not
// ErrAuditTampered: VerifyAuditChain returns it only when every complete line
// verifies, and RepairAuditTail moves the incomplete line aside.
var ErrAuditTornTail = errors.New("store: audit log ends in an incomplete line")

// tornAuditTailError locates the incomplete last line of an audit file: the
// bytes after its last line break, which do not decode as an event.
type tornAuditTailError struct {
	path   string
	offset int64
	length int64
}

func (e *tornAuditTailError) Error() string {
	return fmt.Sprintf("%v: %s holds %d bytes after its last complete line (run douse audit repair to move them aside)", ErrAuditTornTail, e.path, e.length)
}

func (e *tornAuditTailError) Unwrap() error { return ErrAuditTornTail }

// corruptAuditTail returns the error for a last line that does not decode.
// buf holds the end of the file from offset on. A file that does not end in a
// line break was cut short while it was written; a complete line that does
// not decode was changed after it was written.
func corruptAuditTail(path string, buf []byte, offset int64, decodeErr error) error {
	if len(buf) > 0 && buf[len(buf)-1] != '\n' {
		start := bytes.LastIndexByte(buf, '\n') + 1
		return &tornAuditTailError{path: path, offset: offset + int64(start), length: int64(len(buf) - start)}
	}
	return fmt.Errorf("%w: corrupt audit tail in %s: %v", ErrAuditTampered, path, decodeErr)
}

// auditFileNeedsLineBreak reports whether an audit file ends in a complete
// event that a write cut short before its line break, so the next line must
// start with one.
func auditFileNeedsLineBreak(path string) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// AuditTailRepair describes what RepairAuditTail moved aside.
type AuditTailRepair struct {
	Repaired bool   `json:"repaired"`
	Bytes    int64  `json:"bytes,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	SavedTo  string `json:"saved_to,omitempty"`
}

// RepairAuditTail moves the incomplete last line of the active audit log, as
// a crash or a full disk during a write leaves it, to a file of its own next
// to the log, and records the repair in the log with the length and SHA-256
// of what it moved. It changes nothing when the log ends in a complete line,
// which it tells from the tail alone, and refuses when any other line fails
// to verify, so it never removes more than the incomplete line and never
// hides tampering.
func (s *Store) RepairAuditTail() (AuditTailRepair, error) {
	repair, err := s.moveAuditTornTail()
	if err != nil || !repair.Repaired {
		return repair, err
	}
	if err := s.AppendAudit(model.AuditEvent{
		Timestamp: time.Now().UTC(),
		Decision:  model.DecisionAuditTailRepaired,
		Reason: fmt.Sprintf("moved an incomplete last line of %d bytes (sha256 %s) from %s to %s",
			repair.Bytes, repair.SHA256, auditFile, filepath.Base(repair.SavedTo)),
	}); err != nil {
		return repair, fmt.Errorf("store: record audit log repair: %w", err)
	}
	return repair, nil
}

func (s *Store) moveAuditTornTail() (AuditTailRepair, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	path := filepath.Join(s.baseDir, auditFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: lock audit log: %w", err)
	}
	defer unlock()

	// Most logs end in a complete line, which the tail alone shows; only a
	// torn tail calls for reading the whole log.
	if _, _, tailErr := readLastAuditEventFromFile(path); tailErr == nil {
		return AuditTailRepair{}, nil
	} else if !errors.Is(tailErr, ErrAuditTornTail) {
		return AuditTailRepair{}, fmt.Errorf("store: refusing to repair the audit log: %w", tailErr)
	}
	_, verifyErr := s.verifyAuditChainLocked()
	if verifyErr == nil {
		return AuditTailRepair{}, nil
	}
	var torn *tornAuditTailError
	if !errors.As(verifyErr, &torn) || torn.path != path {
		return AuditTailRepair{}, fmt.Errorf("store: refusing to repair the audit log: %w", verifyErr)
	}

	// The cached chain head no longer describes the file once it changes.
	s.auditHeadKnown = false
	s.auditHeadStamp = fileStatStamp{}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: open audit log: %w", err)
	}
	defer f.Close()
	tail := make([]byte, torn.length)
	if _, err := f.ReadAt(tail, torn.offset); err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: read incomplete audit line: %w", err)
	}

	saved, err := os.CreateTemp(s.baseDir, fmt.Sprintf("%s.torn-%s-*", auditFile, time.Now().UTC().Format("20060102T150405Z")))
	if err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: save incomplete audit line: %w", err)
	}
	_, writeErr := saved.Write(tail)
	syncErr := saved.Sync()
	closeErr := saved.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(saved.Name())
		return AuditTailRepair{}, fmt.Errorf("store: save incomplete audit line: %w", err)
	}

	if err := f.Truncate(torn.offset); err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: cut incomplete audit line (saved to %s): %w", saved.Name(), err)
	}
	if err := f.Sync(); err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: sync audit log (incomplete line saved to %s): %w", saved.Name(), err)
	}
	if _, err := s.verifyAuditChainLocked(); err != nil {
		return AuditTailRepair{}, fmt.Errorf("store: audit log fails to verify after repair (incomplete line saved to %s): %w", saved.Name(), err)
	}

	sum := sha256.Sum256(tail)
	return AuditTailRepair{
		Repaired: true,
		Bytes:    torn.length,
		SHA256:   hex.EncodeToString(sum[:]),
		SavedTo:  saved.Name(),
	}, nil
}
