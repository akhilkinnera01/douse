package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// appendTailEvents appends n ordinary events to s.
func appendTailEvents(t *testing.T, s *Store, n int) {
	t.Helper()
	for i := range n {
		if err := s.AppendAudit(model.AuditEvent{
			Timestamp:  time.Date(2026, 12, 1, 0, 0, i, 0, time.UTC),
			Package:    "tail-pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			Decision:   model.DecisionAllowFastLane,
			Reason:     "fast lane",
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}
}

// tearAuditLog appends the first half of a valid audit line without its line
// break, as a write cut short by a crash or a full disk leaves it, and
// returns what it appended.
func tearAuditLog(t *testing.T, dir string) []byte {
	t.Helper()
	path := filepath.Join(dir, auditFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte{'\n'})
	torn := lines[0][:len(lines[0])/2]
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(torn); err != nil {
		t.Fatal(err)
	}
	return torn
}

func TestTornAuditTailIsNotTampering(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendTailEvents(t, s, 5)
	torn := tearAuditLog(t, dir)

	for _, st := range []*Store{s, mustOpenStore(t, dir)} {
		res, err := st.VerifyAuditChain()
		if !errors.Is(err, ErrAuditTornTail) || errors.Is(err, ErrAuditTampered) {
			t.Fatalf("VerifyAuditChain() error = %v, want ErrAuditTornTail and not ErrAuditTampered", err)
		}
		if res.Valid || res.ChainedEvents != 5 {
			t.Fatalf("VerifyAuditChain() = %+v, want the 5 complete events verified and the log invalid", res)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("%d bytes after its last complete line", len(torn))) || !strings.Contains(err.Error(), "douse audit repair") {
			t.Fatalf("VerifyAuditChain() error = %q, want the torn length and the repair command", err)
		}
		if err := st.AppendAudit(model.AuditEvent{Package: "next", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); !errors.Is(err, ErrAuditTornTail) {
			t.Fatalf("AppendAudit() on a torn log = %v, want ErrAuditTornTail", err)
		}
		events, err := st.QueryAudit(0)
		if err != nil || len(events) != 5 {
			t.Fatalf("QueryAudit(0) = %d events, %v, want the 5 complete events", len(events), err)
		}
	}
}

// TestTornAuditTailLongerThanTheReadWindows covers a crash during the write
// of a long line that a version before the audit bounds wrote: the incomplete
// line is longer than the line reader's buffer and the tail reader's first
// window, so both readers have to widen before they can tell it apart from
// tampering.
func TestTornAuditTailLongerThanTheReadWindows(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, auditFile)
	writeUnboundedAuditLines(t, path,
		model.AuditEvent{Package: "first", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane},
		model.AuditEvent{Package: "second", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane},
		model.AuditEvent{Package: "bomb", NewVersion: "1.0.0", Decision: model.DecisionQuarantine, Reason: strings.Repeat("b", 600<<10)},
	)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte{'\n'})
	complete := len(lines[0]) + len(lines[1])
	// The write of the long line stopped 300 KiB in.
	if err := os.WriteFile(path, raw[:complete+300<<10], filePerm); err != nil {
		t.Fatal(err)
	}
	torn := raw[complete : complete+300<<10]

	s := mustOpenStore(t, dir)
	res, err := s.VerifyAuditChain()
	if !errors.Is(err, ErrAuditTornTail) || errors.Is(err, ErrAuditTampered) {
		t.Fatalf("VerifyAuditChain() error = %v, want ErrAuditTornTail and not ErrAuditTampered", err)
	}
	if res.Valid || res.ChainedEvents != 2 || !strings.Contains(err.Error(), fmt.Sprintf("%d bytes after its last complete line", len(torn))) {
		t.Fatalf("VerifyAuditChain() = (%+v, %v), want the 2 complete events verified and the %d torn bytes named", res, err, len(torn))
	}
	if err := s.AppendAudit(model.AuditEvent{Package: "next", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); !errors.Is(err, ErrAuditTornTail) {
		t.Fatalf("AppendAudit() on a torn log = %v, want ErrAuditTornTail", err)
	}
	if events, err := s.QueryAudit(0); err != nil || len(events) != 2 {
		t.Fatalf("QueryAudit(0) = %d events, %v, want the 2 complete events", len(events), err)
	}

	repair, err := s.RepairAuditTail()
	sum := sha256.Sum256(torn)
	if err != nil || !repair.Repaired || repair.Bytes != int64(len(torn)) || repair.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("RepairAuditTail() = (%+v, %v), want %d bytes with sha256 %x", repair, err, len(torn), sum)
	}
	if saved, err := os.ReadFile(repair.SavedTo); err != nil || !bytes.Equal(saved, torn) {
		t.Fatalf("saved line differs from the torn bytes (err %v)", err)
	}
	if res, err := s.VerifyAuditChain(); err != nil || !res.Valid || res.ChainedEvents != 3 {
		t.Fatalf("VerifyAuditChain() after repair = (%+v, %v), want 3 valid events", res, err)
	}
}

func mustOpenStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRepairAuditTailMovesTheIncompleteLineAside(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendTailEvents(t, s, 5)
	torn := tearAuditLog(t, dir)

	repair, err := s.RepairAuditTail()
	if err != nil {
		t.Fatalf("RepairAuditTail() error = %v", err)
	}
	sum := sha256.Sum256(torn)
	if !repair.Repaired || repair.Bytes != int64(len(torn)) || repair.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("RepairAuditTail() = %+v, want %d bytes with sha256 %x", repair, len(torn), sum)
	}
	if filepath.Dir(repair.SavedTo) != dir || !strings.HasPrefix(filepath.Base(repair.SavedTo), auditFile+".torn-") {
		t.Fatalf("RepairAuditTail() saved the line to %s, want %s.torn-* in %s", repair.SavedTo, auditFile, dir)
	}
	if saved, err := os.ReadFile(repair.SavedTo); err != nil || !bytes.Equal(saved, torn) {
		t.Fatalf("saved line = %q, %v, want %q", saved, err, torn)
	}

	res, err := s.VerifyAuditChain()
	if err != nil || !res.Valid || res.ChainedEvents != 6 {
		t.Fatalf("VerifyAuditChain() after repair = (%+v, %v), want 6 valid events", res, err)
	}
	events, err := s.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1]
	if last.Decision != model.DecisionAuditTailRepaired || !strings.Contains(last.Reason, repair.SHA256) || !strings.Contains(last.Reason, fmt.Sprintf("%d bytes", len(torn))) {
		t.Fatalf("last event = %+v, want the repair with its length and hash", last)
	}

	appendTailEvents(t, s, 1)
	if again, err := s.RepairAuditTail(); err != nil || again.Repaired {
		t.Fatalf("RepairAuditTail() on a complete log = (%+v, %v), want nothing to do", again, err)
	}
	if res, err := s.VerifyAuditChain(); err != nil || res.ChainedEvents != 7 {
		t.Fatalf("VerifyAuditChain() = (%+v, %v), want 7 valid events", res, err)
	}
}

func TestRepairAuditTailRefusesOtherDamage(t *testing.T) {
	t.Parallel()

	for name, damage := range map[string]func(raw []byte) []byte{
		"changed line before a torn tail": func(raw []byte) []byte {
			changed := bytes.Replace(raw, []byte(`"1.0.2"`), []byte(`"9.0.2"`), 1)
			return append(changed, []byte(`{"timestamp":"2026`)...)
		},
		"complete last line that does not decode": func(raw []byte) []byte {
			return append(raw, []byte("not an event\n")...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			s, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			appendTailEvents(t, s, 5)
			path := filepath.Join(dir, auditFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			damaged := damage(raw)
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}

			repair, err := s.RepairAuditTail()
			if err == nil || repair.Repaired || !strings.Contains(err.Error(), "refusing to repair") {
				t.Fatalf("RepairAuditTail() = (%+v, %v), want a refusal", repair, err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, damaged) {
				t.Fatalf("RepairAuditTail() changed the damaged log (err %v)", err)
			}
			matches, _ := filepath.Glob(filepath.Join(dir, auditFile+".torn-*"))
			if len(matches) != 0 {
				t.Fatalf("RepairAuditTail() saved %v from a log it refused to repair", matches)
			}
		})
	}
}

func TestFailedAuditWriteIsTakenBack(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendTailEvents(t, s, 3)
	path := filepath.Join(dir, auditFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The batch lands and then a further write is cut short before the
	// sync fails, as a full disk does.
	full := errors.New("no space left on device")
	s.testAuditSyncHook = func(f *os.File) error {
		if _, err := f.Write([]byte(`{"timestamp":"2026-12-01T`)); err != nil {
			return err
		}
		return full
	}
	if err := s.AppendAudit(model.AuditEvent{Package: "lost", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); !errors.Is(err, full) {
		t.Fatalf("AppendAudit() = %v, want %v", err, full)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("a failed write left %d bytes where %d were (err %v)", len(after), len(before), err)
	}

	s.testAuditSyncHook = nil
	appendTailEvents(t, s, 1)
	if res, err := s.VerifyAuditChain(); err != nil || res.ChainedEvents != 4 {
		t.Fatalf("VerifyAuditChain() = (%+v, %v), want 4 valid events", res, err)
	}
}

func TestAppendAfterACompleteEventWithoutItsLineBreak(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendTailEvents(t, s, 3)
	path := filepath.Join(dir, auditFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A write cut short just before the line break leaves a complete event.
	if err := os.WriteFile(path, bytes.TrimSuffix(raw, []byte{'\n'}), 0o600); err != nil {
		t.Fatal(err)
	}

	reopened := mustOpenStore(t, dir)
	if res, err := reopened.VerifyAuditChain(); err != nil || res.ChainedEvents != 3 {
		t.Fatalf("VerifyAuditChain() = (%+v, %v), want 3 valid events", res, err)
	}
	if repair, err := reopened.RepairAuditTail(); err != nil || repair.Repaired {
		t.Fatalf("RepairAuditTail() = (%+v, %v), want nothing to do", repair, err)
	}
	appendTailEvents(t, reopened, 1)
	if res, err := reopened.VerifyAuditChain(); err != nil || res.ChainedEvents != 4 {
		t.Fatalf("VerifyAuditChain() after the next append = (%+v, %v), want 4 valid events", res, err)
	}
}
