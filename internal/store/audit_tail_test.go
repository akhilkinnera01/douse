package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func mustOpenStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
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
	appendTailEvents(t, reopened, 1)
	if res, err := reopened.VerifyAuditChain(); err != nil || res.ChainedEvents != 4 {
		t.Fatalf("VerifyAuditChain() after the next append = (%+v, %v), want 4 valid events", res, err)
	}
}
