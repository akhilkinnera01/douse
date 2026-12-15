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

// appendRotatingEvents appends n ordinary events a second apart, enough for
// the small logs of these tests to rotate many times.
func appendRotatingEvents(t *testing.T, s *Store, n int) {
	t.Helper()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	hash := SHA512Hex([]byte("rotating"))
	for i := range n {
		if err := s.AppendAudit(model.AuditEvent{
			Timestamp:  start.Add(time.Duration(i) * time.Second),
			Package:    "rot-pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			SHA512:     hash,
			Decision:   model.DecisionAllowFastLane,
			Reason:     "fast lane",
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}
}

// deletedHistory splits what the sink received, which is every line the
// store wrote in chain order, into the lines rotation deleted and the newest
// rotation record among them and the retained ones.
func deletedHistory(t *testing.T, written, retained []model.AuditEvent) ([]model.AuditEvent, *model.AuditDrop) {
	t.Helper()
	if len(retained) == 0 || len(retained) > len(written) {
		t.Fatalf("retained %d of %d written events", len(retained), len(written))
	}
	deleted := written[:len(written)-len(retained)]
	for i, ev := range retained {
		if ev.EntryHash != written[len(deleted)+i].EntryHash {
			t.Fatalf("retained event %d is not the written event %d", i, len(deleted)+i)
		}
	}
	var newest *model.AuditDrop
	for _, ev := range written {
		if ev.Decision == model.DecisionAuditHistoryDropped {
			if ev.Dropped == nil || ev.Package != "" {
				t.Fatalf("rotation record = %+v", ev)
			}
			newest = ev.Dropped
		}
	}
	return deleted, newest
}

func TestRotationRecordsTheEventsItDeletes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink := &recordingAuditSink{}
	s, err := NewWithOptions(dir, Options{MaxAuditBytes: 4000, MaxAuditBackups: 2, AuditSink: sink})
	if err != nil {
		t.Fatal(err)
	}
	appendRotatingEvents(t, s, 120)

	retained, err := s.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	deleted, newest := deletedHistory(t, sink.Snapshot(), retained)
	if len(deleted) == 0 || newest == nil {
		t.Fatalf("rotation deleted %d events and wrote no record", len(deleted))
	}
	lastDeleted := deleted[len(deleted)-1]
	if newest.LastHash != lastDeleted.EntryHash || !newest.Through.Equal(lastDeleted.Timestamp) {
		t.Fatalf("newest record = %+v, want the last deleted event %s at %s", newest, lastDeleted.EntryHash, lastDeleted.Timestamp)
	}
	if newest.Total != len(deleted) {
		t.Fatalf("newest record counts %d deleted events, want %d", newest.Total, len(deleted))
	}

	// The record of the last rotation starts the active log.
	first := readFirstAuditDrop(filepath.Join(dir, auditFile))
	if first == nil || first.Total != newest.Total || first.LastHash != newest.LastHash || !first.Through.Equal(newest.Through) {
		t.Fatalf("first line of the active log = %+v, want the newest record %+v", first, newest)
	}

	res, err := s.VerifyAuditChain()
	if err != nil || !res.Valid {
		t.Fatalf("VerifyAuditChain() = (%+v, %v)", res, err)
	}
	if !res.HistoryDropped || res.UnrecordedDrop || res.DroppedEvents != len(deleted) {
		t.Fatalf("VerifyAuditChain() = %+v, want %d deleted events on record", res, len(deleted))
	}
	if !res.OldestEvent.Equal(retained[0].Timestamp) || res.TotalEvents != len(retained) {
		t.Fatalf("VerifyAuditChain() = %+v, want %d retained events from %s", res, len(retained), retained[0].Timestamp)
	}
}

func TestVerifyReportsHistoryDeletedWithoutARecord(t *testing.T) {
	t.Parallel()

	t.Run("backup removed by hand", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		s, err := NewWithOptions(dir, Options{MaxAuditBytes: 4000, MaxAuditBackups: 2})
		if err != nil {
			t.Fatal(err)
		}
		appendRotatingEvents(t, s, 120)
		if err := os.Remove(filepath.Join(dir, auditFile+".2")); err != nil {
			t.Fatal(err)
		}
		res, err := s.VerifyAuditChain()
		if err != nil || !res.Valid {
			t.Fatalf("VerifyAuditChain() = (%+v, %v)", res, err)
		}
		if !res.HistoryDropped || !res.UnrecordedDrop {
			t.Fatalf("VerifyAuditChain() = %+v, want history deleted without a record", res)
		}
	})

	t.Run("log rotated by a version that wrote no record", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		s, err := NewWithOptions(dir, Options{MaxAuditBackups: 2})
		if err != nil {
			t.Fatal(err)
		}
		appendRotatingEvents(t, s, 30)
		active := filepath.Join(dir, auditFile)
		raw, err := os.ReadFile(active)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.SplitAfter(raw, []byte{'\n'})
		// Keep events 10 to 29 the way rotation without records left them.
		for path, part := range map[string][][]byte{
			active + ".2": lines[10:20],
			active + ".1": lines[20:25],
			active:        lines[25:30],
		} {
			if err := os.WriteFile(path, bytes.Join(part, nil), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		reopened, err := NewWithOptions(dir, Options{MaxAuditBackups: 2})
		if err != nil {
			t.Fatal(err)
		}
		res, err := reopened.VerifyAuditChain()
		if err != nil || !res.Valid || res.TotalEvents != 20 {
			t.Fatalf("VerifyAuditChain() = (%+v, %v), want 20 valid events", res, err)
		}
		if !res.HistoryDropped || !res.UnrecordedDrop || res.DroppedEvents != 0 {
			t.Fatalf("VerifyAuditChain() = %+v, want history deleted without a record", res)
		}
	})

	t.Run("full history", func(t *testing.T) {
		t.Parallel()
		s, err := NewWithOptions(t.TempDir(), Options{MaxAuditBytes: 4000, MaxAuditBackups: 2})
		if err != nil {
			t.Fatal(err)
		}
		appendRotatingEvents(t, s, 12)
		res, err := s.VerifyAuditChain()
		if err != nil || !res.Valid || res.TotalEvents != 12 {
			t.Fatalf("VerifyAuditChain() = (%+v, %v), want 12 valid events", res, err)
		}
		if res.HistoryDropped || res.UnrecordedDrop || res.DroppedEvents != 0 {
			t.Fatalf("VerifyAuditChain() = %+v, want no deleted history", res)
		}
	})
}

func TestRotationWithoutBackupsKeepsTheChainVerifiable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink := &recordingAuditSink{}
	s, err := NewWithOptions(dir, Options{MaxAuditBytes: 4000, MaxAuditBackups: -1, AuditSink: sink})
	if err != nil {
		t.Fatal(err)
	}
	appendRotatingEvents(t, s, 40)
	if _, err := os.Stat(filepath.Join(dir, auditFile+".1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a log without backups left %s.1 (err %v)", auditFile, err)
	}

	retained, err := s.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	deleted, newest := deletedHistory(t, sink.Snapshot(), retained)
	if newest == nil || newest.LastHash != deleted[len(deleted)-1].EntryHash {
		t.Fatalf("newest record = %+v, want the last of %d deleted events", newest, len(deleted))
	}
	res, err := s.VerifyAuditChain()
	if err != nil || !res.Valid {
		t.Fatalf("VerifyAuditChain() = (%+v, %v)", res, err)
	}
	if !res.HistoryDropped || res.UnrecordedDrop || res.DroppedEvents != len(deleted) {
		t.Fatalf("VerifyAuditChain() = %+v, want %d deleted events on record", res, len(deleted))
	}

	// Removing the record that starts the log is still prefix truncation.
	active := filepath.Join(dir, auditFile)
	raw, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, raw[bytes.IndexByte(raw, '\n')+1:], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("VerifyAuditChain() without the record = %v, want ErrAuditTampered", err)
	}
}

func TestRotationDeletesAFileItCannotDecode(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink := &recordingAuditSink{}
	s, err := NewWithOptions(dir, Options{MaxAuditBytes: 4000, MaxAuditBackups: 1, AuditSink: sink})
	if err != nil {
		t.Fatal(err)
	}
	appendRotatingEvents(t, s, 12)
	backup := filepath.Join(dir, auditFile+".1")
	before, err := countAuditLines(backup)
	if err != nil || before == 0 {
		t.Fatalf("countAuditLines(%s) = %d, %v", backup, before, err)
	}
	f, err := os.OpenFile(backup, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("not json\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Rotation deletes the damaged backup and says what it held.
	appendRotatingEvents(t, s, 12)
	var record *model.AuditEvent
	for _, ev := range sink.Snapshot() {
		if ev.Decision == model.DecisionAuditHistoryDropped {
			record = &ev
			break
		}
	}
	if record == nil || record.Dropped.Events != before+1 || record.Dropped.LastHash != "" {
		t.Fatalf("first rotation record = %+v, want %d lines and no last hash", record, before+1)
	}
	if res, err := s.VerifyAuditChain(); err != nil || !res.Valid || res.UnrecordedDrop {
		t.Fatalf("VerifyAuditChain() = (%+v, %v)", res, err)
	}
}

func TestCountAuditLinesCountsEventLines(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for content, want := range map[string]int{
		"":                     0,
		"\n\r\n":               0,
		"{}":                   1,
		"{}\n":                 1,
		"{}\r\n\n{}":           2,
		"{}\n\n{}\n{}\r\n\r\n": 3,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := countAuditLines(path); err != nil || got != want {
			t.Errorf("countAuditLines(%q) = %d, %v, want %d", content, got, err, want)
		}
	}
}
