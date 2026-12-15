package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// auditDropRecordLocked describes the file rotation is about to delete, as
// the AUDIT_HISTORY_DROPPED event appendAuditBatch writes first in the new
// active log. It returns nil when the file is missing or holds no events.
// It never fails: a file it cannot read is still deleted, so the record says
// so instead of keeping the log from rotating.
func (s *Store) auditDropRecordLocked(activePath, victim string, now time.Time) *model.AuditEvent {
	events, err := countAuditLines(victim)
	if errors.Is(err, os.ErrNotExist) || (err == nil && events == 0) {
		return nil
	}
	drop := &model.AuditDrop{Events: events, Total: s.recordedAuditDropTotalLocked(activePath) + events}
	var reason string
	if err != nil {
		reason = fmt.Sprintf("audit rotation deleted the oldest retained file without counting its events: %v", err)
	} else {
		if last, found, lastErr := readLastAuditEventFromFile(victim); lastErr == nil && found {
			drop.LastHash = last.EntryHash
			drop.Through = last.Timestamp
		}
		reason = fmt.Sprintf("audit rotation deleted %d events", events)
		if !drop.Through.IsZero() {
			reason += " through " + drop.Through.UTC().Format(time.RFC3339)
		}
		reason += fmt.Sprintf(", %d in all", drop.Total)
	}
	return &model.AuditEvent{
		Timestamp: now,
		Decision:  model.DecisionAuditHistoryDropped,
		Reason:    reason,
		Dropped:   drop,
	}
}

// recordedAuditDropTotalLocked returns the total of the newest rotation
// record. Rotation writes its record first in the new active log, and each
// total includes the ones before it, so the largest total among the first
// lines of the retained files is the newest.
func (s *Store) recordedAuditDropTotalLocked(activePath string) int {
	total := 0
	paths := []string{activePath}
	for i := 1; i <= s.opts.MaxAuditBackups; i++ {
		paths = append(paths, fmt.Sprintf("%s.%d", activePath, i))
	}
	for _, path := range paths {
		if drop := readFirstAuditDrop(path); drop != nil && drop.Total > total {
			total = drop.Total
		}
	}
	return total
}

// readFirstAuditDrop returns the rotation record on the first line of an
// audit file, or nil when that line is not one.
func readFirstAuditDrop(path string) *model.AuditDrop {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	// A rotation record is a few hundred bytes; a longer first line is not one.
	line, err := bufio.NewReaderSize(f, 4096).ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	var ev model.AuditEvent
	if json.Unmarshal(bytes.TrimSpace(line), &ev) != nil || ev.Decision != model.DecisionAuditHistoryDropped || ev.Dropped == nil {
		return nil
	}
	return ev.Dropped
}

// countAuditLines counts the lines of an audit file that hold an event, as
// walkAuditFileRaw reads them, without decoding them, so rotation can count
// the events of a file the readers would refuse.
func countAuditLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	buf := make([]byte, 64*1024)
	count := 0
	inLine := false
	for {
		n, readErr := f.Read(buf)
		for _, b := range buf[:n] {
			switch b {
			case '\n':
				if inLine {
					count++
				}
				inLine = false
			case '\r':
			default:
				inLine = true
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return 0, readErr
		}
	}
	if inLine {
		count++
	}
	return count, nil
}
