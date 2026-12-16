package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// A quarantined version is fetched and refused again on every request for
// it, and without a limit each refusal added its full record to the audit
// log, so anyone who can reach the proxy could push earlier history out of
// retention by asking for one quarantined version over and over. The proxy
// now logs a quarantine verdict once per window for the same artifact and
// counts the identical refusals after it, which it logs in one record when
// the window ends.
const (
	// auditRepeatWindow is how long a logged quarantine verdict is not
	// logged again for the same artifact.
	auditRepeatWindow = 10 * time.Minute
	// maxAuditRepeatKeys bounds the verdicts tracked at once. A verdict
	// past it is logged every time, as before repeats were counted.
	maxAuditRepeatKeys = 1024
)

// auditRepeat is the state of one logged quarantine verdict.
type auditRepeat struct {
	logged  time.Time // when the verdict was logged; zero while it is not
	repeats int       // identical refusals since then, not logged one by one
	last    time.Time // when the last of them happened
	// summary is the logged event without its reason and lists, the basis
	// of the record that logs the repeats. It is set once the event is in
	// the log.
	summary *model.AuditEvent
}

type auditRepeatTracker struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[[32]byte]*auditRepeat
}

func newAuditRepeatTracker(window time.Duration) *auditRepeatTracker {
	return &auditRepeatTracker{window: window, entries: make(map[[32]byte]*auditRepeat)}
}

// auditRepeatKey identifies a verdict by everything its event records except
// when it was reached, how long that took and whether the tarball came from
// the cache.
func auditRepeatKey(ev model.AuditEvent) ([32]byte, bool) {
	ev.Timestamp, ev.LatencyMs, ev.CacheHit = time.Time{}, 0, false
	data, err := json.Marshal(ev)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}

// begin decides whether to log the event of a verdict with key. It returns
// false, and counts the refusal, when the same verdict was logged, or is
// being logged, less than the window ago. When it returns true after a
// window that ended with refusals counted, it also returns the record that
// logs them, which goes in the log first.
func (t *auditRepeatTracker) begin(key [32]byte, now time.Time) (bool, *model.AuditEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e != nil && !e.logged.IsZero() && now.Sub(e.logged) < t.window {
		e.repeats++
		e.last = now
		return false, nil
	}
	if e == nil {
		if len(t.entries) >= maxAuditRepeatKeys {
			return true, nil
		}
		e = &auditRepeat{}
		t.entries[key] = e
	}
	pending := e.repeatRecord(now)
	e.logged = now
	return true, pending
}

// repeatRecord returns the record that logs the refusals counted for e, and
// resets the count, or nil when there is none to log.
func (e *auditRepeat) repeatRecord(now time.Time) *model.AuditEvent {
	if e.repeats == 0 || e.summary == nil {
		e.repeats = 0
		return nil
	}
	ev := *e.summary
	ev.Timestamp = now.UTC()
	ev.Repeated = e.repeats
	ev.Reason = fmt.Sprintf("the verdict logged at %s was reached %d more times, the last at %s",
		e.summary.Timestamp.UTC().Format(time.RFC3339), e.repeats, e.last.UTC().Format(time.RFC3339))
	e.repeats = 0
	return &ev
}

// finish records whether the event that begin let through reached the log.
// Until one does, the next identical refusal is logged in full.
func (t *auditRepeatTracker) finish(key [32]byte, ev model.AuditEvent, logged bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		return
	}
	if !logged {
		e.logged = time.Time{}
		return
	}
	summary := ev
	summary.Reason = ""
	summary.AddedCaps = nil
	summary.AddedRegistryDependencies = nil
	summary.YoungDependencies = nil
	summary.UnimportedDependencies = nil
	summary.UnverifiedDependencies = nil
	summary.FlowFindings = nil
	summary.Evidence = nil
	summary.LatencyMs, summary.CacheHit = 0, false
	e.summary = &summary
}

// due removes the verdicts whose window has ended, or all of them, and
// returns the records that log the refusals counted for them.
func (t *auditRepeatTracker) due(now time.Time, all bool) []model.AuditEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []model.AuditEvent
	for key, e := range t.entries {
		if !all && !e.logged.IsZero() && now.Sub(e.logged) < t.window {
			continue
		}
		if ev := e.repeatRecord(now); ev != nil {
			out = append(out, *ev)
		}
		delete(t.entries, key)
	}
	return out
}

// appendVerdictAudit appends ev, the event of a verdict, to the audit log. A
// quarantine verdict that was logged for the same artifact less than
// auditRepeatWindow ago is counted instead (see flushAuditRepeats).
func (s *Server) appendVerdictAudit(ev model.AuditEvent) error {
	if ev.Decision != model.DecisionQuarantine {
		return s.cfg.Store.AppendAudit(ev)
	}
	key, ok := auditRepeatKey(ev)
	if !ok {
		return s.cfg.Store.AppendAudit(ev)
	}
	write, pending := s.auditRepeats.begin(key, ev.Timestamp)
	if !write {
		return nil
	}
	if pending != nil {
		s.appendRepeatRecord(*pending)
	}
	err := s.cfg.Store.AppendAudit(ev)
	s.auditRepeats.finish(key, ev, err == nil)
	return err
}

// flushAuditRepeats logs the refusals counted for each verdict whose window
// has ended, or for every verdict when all is set, as at shutdown. A failed
// write is logged and its count is lost; the verdict itself is in the log.
func (s *Server) flushAuditRepeats(all bool) {
	for _, ev := range s.auditRepeats.due(time.Now(), all) {
		s.appendRepeatRecord(ev)
	}
}

func (s *Server) appendRepeatRecord(ev model.AuditEvent) {
	if err := s.cfg.Store.AppendAudit(ev); err != nil {
		s.logger.Error("failed to append the audit record of repeated refusals", "pkg", ev.Package, "version", ev.NewVersion, "repeated", ev.Repeated, "error", err)
	}
}
