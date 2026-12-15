package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
)

func TestAuditRepeatTrackerLogsAVerdictOncePerWindow(t *testing.T) {
	tr := newAuditRepeatTracker(10 * time.Minute)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := model.AuditEvent{Timestamp: t0, Package: "p", NewVersion: "1.0.0", Decision: model.DecisionQuarantine, Reason: "r", AddedCaps: []string{"NET_EGRESS"}}
	key, ok := auditRepeatKey(ev)
	if !ok {
		t.Fatal("no key")
	}
	other := ev
	other.Reason = "a different verdict"
	otherKey, _ := auditRepeatKey(other)
	later := ev
	later.Timestamp, later.LatencyMs, later.CacheHit = t0.Add(time.Minute), 42, true
	if k, _ := auditRepeatKey(later); k != key {
		t.Fatal("when and how fast a verdict was reached must not change its key")
	}

	if write, pending := tr.begin(key, t0); !write || pending != nil {
		t.Fatalf("first verdict: write=%v pending=%v, want it logged", write, pending)
	}
	tr.finish(key, ev, true)
	for i := 1; i <= 5; i++ {
		if write, _ := tr.begin(key, t0.Add(time.Duration(i)*time.Second)); write {
			t.Fatalf("repeat %d inside the window was logged", i)
		}
	}
	if write, _ := tr.begin(otherKey, t0.Add(10*time.Second)); !write {
		t.Fatal("a different verdict for the same artifact was not logged")
	}
	tr.finish(otherKey, other, true)

	if due := tr.due(t0.Add(9*time.Minute), false); len(due) != 0 {
		t.Fatalf("records before the window ended: %+v", due)
	}
	due := tr.due(t0.Add(10*time.Minute), false)
	if len(due) != 1 {
		t.Fatalf("records when the window ended = %d, want 1", len(due))
	}
	rec := due[0]
	if rec.Repeated != 5 || rec.Package != "p" || rec.Decision != model.DecisionQuarantine || rec.AddedCaps != nil ||
		!strings.Contains(rec.Reason, "logged at 2026-12-01T10:00:00Z was reached 5 more times, the last at 2026-12-01T10:00:05Z") {
		t.Fatalf("repeat record = %+v", rec)
	}
	if write, _ := tr.begin(key, t0.Add(11*time.Minute)); !write {
		t.Fatal("the verdict after its window ended was not logged again")
	}
}

func TestAuditRepeatTrackerLogsCountsBeforeTheNextWindow(t *testing.T) {
	tr := newAuditRepeatTracker(time.Minute)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := model.AuditEvent{Timestamp: t0, Package: "p", NewVersion: "1.0.0", Decision: model.DecisionQuarantine}
	key, _ := auditRepeatKey(ev)
	tr.begin(key, t0)
	tr.finish(key, ev, true)
	tr.begin(key, t0.Add(time.Second))
	tr.begin(key, t0.Add(2*time.Second))
	// No sweep ran before the verdict came back after its window: the
	// counted refusals are logged first, then the verdict.
	write, pending := tr.begin(key, t0.Add(2*time.Minute))
	if !write || pending == nil || pending.Repeated != 2 {
		t.Fatalf("begin after the window: write=%v pending=%+v, want the count of 2 logged first", write, pending)
	}
}

func TestAuditRepeatTrackerRetriesAFailedLog(t *testing.T) {
	tr := newAuditRepeatTracker(time.Minute)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := model.AuditEvent{Timestamp: t0, Package: "p", NewVersion: "1.0.0", Decision: model.DecisionQuarantine}
	key, _ := auditRepeatKey(ev)
	tr.begin(key, t0)
	tr.finish(key, ev, false)
	if write, _ := tr.begin(key, t0.Add(time.Second)); !write {
		t.Fatal("a verdict whose record failed to reach the log was not logged on its next refusal")
	}
}

func TestAuditRepeatTrackerIsBounded(t *testing.T) {
	tr := newAuditRepeatTracker(time.Minute)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := range maxAuditRepeatKeys {
		key := [32]byte{byte(i), byte(i >> 8)}
		tr.begin(key, t0)
	}
	extra := [32]byte{0xff, 0xff, 0xff}
	for i := range 3 {
		if write, _ := tr.begin(extra, t0); !write {
			t.Fatalf("verdict %d past the bound was not logged", i)
		}
	}
	if len(tr.entries) != maxAuditRepeatKeys {
		t.Fatalf("tracker holds %d verdicts, want at most %d", len(tr.entries), maxAuditRepeatKeys)
	}
}

func TestRepeatedQuarantineRequestsDoNotFloodTheAuditLog(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()
	bomb := buildBinaryBombTarball(t, "binary-bomb", "1.0.0", 3, 10)
	reg.addPackage(&mockPackage{name: "binary-bomb", latest: "1.0.0", versions: map[string]mockVersion{
		"1.0.0": {tarballPath: "/binary-bomb/-/binary-bomb-1.0.0.tgz", tgzBytes: bomb},
	}})
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: st, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	const requests = 10
	for i := range requests {
		resp, err := http.Get(ts.URL + "/binary-bomb/-/binary-bomb-1.0.0.tgz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("request %d: status %d, want every repeat refused", i+1, resp.StatusCode)
		}
	}
	ts.Close()

	events, err := st.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Decision != model.DecisionQuarantine || events[0].Repeated != 0 {
		t.Fatalf("audit log after %d identical refusals holds %d events, want the verdict once: %+v", requests, len(events), events)
	}

	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	events, err = st.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("audit log after shutdown holds %d events, want the verdict and the count of its repeats", len(events))
	}
	rec := events[1]
	if rec.Repeated != requests-1 || rec.Package != "binary-bomb" || rec.NewVersion != "1.0.0" || rec.SHA512 != events[0].SHA512 || rec.Decision != model.DecisionQuarantine {
		t.Fatalf("repeat record = %+v", rec)
	}
	if res, err := st.VerifyAuditChain(); err != nil || res.ChainedEvents != 2 {
		t.Fatalf("VerifyAuditChain = %+v, %v", res, err)
	}
}
