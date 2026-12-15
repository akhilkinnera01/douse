package proxy

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
)

// TestProxyStartsOnAnAuditLogCutShort covers a data directory whose audit log
// ends in an incomplete line, as a crash or a full disk during a write leaves
// it. A fail-closed proxy used to refuse to start on it, and every decision
// failed as if the log had been tampered with. It now moves the line aside,
// records the repair and serves.
func TestProxyStartsOnAnAuditLogCutShort(t *testing.T) {
	now := time.Now()
	pkg := "torn-tail-pkg"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0"), publishedAt: now.Add(-90 * 24 * time.Hour)},
		"1.0.1": {tgz: mk("1.0.1"), publishedAt: now.Add(-80 * 24 * time.Hour)},
	})

	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(model.AuditEvent{Package: "earlier", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane, Reason: "fast lane"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"timestamp":"2026-12-01T00:00:00Z","package":"cut`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		Logger:               slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatalf("NewServer on an audit log cut short: %v", err)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "incomplete line") {
		t.Fatalf("NewServer did not log the repair at error level:\n%s", logs.String())
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	if got := requestDecision(t, ts.URL, pkg, "1.0.1"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("decision after the repair = %s, want ALLOW_FAST_LANE", got)
	}

	res, err := st.VerifyAuditChain()
	if err != nil || !res.Valid {
		t.Fatalf("VerifyAuditChain() after the repair = (%+v, %v)", res, err)
	}
	events, err := st.QueryAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	var repaired, decided bool
	for _, ev := range events {
		repaired = repaired || ev.Decision == model.DecisionAuditTailRepaired
		decided = decided || (ev.Package == pkg && ev.NewVersion == "1.0.1")
	}
	if !repaired || !decided {
		t.Fatalf("audit log after the repair = %+v, want the repair and the decision", events)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "audit.jsonl.torn-*")); len(matches) != 1 {
		t.Fatalf("saved incomplete lines = %v, want one file", matches)
	}
}
