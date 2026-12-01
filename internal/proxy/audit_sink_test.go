package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/store"
)

func TestProxyExposesAuditSinkMetrics(t *testing.T) {
	var received atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	sink, err := store.NewWebhookAuditSink(store.WebhookSinkConfig{
		URL:         collector.URL,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	reg := newMockRegistry()
	defer reg.close()
	tgz := buildTestTarball(t, "sink-demo", "1.0.0", nil, map[string]string{"index.js": "module.exports = 42;\n"})
	reg.addPackage(&mockPackage{
		name:   "sink-demo",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/sink-demo/-/sink-demo-1.0.0.tgz", tgzBytes: tgz},
		},
	})

	st, err := store.NewWithOptions(t.TempDir(), store.Options{AuditSink: sink})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL: reg.srv.URL,
		Store:       st,
		Engine:      policy.NewEngine(policy.DefaultOptions()),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/sink-demo/-/sink-demo-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Close(closeCtx); err != nil {
		t.Fatalf("sink.Close: %v", err)
	}

	if got := received.Load(); got != 1 {
		t.Fatalf("collector received %d events, want 1", got)
	}

	mResp, err := http.Get(ts.URL + "/metrics?format=prometheus")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	text := string(body)
	if !strings.Contains(text, "capgate_audit_sink_sent_total 1") {
		t.Fatalf("expected capgate_audit_sink_sent_total 1 in prometheus metrics:\n%s", text)
	}
}
