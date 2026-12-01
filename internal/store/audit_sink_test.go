package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

func TestWebhookAuditSinkOrderedChainAndHMAC(t *testing.T) {
	const secret = "top-secret-hmac-key"
	const bearer = "siem-ingest-token"

	var mu sync.Mutex
	var received []model.AuditEvent
	var sigErrors []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+bearer {
			mu.Lock()
			sigErrors = append(sigErrors, "bad auth header: "+got)
			mu.Unlock()
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if got := r.Header.Get("X-Capgate-Signature-256"); got != wantSig {
			mu.Lock()
			sigErrors = append(sigErrors, "signature mismatch: got="+got+" want="+wantSig)
			mu.Unlock()
		}

		var ev model.AuditEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Capgate-Entry-Hash") != ev.EntryHash || r.Header.Get("X-Capgate-Prev-Hash") != ev.PrevHash {
			mu.Lock()
			sigErrors = append(sigErrors, "hash headers mismatch")
			mu.Unlock()
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sink, err := NewWebhookAuditSink(WebhookSinkConfig{
		URL:         srv.URL + "/ingest",
		Secret:      secret,
		BearerToken: bearer,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookAuditSink: %v", err)
	}

	st, err := NewWithOptions(t.TempDir(), Options{AuditSink: sink})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	for i, ver := range []string{"1.0.0", "1.0.1", "1.0.2"} {
		if err := st.AppendAudit(model.AuditEvent{
			Package:    "demo-pkg",
			NewVersion: ver,
			Decision:   model.DecisionAllowFastLane,
			Reason:     "test event " + string(rune('a'+i)),
		}); err != nil {
			t.Fatalf("AppendAudit %s: %v", ver, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("sink.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sigErrors) > 0 {
		t.Fatalf("header/signature errors: %v", sigErrors)
	}
	if len(received) != 3 {
		t.Fatalf("got %d delivered events, want 3", len(received))
	}
	if received[0].PrevHash != genesisAuditHash {
		t.Fatalf("event 0 prev_hash = %s, want genesis", received[0].PrevHash)
	}
	for i := 1; i < len(received); i++ {
		if received[i].PrevHash != received[i-1].EntryHash {
			t.Fatalf("broken delivered hash chain at %d: prev=%s want=%s", i, received[i].PrevHash, received[i-1].EntryHash)
		}
	}
	stats := st.AuditSinkStats()
	if stats.Sent != 3 || stats.Dropped != 0 || stats.Errors != 0 {
		t.Fatalf("unexpected sink stats: %+v", stats)
	}
}

func TestWebhookAuditSinkRetriesAndNonBlockingOverflow(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := NewWebhookAuditSink(WebhookSinkConfig{
		URL:         srv.URL,
		MaxRetries:  3,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	sink.Enqueue(model.AuditEvent{Package: "retry-pkg", NewVersion: "1.0.0", EntryHash: "abc"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	if stats := sink.Stats(); stats.Sent != 1 || stats.Errors != 0 {
		t.Fatalf("unexpected stats after retry success: %+v", stats)
	}

	// Queue overflow drops cleanly without blocking.
	blockCh := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-blockCh:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	smallSink, err := NewWebhookAuditSink(WebhookSinkConfig{
		URL:       slowSrv.URL,
		QueueSize: 2,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		smallSink.Enqueue(model.AuditEvent{Package: "burst", NewVersion: "1.0.0"})
	}
	close(blockCh)
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	_ = smallSink.Close(closeCtx)

	if stats := smallSink.Stats(); stats.Dropped == 0 {
		t.Fatalf("expected non-zero drops on tiny queue overflow, got %+v", stats)
	}
}

func TestWebhookAuditSinkSSRFAndRedirectHardening(t *testing.T) {
	badURLs := []string{
		"",
		"http://example.com/hook",            // non-HTTPS remote rejected
		"http://169.254.169.254/latest/meta", // cloud metadata rejected
		"https://169.254.169.254/hook",       // cloud metadata rejected even with https
		"https://10.0.0.5/hook",              // private IP rejected without AllowPrivate
		"ftp://example.com/hook",
	}
	for _, u := range badURLs {
		if _, err := NewWebhookAuditSink(WebhookSinkConfig{URL: u}); err == nil {
			t.Fatalf("expected NewWebhookAuditSink(%q) to fail", u)
		}
	}

	// Redirects must be refused so auth/HMAC headers are never leaked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redirSrv.Close()

	sink, err := NewWebhookAuditSink(WebhookSinkConfig{
		URL:         redirSrv.URL,
		Secret:      "sec",
		MaxRetries:  1,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	sink.Enqueue(model.AuditEvent{Package: "redir-test", NewVersion: "1.0.0"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = sink.Close(ctx)
	stats := sink.Stats()
	if stats.Errors != 1 || stats.Sent != 0 {
		t.Fatalf("expected redirect to fail delivery, got %+v", stats)
	}

	// AllowPrivate permits internal RFC1918 collector URLs (still blocks metadata).
	if _, err := NewWebhookAuditSink(WebhookSinkConfig{URL: "http://169.254.169.254/hook", AllowPrivate: true}); err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Fatalf("expected metadata IP to stay blocked even with AllowPrivate, got %v", err)
	}
}

func TestWebhookAuditSinkConcurrentOrdering(t *testing.T) {
	const (
		writers         = 32
		eventsPerWriter = 20
		totalEvents     = writers * eventsPerWriter
	)

	var mu sync.Mutex
	received := make([]model.AuditEvent, 0, totalEvents)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev model.AuditEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := NewWebhookAuditSink(WebhookSinkConfig{
		URL:         srv.URL,
		QueueSize:   totalEvents + 64,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookAuditSink: %v", err)
	}

	st, err := NewWithOptions(t.TempDir(), Options{AuditSink: sink})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, totalEvents)
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for n := 0; n < eventsPerWriter; n++ {
				if err := st.AppendAudit(model.AuditEvent{
					Package:    "concurrent-pkg",
					NewVersion: "1.0.0",
					Decision:   model.DecisionAllowFastLane,
					Reason:     "writer burst",
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AppendAudit failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("sink.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != totalEvents {
		t.Fatalf("got %d delivered events, want %d (stats=%+v)", len(received), totalEvents, st.AuditSinkStats())
	}
	if received[0].PrevHash != genesisAuditHash {
		t.Fatalf("event 0 prev_hash = %s, want genesis", received[0].PrevHash)
	}
	for i := 1; i < len(received); i++ {
		if received[i].PrevHash != received[i-1].EntryHash {
			t.Fatalf("out-of-order chain delivery at index %d: prev_hash=%s want=%s", i, received[i].PrevHash, received[i-1].EntryHash)
		}
	}
}
