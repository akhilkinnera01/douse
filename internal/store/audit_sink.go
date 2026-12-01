package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	defaultAuditQueueSize  = 1024
	defaultWebhookTimeout  = 10 * time.Second
	defaultWebhookRetries  = 3
	defaultWebhookBackoff  = 200 * time.Millisecond
	maxWebhookResponseRead = 4 << 10
)

// AuditSinkStats reports delivery counters for an external audit sink.
type AuditSinkStats struct {
	Sent    int64 `json:"sent"`
	Dropped int64 `json:"dropped"`
	Errors  int64 `json:"errors"`
	Queued  int   `json:"queued"`
}

// AuditSink receives finalized, hash-chained audit events after they have been
// durably written to audit.jsonl. Implementations MUST be non-blocking in
// Enqueue so remote outages never stall registry requests.
type AuditSink interface {
	Enqueue(ev model.AuditEvent)
	Stats() AuditSinkStats
	Close(ctx context.Context) error
}

// WebhookSinkConfig configures a WebhookAuditSink.
type WebhookSinkConfig struct {
	URL          string
	Secret       string // Optional HMAC-SHA256 signing secret (X-Capgate-Signature-256).
	BearerToken  string // Optional Bearer token for Authorization header.
	AllowPrivate bool   // Allow RFC1918/CGNAT private targets (e.g., internal SIEM).
	QueueSize    int
	Timeout      time.Duration
	MaxRetries   int
	BaseBackoff  time.Duration
	Logger       *slog.Logger
	HTTPClient   *http.Client // Optional override for testing.
}

// WebhookAuditSink is a best-effort asynchronous exporter that ships
// hash-chained AuditEvents in single-process FIFO order to an external
// HTTP/HTTPS collector using a bounded non-blocking queue and SSRF-hardened
// transport. Events can still be dropped on queue saturation, exhausted
// retries, or abrupt process termination before Close drains the queue;
// cross-process delivery ordering and remote immutability depend on the
// collector (and audit.jsonl remains the durable local log).
type WebhookAuditSink struct {
	endpoint    string
	secret      []byte
	bearerToken string
	maxRetries  int
	baseBackoff time.Duration
	client      *http.Client
	logger      *slog.Logger

	mu     sync.RWMutex
	closed bool
	queue  chan model.AuditEvent

	cancel context.CancelFunc
	done   chan struct{}

	sent    atomic.Int64
	dropped atomic.Int64
	errs    atomic.Int64
}

// NewWebhookAuditSink validates cfg and starts a single ordered delivery worker.
func NewWebhookAuditSink(cfg WebhookSinkConfig) (*WebhookAuditSink, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, errors.New("audit sink: webhook URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("audit sink: invalid webhook URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if scheme != "https" && !(scheme == "http" && (isLoopback || cfg.AllowPrivate)) {
		return nil, fmt.Errorf("audit sink: webhook URL %q must use https (http allowed only for loopback or --audit-webhook-allow-private)", rawURL)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return nil, fmt.Errorf("audit sink: blocked link-local/metadata IP %s", ip)
		}
		if !cfg.AllowPrivate && !isLoopback && (ip.IsPrivate() || isCGNAT(ip)) {
			return nil, fmt.Errorf("audit sink: blocked private IP %s (set AllowPrivate to permit)", ip)
		}
	}

	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = defaultAuditQueueSize
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries == 0 {
		maxRetries = defaultWebhookRetries
	}
	backoff := cfg.BaseBackoff
	if backoff <= 0 {
		backoff = defaultWebhookBackoff
	}

	client := cfg.HTTPClient
	if client == nil {
		client = newSafeWebhookClient(isLoopback, cfg.AllowPrivate, timeout)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	workerCtx, cancel := context.WithCancel(context.Background())
	s := &WebhookAuditSink{
		endpoint:    u.String(),
		secret:      []byte(cfg.Secret),
		bearerToken: cfg.BearerToken,
		maxRetries:  maxRetries,
		baseBackoff: backoff,
		client:      client,
		logger:      logger,
		queue:       make(chan model.AuditEvent, queueSize),
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	go s.run(workerCtx)
	return s, nil
}

// Enqueue adds ev to the bounded delivery queue without blocking. If the queue
// is full or the sink is closed, the event is dropped and counted.
func (s *WebhookAuditSink) Enqueue(ev model.AuditEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		s.dropped.Add(1)
		return
	}
	select {
	case s.queue <- ev:
	default:
		s.dropped.Add(1)
	}
}

// Stats returns current delivery and drop counters.
func (s *WebhookAuditSink) Stats() AuditSinkStats {
	s.mu.RLock()
	qLen := len(s.queue)
	s.mu.RUnlock()
	return AuditSinkStats{
		Sent:    s.sent.Load(),
		Dropped: s.dropped.Load(),
		Errors:  s.errs.Load(),
		Queued:  qLen,
	}
}

// Close stops accepting new events and waits until queued events drain or ctx
// expires.
func (s *WebhookAuditSink) Close(ctx context.Context) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.mu.Unlock()

	select {
	case <-s.done:
		s.cancel()
		return nil
	case <-ctx.Done():
		s.cancel()
		<-s.done
		return ctx.Err()
	}
}

func (s *WebhookAuditSink) run(ctx context.Context) {
	defer close(s.done)
	for ev := range s.queue {
		if err := s.deliver(ctx, ev); err != nil {
			s.errs.Add(1)
			s.logger.Warn("audit webhook delivery failed",
				"package", ev.Package,
				"version", ev.NewVersion,
				"entry_hash", ev.EntryHash,
				"err", err,
			)
		} else {
			s.sent.Add(1)
		}
	}
}

func (s *WebhookAuditSink) deliver(ctx context.Context, ev model.AuditEvent) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}

	var sigHeader string
	if len(s.secret) > 0 {
		mac := hmac.New(sha256.New, s.secret)
		mac.Write(payload)
		sigHeader = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	var lastErr error
	attempts := s.maxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := s.baseBackoff << (attempt - 1)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		retryable, err := s.sendOnce(ctx, payload, ev, sigHeader)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || ctx.Err() != nil {
			break
		}
	}
	return lastErr
}

func (s *WebhookAuditSink) sendOnce(ctx context.Context, payload []byte, ev model.AuditEvent, sigHeader string) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "capgate-audit-sink")
	if ev.EntryHash != "" {
		req.Header.Set("X-Capgate-Entry-Hash", ev.EntryHash)
	}
	if ev.PrevHash != "" {
		req.Header.Set("X-Capgate-Prev-Hash", ev.PrevHash)
	}
	if sigHeader != "" {
		req.Header.Set("X-Capgate-Signature-256", sigHeader)
	}
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponseRead))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("webhook HTTP %d", resp.StatusCode)
	}
	return false, fmt.Errorf("webhook HTTP %d", resp.StatusCode)
}

var auditCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isCGNAT(ip netip.Addr) bool {
	return auditCGNATPrefix.Contains(ip)
}

func newSafeWebhookClient(allowLoopback, allowPrivate bool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(h)
			if err != nil {
				return err
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return fmt.Errorf("audit sink: blocked link-local/metadata IP %s", ip)
			}
			if ip.IsLoopback() {
				if allowLoopback {
					return nil
				}
				return fmt.Errorf("audit sink: blocked loopback IP %s", ip)
			}
			if !allowPrivate && (ip.IsPrivate() || isCGNAT(ip)) {
				return fmt.Errorf("audit sink: blocked private IP %s", ip)
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		// Refuse redirects so auth tokens and HMAC signatures never leave the configured collector.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("audit sink: redirects are disabled")
		},
	}
}
