// Package proxy implements a local, singleflight-coalesced, CAS-backed npm
// registry caching proxy that enforces zero-wait capability-delta security
// checks on every package version before serving tarballs.
package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/capgate/internal/capability"
	"github.com/akhilkinnera01/capgate/internal/mcpdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/singleflight"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

const (
	defaultUpstreamURL        = "https://registry.npmjs.org"
	defaultListenAddr         = "127.0.0.1:4873"
	defaultUpstreamTimeout    = 30 * time.Second
	defaultPackumentTTL       = 30 * time.Second
	defaultMaxPackumentBytes  = 64 << 20 // 64 MiB cap on upstream packument JSON (handles vite/next full packuments)
	defaultMaxConcurrentFetch = 32       // bounds in-memory tarball downloads/decompressions
	maxServerHeaderBytes      = 64 << 10 // 64 KiB cap on inbound HTTP headers
	maxPassthroughReqBytes    = 4 << 20  // 4 MiB cap on audit request bodies
	maxPassthroughRespBytes   = 16 << 20 // 16 MiB cap on audit/search responses
	defaultAbbreviatedAccept  = "application/vnd.npm.install-v1+json, application/json;q=0.9"
)

// FailMode controls proxy behavior when fetching a predecessor version's baseline fails.
type FailMode string

const (
	FailClosed FailMode = "closed"
	FailOpen   FailMode = "open"
)

// Config configures a capgate npm registry proxy Server.
type Config struct {
	UpstreamURL          string
	ListenAddr           string
	PublicBaseURL        string
	Store                *store.Store
	Engine               *policy.Engine
	OSVClient            *osv.Client
	UpstreamTimeout      time.Duration
	PackumentTTL         time.Duration
	MaxPackumentBytes    int64
	MaxPackCacheBytes    int64
	MaxInFlightBytes     int64
	MaxConcurrentFetches int
	TarballLimits        tarball.Limits
	FailMode                 FailMode
	RequirePublishTimestamps bool
	TrustProxyHeaders        bool
	AllowPrivateUpstream     bool
	AllowedTarballHosts      []string
	Logger                   *slog.Logger
}

// MetricsSnapshot holds atomic counters exposed via GET /metrics.
type MetricsSnapshot struct {
	RequestsTotal      int64 `json:"requests_total"`
	CacheHits          int64 `json:"cache_hits"`
	FastLaneAllows     int64 `json:"fast_lane_allows"`
	Warns              int64 `json:"warns"`
	Approvals          int64 `json:"approvals"`
	Quarantines        int64 `json:"quarantines"`
	UpstreamFetches    int64 `json:"upstream_fetches"`
	SingleflightShared int64 `json:"singleflight_shared"`
	PrevFetchErrors    int64 `json:"prev_fetch_errors"`
}

// QuarantineResponse is the structured 403 JSON payload returned when a
// package version is blocked by the capability-delta policy engine.
type QuarantineResponse struct {
	Error         string             `json:"error"`
	Decision      model.DecisionKind `json:"decision"`
	Package       string             `json:"package"`
	Version       string             `json:"version"`
	SHA512        string             `json:"sha512"`
	Reason        string             `json:"reason"`
	ForensicLines []string           `json:"forensic_lines"`
	Summary       string             `json:"summary"`
	Delta         model.DeltaReport  `json:"delta"`
}

type metricsCounters struct {
	requestsTotal      atomic.Int64
	cacheHits          atomic.Int64
	fastLaneAllows     atomic.Int64
	warns              atomic.Int64
	approvals          atomic.Int64
	quarantines        atomic.Int64
	upstreamFetches    atomic.Int64
	singleflightShared atomic.Int64
	prevFetchErrors    atomic.Int64
}

type cachedPackument struct {
	meta        *packumentMeta
	expiresAt   time.Time
	approxBytes int64
}

type cachedPackResp struct {
	rewritten      []byte
	contentType    string
	etag           string
	expiresAt      time.Time
	decisionEpoch  uint64
	upstreamLatest string
	rewroteLatest  bool
	approxBytes    int64
}

type upstreamFetchMeta struct {
	contentType string
	etag        string
	notModified bool
}

type tarballEvalResult struct {
	decision model.PolicyDecision
	data     []byte
}

type httpStatusError struct {
	code int
	msg  string
}

func (e *httpStatusError) Error() string {
	return e.msg
}

// Server is the capgate npm registry proxy implementing http.Handler.
type Server struct {
	cfg            Config
	upstreamOrigin string
	egress         *egressGuard
	httpClient     *http.Client
	fetchSem       chan struct{}
	memBudget      *byteBudget
	sf             singleflight.Group
	metrics        metricsCounters
	logger         *slog.Logger

	srvMu   sync.Mutex
	httpSrv *http.Server

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	packMu         sync.RWMutex
	packCache      map[string]cachedPackument
	packRespCache  map[string]cachedPackResp
	packCacheBytes int64
	decisionEpoch  atomic.Uint64

	quarMu      sync.RWMutex
	quarantined map[string]string // pkg@version -> sha512
}

// NewServer constructs a proxy Server from cfg, applying sensible defaults for
// optional fields.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("proxy: Store is required")
	}
	cfg.UpstreamURL = strings.TrimRight(strings.TrimSpace(cfg.UpstreamURL), "/")
	if cfg.UpstreamURL == "" {
		cfg.UpstreamURL = defaultUpstreamURL
	}
	parsedUpstream, err := url.Parse(cfg.UpstreamURL)
	if err != nil || parsedUpstream.Scheme == "" || parsedUpstream.Host == "" {
		return nil, fmt.Errorf("proxy: invalid UpstreamURL %q", cfg.UpstreamURL)
	}
	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if cfg.UpstreamTimeout <= 0 {
		cfg.UpstreamTimeout = defaultUpstreamTimeout
	}
	if cfg.PackumentTTL <= 0 {
		cfg.PackumentTTL = defaultPackumentTTL
	}
	if cfg.MaxPackumentBytes <= 0 {
		cfg.MaxPackumentBytes = defaultMaxPackumentBytes
	}
	if cfg.MaxPackCacheBytes <= 0 {
		cfg.MaxPackCacheBytes = 64 << 20 // 64 MiB default packument cache ceiling (CG-14)
	}
	if cfg.MaxInFlightBytes <= 0 {
		cfg.MaxInFlightBytes = 256 << 20 // 256 MiB default in-flight archive memory budget (CG-13)
	}
	if cfg.MaxConcurrentFetches <= 0 {
		cfg.MaxConcurrentFetches = defaultMaxConcurrentFetch
	}
	switch cfg.FailMode {
	case "":
		cfg.FailMode = FailClosed
	case FailClosed, FailOpen:
	default:
		return nil, fmt.Errorf("proxy: invalid FailMode %q (want closed or open)", cfg.FailMode)
	}
	defLimits := tarball.DefaultLimits()
	if cfg.TarballLimits.MaxCompressedBytes <= 0 {
		cfg.TarballLimits.MaxCompressedBytes = defLimits.MaxCompressedBytes
	}
	if cfg.TarballLimits.MaxUncompressedBytes <= 0 {
		cfg.TarballLimits.MaxUncompressedBytes = defLimits.MaxUncompressedBytes
	}
	if cfg.TarballLimits.MaxFiles <= 0 {
		cfg.TarballLimits.MaxFiles = defLimits.MaxFiles
	}
	if cfg.TarballLimits.MaxSingleFileBytes <= 0 {
		cfg.TarballLimits.MaxSingleFileBytes = defLimits.MaxSingleFileBytes
	}
	if cfg.Engine == nil {
		opts := policy.DefaultOptions()
		opts.OSVClient = cfg.OSVClient
		cfg.Engine = policy.NewEngine(opts)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	guard := newEgressGuard(parsedUpstream, cfg.AllowPrivateUpstream, cfg.AllowedTarballHosts)

	s := &Server{
		cfg:            cfg,
		upstreamOrigin: strings.ToLower(parsedUpstream.Scheme) + "://" + strings.ToLower(parsedUpstream.Host),
		egress:         guard,
		httpClient:     guard.newHTTPClient(cfg.UpstreamTimeout),
		fetchSem:       make(chan struct{}, cfg.MaxConcurrentFetches),
		memBudget:      newByteBudget(cfg.MaxInFlightBytes),
		logger:         logger,
		stopCh:         make(chan struct{}),
		packCache:      make(map[string]cachedPackument),
		packRespCache:  make(map[string]cachedPackResp),
		quarantined:    make(map[string]string),
	}

	// CG-05 / CG-15: Verify existing audit chain integrity on fail-closed startup
	// and load durable quarantine state from decisions.json (not lossy audit replay).
	if cfg.FailMode == FailClosed {
		if _, err := cfg.Store.VerifyAuditChain(); err != nil {
			return nil, fmt.Errorf("proxy: fail-closed startup audit chain verification failed: %w", err)
		}
	}
	if purged, err := cfg.Store.PurgeBootstrapQuarantines(); err != nil {
		s.logger.Warn("failed to migrate legacy bootstrap quarantine records", "error", err)
	} else if purged > 0 {
		s.logger.Info("migrated legacy bootstrap-rejected decision records to OBSERVED", "count", purged)
	}
	if err := s.seedQuarantineState(); err != nil && cfg.FailMode == FailClosed {
		return nil, fmt.Errorf("proxy: load durable decision state: %w", err)
	}
	return s, nil
}

func (s *Server) seedQuarantineState() error {
	// Primary source of truth: durable decisions.json (survives audit rotation
	// and preserves Quarantined=true across temporary approvals).
	decisions, err := s.cfg.Store.ListDecisions()
	if err != nil {
		return err
	}
	s.quarMu.Lock()
	for _, rec := range decisions {
		if rec.Package == "" || rec.Version == "" {
			continue
		}
		if rec.Quarantined || rec.State.IsDisallowedBaseline() {
			s.quarantined[rec.Package+"@"+rec.Version] = rec.SHA512
		}
	}
	s.quarMu.Unlock()

	// Backwards-compatible fallback for legacy data dirs populated before decisions.json:
	// only seed quarantine entries not already tracked in decisions.json.
	if len(decisions) == 0 {
		events, auditErr := s.cfg.Store.QueryAudit(0)
		if auditErr != nil {
			return auditErr
		}
		s.quarMu.Lock()
		for _, ev := range events {
			if ev.Package == "" || ev.NewVersion == "" {
				continue
			}
			key := ev.Package + "@" + ev.NewVersion
			if ev.Decision == model.DecisionQuarantine {
				s.quarantined[key] = ev.SHA512
			}
		}
		s.quarMu.Unlock()
	}
	return nil
}

// Start listens on cfg.ListenAddr and serves requests until Shutdown.
// It returns nil on graceful Shutdown.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.StartListener(ln)
}

// StartListener serves requests on an existing net.Listener and starts the
// background packument TTL sweeper until Shutdown is called.
func (s *Server) StartListener(ln net.Listener) error {
	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           s,
		MaxHeaderBytes:    maxServerHeaderBytes,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.srvMu.Lock()
	s.httpSrv = srv
	s.srvMu.Unlock()

	s.wg.Add(1)
	go s.sweepLoop()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully shuts down the HTTP server and background sweeper using ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})

	s.srvMu.Lock()
	srv := s.httpSrv
	s.srvMu.Unlock()

	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	s.wg.Wait()
	return err
}

func (s *Server) sweepLoop() {
	defer s.wg.Done()
	interval := s.cfg.PackumentTTL
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.sweepExpiredPackuments()
		}
	}
}

func (s *Server) sweepExpiredPackuments() {
	now := time.Now()
	s.packMu.Lock()
	for k, v := range s.packCache {
		if now.After(v.expiresAt) {
			s.packCacheBytes -= v.approxBytes
			delete(s.packCache, k)
		}
	}
	// Keep ETag-bearing responses briefly past TTL for conditional 304
	// revalidation, evicting them once older than 10x TTL (or without ETag).
	staleGrace := s.cfg.PackumentTTL * 10
	if staleGrace < 5*time.Minute {
		staleGrace = 5 * time.Minute
	}
	for k, v := range s.packRespCache {
		if now.After(v.expiresAt) && (v.etag == "" || now.After(v.expiresAt.Add(staleGrace))) {
			s.packCacheBytes -= v.approxBytes
			delete(s.packRespCache, k)
		}
	}
	if s.packCacheBytes < 0 {
		s.packCacheBytes = 0
	}
	s.packMu.Unlock()
}

// Metrics returns a point-in-time snapshot of proxy counters.
func (s *Server) Metrics() MetricsSnapshot {
	return MetricsSnapshot{
		RequestsTotal:      s.metrics.requestsTotal.Load(),
		CacheHits:          s.metrics.cacheHits.Load(),
		FastLaneAllows:     s.metrics.fastLaneAllows.Load(),
		Warns:              s.metrics.warns.Load(),
		Approvals:          s.metrics.approvals.Load(),
		Quarantines:        s.metrics.quarantines.Load(),
		UpstreamFetches:    s.metrics.upstreamFetches.Load(),
		SingleflightShared: s.metrics.singleflightShared.Load(),
		PrevFetchErrors:    s.metrics.prevFetchErrors.Load(),
	}
}

// ServeHTTP dispatches /healthz, /metrics, npm ping/search/audit passthrough,
// packument requests, and tarball requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Path

	if r.Method == http.MethodPost && isAuditPassthroughPath(rawPath) {
		s.handleAuditPassthrough(w, r, rawPath)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "capgate is a read-only security proxy; publish directly to the upstream registry")
		return
	}

	switch rawPath {
	case "/healthz":
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	case "/metrics":
		if wantsPrometheusMetrics(r) {
			s.writePrometheusMetrics(w, r)
			return
		}
		writeJSON(w, http.StatusOK, s.Metrics())
		return
	case "/-/ping":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, "{}")
		}
		return
	case "/-/v1/search":
		s.handleSearchPassthrough(w, r)
		return
	}

	route, err := parseRegistryRoute(rawPath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}

	s.metrics.requestsTotal.Add(1)
	if route.tarballFile != "" {
		s.handleTarball(w, r, route.pkg, route.tarballFile)
		return
	}
	s.handlePackument(w, r, route.pkg)
}

func isAuditPassthroughPath(p string) bool {
	switch p {
	case "/-/npm/v1/security/advisories/bulk",
		"/-/npm/v1/security/audits",
		"/-/npm/v1/security/audits/quick":
		return true
	default:
		return false
	}
}

func (s *Server) handleSearchPassthrough(w http.ResponseWriter, r *http.Request) {
	targetURL := s.cfg.UpstreamURL + "/-/v1/search"
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}
	data, ct, err := s.fetchUpstreamBytes(r.Context(), targetURL, r.Header, maxPassthroughRespBytes)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) handleAuditPassthrough(w http.ResponseWriter, r *http.Request, rawPath string) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxPassthroughReqBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read audit request body: %v", err))
		return
	}
	if int64(len(reqBody)) > maxPassthroughReqBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("audit request body exceeds %d byte limit", maxPassthroughReqBytes))
		return
	}

	targetURL := s.cfg.UpstreamURL + rawPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), s.cfg.UpstreamTimeout)
	defer cancel()

	upReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("build upstream audit request: %v", err))
		return
	}
	for k, vals := range r.Header {
		if shouldSkipForwardHeader(k, true) {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}
	if ce := r.Header.Get("Content-Encoding"); ce != "" {
		upReq.Header.Set("Content-Encoding", ce)
	}
	if upReq.Header.Get("User-Agent") == "" {
		upReq.Header.Set("User-Agent", "capgate-proxy/0.2")
	}

	resp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream audit failed: %v", err))
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxPassthroughRespBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("read upstream audit response: %v", err))
		return
	}
	if int64(len(respBody)) > maxPassthroughRespBytes {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream audit response exceeds %d byte limit", maxPassthroughRespBytes))
		return
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

type registryRoute struct {
	pkg         string
	tarballFile string
}

func parseRegistryRoute(rawPath string) (registryRoute, error) {
	p := rawPath
	if strings.Contains(p, "%") {
		if unescaped, err := url.PathUnescape(p); err == nil {
			p = unescaped
		}
	}
	p = strings.TrimPrefix(p, "/")
	if p == "" || strings.HasPrefix(p, "-/") {
		return registryRoute{}, errors.New("not found")
	}

	if pkgPart, filePart, hasTarball := strings.Cut(p, "/-/"); hasTarball {
		pkg, err := validatePkgName(pkgPart)
		if err != nil {
			return registryRoute{}, err
		}
		if filePart == "" || strings.Contains(filePart, "/") || filePart == "." || filePart == ".." || strings.Contains(filePart, "\\") {
			return registryRoute{}, errors.New("invalid tarball filename")
		}
		return registryRoute{pkg: pkg, tarballFile: filePart}, nil
	}

	p = strings.TrimSuffix(p, "/")
	pkg, err := validatePkgName(p)
	if err != nil {
		return registryRoute{}, err
	}
	return registryRoute{pkg: pkg}, nil
}

func validatePkgName(raw string) (string, error) {
	if raw == "" || strings.Contains(raw, "..") || strings.Contains(raw, "\\") {
		return "", errors.New("invalid package name")
	}
	if strings.HasPrefix(raw, "@") {
		scope, name, ok := strings.Cut(raw, "/")
		if !ok || len(scope) <= 1 || name == "" || strings.Contains(name, "/") {
			return "", errors.New("invalid scoped package name")
		}
		return scope + "/" + name, nil
	}
	if strings.Contains(raw, "/") {
		return "", errors.New("invalid package name")
	}
	return raw, nil
}

func (s *Server) handlePackument(w http.ResponseWriter, r *http.Request, pkg string) {
	baseURL := s.resolveBaseURL(r)
	curEpoch := s.decisionEpoch.Load()
	respKey := packRespCacheKey(pkg, r.Header, baseURL, r.URL.RawQuery)

	// 1. Fresh rewritten response cache hit (valid TTL + matching decisionEpoch +
	// matching live approval/quarantine status for upstream dist-tags.latest).
	var staleETag string
	var staleEntry cachedPackResp
	if entry, fresh, ok := s.getPackRespCache(respKey, curEpoch); ok {
		quarantineStatusMatches := entry.upstreamLatest == "" ||
			s.isVersionQuarantined(pkg, entry.upstreamLatest, "") == entry.rewroteLatest
		if quarantineStatusMatches {
			if fresh {
				ct := entry.contentType
				if ct == "" {
					ct = "application/json"
				}
				if entry.etag != "" {
					w.Header().Set("ETag", entry.etag)
				}
				w.Header().Set("Content-Type", ct)
				w.Header().Set("X-Capgate-Packument-Cache", "HIT")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write(entry.rewritten)
				}
				return
			}
			if entry.etag != "" {
				staleETag = entry.etag
				staleEntry = entry
			}
		}
	}

	// Charge in-flight packument memory against global byteBudget (bounded at
	// min(MaxPackumentBytes, MaxInFlightBytes/2)) so concurrent large packuments
	// (e.g. next/vite) backpressure cleanly instead of OOMing the container.
	packReserve := s.packumentBudgetReservation()
	releaseMem, err := s.memBudget.Acquire(r.Context(), packReserve)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy memory budget saturated for packument %s: %v", pkg, err))
		return
	}
	defer releaseMem()

	upstreamURL := s.cfg.UpstreamURL + "/" + pkg
	if r.URL.RawQuery != "" {
		upstreamURL += "?" + r.URL.RawQuery
	}

	headers := cloneHeadersWithDefaultAccept(r.Header)
	// Never forward client conditional headers: capgate owns conditional 304
	// revalidation against its own rewritten cache entry.
	headers.Del("If-None-Match")
	headers.Del("If-Modified-Since")
	if staleETag != "" {
		headers.Set("If-None-Match", staleETag)
	}
	rawBody, upMeta, err := s.fetchUpstreamBytesConditional(r.Context(), upstreamURL, headers, s.cfg.MaxPackumentBytes)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}

	// 2. Upstream returned 304 Not Modified -> refresh TTL and serve cached rewritten bytes.
	if upMeta.notModified && len(staleEntry.rewritten) > 0 {
		staleEntry.expiresAt = time.Now().Add(s.cfg.PackumentTTL)
		if upMeta.etag != "" {
			staleEntry.etag = upMeta.etag
		}
		s.putPackRespCache(respKey, staleEntry)
		ct := staleEntry.contentType
		if ct == "" {
			ct = "application/json"
		}
		if staleEntry.etag != "" {
			w.Header().Set("ETag", staleEntry.etag)
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Capgate-Packument-Cache", "REVALIDATED")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(staleEntry.rewritten)
		}
		return
	}

	rewritten, meta, err := parseAndRewritePackument(pkg, rawBody, baseURL, s.isVersionQuarantined)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Only cache packument security metadata when it carries publish timestamps OR
	// the client did not request an abbreviated install-v1+json view. Abbreviated
	// client responses (e.g. pnpm) omit the `time` map and must never poison the
	// security metadata cache.
	if meta.hasTimeMap || !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "install-v1") {
		s.putPackumentCache(packCacheKey(pkg, r.Header), meta)
	}

	contentType := upMeta.contentType
	if contentType == "" {
		contentType = "application/json"
	}
	s.putPackRespCache(respKey, cachedPackResp{
		rewritten:      rewritten,
		contentType:    contentType,
		etag:           upMeta.etag,
		expiresAt:      time.Now().Add(s.cfg.PackumentTTL),
		decisionEpoch:  curEpoch,
		upstreamLatest: meta.upstreamLatest,
		rewroteLatest:  meta.rewroteLatest,
		approxBytes:    int64(len(rewritten)) + 128,
	})

	if upMeta.etag != "" {
		w.Header().Set("ETag", upMeta.etag)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Capgate-Packument-Cache", "MISS")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(rewritten)
	}
}

func (s *Server) handleTarball(w http.ResponseWriter, r *http.Request, pkg, file string) {
	meta, err := s.getOrFetchPackument(r.Context(), pkg, r.Header)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}

	vm, ok := findVersionByTarballFile(meta, file)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("tarball %q not found for %s", file, pkg))
		return
	}

	authScope := authScopeHash(r.Header)
	authHeaders := cloneAuthHeaders(r.Header)

	// Fast-path CAS check before singleflight when we can identify the stored SHA-512.
	if cachedSHA := s.lookupCachedSHA512(pkg, vm); cachedSHA != "" {
		res, hit, err := s.tryServeFromCAS(r.Context(), pkg, vm, cachedSHA, meta, authHeaders, authScope)
		if err != nil {
			s.writeUpstreamError(w, err)
			return
		}
		if hit {
			s.metrics.cacheHits.Add(1)
			s.incrementDecisionMetric(res.decision.Decision)
			s.writeTarballResponse(w, r, res)
			return
		}
	}

	// CG-06: Scope singleflight key on 5-tuple H(registry, pkg, version, digest, authScope).
	key := s.tarballFlightKey("tarball", pkg, vm.version, vm.integrity+"|"+vm.shasum, authScope)
	executed := false
	val, err, _ := s.sf.Do(key, func() (any, error) {
		executed = true
		sfCtx, cancel := detachContextWithTimeout(r.Context(), s.cfg.UpstreamTimeout*2)
		defer cancel()
		return s.fetchAndEvaluateTarball(sfCtx, pkg, vm, meta, authHeaders, authScope)
	})
	if !executed {
		s.metrics.singleflightShared.Add(1)
	}
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}

	res := val.(tarballEvalResult)
	s.incrementDecisionMetric(res.decision.Decision)
	s.writeTarballResponse(w, r, res)
}

func (s *Server) lookupCachedSHA512(pkg string, vm versionMeta) string {
	expectedFromSRI := parseSHA512FromSRI(vm.integrity)
	storedSHA, err := s.cfg.Store.GetVersionSHA512(pkg, vm.version)
	if err == nil && storedSHA != "" {
		if expectedFromSRI != "" && expectedFromSRI != storedSHA {
			return ""
		}
		return storedSHA
	}
	return expectedFromSRI
}

func (s *Server) tryServeFromCAS(
	ctx context.Context,
	pkg string,
	vm versionMeta,
	sha512Hex string,
	meta *packumentMeta,
	authHeaders http.Header,
	authScope string,
) (tarballEvalResult, bool, error) {
	hasTB, err := s.cfg.Store.HasTarball(sha512Hex)
	if err != nil || !hasTB {
		return tarballEvalResult{}, false, err
	}
	hasFP, err := s.cfg.Store.HasFingerprint(sha512Hex)
	if err != nil || !hasFP {
		return tarballEvalResult{}, false, err
	}

	tgzBytes, err := s.cfg.Store.GetTarball(sha512Hex)
	if err != nil {
		return tarballEvalResult{}, false, err
	}
	// Always verify the cached bytes against the current packument's authoritative
	// integrity/shasum so fail-closed integrity holds identically on warm CAS hits.
	verifiedSHA, err := verifyTarballIntegrity(tgzBytes, vm, s.cfg.FailMode == FailClosed)
	if err != nil {
		return tarballEvalResult{}, false, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("warm cache integrity verification failed for %s@%s: %v", pkg, vm.version, err),
		}
	}
	if verifiedSHA != sha512Hex {
		return tarballEvalResult{}, false, nil
	}

	fp, err := s.cfg.Store.GetFingerprint(sha512Hex)
	if err != nil {
		return tarballEvalResult{}, false, err
	}
	// Re-analyze if cached fingerprint was produced by an older analyzer revision.
	if fp.AnalyzerVersion != capability.AnalyzerVersion {
		return tarballEvalResult{}, false, nil
	}

	start := time.Now()
	prevFP, baselineSource, err := s.ensurePrevFingerprint(ctx, pkg, vm.version, meta, authHeaders, authScope)
	if err != nil {
		s.logger.Warn("predecessor baseline fetch failed", "pkg", pkg, "version", vm.version, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, false, &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("predecessor baseline unavailable for %s@%s (fail-closed): %v", pkg, vm.version, err),
			}
		}
		prevFP = nil
		baselineSource = "none"
	}
	fpCopy := *fp
	// Bind cached fingerprint identity to the requested package@version so two
	// identities sharing a SHA-512 cannot evade blocklists or policy rules.
	fpCopy.Package = pkg
	fpCopy.Version = vm.version
	fpCopy.SHA512 = verifiedSHA
	delta := ComputeFullDelta(prevFP, &fpCopy)
	delta.LatencyMs = elapsedMs(start)

	approval, err := s.cfg.Store.GetApproval(pkg, vm.version)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return tarballEvalResult{}, false, err
	}

	decision := s.cfg.Engine.EvaluateWithContext(ctx, delta, fpCopy, prevFP, approval, nil)
	if err := s.recordAudit(decision, prevFP, baselineSource, true); err != nil {
		s.logger.Error("failed to append audit record", "pkg", pkg, "version", vm.version, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, false, &httpStatusError{
				code: http.StatusInternalServerError,
				msg:  fmt.Sprintf("audit log write failed (fail-closed): %v", err),
			}
		}
	}
	s.recordDurableDecision(pkg, vm.version, verifiedSHA, decision, baselineSource)
	s.updateQuarantineState(pkg, vm.version, verifiedSHA, decision.Decision)

	if decision.Decision == model.DecisionQuarantine {
		return tarballEvalResult{decision: decision}, true, nil
	}
	return tarballEvalResult{decision: decision, data: tgzBytes}, true, nil
}

func validateTarballManifestIdentity(pkg, ver string, res *tarball.Result) error {
	if res == nil || !res.HasPackage {
		return errors.New("tarball missing required package.json manifest")
	}
	gotName := strings.TrimSpace(res.PackageJSON.Name)
	wantName := strings.TrimSpace(pkg)
	if gotName == "" || !strings.EqualFold(gotName, wantName) {
		return fmt.Errorf("package.json name %q does not match requested package %q", gotName, wantName)
	}
	gotVer := strings.TrimPrefix(strings.TrimSpace(res.PackageJSON.Version), "v")
	wantVer := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if gotVer == "" || gotVer != wantVer {
		return fmt.Errorf("package.json version %q does not match requested version %q", res.PackageJSON.Version, ver)
	}
	return nil
}

func fingerprintFromTarballResult(pkg, ver, sha512Hex string, res *tarball.Result) model.Fingerprint {
	return capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               sha512Hex,
		Scripts:              res.PackageJSON.Scripts,
		HasBindingGyp:        res.HasBindingGyp || res.PackageJSON.Gypfile,
		Files:                res.SourceFiles,
		ExtraArtifacts:       res.MCPArtifacts,
		NativeBinaries:       res.NativeBinaries,
		WasmModules:          res.WasmModules,
		Dependencies:         res.PackageJSON.Dependencies,
		OptionalDependencies: res.PackageJSON.OptionalDependencies,
	})
}

func (s *Server) fetchAndEvaluateTarball(
	ctx context.Context,
	pkg string,
	vm versionMeta,
	meta *packumentMeta,
	authHeaders http.Header,
	authScope string,
) (tarballEvalResult, error) {
	// Re-check CAS inside singleflight in case another caller populated it right before.
	if cachedSHA := s.lookupCachedSHA512(pkg, vm); cachedSHA != "" {
		if res, hit, err := s.tryServeFromCAS(ctx, pkg, vm, cachedSHA, meta, authHeaders, authScope); err != nil {
			return tarballEvalResult{}, err
		} else if hit {
			return res, nil
		}
	}

	if vm.tarballURL == "" {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream packument missing tarball URL for %s@%s", pkg, vm.version),
		}
	}
	if err := s.validateTarballURL(vm.tarballURL); err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("disallowed tarball URL for %s@%s: %v", pkg, vm.version, err),
		}
	}

	maxComp := s.cfg.TarballLimits.MaxCompressedBytes
	if maxComp <= 0 {
		maxComp = tarball.DefaultMaxCompressedBytes
	}
	releaseMem, err := s.memBudget.Acquire(ctx, maxComp)
	if err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy memory budget saturated for %s@%s: %v", pkg, vm.version, err),
		}
	}
	releaseSlot, err := s.acquireFetchSlot(ctx)
	if err != nil {
		releaseMem()
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy fetch concurrency saturated for %s@%s: %v", pkg, vm.version, err),
		}
	}
	release := func() {
		releaseSlot()
		releaseMem()
	}

	start := time.Now()
	s.metrics.upstreamFetches.Add(1)

	tgzBytes, _, err := s.fetchUpstreamBytes(ctx, vm.tarballURL, authHeaders, maxComp)
	if err != nil {
		release()
		return tarballEvalResult{}, err
	}

	sha512Hex, err := verifyTarballIntegrity(tgzBytes, vm, s.cfg.FailMode == FailClosed)
	if err != nil {
		release()
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("integrity verification failed for %s@%s: %v", pkg, vm.version, err),
		}
	}

	res, err := tarball.InspectBytes(tgzBytes, s.cfg.TarballLimits)
	if err != nil {
		release()
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("tarball inspection failed for %s@%s: %v", pkg, vm.version, err),
		}
	}
	if s.cfg.FailMode == FailClosed {
		if err := validateTarballManifestIdentity(pkg, vm.version, res); err != nil {
			release()
			return tarballEvalResult{}, &httpStatusError{
				code: http.StatusBadGateway,
				msg:  fmt.Sprintf("manifest identity check failed for %s@%s: %v", pkg, vm.version, err),
			}
		}
	}

	fp := fingerprintFromTarballResult(pkg, vm.version, sha512Hex, res)
	fp.PublishedAt = vm.publishedAt
	// Release slot & memory budget before fetching predecessor so primary and
	// predecessor fetches share concurrency and memory budgets without deadlock.
	release()

	prevFP, baselineSource, err := s.ensurePrevFingerprint(ctx, pkg, vm.version, meta, authHeaders, authScope)
	if err != nil {
		s.logger.Warn("predecessor baseline fetch failed", "pkg", pkg, "version", vm.version, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("predecessor baseline unavailable for %s@%s (fail-closed): %v", pkg, vm.version, err),
			}
		}
		prevFP = nil
		baselineSource = "none"
	}
	delta := ComputeFullDelta(prevFP, &fp)
	delta.LatencyMs = elapsedMs(start)

	approval, err := s.cfg.Store.GetApproval(pkg, vm.version)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("read approval state: %v", err),
		}
	}

	decision := s.cfg.Engine.EvaluateWithContext(ctx, delta, fp, prevFP, approval, nil)
	if err := s.recordAudit(decision, prevFP, baselineSource, false); err != nil {
		s.logger.Error("failed to append audit record", "pkg", pkg, "version", vm.version, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, &httpStatusError{
				code: http.StatusInternalServerError,
				msg:  fmt.Sprintf("audit log write failed (fail-closed): %v", err),
			}
		}
	}
	s.recordDurableDecision(pkg, vm.version, sha512Hex, decision, baselineSource)
	s.updateQuarantineState(pkg, vm.version, sha512Hex, decision.Decision)

	if decision.Decision == model.DecisionQuarantine {
		return tarballEvalResult{decision: decision}, nil
	}

	// Only persist approved/allowed tarballs and fingerprints to CAS so
	// quarantined artifacts are never cached or indexed as safe predecessors.
	if _, err := s.cfg.Store.PutTarball(sha512Hex, tgzBytes); err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("persist tarball in CAS: %v", err),
		}
	}
	if err := s.cfg.Store.PutFingerprint(fp); err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("persist fingerprint in CAS: %v", err),
		}
	}

	return tarballEvalResult{decision: decision, data: tgzBytes}, nil
}

const maxPredecessorBootstrapHops = 4

func (s *Server) ensurePrevFingerprint(
	ctx context.Context,
	pkg string,
	targetVer string,
	meta *packumentMeta,
	authHeaders http.Header,
	authScope string,
) (*model.Fingerprint, string, error) {
	isDisallowedBaseline := func(p, v, h string) bool {
		if s.isVersionQuarantined(p, v, h) || s.cfg.Engine.IsBlocked(p, v) {
			return true
		}
		if rec, err := s.cfg.Store.GetDecision(p, v); err == nil && rec != nil {
			if rec.State == model.TrustRevoked || rec.State == model.TrustWarned {
				// WARNED versions are never allowed to act as a trusted baseline
				// unless explicitly approved via SHA-512 override.
				if rec.State == model.TrustWarned {
					if app, appErr := s.cfg.Store.GetApproval(p, v); appErr == nil && app != nil && !app.IsExpired(time.Now()) && (rec.SHA512 == "" || app.SHA512 == rec.SHA512) {
						return false
					}
				}
				return true
			}
			if rec.State == model.TrustQuarantined {
				return s.isVersionQuarantined(p, v, rec.SHA512)
			}
		}
		return false
	}

	if meta != nil {
		candidates := listPreviousVersions(pkg, targetVer, meta.versions, isDisallowedBaseline)
		hops := 0
		for i, prevMeta := range candidates {
			if hops >= maxPredecessorBootstrapHops {
				break
			}
			hops++

			// 1. If this predecessor is already durably ADMITTED or APPROVED (non-expired)
			//    with a current cached fingerprint, reuse it immediately.
			if trustedFP, src, ok := s.loadTrustedCachedFingerprint(pkg, prevMeta.version); ok {
				return trustedFP, src, nil
			}

			// 2. Fetch and fingerprint the unseen predecessor (state = OBSERVED until verified).
			fp, err := s.fetchPredecessorFingerprint(ctx, pkg, prevMeta, authHeaders, authScope)
			if err != nil {
				s.metrics.prevFetchErrors.Add(1)
				return nil, "none", fmt.Errorf("fetch predecessor %s@%s: %w", pkg, prevMeta.version, err)
			}

			// 3. CG-01 / Trust Bootstrap: verify whether prevMeta earns baseline trust
			//    via explicit SHA-512 approval, lockfile TOFU seed, standalone clean
			//    admission, or aged (>=72h) OSV-checked zero-escalation continuity.
			anchorMeta := selectContinuityAnchor(prevMeta, candidates[i+1:])
			admitted, hardQuarantine, srcOrReason, err := s.verifyPredecessorTrust(ctx, pkg, fp, anchorMeta, authHeaders, authScope)
			if err != nil {
				s.metrics.prevFetchErrors.Add(1)
				return nil, "none", fmt.Errorf("verify predecessor %s@%s: %w", pkg, prevMeta.version, err)
			}
			if admitted {
				return fp, srcOrReason, nil
			}
			s.logger.Warn("rejected untrusted predecessor baseline", "pkg", pkg, "predecessor", prevMeta.version, "hard_quarantine", hardQuarantine, "reason", srcOrReason)
			if hardQuarantine {
				s.markQuarantined(pkg, prevMeta.version, fp.SHA512)
				_ = s.cfg.Store.PutDecision(model.DecisionRecord{
					Package:     pkg,
					Version:     prevMeta.version,
					SHA512:      fp.SHA512,
					State:       model.TrustQuarantined,
					Quarantined: true,
					Reason:      "predecessor baseline rejected: " + srcOrReason,
				})
			} else {
				// Bootstrap could not prove continuity (e.g. missing aged anchor or
				// missing timestamps): leave as OBSERVED so legitimate packages are
				// never falsely poisoned as QUARANTINED in decisions.json.
				_ = s.cfg.Store.PutDecision(model.DecisionRecord{
					Package: pkg,
					Version: prevMeta.version,
					SHA512:  fp.SHA512,
					State:   model.TrustObserved,
					Reason:  "predecessor bootstrap skipped: " + srcOrReason,
				})
			}
		}
	}

	// Fallback: only consult strictly older locally trusted (ADMITTED/APPROVED) baselines.
	if prevFP, err := s.cfg.Store.GetTrustedPrevFingerprint(pkg, targetVer); err == nil {
		if prevFP.AnalyzerVersion == capability.AnalyzerVersion && !isDisallowedBaseline(pkg, prevFP.Version, prevFP.SHA512) {
			src := "cached_admitted"
			if rec, decErr := s.cfg.Store.GetDecision(pkg, prevFP.Version); decErr == nil && rec != nil {
				if rec.State == model.TrustApproved {
					src = "cached_approved"
				} else if rec.BaselineSource == "lockfile_seed" {
					src = "lockfile_seed"
				}
			}
			return prevFP, src, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, "none", err
	}
	return nil, "none", nil
}

func (s *Server) loadTrustedCachedFingerprint(pkg, version string) (*model.Fingerprint, string, bool) {
	rec, err := s.cfg.Store.GetDecision(pkg, version)
	if err != nil || rec == nil || !rec.State.IsTrustedBaseline() {
		return nil, "", false
	}
	src := "cached_admitted"
	if rec.State == model.TrustApproved {
		// Re-check that approval has not expired or been revoked.
		approval, appErr := s.cfg.Store.GetApproval(pkg, version)
		if appErr != nil || approval == nil || approval.IsExpired(time.Now()) || (rec.SHA512 != "" && approval.SHA512 != rec.SHA512) {
			return nil, "", false
		}
		src = "cached_approved"
	} else if rec.BaselineSource == "lockfile_seed" {
		src = "lockfile_seed"
	}
	prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, version)
	if err != nil || prevSHA == "" {
		return nil, "", false
	}
	if rec.SHA512 != "" && rec.SHA512 != prevSHA {
		return nil, "", false
	}
	prevFP, err := s.cfg.Store.GetFingerprint(prevSHA)
	if err != nil || prevFP.AnalyzerVersion != capability.AnalyzerVersion {
		return nil, "", false
	}
	cp := *prevFP
	cp.Package = pkg
	cp.Version = version
	return &cp, src, true
}

func (s *Server) fetchPredecessorFingerprint(
	ctx context.Context,
	pkg string,
	prevMeta versionMeta,
	authHeaders http.Header,
	authScope string,
) (*model.Fingerprint, error) {
	if prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, prevMeta.version); err == nil && prevSHA != "" {
		if prevFP, err := s.cfg.Store.GetFingerprint(prevSHA); err == nil && prevFP.AnalyzerVersion == capability.AnalyzerVersion {
			cp := *prevFP
			cp.Package = pkg
			cp.Version = prevMeta.version
			return &cp, nil
		}
	}
	if prevMeta.tarballURL == "" {
		return nil, fmt.Errorf("missing upstream tarball URL for predecessor %s@%s", pkg, prevMeta.version)
	}
	if err := s.validateTarballURL(prevMeta.tarballURL); err != nil {
		return nil, fmt.Errorf("disallowed predecessor tarball URL for %s@%s: %w", pkg, prevMeta.version, err)
	}
	key := s.tarballFlightKey("prev", pkg, prevMeta.version, prevMeta.integrity+"|"+prevMeta.shasum, authScope)
	val, err, _ := s.sf.Do(key, func() (any, error) {
		if prevSHA, err := s.cfg.Store.GetVersionSHA512(pkg, prevMeta.version); err == nil && prevSHA != "" {
			if prevFP, err := s.cfg.Store.GetFingerprint(prevSHA); err == nil && prevFP.AnalyzerVersion == capability.AnalyzerVersion {
				cp := *prevFP
				cp.Package = pkg
				cp.Version = prevMeta.version
				return &cp, nil
			}
		}
		sfCtx, cancel := detachContextWithTimeout(ctx, s.cfg.UpstreamTimeout)
		defer cancel()

		maxComp := s.cfg.TarballLimits.MaxCompressedBytes
		if maxComp <= 0 {
			maxComp = tarball.DefaultMaxCompressedBytes
		}
		releaseMem, err := s.memBudget.Acquire(sfCtx, maxComp)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		defer releaseMem()

		releasePrev, err := s.acquireFetchSlot(sfCtx)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		defer releasePrev()

		s.metrics.upstreamFetches.Add(1)
		tgzBytes, _, err := s.fetchUpstreamBytes(sfCtx, prevMeta.tarballURL, authHeaders, maxComp)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		sha512Hex, err := verifyTarballIntegrity(tgzBytes, prevMeta, s.cfg.FailMode == FailClosed)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		res, err := tarball.InspectBytes(tgzBytes, s.cfg.TarballLimits)
		if err != nil {
			return (*model.Fingerprint)(nil), err
		}
		if s.cfg.FailMode == FailClosed {
			if err := validateTarballManifestIdentity(pkg, prevMeta.version, res); err != nil {
				return (*model.Fingerprint)(nil), fmt.Errorf("predecessor manifest identity mismatch for %s@%s: %w", pkg, prevMeta.version, err)
			}
		}
		fp := fingerprintFromTarballResult(pkg, prevMeta.version, sha512Hex, res)
		fp.PublishedAt = prevMeta.publishedAt
		_ = s.cfg.Store.PutFingerprint(fp)
		// Mark OBSERVED only — inspecting a tarball never grants baseline trust.
		if existing, decErr := s.cfg.Store.GetDecision(pkg, prevMeta.version); decErr != nil || existing == nil {
			_ = s.cfg.Store.PutDecision(model.DecisionRecord{
				Package: pkg,
				Version: prevMeta.version,
				SHA512:  sha512Hex,
				State:   model.TrustObserved,
				Reason:  "observed as candidate predecessor",
			})
		}
		return &fp, nil
	})
	if err != nil {
		return nil, err
	}
	fp, ok := val.(*model.Fingerprint)
	if !ok || fp == nil {
		return nil, fmt.Errorf("empty predecessor fingerprint for %s@%s", pkg, prevMeta.version)
	}
	return fp, nil
}

// verifyPredecessorTrust enforces an explicit trust-root state machine on cold caches:
//  1. Explicit non-expired SHA-512 approval -> TrustApproved ("cached_approved")
//  2. Lockfile TOFU seed matching exact SHA-512 -> TrustAdmitted ("lockfile_seed")
//  3. Unconditional hard disqualifiers -> hard quarantine (policy blocklist, OSV MAL-*
//     malware advisory, suspicious static egress sink, Phantom Gyp, non-registry deps)
//  4. Established capability-bearing packages (ENV+NET, SECRET_PATHS, NATIVE_BINARY,
//     INSTALL_HOOK, CODE_EXEC+OBFUSCATION, DYNAMIC_REFLECTION+OBFUSCATION) -> require
//     aged (>=72h) OSV-clean zero-escalation continuity against an older anchor release.
//  5. Clean low-capability predecessors -> TrustAdmitted ("standalone_clean").
//
// Returns (admitted, hardQuarantine, baselineSourceOrReason, err).
func (s *Server) verifyPredecessorTrust(
	ctx context.Context,
	pkg string,
	fp *model.Fingerprint,
	anchorMeta *versionMeta,
	authHeaders http.Header,
	authScope string,
) (bool, bool, string, error) {
	// 1. Explicit SHA-512 approval promotes predecessor directly to APPROVED.
	if approval, err := s.cfg.Store.GetApproval(pkg, fp.Version); err == nil && approval != nil {
		if !approval.IsExpired(time.Now()) && approval.SHA512 == fp.SHA512 &&
			(approval.Version == "" || approval.Version == fp.Version) {
			_ = s.cfg.Store.PutDecision(model.DecisionRecord{
				Package:        pkg,
				Version:        fp.Version,
				SHA512:         fp.SHA512,
				State:          model.TrustApproved,
				BaselineSource: "cached_approved",
				Reason:         "approved predecessor via SHA-512 override",
			})
			return true, false, "cached_approved", nil
		}
	}

	// 2. Lockfile TOFU seed matching exact SHA-512 (populated via `capgate seed --lockfile`).
	if existing, err := s.cfg.Store.GetDecision(pkg, fp.Version); err == nil && existing != nil {
		if existing.State == model.TrustAdmitted && existing.BaselineSource == "lockfile_seed" &&
			existing.SHA512 != "" && existing.SHA512 == fp.SHA512 {
			return true, false, "lockfile_seed", nil
		}
	}

	// 3. Unconditional hard disqualifiers for an unapproved unseen predecessor.
	if s.cfg.Engine.IsBlocked(pkg, fp.Version) {
		return false, true, "matches policy blocklist", nil
	}
	if s.cfg.OSVClient != nil {
		if malID, isMal, _ := s.cfg.OSVClient.HasMalwareAdvisory(ctx, pkg, fp.Version); isMal {
			return false, true, fmt.Sprintf("OSV malware advisory %s", malID), nil
		}
	}
	if len(fp.SuspiciousEgress) > 0 {
		return false, true, "contains suspicious static egress sink", nil
	}
	if len(fp.NonRegistryDeps) > 0 {
		return false, true, "contains non-registry URL/git dependency", nil
	}

	// 4. Capabilities that legitimately persist across releases in major libraries
	//    (e.g. ENV+NET in axios, SECRET_PATHS in AWS SDK credential providers,
	//    NATIVE_BINARY/PHANTOM_GYP/INSTALL_HOOK in sharp/esbuild/better-sqlite3,
	//    CODE_EXEC+OBFUSCATION in lodash/zod) require zero-delta continuity against
	//    an aged (>=72h) OSV-clean anchor release before the unseen predecessor can
	//    be trusted. Brand-new or newly-introduced binding.gyp / hooks / binaries
	//    still quarantine immediately.
	needsContinuity := (fp.Capabilities.HasAny(model.CapEnvAccess|model.CapSecretPaths) &&
		fp.Capabilities.HasAny(model.CapNetEgress|model.CapCodeExec)) ||
		fp.Capabilities.Has(model.CapSecretPaths) ||
		fp.Capabilities.Has(model.CapNativeBinary) ||
		fp.Capabilities.Has(model.CapPhantomGyp) ||
		fp.Capabilities.Has(model.CapInstallHook) ||
		fp.Capabilities.Has(model.CapCodeExec|model.CapObfuscation) ||
		fp.Capabilities.Has(model.CapDynamicReflection|model.CapObfuscation)
	if !needsContinuity {
		_ = s.cfg.Store.PutDecision(model.DecisionRecord{
			Package:        pkg,
			Version:        fp.Version,
			SHA512:         fp.SHA512,
			State:          model.TrustAdmitted,
			BaselineSource: "standalone_clean",
			Reason:         "predecessor passed standalone baseline check",
		})
		return true, false, "standalone_clean", nil
	}

	if anchorMeta == nil {
		return false, false, "unapproved predecessor holds sensitive capabilities without older continuity anchor", nil
	}
	if s.cfg.RequirePublishTimestamps && (fp.PublishedAt.IsZero() || anchorMeta.publishedAt.IsZero()) {
		return false, false, "publish timestamps unavailable (require-publish-timestamps enabled)", nil
	}
	const minAnchorAge = 72 * time.Hour
	if !fp.PublishedAt.IsZero() && !anchorMeta.publishedAt.IsZero() {
		gap := fp.PublishedAt.Sub(anchorMeta.publishedAt)
		anchorAge := time.Since(anchorMeta.publishedAt)
		if gap < minAnchorAge && anchorAge < minAnchorAge {
			return false, false, fmt.Sprintf("continuity anchor %s is younger than 72h age window", anchorMeta.version), nil
		}
	}

	anchorFP, err := s.fetchPredecessorFingerprint(ctx, pkg, *anchorMeta, authHeaders, authScope)
	if err != nil {
		if s.cfg.FailMode == FailClosed {
			return false, false, "", err
		}
		return false, false, "older continuity anchor unavailable", nil
	}
	if s.cfg.OSVClient != nil {
		if malID, isMal, _ := s.cfg.OSVClient.HasMalwareAdvisory(ctx, pkg, anchorFP.Version); isMal {
			return false, true, fmt.Sprintf("continuity anchor %s has OSV malware advisory %s", anchorFP.Version, malID), nil
		}
	}

	anchorDelta := ComputeFullDelta(anchorFP, fp)
	if anchorDelta.Added != 0 || anchorDelta.BehavioralCoupling || anchorDelta.FileCouplingAdded ||
		len(anchorDelta.NewSuspiciousEgress) > 0 || len(anchorDelta.AddedNonRegistryDeps) > 0 ||
		len(anchorDelta.MCPDiffs) > 0 || len(anchorDelta.ScriptsChanged) > 0 {
		return false, true, fmt.Sprintf("unreviewed capability escalation vs %s (%s)", anchorFP.Version, anchorDelta.Added.String()), nil
	}

	_ = s.cfg.Store.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        fp.Version,
		SHA512:         fp.SHA512,
		State:          model.TrustAdmitted,
		BaselineSource: "aged_anchor_verified",
		Reason:         fmt.Sprintf("predecessor verified zero-delta continuity vs aged anchor %s", anchorFP.Version),
	})
	return true, false, "aged_anchor_verified", nil
}

// selectContinuityAnchor chooses an older release to verify that an unseen
// predecessor did not introduce sensitive capabilities in a rapid-fire burst.
// When npm publish timestamps are available, it prefers the newest candidate
// published at least 72h earlier than prevMeta (falling back to the oldest
// candidate if all older releases are within 72h).
func selectContinuityAnchor(prevMeta versionMeta, older []versionMeta) *versionMeta {
	if len(older) == 0 {
		return nil
	}
	if prevMeta.publishedAt.IsZero() {
		am := older[0]
		return &am
	}
	const minAnchorGap = 72 * time.Hour
	for idx := range older {
		if !older[idx].publishedAt.IsZero() && prevMeta.publishedAt.Sub(older[idx].publishedAt) >= minAnchorGap {
			am := older[idx]
			return &am
		}
	}
	am := older[len(older)-1]
	return &am
}

func (s *Server) recordDurableDecision(pkg, version, sha512Hex string, decision model.PolicyDecision, baselineSource string) {
	var state model.TrustState
	quarantined := false
	switch decision.Decision {
	case model.DecisionQuarantine:
		state = model.TrustQuarantined
		quarantined = true
	case model.DecisionAllowApproved:
		state = model.TrustApproved
	case model.DecisionAllowWarn:
		// Never promote an unapproved WARN to a trusted ADMITTED baseline;
		// prevents slow multi-release capability creep without explicit approval.
		state = model.TrustWarned
	default:
		state = model.TrustAdmitted
	}
	if err := s.cfg.Store.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        version,
		SHA512:         sha512Hex,
		State:          state,
		BaselineSource: baselineSource,
		Quarantined:    quarantined,
		Reason:         decision.Reason,
	}); err != nil {
		s.logger.Warn("failed to persist durable decision", "pkg", pkg, "version", version, "error", err)
	}
}

// ComputeFullDelta computes the capability delta between an optional prev
// fingerprint and next, runs MCP/skill artifact rug-pull diffing, and updates
// next.Capabilities, delta.Added, delta.AddedEvidence, and delta.MCPDiffs.
func ComputeFullDelta(prev *model.Fingerprint, next *model.Fingerprint) model.DeltaReport {
	delta := capability.ComputeDelta(prev, *next)

	var prevArtifacts []model.MCPArtifact
	if prev != nil {
		prevArtifacts = prev.MCPArtifacts
	}
	if diffs := mcpdiff.DiffArtifacts(prevArtifacts, next.MCPArtifacts); len(diffs) > 0 {
		delta.MCPDiffs = diffs
		delta.Added |= model.CapMCPRugPull
		next.Capabilities |= model.CapMCPRugPull
		for _, md := range diffs {
			file := md.Source
			if file == "" {
				file = "mcp"
			}
			snippet := ""
			if len(md.AddedLines) > 0 {
				snippet = md.AddedLines[0]
			}
			delta.AddedEvidence = append(delta.AddedEvidence, model.Evidence{
				Capability: model.CapMCPRugPull,
				CapName:    model.CapMCPRugPull.String(),
				File:       file,
				Line:       1,
				Snippet:    snippet,
				Reason:     md.Detail,
			})
		}
	}

	return delta
}

func verifyTarballIntegrity(data []byte, vm versionMeta, requireIntegrity bool) (string, error) {
	if strings.TrimSpace(vm.integrity) != "" {
		return store.VerifySRI(data, vm.integrity)
	}
	if strings.TrimSpace(vm.shasum) != "" {
		if err := store.VerifySHA1Hex(data, vm.shasum); err != nil {
			return "", err
		}
		return store.SHA512Hex(data), nil
	}
	if requireIntegrity {
		return "", fmt.Errorf("%w: packument missing dist.integrity and dist.shasum (fail-closed)", store.ErrIntegrityMismatch)
	}
	return store.SHA512Hex(data), nil
}

func parseSHA512FromSRI(integrity string) string {
	for _, tok := range strings.Fields(strings.TrimSpace(integrity)) {
		algo, b64, ok := strings.Cut(tok, "-")
		if !ok || !strings.EqualFold(algo, "sha512") || b64 == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
		}
		if len(raw) == sha512.Size {
			return hex.EncodeToString(raw)
		}
	}
	return ""
}

func findVersionByTarballFile(meta *packumentMeta, file string) (versionMeta, bool) {
	if meta == nil {
		return versionMeta{}, false
	}
	for _, vm := range meta.versions {
		if vm.tarballFile == file {
			return vm, true
		}
	}
	return versionMeta{}, false
}

func packCacheKey(pkg string, headers http.Header) string {
	if headers == nil {
		return pkg
	}
	auth := strings.TrimSpace(headers.Get("Authorization"))
	if auth == "" {
		return pkg
	}
	sum := sha256.Sum256([]byte(auth))
	return pkg + "|auth:" + hex.EncodeToString(sum[:8])
}

func (s *Server) getOrFetchPackument(ctx context.Context, pkg string, reqHeaders http.Header) (*packumentMeta, error) {
	cacheKey := packCacheKey(pkg, reqHeaders)
	if meta, ok := s.getPackumentCache(cacheKey); ok {
		return meta, nil
	}

	val, err, _ := s.sf.Do("packument:"+cacheKey, func() (any, error) {
		if meta, ok := s.getPackumentCache(cacheKey); ok {
			return meta, nil
		}
		sfCtx, cancel := detachContextWithTimeout(ctx, s.cfg.UpstreamTimeout)
		defer cancel()

		releaseMem, err := s.memBudget.Acquire(sfCtx, s.packumentBudgetReservation())
		if err != nil {
			return nil, &httpStatusError{code: http.StatusServiceUnavailable, msg: fmt.Sprintf("proxy memory budget saturated for security packument %s: %v", pkg, err)}
		}
		defer releaseMem()

		upstreamURL := s.cfg.UpstreamURL + "/" + pkg
		// Always request full packument metadata (Accept: application/json) for
		// capgate's own security decisions regardless of what Accept header the
		// client sent, so abbreviated install-v1+json clients (e.g. pnpm) cannot
		// strip the `time` map and bypass the 72h continuity anchor.
		headers := cloneFullPackumentHeaders(reqHeaders)
		rawBody, _, err := s.fetchUpstreamBytes(sfCtx, upstreamURL, headers, s.cfg.MaxPackumentBytes)
		if err != nil {
			return nil, err
		}
		meta, err := parsePackumentSecurityMeta(pkg, rawBody)
		if err != nil {
			return nil, &httpStatusError{code: http.StatusBadGateway, msg: err.Error()}
		}
		s.putPackumentCache(cacheKey, meta)
		return meta, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*packumentMeta), nil
}

func (s *Server) getPackumentCache(pkg string) (*packumentMeta, bool) {
	s.packMu.RLock()
	entry, ok := s.packCache[pkg]
	s.packMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return entry.meta, true
}

func (s *Server) putPackumentCache(pkg string, meta *packumentMeta) {
	if meta == nil {
		return
	}
	entryBytes := estimatePackumentBytes(meta)
	s.packMu.Lock()
	defer s.packMu.Unlock()

	now := time.Now()
	// Remove existing entry size before replacing.
	if prev, ok := s.packCache[pkg]; ok {
		s.packCacheBytes -= prev.approxBytes
		delete(s.packCache, pkg)
	}
	// Evict expired entries first.
	for k, v := range s.packCache {
		if now.After(v.expiresAt) {
			s.packCacheBytes -= v.approxBytes
			delete(s.packCache, k)
		}
	}
	// CG-14: Enforce both aggregate byte budget (MaxPackCacheBytes) and entry cap.
	for len(s.packCache) > 0 && (len(s.packCache) >= 1024 || (s.cfg.MaxPackCacheBytes > 0 && s.packCacheBytes+entryBytes > s.cfg.MaxPackCacheBytes)) {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.packCache {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		s.packCacheBytes -= s.packCache[oldestKey].approxBytes
		delete(s.packCache, oldestKey)
	}
	if s.packCacheBytes < 0 {
		s.packCacheBytes = 0
	}
	if s.cfg.MaxPackCacheBytes > 0 && entryBytes > s.cfg.MaxPackCacheBytes {
		return
	}
	s.packCache[pkg] = cachedPackument{
		meta:        meta,
		expiresAt:   now.Add(s.cfg.PackumentTTL),
		approxBytes: entryBytes,
	}
	s.packCacheBytes += entryBytes
}

func estimatePackumentBytes(meta *packumentMeta) int64 {
	if meta == nil {
		return 0
	}
	var total int64 = 128 + int64(len(meta.name))
	for k, v := range meta.distTags {
		total += int64(len(k) + len(v) + 32)
	}
	for k, vm := range meta.versions {
		total += int64(len(k) + len(vm.version) + len(vm.tarballURL) + len(vm.integrity) + len(vm.shasum) + 96)
	}
	return total
}

func authScopeHash(h http.Header) string {
	auth := strings.TrimSpace(h.Get("Authorization"))
	authType := strings.TrimSpace(h.Get("Npm-Auth-Type"))
	if auth == "" && authType == "" {
		return "anon"
	}
	sum := sha256.Sum256([]byte(auth + "|" + authType))
	return hex.EncodeToString(sum[:16])
}

func cloneAuthHeaders(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	auth := h.Get("Authorization")
	authType := h.Get("Npm-Auth-Type")
	if auth == "" && authType == "" {
		return nil
	}
	out := make(http.Header, 2)
	if auth != "" {
		out.Set("Authorization", auth)
	}
	if authType != "" {
		out.Set("Npm-Auth-Type", authType)
	}
	return out
}

func (s *Server) tarballFlightKey(prefix, pkg, ver, digest, authScope string) string {
	sum := sha256.Sum256([]byte(s.upstreamOrigin + "\x00" + pkg + "\x00" + ver + "\x00" + digest + "\x00" + authScope))
	return prefix + ":" + hex.EncodeToString(sum[:])
}

func (s *Server) isVersionQuarantined(pkg, version, sha512Hex string) bool {
	key := pkg + "@" + version
	s.quarMu.RLock()
	qSHA, ok := s.quarantined[key]
	s.quarMu.RUnlock()
	if !ok {
		return false
	}

	targetSHA := sha512Hex
	if targetSHA == "" {
		targetSHA = qSHA
	}
	if approval, err := s.cfg.Store.GetApproval(pkg, version); err == nil && approval != nil {
		if !approval.IsExpired(time.Now()) && targetSHA != "" && approval.SHA512 == targetSHA &&
			(approval.Version == "" || approval.Version == version) {
			// Do not delete from s.quarantined: if the approval later expires or is
			// revoked, packument dist-tags.latest fallback re-engages immediately.
			return false
		}
	}
	return true
}

func (s *Server) updateQuarantineState(pkg, version, sha512Hex string, decision model.DecisionKind) {
	switch decision {
	case model.DecisionQuarantine:
		s.markQuarantined(pkg, version, sha512Hex)
	case model.DecisionAllowApproved:
		// Keep any recorded quarantine entry intact so expiry/revocation restores
		// packument downgrade protection automatically.
	default:
		s.clearQuarantined(pkg, version)
	}
}

func (s *Server) markQuarantined(pkg, version, sha512Hex string) {
	s.quarMu.Lock()
	s.quarantined[pkg+"@"+version] = sha512Hex
	s.quarMu.Unlock()
	s.decisionEpoch.Add(1)
}

func (s *Server) clearQuarantined(pkg, version string) {
	s.quarMu.Lock()
	_, existed := s.quarantined[pkg+"@"+version]
	delete(s.quarantined, pkg+"@"+version)
	s.quarMu.Unlock()
	if existed {
		s.decisionEpoch.Add(1)
	}
}

func (s *Server) packumentBudgetReservation() int64 {
	res := s.cfg.MaxPackumentBytes
	if res <= 0 {
		res = defaultMaxPackumentBytes
	}
	if s.cfg.MaxInFlightBytes > 0 && res > s.cfg.MaxInFlightBytes/2 {
		res = s.cfg.MaxInFlightBytes / 2
	}
	if res < 1<<20 {
		res = 1 << 20
	}
	return res
}

func packRespCacheKey(pkg string, headers http.Header, baseURL, rawQuery string) string {
	acceptKind := "abbr"
	if headers != nil {
		acc := strings.ToLower(headers.Get("Accept"))
		if acc != "" && !strings.Contains(acc, "install-v1") {
			acceptKind = "full"
		}
	}
	return packCacheKey(pkg, headers) + "|" + acceptKind + "|" + baseURL + "|" + rawQuery
}

func (s *Server) getPackRespCache(key string, curEpoch uint64) (cachedPackResp, bool, bool) {
	s.packMu.RLock()
	entry, ok := s.packRespCache[key]
	s.packMu.RUnlock()
	if !ok || entry.decisionEpoch != curEpoch {
		return cachedPackResp{}, false, false
	}
	return entry, !time.Now().After(entry.expiresAt), true
}

func (s *Server) putPackRespCache(key string, entry cachedPackResp) {
	if len(entry.rewritten) == 0 {
		return
	}
	// Never let a single giant packument evict the entire cache; cap cached
	// individual response bodies at half of MaxPackCacheBytes.
	if s.cfg.MaxPackCacheBytes > 0 && entry.approxBytes > s.cfg.MaxPackCacheBytes/2 {
		return
	}
	s.packMu.Lock()
	defer s.packMu.Unlock()

	now := time.Now()
	if prev, ok := s.packRespCache[key]; ok {
		s.packCacheBytes -= prev.approxBytes
		delete(s.packRespCache, key)
	}
	for k, v := range s.packRespCache {
		if now.After(v.expiresAt) && v.etag == "" {
			s.packCacheBytes -= v.approxBytes
			delete(s.packRespCache, k)
		}
	}
	for len(s.packRespCache) > 0 && (len(s.packRespCache) >= 256 || (s.cfg.MaxPackCacheBytes > 0 && s.packCacheBytes+entry.approxBytes > s.cfg.MaxPackCacheBytes)) {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.packRespCache {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		s.packCacheBytes -= s.packRespCache[oldestKey].approxBytes
		delete(s.packRespCache, oldestKey)
	}
	if s.packCacheBytes < 0 {
		s.packCacheBytes = 0
	}
	s.packRespCache[key] = entry
	s.packCacheBytes += entry.approxBytes
}

func (s *Server) validateTarballURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid URL %q: %v", ErrSSRFBlocked, rawURL, err)
	}
	return s.egress.validateURL(parsed, true)
}

func (s *Server) acquireFetchSlot(ctx context.Context) (func(), error) {
	select {
	case s.fetchSem <- struct{}{}:
		return func() { <-s.fetchSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) fetchUpstreamBytes(
	ctx context.Context,
	targetURL string,
	inHeaders http.Header,
	maxBytes int64,
) ([]byte, string, error) {
	data, meta, err := s.fetchUpstreamBytesConditional(ctx, targetURL, inHeaders, maxBytes)
	return data, meta.contentType, err
}

func (s *Server) fetchUpstreamBytesConditional(
	ctx context.Context,
	targetURL string,
	inHeaders http.Header,
	maxBytes int64,
) ([]byte, upstreamFetchMeta, error) {
	parsedTarget, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("invalid upstream URL: %v", err),
		}
	}
	if err := s.egress.validateURL(parsedTarget, false); err != nil {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  err.Error(),
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("build upstream request: %v", err),
		}
	}

	sameOrigin := s.isSameUpstreamOrigin(targetURL)
	for k, vals := range inHeaders {
		if shouldSkipForwardHeader(k, sameOrigin) {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "capgate-proxy/0.10")
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, upstreamFetchMeta{
			contentType: resp.Header.Get("Content-Type"),
			etag:        resp.Header.Get("ETag"),
			notModified: true,
		}, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusNotFound,
			msg:  "package or tarball not found upstream",
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode),
		}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("read upstream response: %v", err),
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, upstreamFetchMeta{}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream payload exceeds %d byte limit", maxBytes),
		}
	}

	return data, upstreamFetchMeta{
		contentType: resp.Header.Get("Content-Type"),
		etag:        resp.Header.Get("ETag"),
	}, nil
}

func (s *Server) isSameUpstreamOrigin(targetURL string) bool {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	return origin == s.upstreamOrigin
}

func cloneHeadersWithDefaultAccept(in http.Header) http.Header {
	out := make(http.Header, len(in)+1)
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	if out.Get("Accept") == "" {
		out.Set("Accept", defaultAbbreviatedAccept)
	}
	return out
}

// cloneFullPackumentHeaders builds upstream headers for capgate's own security
// metadata fetch, forcing Accept: application/json (full packument with `time`)
// and carrying only authentication headers so client Accept choices never alter
// security enforcement.
func cloneFullPackumentHeaders(in http.Header) http.Header {
	out := make(http.Header, 3)
	out.Set("Accept", "application/json")
	if in != nil {
		if auth := in.Get("Authorization"); auth != "" {
			out.Set("Authorization", auth)
		}
		if authType := in.Get("Npm-Auth-Type"); authType != "" {
			out.Set("Npm-Auth-Type", authType)
		}
	}
	return out
}

func shouldSkipForwardHeader(name string, sameOrigin bool) bool {
	switch strings.ToLower(name) {
	case "host", "connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailers", "transfer-encoding",
		"upgrade", "content-length", "accept-encoding", "cookie":
		return true
	case "authorization", "npm-auth-type":
		return !sameOrigin
	default:
		return false
	}
}

func wantsPrometheusMetrics(r *http.Request) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), "prometheus") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/plain") || strings.Contains(accept, "application/openmetrics-text")
}

func (s *Server) writePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	m := s.Metrics()
	var b strings.Builder
	b.WriteString("# HELP capgate_requests_total Total registry requests served.\n")
	b.WriteString("# TYPE capgate_requests_total counter\n")
	fmt.Fprintf(&b, "capgate_requests_total %d\n", m.RequestsTotal)
	b.WriteString("# HELP capgate_cache_hits_total Total CAS tarball cache hits.\n")
	b.WriteString("# TYPE capgate_cache_hits_total counter\n")
	fmt.Fprintf(&b, "capgate_cache_hits_total %d\n", m.CacheHits)
	b.WriteString("# HELP capgate_decisions_total Policy decisions emitted by verdict.\n")
	b.WriteString("# TYPE capgate_decisions_total counter\n")
	fmt.Fprintf(&b, "capgate_decisions_total{decision=\"ALLOW_FAST_LANE\"} %d\n", m.FastLaneAllows)
	fmt.Fprintf(&b, "capgate_decisions_total{decision=\"ALLOW_WARN\"} %d\n", m.Warns)
	fmt.Fprintf(&b, "capgate_decisions_total{decision=\"ALLOW_APPROVED\"} %d\n", m.Approvals)
	fmt.Fprintf(&b, "capgate_decisions_total{decision=\"QUARANTINE\"} %d\n", m.Quarantines)
	b.WriteString("# HELP capgate_upstream_fetches_total Upstream tarball fetches initiated.\n")
	b.WriteString("# TYPE capgate_upstream_fetches_total counter\n")
	fmt.Fprintf(&b, "capgate_upstream_fetches_total %d\n", m.UpstreamFetches)
	b.WriteString("# HELP capgate_singleflight_shared_total Requests coalesced onto an in-flight singleflight call.\n")
	b.WriteString("# TYPE capgate_singleflight_shared_total counter\n")
	fmt.Fprintf(&b, "capgate_singleflight_shared_total %d\n", m.SingleflightShared)
	b.WriteString("# HELP capgate_prev_fetch_errors_total Predecessor baseline fetch failures.\n")
	b.WriteString("# TYPE capgate_prev_fetch_errors_total counter\n")
	fmt.Fprintf(&b, "capgate_prev_fetch_errors_total %d\n", m.PrevFetchErrors)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, b.String())
	}
}

func (s *Server) resolveBaseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if s.cfg.TrustProxyHeaders {
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			first, _, _ := strings.Cut(proto, ",")
			if p := strings.TrimSpace(first); p != "" {
				scheme = p
			}
		}
	}
	host := r.Host
	if host == "" {
		host = s.cfg.ListenAddr
		if strings.HasPrefix(host, ":") {
			host = "127.0.0.1" + host
		}
	}
	return scheme + "://" + host
}

func (s *Server) recordAudit(decision model.PolicyDecision, prevFP *model.Fingerprint, baselineSource string, cacheHit bool) error {
	baseSHA := ""
	if prevFP != nil {
		baseSHA = prevFP.SHA512
	}
	if baselineSource == "" {
		baselineSource = "none"
	}
	return s.cfg.Store.AppendAudit(model.AuditEvent{
		Timestamp:      time.Now().UTC(),
		Package:        decision.Delta.Package,
		PrevVersion:    decision.Delta.PrevVersion,
		BaselineSHA512: baseSHA,
		BaselineSource: baselineSource,
		NewVersion:     decision.Delta.NewVersion,
		SHA512:         decision.Delta.NewSHA512,
		Decision:       decision.Decision,
		AddedCaps:      decision.Delta.Added.List(),
		Reason:         decision.Reason,
		LatencyMs:      decision.Delta.LatencyMs,
		CacheHit:       cacheHit,
	})
}

func (s *Server) incrementDecisionMetric(d model.DecisionKind) {
	switch d {
	case model.DecisionAllowFastLane:
		s.metrics.fastLaneAllows.Add(1)
	case model.DecisionAllowWarn:
		s.metrics.warns.Add(1)
	case model.DecisionAllowApproved:
		s.metrics.approvals.Add(1)
	case model.DecisionQuarantine:
		s.metrics.quarantines.Add(1)
	}
}

func (s *Server) writeTarballResponse(w http.ResponseWriter, r *http.Request, res tarballEvalResult) {
	if res.decision.Decision == model.DecisionQuarantine {
		summary := strings.Join(res.decision.ForensicLines, "\n")
		payload := QuarantineResponse{
			Error: fmt.Sprintf(
				"capgate quarantined %s@%s: %s\n%s",
				res.decision.Delta.Package,
				res.decision.Delta.NewVersion,
				res.decision.Reason,
				summary,
			),
			Decision:      res.decision.Decision,
			Package:       res.decision.Delta.Package,
			Version:       res.decision.Delta.NewVersion,
			SHA512:        res.decision.Delta.NewSHA512,
			Reason:        res.decision.Reason,
			ForensicLines: res.decision.ForensicLines,
			Summary:       summary,
			Delta:         res.decision.Delta,
		}
		writeJSON(w, http.StatusForbidden, payload)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Capgate-Decision", string(res.decision.Decision))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(res.data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(res.data)
	}
}

func (s *Server) writeUpstreamError(w http.ResponseWriter, err error) {
	var se *httpStatusError
	if errors.As(err, &se) {
		writeJSONError(w, se.code, se.msg)
		return
	}
	writeJSONError(w, http.StatusBadGateway, err.Error())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, `{"error":"json encoding failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status >= 400 {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
