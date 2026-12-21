// Package proxy implements a local, singleflight-coalesced, CAS-backed npm
// registry caching proxy that enforces capability-delta security
// checks on every package version before serving tarballs.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/singleflight"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

const (
	defaultUpstreamURL        = "https://registry.npmjs.org"
	defaultListenAddr         = "127.0.0.1:4873"
	defaultUpstreamTimeout    = 60 * time.Second
	defaultPackumentTTL       = 30 * time.Second
	defaultMaxPackumentBytes  = 64 << 20 // 64 MiB cap on upstream packument JSON (handles vite/next full packuments)
	defaultMaxConcurrentFetch = 32       // bounds in-memory tarball downloads/decompressions
	maxServerHeaderBytes      = 64 << 10 // 64 KiB cap on inbound HTTP headers
	maxPassthroughReqBytes    = 4 << 20  // 4 MiB cap on audit request bodies
	maxPassthroughRespBytes   = 16 << 20 // 16 MiB cap on audit/search responses
	maxOriginHostLen          = 259      // RFC 1035 max hostname (253) + ":65535"
	defaultAbbreviatedAccept  = "application/vnd.npm.install-v1+json, application/json;q=0.9"
)

// FailMode controls proxy behavior when a check it depends on cannot complete:
// FailClosed refuses the request, FailOpen carries on without the check.
// Config.FailMode applies it to predecessor baselines, integrity metadata,
// manifest identity, dependency history, the audit log and decisions.json;
// Config.OSVFailMode applies it to the OSV advisory lookup.
type FailMode string

const (
	FailClosed FailMode = "closed"
	FailOpen   FailMode = "open"
)

// Config configures a douse npm registry proxy Server.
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
	FailMode             FailMode
	// PackumentDiskTTL enables serving anonymous canonical public disk-cached
	// packuments without sending conditional If-None-Match requests when their
	// recorded FetchedAt timestamp is younger than this duration. Zero (the
	// default) disables the shortcut and always revalidates with If-None-Match
	// on a fresh proxy process.
	PackumentDiskTTL time.Duration
	// Approvals are the project approvals to honor beside the local ledger,
	// read once from a trusted source such as the repository's default
	// branch. A local approval that covers a release comes first. Nil means
	// that only the local ledger approves releases.
	Approvals *approvals.Project
	// OSVFailMode decides what happens when an OSV advisory lookup that a
	// verdict depends on fails: the one for the requested version, or the
	// malware check on an older release, which is a baseline candidate, the
	// continuity anchor that an unseen candidate is verified against, or the
	// aged release that keeps a package without a baseline from being judged
	// brand-new. The zero value is FailOpen: the version is evaluated without
	// OSV's answer, an older release is used as it would be without OSV, and
	// the status "unavailable" is recorded in the audit log (osv_status for
	// the version, baseline_osv_status for the baseline). A version with a
	// recorded malware quarantine stays refused, as it does with OSV turned
	// off, until OSV answers for it without the advisory. FailClosed refuses
	// the request with 503 instead, for CI runs that must not install anything
	// OSV has not checked. It is separate from FailMode, whose default is
	// closed.
	OSVFailMode FailMode
	// AllowMissingPublishTimestamps lets cold-cache continuity checks run
	// without registry publish times, for private registries that omit the
	// packument time map. The zero value is the safe one: without timestamps
	// the 72h anchor cannot be verified, so unseen predecessors are not trusted.
	// When set, a version with no publish time is checked against the next
	// older release instead. That release vouches for it only if it is a
	// trusted baseline itself (approved, seeded from a lockfile, or admitted,
	// possibly through a chain of such releases that the predecessor walk
	// follows) or its own publish time shows that it is 72h old, so copies of
	// a payload cannot vouch for one another however many there are. On a
	// cold cache with nothing trusted, a package from such a registry is then
	// judged without a baseline. It also decides how a dependency that an
	// upgrade adds is judged when none of its releases has a publish time:
	// as young (QUARANTINE) by default, or as unverified (ALLOW_WARN) when set.
	AllowMissingPublishTimestamps bool
	TrustProxyHeaders             bool
	AllowPrivateUpstream          bool
	AllowedTarballHosts           []string
	// VerifyWarmCacheAuth forces an upstream archive download entitlement check
	// (HEAD, with GET Range: bytes=0-0 fallback) on every warm CAS cache hit,
	// even for unauthenticated callers and artifacts originally cached without
	// auth headers. Authenticated requests and artifacts originally fetched
	// with auth headers are always re-authorized on warm hits regardless of
	// this flag.
	VerifyWarmCacheAuth bool
	// TrackRunSummary records notable per-tarball decisions and refusals in
	// memory for Server.RunSummary (used by ephemeral `douse run` sessions).
	TrackRunSummary bool
	// SlowCheckAfter sets how long an in-flight tarball inspection may run
	// before OnSlowCheck is invoked (defaults to 3s when OnSlowCheck is set).
	SlowCheckAfter time.Duration
	// OnSlowCheck is called at most once per in-flight tarball check that
	// exceeds SlowCheckAfter so interactive wrappers can surface progress.
	OnSlowCheck func(pkg, ver, stage string)
	// HTTPClient optionally overrides the upstream HTTP client (primarily for
	// deterministic in-process tests). Outbound URL validation via egressGuard
	// still runs before every request. When nil, NewServer builds Douse's
	// SSRF-hardened client with dial-time IP filtering and redirect checks.
	HTTPClient *http.Client
	Logger     *slog.Logger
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
	OSVLookupErrors    int64 `json:"osv_lookup_errors"`
	AuditSinkSent      int64 `json:"audit_sink_sent,omitempty"`
	AuditSinkDropped   int64 `json:"audit_sink_dropped,omitempty"`
	AuditSinkErrors    int64 `json:"audit_sink_errors,omitempty"`
	RefusedRequests    int64 `json:"refused_requests"`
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
	osvLookupErrors    atomic.Int64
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
	contentType     string
	etag            string
	notModified     bool
	fromDiskAbbrev  bool
	fromDiskFresh   bool
	diskWasStale    bool
	diskFetchedAt   time.Time
	diskETag        string
	diskContentType string
}

type tarballEvalResult struct {
	decision       model.PolicyDecision
	tarballSHA512  string
	tarballSize    int64
	baselineSource string
	baselineOSV    model.OSVStatus
	cacheHit       bool
	file           *os.File // optional already-verified CAS handle (warm fast-path only)
}

type httpStatusError struct {
	code int
	msg  string
	err  error
}

func (e *httpStatusError) Error() string {
	return e.msg
}

func (e *httpStatusError) Unwrap() error {
	return e.err
}

// Server is the douse npm registry proxy implementing http.Handler.
type Server struct {
	cfg                 Config
	upstreamOrigin      string
	egress              *egressGuard
	httpClient          *http.Client
	fetchSem            chan struct{}
	largePackSem        chan struct{}
	memBudget           *byteBudget
	metadataBudget      *byteBudget
	refusalMu           sync.Mutex
	refusedUntil        map[string]time.Time
	targetStages        chan struct{}
	prevStages          chan struct{}
	sf                  singleflight.Group
	metrics             metricsCounters
	telemetry           proxyTelemetryCounters
	runTracker          *runSummaryTracker
	verdictDigest       string // see verdictSettingsDigest
	lockBindingsMu      sync.RWMutex
	packLockBindings    map[[32]byte]struct{} // session-local public packument bindings (hashed, bounded)
	tarballLockBindings map[[32]byte]struct{} // session-local served public tarball bindings (hashed, bounded)
	logger              *slog.Logger
	hosts               hostCheck       // Host names served; see refuseForeignRequest
	foreign             foreignRequests // requests refuseForeignRequest turned away

	// approvals finds the approval that covers a release: one in the local
	// ledger, then one in cfg.Approvals.
	approvals approvals.Resolver

	// inspectTarball is tarball.Inspect. Tests replace it to make
	// inspection fail in ways no real archive can.
	inspectTarball func(io.Reader, tarball.Limits) (*tarball.Result, error)

	srvMu   sync.Mutex
	httpSrv *http.Server
	stopped bool

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	packMu         sync.RWMutex
	packCache      map[string]cachedPackument
	packRespCache  map[string]cachedPackResp
	packCacheBytes int64
	decisionEpoch  atomic.Uint64

	quarMu      sync.RWMutex
	quarantined map[string]quarantineEntry // keyed by pkg@version

	// auditRepeats counts quarantine verdicts reached again for the same
	// artifact instead of logging each one (see appendVerdictAudit).
	auditRepeats *auditRepeatTracker

	// versionLocks order the commit of a verdict and the writes of the
	// predecessor walk for one version; see lockVersion.
	versionLocks [versionLockStripes]sync.Mutex

	// hooks run at fixed points of a commit so that tests can replay an
	// interleaving of two evaluations deterministically. They are nil
	// outside tests.
	hooks commitHooks
}

// NewServer constructs a proxy Server from cfg, applying sensible defaults for
// optional fields.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("proxy: Store is required")
	}
	cfg.TarballLimits.ScratchDir = cfg.Store.BaseDir()
	cfg.UpstreamURL = strings.TrimRight(strings.TrimSpace(cfg.UpstreamURL), "/")
	if cfg.UpstreamURL == "" {
		cfg.UpstreamURL = defaultUpstreamURL
	}
	parsedUpstream, err := url.Parse(cfg.UpstreamURL)
	if err != nil || (parsedUpstream.Scheme != "http" && parsedUpstream.Scheme != "https") || parsedUpstream.Host == "" {
		return nil, fmt.Errorf("proxy: invalid UpstreamURL %q", cfg.UpstreamURL)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if cfg.PublicBaseURL != "" {
		parsedBase, err := url.Parse(cfg.PublicBaseURL)
		if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") ||
			parsedBase.User != nil || parsedBase.RawQuery != "" || parsedBase.Fragment != "" {
			return nil, fmt.Errorf("proxy: invalid PublicBaseURL %q", cfg.PublicBaseURL)
		}
		if err := validateOriginHost(parsedBase.Host); err != nil {
			return nil, fmt.Errorf("proxy: invalid PublicBaseURL %q: %w", cfg.PublicBaseURL, err)
		}
	}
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
		cfg.MaxInFlightBytes = 320 << 20 // 320 MiB default in-flight archive memory budget (CG-13)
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
	switch cfg.OSVFailMode {
	case "":
		cfg.OSVFailMode = FailOpen
	case FailClosed, FailOpen:
	default:
		return nil, fmt.Errorf("proxy: invalid OSVFailMode %q (want open or closed)", cfg.OSVFailMode)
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
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = guard.newHTTPClient(cfg.UpstreamTimeout)
	}

	// Keep metadata responsive when an inspection fills its budget. Both pools
	// draw from the configured total.
	metadataBytes := max(1, min(cfg.MaxPackumentBytes, cfg.MaxInFlightBytes/4))
	s := &Server{
		cfg:            cfg,
		upstreamOrigin: strings.ToLower(parsedUpstream.Scheme) + "://" + strings.ToLower(parsedUpstream.Host),
		egress:         guard,
		httpClient:     httpClient,
		fetchSem:       make(chan struct{}, cfg.MaxConcurrentFetches),
		largePackSem:   make(chan struct{}, 1),
		memBudget:      newByteBudget(max(1, cfg.MaxInFlightBytes-metadataBytes)),
		metadataBudget: newByteBudget(metadataBytes),
		refusedUntil:   make(map[string]time.Time),
		targetStages:   make(chan struct{}, cfg.MaxConcurrentFetches),
		prevStages:     make(chan struct{}, cfg.MaxConcurrentFetches),
		logger:         logger,
		hosts:          newHostCheck(cfg.ListenAddr, cfg.PublicBaseURL),
		inspectTarball: tarball.Inspect,
		stopCh:         make(chan struct{}),
		packCache:      make(map[string]cachedPackument),
		packRespCache:  make(map[string]cachedPackResp),
		quarantined:    make(map[string]quarantineEntry),
		approvals:      approvals.Resolver{Local: localApproval(cfg.Store), Project: cfg.Approvals},
		auditRepeats:   newAuditRepeatTracker(auditRepeatWindow),
		verdictDigest:  verdictSettingsDigest(cfg.Engine, cfg.FailMode, cfg.AllowMissingPublishTimestamps),
	}
	if cfg.TrackRunSummary {
		s.runTracker = newRunSummaryTracker()
	}

	// A crash or a full disk during a write can leave audit.jsonl ending in an
	// incomplete line, which would fail every later append. Move it aside,
	// next to the log, before anything else reads the log.
	if repair, err := cfg.Store.RepairAuditTail(); err != nil {
		s.logger.Error("failed to repair the audit log", "error", err)
	} else if repair.Repaired {
		s.logger.Error("the audit log ended in an incomplete line, as a crash or a full disk leaves it; moved the line aside and recorded the repair in the log",
			"bytes", repair.Bytes, "sha256", repair.SHA256, "saved_to", repair.SavedTo)
	}

	// CG-05 / CG-15: Verify existing audit chain integrity on fail-closed startup
	// and load durable quarantine state from decisions.json (not lossy audit replay).
	if cfg.FailMode == FailClosed {
		verifyStart := time.Now()
		if _, err := cfg.Store.VerifyAuditChain(); err != nil {
			return nil, fmt.Errorf("proxy: fail-closed startup audit chain verification failed: %w", err)
		}
		addElapsedNs(&s.telemetry.startupVerifyAuditNs, verifyStart)
	}
	seedStart := time.Now()
	if purged, err := cfg.Store.PurgeBootstrapQuarantines(); err != nil {
		s.logger.Warn("failed to migrate legacy bootstrap quarantine records", "error", err)
	} else if purged > 0 {
		s.logger.Info("migrated legacy bootstrap-rejected decision records to OBSERVED", "count", purged)
	}
	if err := s.seedQuarantineState(); err != nil {
		if cfg.FailMode == FailClosed {
			return nil, fmt.Errorf("proxy: load durable decision state: %w", err)
		}
		// The process keeps any quarantines loaded before the error. A malware
		// mark is still rebuilt from decisions.json, once it can be read,
		// before its version is served while OSV gives no answer and before
		// a packument rewrite (markFromRecord, rebuildRecordedMarks).
		s.logger.Error("failed to load durable decision state; starting with the quarantine state available (fail-open)", "error", err)
	}
	cleanupStaleTempFiles(cfg.Store.BaseDir(), time.Hour, logger)
	addElapsedNs(&s.telemetry.startupSeedStateNs, seedStart)
	return s, nil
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
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.srvMu.Lock()
	if s.stopped {
		s.srvMu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.httpSrv = srv
	s.wg.Add(1)
	s.srvMu.Unlock()

	go s.sweepLoop()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully shuts down the HTTP server and background sweeper using
// ctx, then logs the quarantine refusals counted since their verdicts were
// logged.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})

	s.srvMu.Lock()
	s.stopped = true
	srv := s.httpSrv
	s.srvMu.Unlock()

	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	s.wg.Wait()
	s.flushAuditRepeats(true)
	if s.cfg.OSVClient != nil {
		if flushErr := s.cfg.OSVClient.Flush(); flushErr != nil {
			s.logger.Warn("failed to flush persistent OSV cache", "error", flushErr)
		}
	}
	return err
}

// Metrics returns a point-in-time snapshot of proxy counters.
func (s *Server) Metrics() MetricsSnapshot {
	var sinkStats store.AuditSinkStats
	if s.cfg.Store != nil {
		sinkStats = s.cfg.Store.AuditSinkStats()
	}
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
		OSVLookupErrors:    s.metrics.osvLookupErrors.Load(),
		AuditSinkSent:      sinkStats.Sent,
		AuditSinkDropped:   sinkStats.Dropped,
		AuditSinkErrors:    sinkStats.Errors,
		RefusedRequests:    s.foreign.refused.Load(),
	}
}

// ServeHTTP dispatches /healthz, /metrics, npm ping/search/audit passthrough,
// packument requests, and tarball requests, after refusing requests that web
// pages make (refuseForeignRequest).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.refuseForeignRequest(w, r) {
		return
	}
	rawPath := r.URL.Path

	if r.Method == http.MethodPost && isAuditPassthroughPath(rawPath) {
		s.handleAuditPassthrough(w, r, rawPath)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "douse is a read-only security proxy; publish directly to the upstream registry")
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
	reserve := min(int64(maxPassthroughRespBytes), s.metadataBudget.Limit())
	releaseMem, err := s.metadataBudget.Acquire(r.Context(), reserve)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy memory budget saturated for search: %v", err))
		return
	}
	defer releaseMem()

	releaseSlot, err := s.acquireFetchSlot(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy fetch concurrency saturated for search: %v", err))
		return
	}
	defer releaseSlot()

	targetURL := s.cfg.UpstreamURL + "/-/v1/search"
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}
	data, ct, err := s.fetchUpstreamBytes(r.Context(), targetURL, r.Header, maxPassthroughRespBytes)
	releaseSlot()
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
	if r.ContentLength > maxPassthroughReqBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("audit request body exceeds %d byte limit", maxPassthroughReqBytes))
		return
	}
	reqReserve := min(int64(maxPassthroughReqBytes), s.metadataBudget.Limit())
	releaseReqMem, err := s.metadataBudget.Acquire(r.Context(), reqReserve)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy memory budget saturated for audit request: %v", err))
		return
	}
	defer releaseReqMem()

	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxPassthroughReqBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read audit request body: %v", err))
		return
	}
	if int64(len(reqBody)) > maxPassthroughReqBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("audit request body exceeds %d byte limit", maxPassthroughReqBytes))
		return
	}

	releaseSlot, err := s.acquireFetchSlot(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy fetch concurrency saturated for audit: %v", err))
		return
	}
	defer releaseSlot()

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
		upReq.Header.Set("User-Agent", "douse-proxy/0.10")
	}

	resp, err := s.httpClient.Do(upReq)
	// Request body is fully transmitted (or failed); drop and release its
	// reservation before acquiring the response buffer budget so small budgets
	// cannot self-deadlock.
	reqBody = nil
	releaseReqMem()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream audit failed: %v", err))
		return
	}
	defer resp.Body.Close()

	respReserve := min(int64(maxPassthroughRespBytes), s.metadataBudget.Limit())
	releaseRespMem, err := s.metadataBudget.Acquire(r.Context(), respReserve)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("proxy memory budget saturated for audit response: %v", err))
		return
	}
	defer releaseRespMem()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxPassthroughRespBytes+1))
	releaseSlot()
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

func (s *Server) writePackumentResponse(
	w http.ResponseWriter,
	r *http.Request,
	pkg, authScope, contentType, etag, cacheStatus string,
	body []byte,
	attemptSeq uint64,
) {
	if contentType == "" {
		contentType = "application/json"
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Douse-Packument-Cache", cacheStatus)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		// HEAD does not deliver metadata JSON bytes and must not clear an
		// earlier failed GET packument refusal.
		return
	}
	n, err := w.Write(body)
	if n > 0 {
		s.telemetry.packumentResponseBytes.Add(int64(n))
	}
	if err != nil || n != len(body) {
		msg := fmt.Sprintf("packument delivery incomplete (%d/%d bytes)", n, len(body))
		if err != nil {
			msg = fmt.Sprintf("%s: %v", msg, err)
		}
		s.recordPackumentRefusal(pkg, authScope, &httpStatusError{code: http.StatusBadGateway, msg: msg}, attemptSeq)
		return
	}
	s.clearPackumentRefusal(pkg, authScope, attemptSeq)
}

func (s *Server) handlePackument(w http.ResponseWriter, r *http.Request, pkg string) {
	s.telemetry.packumentRequests.Add(1)
	attemptSeq := s.nextRunAttemptSeq()
	authScope := s.authScopeForRequest(r.Header)
	baseURL, err := s.resolveBaseURL(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	curEpoch := s.decisionEpoch.Load()
	respKey := s.packRespCacheKey(pkg, r.Header, baseURL, r.URL.RawQuery)

	// 1. Fresh rewritten response cache hit (valid TTL + matching decisionEpoch +
	// matching live approval/quarantine status for upstream dist-tags.latest).
	var staleETag string
	var staleEntry cachedPackResp
	if entry, fresh, ok := s.getPackRespCache(respKey, curEpoch); ok {
		quarantineStatusMatches := entry.upstreamLatest == "" ||
			s.isVersionQuarantined(pkg, entry.upstreamLatest, "") == entry.rewroteLatest
		if quarantineStatusMatches {
			if fresh {
				s.telemetry.packumentCacheHits.Add(1)
				if s.cfg.TrackRunSummary && r.Method == http.MethodGet && isAnonymousPublicRequest(r.Header) {
					if cachedMeta, ok := s.getPackumentCache(s.packCacheKey(pkg, r.Header)); ok {
						s.rememberPublicLockfileBindings(baseURL, cachedMeta)
					}
				}
				s.writePackumentResponse(w, r, pkg, authScope, entry.contentType, entry.etag, "HIT", entry.rewritten, attemptSeq)
				return
			}
			if entry.etag != "" {
				staleETag = entry.etag
				staleEntry = entry
			}
		}
	}

	// Another douse on the same data directory may have recorded malware
	// advisories that this process holds no mark for. Rebuild those marks
	// before the rewrite, so dist-tags.latest never names a version with an
	// advisory on record. A rebuilt mark moves decisionEpoch, and a rewrite
	// cached under an earlier epoch is neither revalidated nor served again.
	// A rewrite still fresh in the cache is served without this check until
	// its TTL runs out; the tarball itself is refused either way.
	if err := s.rebuildRecordedMarks(pkg); err != nil {
		s.logger.Error("failed to read the malware advisories on record for a packument", "pkg", pkg, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			msg := fmt.Sprintf("durable decisions for %s could not be read (fail-closed)", pkg)
			s.recordPackumentRefusal(pkg, authScope, &httpStatusError{code: http.StatusInternalServerError, msg: msg}, attemptSeq)
			writeJSONError(w, http.StatusInternalServerError, msg)
			return
		}
	}
	if epoch := s.decisionEpoch.Load(); epoch != curEpoch {
		curEpoch = epoch
		staleETag, staleEntry = "", cachedPackResp{}
	}

	upstreamURL := s.cfg.UpstreamURL + "/" + pkg
	if r.URL.RawQuery != "" {
		upstreamURL += "?" + r.URL.RawQuery
	}

	headers := cloneHeadersWithDefaultAccept(r.Header)
	// Never forward client conditional headers: douse owns conditional 304
	// revalidation against its own rewritten cache entry.
	headers.Del("If-None-Match")
	headers.Del("If-Modified-Since")
	allowDisk := s.canUseDiskPackumentCache(r.Header) && r.Method == http.MethodGet && r.URL.RawQuery == ""
	isAnonPublicAbbrev := allowDisk && strings.Contains(strings.ToLower(headers.Get("Accept")), "install-v1")
	allowDiskAbbrev := false
	if staleETag != "" {
		headers.Set("If-None-Match", staleETag)
	} else if isAnonPublicAbbrev {
		allowDiskAbbrev = true
	}
	packFetchStart := time.Now()
	rawBody, upMeta, releaseMem, err := s.fetchPackumentBudgeted(r.Context(), pkg, upstreamURL, headers, s.cfg.MaxPackumentBytes, allowDiskAbbrev)
	addElapsedNs(&s.telemetry.packumentFetchNs, packFetchStart)
	if err != nil {
		s.recordPackumentRefusal(pkg, authScope, err, attemptSeq)
		s.writeUpstreamError(w, err)
		return
	}
	defer releaseMem()
	if !upMeta.notModified && !upMeta.fromDiskFresh && len(rawBody) > 0 {
		s.telemetry.packumentUpstreamBytes.Add(int64(len(rawBody)))
	}

	// 2. Upstream returned 304 Not Modified -> refresh TTL and serve cached rewritten bytes.
	if upMeta.notModified && !upMeta.fromDiskAbbrev && len(staleEntry.rewritten) > 0 {
		s.telemetry.packumentRevalidated.Add(1)
		staleEntry.expiresAt = time.Now().Add(s.cfg.PackumentTTL)
		if upMeta.etag != "" {
			staleEntry.etag = upMeta.etag
		}
		s.putPackRespCache(respKey, staleEntry)
		if s.cfg.TrackRunSummary && r.Method == http.MethodGet && isAnonymousPublicRequest(r.Header) {
			if cachedMeta, ok := s.getPackumentCache(s.packCacheKey(pkg, r.Header)); ok {
				s.rememberPublicLockfileBindings(baseURL, cachedMeta)
			}
		}
		s.writePackumentResponse(w, r, pkg, authScope, staleEntry.contentType, staleEntry.etag, "REVALIDATED", staleEntry.rewritten, attemptSeq)
		return
	}
	upMeta.etag = strings.TrimSpace(upMeta.etag)
	cacheStatus := "MISS"
	var persistAbbrevETag string
	if upMeta.fromDiskFresh {
		cacheStatus = "HIT"
		if upMeta.contentType == "" {
			upMeta.contentType = upMeta.diskContentType
		}
		if upMeta.etag == "" {
			upMeta.etag = upMeta.diskETag
		}
	} else if upMeta.notModified {
		if !upMeta.fromDiskAbbrev || len(rawBody) == 0 {
			err := &httpStatusError{code: http.StatusBadGateway, msg: fmt.Sprintf("upstream returned unexpected HTTP 304 for %s", pkg)}
			s.recordPackumentRefusal(pkg, authScope, err, attemptSeq)
			s.writeUpstreamError(w, err)
			return
		}
		s.telemetry.packumentRevalidated.Add(1)
		cacheStatus = "REVALIDATED"
		if upMeta.contentType == "" {
			upMeta.contentType = upMeta.diskContentType
		}
		if upMeta.etag == "" {
			upMeta.etag = upMeta.diskETag
		}
		if isAnonPublicAbbrev && (!sameEntityTag(upMeta.etag, upMeta.diskETag) || (s.cfg.PackumentDiskTTL > 0 && upMeta.diskWasStale)) {
			persistAbbrevETag = upMeta.etag
		}
	} else if isAnonPublicAbbrev && upMeta.etag != "" && len(rawBody) > 0 {
		persistAbbrevETag = upMeta.etag
	}

	rewriteStart := time.Now()
	rewritten, meta, err := parseAndRewritePackumentWithLimit(
		pkg,
		rawBody,
		baseURL,
		s.maxPackumentOutputBytes(len(rawBody)),
		s.isVersionQuarantined,
	)
	addElapsedNs(&s.telemetry.packumentRewriteNs, rewriteStart)
	if err != nil {
		rawBody = nil
		s.recordPackumentRefusal(pkg, authScope, &httpStatusError{code: http.StatusBadGateway, msg: err.Error()}, attemptSeq)
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	rawBodyLen := int64(len(rawBody))
	// Persist abbreviated packument bodies only after JSON validation and rewrite
	// succeed so malformed upstream responses never poison the disk cache.
	if persistAbbrevETag != "" && meta.name == pkg {
		_ = s.cfg.Store.PutPackumentAbbrev(s.upstreamOrigin, pkg, persistAbbrevETag, upMeta.contentType, rawBody)
	}
	rawBody = nil

	if s.cfg.TrackRunSummary && r.Method == http.MethodGet && isAnonymousPublicRequest(r.Header) {
		s.rememberPublicLockfileBindings(baseURL, meta)
	}
	// Cache packument security metadata only when it carries publish times.
	// The Accept header that went upstream is the client's, or the
	// abbreviated default when it sent none, so the view that came back is
	// the client's choice: decide on what it holds, not on what was asked
	// for. The abbreviated install-v1 view omits the time map and must never
	// poison the security metadata cache; getOrFetchPackument fetches the
	// full document instead.
	if meta.hasTimeMap {
		s.putPackumentCache(s.packCacheKey(pkg, r.Header), meta)
		if !upMeta.notModified && !upMeta.fromDiskFresh && allowDisk && !isAnonPublicAbbrev && upMeta.etag != "" && meta.name == pkg && rawBodyLen > 0 {
			_ = s.cfg.Store.PutPackumentMeta(cachedFromPackumentMeta(s.upstreamOrigin, upMeta.etag, rawBodyLen, meta))
		}
	}

	contentType := upMeta.contentType
	if contentType == "" {
		contentType = "application/json"
	}
	if r.Method == http.MethodGet {
		exp := time.Now().Add(s.cfg.PackumentTTL)
		if upMeta.fromDiskFresh && !upMeta.diskFetchedAt.IsZero() && s.cfg.PackumentDiskTTL > 0 {
			if diskExp := upMeta.diskFetchedAt.Add(s.cfg.PackumentDiskTTL); diskExp.Before(exp) {
				exp = diskExp
			}
		}
		s.putPackRespCache(respKey, cachedPackResp{
			rewritten:      rewritten,
			contentType:    contentType,
			etag:           upMeta.etag,
			expiresAt:      exp,
			decisionEpoch:  curEpoch,
			upstreamLatest: meta.upstreamLatest,
			rewroteLatest:  meta.rewroteLatest,
			approxBytes:    int64(len(rewritten)) + 128,
		})
	}

	s.writePackumentResponse(w, r, pkg, authScope, contentType, upMeta.etag, cacheStatus, rewritten, attemptSeq)
}

func (s *Server) handleTarball(w http.ResponseWriter, r *http.Request, pkg, file string) {
	s.telemetry.tarballRequests.Add(1)
	attemptSeq := s.nextRunAttemptSeq()
	s.recordTarballRequest(pkg, file, "")
	authScope := s.authScopeForRequest(r.Header)
	meta, err := s.getOrFetchPackument(r.Context(), pkg, r.Header)
	if err != nil {
		s.recordRunRefusal(artifactIdentity{
			registry:    s.upstreamOrigin,
			authScope:   authScope,
			pkg:         pkg,
			tarballFile: file,
		}, err, attemptSeq)
		s.writeUpstreamError(w, err)
		return
	}

	vm, ok := findVersionByTarballFile(meta, file)
	if !ok && meta.fromDiskFresh {
		// A newly published release may not yet appear in a fresh disk-cached
		// packument: revalidate upstream before returning 404.
		if refreshed, refErr := s.refreshSecurityPackument(r.Context(), pkg, r.Header); refErr == nil {
			meta = refreshed
			vm, ok = findVersionByTarballFile(meta, file)
		}
	}
	if !ok {
		nfErr := &httpStatusError{
			code: http.StatusNotFound,
			msg:  fmt.Sprintf("tarball %q not found for %s", file, pkg),
		}
		s.recordRunRefusal(artifactIdentity{
			registry:    s.upstreamOrigin,
			authScope:   authScope,
			pkg:         pkg,
			tarballFile: file,
		}, nfErr, attemptSeq)
		s.writeUpstreamError(w, nfErr)
		return
	}

	s.recordTarballRequest(pkg, "", vm.version)
	tarballID := artifactIdentity{
		registry:    s.upstreamOrigin,
		authScope:   authScope,
		pkg:         pkg,
		version:     vm.version,
		tarballFile: file,
		integrity:   vm.integrity,
		shasum:      vm.shasum,
	}

	authHeaders := s.cloneAuthHeaders(r.Header)
	delivered := r.Method != http.MethodHead

	// Fast-path CAS check before singleflight when we can identify the stored SHA-512.
	if cachedSHA := s.lookupCachedSHA512(pkg, vm); cachedSHA != "" {
		res, hit, err := s.tryServeFromCAS(r.Context(), pkg, vm, cachedSHA, meta, authHeaders, authScope, true)
		if err != nil {
			s.recordRunRefusal(tarballID, err, attemptSeq)
			s.writeUpstreamError(w, err)
			return
		}
		if hit {
			s.metrics.cacheHits.Add(1)
			s.telemetry.tarballCacheHits.Add(1)
			s.incrementDecisionMetric(res.decision.Decision)
			if err := s.writeTarballResponse(w, r, res); err != nil {
				s.recordRunRefusal(tarballID, err, attemptSeq)
				return
			}
			if delivered && res.decision.Decision != model.DecisionQuarantine && s.cfg.TrackRunSummary && isAnonymousPublicRequest(r.Header) {
				if baseURL, err := s.resolveBaseURL(r); err == nil {
					s.rememberServedPublicLockfileBinding(baseURL, meta.name, vm)
				}
			}
			s.recordRunEvent(res, vm, authScope, file, delivered, attemptSeq)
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
		s.recordRunRefusal(tarballID, err, attemptSeq)
		s.writeUpstreamError(w, err)
		return
	}

	res := val.(tarballEvalResult)
	s.incrementDecisionMetric(res.decision.Decision)
	if err := s.writeTarballResponse(w, r, res); err != nil {
		s.recordRunRefusal(tarballID, err, attemptSeq)
		return
	}
	if delivered && res.decision.Decision != model.DecisionQuarantine && s.cfg.TrackRunSummary && isAnonymousPublicRequest(r.Header) {
		if baseURL, err := s.resolveBaseURL(r); err == nil {
			s.rememberServedPublicLockfileBinding(baseURL, meta.name, vm)
		}
	}
	s.recordRunEvent(res, vm, authScope, file, delivered, attemptSeq)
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
	b.WriteString("# HELP douse_requests_total Total registry requests served.\n")
	b.WriteString("# TYPE douse_requests_total counter\n")
	fmt.Fprintf(&b, "douse_requests_total %d\n", m.RequestsTotal)
	b.WriteString("# HELP douse_cache_hits_total Total CAS tarball cache hits.\n")
	b.WriteString("# TYPE douse_cache_hits_total counter\n")
	fmt.Fprintf(&b, "douse_cache_hits_total %d\n", m.CacheHits)
	b.WriteString("# HELP douse_decisions_total Policy decisions emitted by verdict.\n")
	b.WriteString("# TYPE douse_decisions_total counter\n")
	fmt.Fprintf(&b, "douse_decisions_total{decision=\"ALLOW_FAST_LANE\"} %d\n", m.FastLaneAllows)
	fmt.Fprintf(&b, "douse_decisions_total{decision=\"ALLOW_WARN\"} %d\n", m.Warns)
	fmt.Fprintf(&b, "douse_decisions_total{decision=\"ALLOW_APPROVED\"} %d\n", m.Approvals)
	fmt.Fprintf(&b, "douse_decisions_total{decision=\"QUARANTINE\"} %d\n", m.Quarantines)
	b.WriteString("# HELP douse_upstream_fetches_total Upstream tarball fetches initiated.\n")
	b.WriteString("# TYPE douse_upstream_fetches_total counter\n")
	fmt.Fprintf(&b, "douse_upstream_fetches_total %d\n", m.UpstreamFetches)
	b.WriteString("# HELP douse_singleflight_shared_total Requests coalesced onto an in-flight singleflight call.\n")
	b.WriteString("# TYPE douse_singleflight_shared_total counter\n")
	fmt.Fprintf(&b, "douse_singleflight_shared_total %d\n", m.SingleflightShared)
	b.WriteString("# HELP douse_prev_fetch_errors_total Predecessor baseline fetch failures.\n")
	b.WriteString("# TYPE douse_prev_fetch_errors_total counter\n")
	fmt.Fprintf(&b, "douse_prev_fetch_errors_total %d\n", m.PrevFetchErrors)
	b.WriteString("# HELP douse_osv_lookup_errors_total OSV advisory lookups that got no answer, for requested versions and for the baseline candidates, continuity anchors and aged releases their verdicts depend on.\n")
	b.WriteString("# TYPE douse_osv_lookup_errors_total counter\n")
	fmt.Fprintf(&b, "douse_osv_lookup_errors_total %d\n", m.OSVLookupErrors)
	b.WriteString("# HELP douse_audit_sink_sent_total Hash-chained audit events delivered to the external audit sink.\n")
	b.WriteString("# TYPE douse_audit_sink_sent_total counter\n")
	fmt.Fprintf(&b, "douse_audit_sink_sent_total %d\n", m.AuditSinkSent)
	b.WriteString("# HELP douse_audit_sink_dropped_total Audit events dropped because the external audit sink queue was full or closed.\n")
	b.WriteString("# TYPE douse_audit_sink_dropped_total counter\n")
	fmt.Fprintf(&b, "douse_audit_sink_dropped_total %d\n", m.AuditSinkDropped)
	b.WriteString("# HELP douse_audit_sink_errors_total External audit sink delivery failures after retries.\n")
	b.WriteString("# TYPE douse_audit_sink_errors_total counter\n")
	fmt.Fprintf(&b, "douse_audit_sink_errors_total %d\n", m.AuditSinkErrors)
	b.WriteString("# HELP douse_refused_requests_total Requests refused because a web page made them or, on a loopback listener, their Host was not a loopback name.\n")
	b.WriteString("# TYPE douse_refused_requests_total counter\n")
	fmt.Fprintf(&b, "douse_refused_requests_total %d\n", m.RefusedRequests)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, b.String())
	}
}

func (s *Server) maxPackumentOutputBytes(rawLen int) int64 {
	maxPack := s.cfg.MaxPackumentBytes
	if maxPack <= 0 {
		maxPack = defaultMaxPackumentBytes
	}
	// Bound both absolute output size (MaxPackumentBytes + bounded headroom)
	// and relative expansion (4x input + 64 KiB) so adversarial tiny-version
	// packuments cannot amplify memory past the proxy budget.
	absLimit := maxPack + min(maxPack/8, 4<<20)
	relLimit := int64(rawLen)*4 + 64<<10
	return min(absLimit, relLimit)
}

func (s *Server) resolveBaseURL(r *http.Request) (string, error) {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL, nil
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if s.cfg.TrustProxyHeaders {
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			first, _, _ := strings.Cut(proto, ",")
			switch strings.ToLower(strings.TrimSpace(first)) {
			case "http":
				scheme = "http"
			case "https":
				scheme = "https"
			}
		}
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = strings.TrimSpace(s.cfg.ListenAddr)
		if strings.HasPrefix(host, ":") {
			host = "127.0.0.1" + host
		}
	}
	if err := validateOriginHost(host); err != nil {
		return "", err
	}
	return scheme + "://" + host, nil
}

func validateOriginHost(host string) error {
	if host == "" {
		return errors.New("invalid Host header: empty host")
	}
	if len(host) > maxOriginHostLen {
		return fmt.Errorf("invalid Host header: length %d exceeds %d byte limit", len(host), maxOriginHostLen)
	}
	if strings.HasSuffix(host, ":") {
		return errors.New("invalid Host header: empty port")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return errors.New("invalid Host header: disallowed character")
		}
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" || u.Host != host {
		return errors.New("invalid Host header")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("invalid Host header: invalid port")
		}
	}
	return nil
}

func (s *Server) writeUpstreamError(w http.ResponseWriter, err error) {
	var se *httpStatusError
	if errors.As(err, &se) {
		writeJSONError(w, se.code, se.msg)
		return
	}
	var pe *singleflight.PanicError
	if errors.As(err, &pe) {
		s.logger.Error("recovered panic during upstream request",
			"panic", pe.Value,
			"stack", string(pe.Stack),
		)
		writeJSONError(w, http.StatusBadGateway, "internal proxy error while processing package")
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
