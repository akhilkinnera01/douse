package proxy

import (
	"io"
	"math"
	"sync/atomic"
	"time"
)

// RunTelemetry captures lock-free request counts, byte volumes, and cumulative
// per-stage durations observed by a proxy Server. Stage durations sum wall time
// spent inside each stage across concurrent request goroutines so callers can
// attribute both cold and warm latency accurately without perturbing hot paths.
type RunTelemetry struct {
	StartupVerifyAuditMs float64 `json:"startup_verify_audit_ms"`
	StartupSeedStateMs   float64 `json:"startup_seed_state_ms"`

	PackumentRequests         int64 `json:"packument_requests"`
	PackumentCacheHits        int64 `json:"packument_cache_hits"`
	PackumentDiskHits         int64 `json:"packument_disk_hits"`
	PackumentRevalidated      int64 `json:"packument_revalidated"`
	PackumentUpstreamFetches  int64 `json:"packument_upstream_fetches"`
	SecurityPackumentFetches  int64 `json:"security_packument_fetches"`
	TarballRequests           int64 `json:"tarball_requests"`
	TarballCacheHits          int64 `json:"tarball_cache_hits"`
	TarballUpstreamFetches    int64 `json:"tarball_upstream_fetches"`
	PredecessorTarballFetches int64 `json:"predecessor_tarball_fetches"`
	OSVTargetLookups          int64 `json:"osv_target_lookups"`
	OSVBaselineLookups        int64 `json:"osv_baseline_lookups"`
	OSVHTTPRequests           int64 `json:"osv_http_requests"`
	OSVCacheHits              int64 `json:"osv_cache_hits"`

	PackumentUpstreamBytes int64 `json:"packument_upstream_bytes"`
	SecurityPackumentBytes int64 `json:"security_packument_bytes"`
	PackumentResponseBytes int64 `json:"packument_response_bytes"`
	TarballUpstreamBytes   int64 `json:"tarball_upstream_bytes"`
	TarballResponseBytes   int64 `json:"tarball_response_bytes"`

	PackumentFetchMs       float64 `json:"packument_fetch_ms"`
	SecurityPackumentMs    float64 `json:"security_packument_ms"`
	PackumentRewriteMs     float64 `json:"packument_rewrite_ms"`
	CASLookupVerifyMs      float64 `json:"cas_lookup_verify_ms"`
	TarballUpstreamFetchMs float64 `json:"tarball_upstream_fetch_ms"`
	TarballInspectMs       float64 `json:"tarball_inspect_ms"`
	PredecessorBaselineMs  float64 `json:"predecessor_baseline_ms"`
	OSVTargetWaitMs        float64 `json:"osv_target_wait_ms"`
	OSVBaselineWaitMs      float64 `json:"osv_baseline_wait_ms"`
	PolicyEvalMs           float64 `json:"policy_eval_ms"`
	StoreAuditWriteMs      float64 `json:"store_audit_write_ms"`
	StoreDecisionWriteMs   float64 `json:"store_decision_write_ms"`
	StoreCASCommitMs       float64 `json:"store_cas_commit_ms"`
	TarballDeliverMs       float64 `json:"tarball_deliver_ms"`
}

type proxyTelemetryCounters struct {
	startupVerifyAuditNs atomic.Int64
	startupSeedStateNs   atomic.Int64

	packumentRequests         atomic.Int64
	packumentCacheHits        atomic.Int64
	packumentDiskHits         atomic.Int64
	packumentRevalidated      atomic.Int64
	packumentUpstreamFetches  atomic.Int64
	securityPackumentFetches  atomic.Int64
	tarballRequests           atomic.Int64
	tarballCacheHits          atomic.Int64
	tarballUpstreamFetches    atomic.Int64
	predecessorTarballFetches atomic.Int64
	osvTargetLookups          atomic.Int64
	osvBaselineLookups        atomic.Int64

	packumentUpstreamBytes atomic.Int64
	securityPackumentBytes atomic.Int64
	packumentResponseBytes atomic.Int64
	tarballUpstreamBytes   atomic.Int64
	tarballResponseBytes   atomic.Int64

	packumentFetchNs       atomic.Int64
	securityPackumentNs    atomic.Int64
	packumentRewriteNs     atomic.Int64
	casLookupVerifyNs      atomic.Int64
	tarballUpstreamFetchNs atomic.Int64
	tarballInspectNs       atomic.Int64
	predecessorBaselineNs  atomic.Int64
	osvTargetWaitNs        atomic.Int64
	osvBaselineWaitNs      atomic.Int64
	policyEvalNs           atomic.Int64
	storeAuditWriteNs      atomic.Int64
	storeDecisionWriteNs   atomic.Int64
	storeCASCommitNs       atomic.Int64
	tarballDeliverNs       atomic.Int64
}

func nsToMs(ns int64) float64 {
	return math.Round(float64(ns)/1e3) / 1e3
}

func addElapsedNs(counter *atomic.Int64, start time.Time) {
	counter.Add(time.Since(start).Nanoseconds())
}

// Telemetry returns a point-in-time snapshot of request counts, byte volumes,
// and cumulative per-stage timings observed by the proxy server.
func (s *Server) Telemetry() RunTelemetry {
	osvHTTP, osvHits := s.cfg.OSVClient.Stats()
	t := &s.telemetry
	return RunTelemetry{
		StartupVerifyAuditMs:      nsToMs(t.startupVerifyAuditNs.Load()),
		StartupSeedStateMs:        nsToMs(t.startupSeedStateNs.Load()),
		PackumentRequests:         t.packumentRequests.Load(),
		PackumentCacheHits:        t.packumentCacheHits.Load(),
		PackumentDiskHits:         t.packumentDiskHits.Load(),
		PackumentRevalidated:      t.packumentRevalidated.Load(),
		PackumentUpstreamFetches:  t.packumentUpstreamFetches.Load(),
		SecurityPackumentFetches:  t.securityPackumentFetches.Load(),
		TarballRequests:           t.tarballRequests.Load(),
		TarballCacheHits:          t.tarballCacheHits.Load(),
		TarballUpstreamFetches:    t.tarballUpstreamFetches.Load(),
		PredecessorTarballFetches: t.predecessorTarballFetches.Load(),
		OSVTargetLookups:          t.osvTargetLookups.Load(),
		OSVBaselineLookups:        t.osvBaselineLookups.Load(),
		OSVHTTPRequests:           osvHTTP,
		OSVCacheHits:              osvHits,
		PackumentUpstreamBytes:    t.packumentUpstreamBytes.Load(),
		SecurityPackumentBytes:    t.securityPackumentBytes.Load(),
		PackumentResponseBytes:    t.packumentResponseBytes.Load(),
		TarballUpstreamBytes:      t.tarballUpstreamBytes.Load(),
		TarballResponseBytes:      t.tarballResponseBytes.Load(),
		PackumentFetchMs:          nsToMs(t.packumentFetchNs.Load()),
		SecurityPackumentMs:       nsToMs(t.securityPackumentNs.Load()),
		PackumentRewriteMs:        nsToMs(t.packumentRewriteNs.Load()),
		CASLookupVerifyMs:         nsToMs(t.casLookupVerifyNs.Load()),
		TarballUpstreamFetchMs:    nsToMs(t.tarballUpstreamFetchNs.Load()),
		TarballInspectMs:          nsToMs(t.tarballInspectNs.Load()),
		PredecessorBaselineMs:     nsToMs(t.predecessorBaselineNs.Load()),
		OSVTargetWaitMs:           nsToMs(t.osvTargetWaitNs.Load()),
		OSVBaselineWaitMs:         nsToMs(t.osvBaselineWaitNs.Load()),
		PolicyEvalMs:              nsToMs(t.policyEvalNs.Load()),
		StoreAuditWriteMs:         nsToMs(t.storeAuditWriteNs.Load()),
		StoreDecisionWriteMs:      nsToMs(t.storeDecisionWriteNs.Load()),
		StoreCASCommitMs:          nsToMs(t.storeCASCommitNs.Load()),
		TarballDeliverMs:          nsToMs(t.tarballDeliverNs.Load()),
	}
}

type countingReader struct {
	r       io.Reader
	counter *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.counter != nil {
		c.counter.Add(int64(n))
	}
	return n, err
}
