package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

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
			s.flushAuditRepeats(false)
			if s.cfg.OSVClient != nil {
				_ = s.cfg.OSVClient.Flush()
			}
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
	keepOpen bool,
) (tarballEvalResult, bool, error) {
	casLookupStart := time.Now()
	hasTB, err := s.cfg.Store.HasTarball(sha512Hex)
	if err != nil || !hasTB {
		return tarballEvalResult{}, false, err
	}
	hasFP, err := s.cfg.Store.HasFingerprint(sha512Hex)
	if err != nil || !hasFP {
		return tarballEvalResult{}, false, err
	}

	fp, err := s.cfg.Store.GetFingerprint(sha512Hex)
	if err != nil {
		return tarballEvalResult{}, false, err
	}
	// Re-analyze if cached fingerprint was produced by an older analyzer revision
	// or built with flow_diff off while flow_diff is now active, or if it lacks
	// the tarball's install manifest that the registry's is reconciled with.
	if !s.fingerprintUsable(fp) || fp.InstallManifest == nil {
		return tarballEvalResult{}, false, nil
	}

	// Enforce upstream archive download entitlement before reading or serving
	// shared CAS bytes whenever the caller sent credentials, the artifact was
	// originally fetched under authentication, the tarball URL is outside the
	// canonical public npm origin, or strict warm-cache auth checks are
	// configured. This keeps warm-hit authorization identical to cold fetches
	// on registries that separate metadata permissions from download permissions.
	if s.requiresWarmTarballAuth(pkg, vm, authScope) || fp.AuthGated || s.cfg.VerifyWarmCacheAuth {
		if err := s.verifyTarballDownloadAuth(ctx, pkg, vm.version, vm.tarballURL, authHeaders); err != nil {
			return tarballEvalResult{}, false, err
		}
	}

	// Stream-verify the cached tarball from disk using a bounded 32 KiB buffer
	// so warm hits never retain full 48 MiB archives in heap memory.
	f, size, err := s.cfg.Store.OpenTarball(sha512Hex)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return tarballEvalResult{}, false, nil
		}
		return tarballEvalResult{}, false, err
	}
	closeFile := true
	defer func() {
		if closeFile {
			_ = f.Close()
		}
	}()
	// Always verify the cached bytes against the current packument's authoritative
	// integrity/shasum so fail-closed integrity holds identically on warm CAS hits.
	verifiedSHA, verifiedSize, err := verifyTarballIntegrityReader(f, vm, s.cfg.FailMode == FailClosed)
	if err != nil {
		// A cached file that no longer hashes to its own name was damaged on
		// disk. Remove it and treat the request as a cache miss, so that the
		// archive is fetched, inspected and stored again, rather than failing
		// every request for this version. An intact file that does not match
		// the packument is a metadata conflict and still fails closed.
		closeFile = false
		_ = f.Close()
		if removed, rmErr := s.cfg.Store.RemoveTarballIfDamaged(sha512Hex); rmErr == nil && removed {
			s.logger.Warn("removed a damaged cached tarball", "pkg", pkg, "version", vm.version, "sha512", sha512Hex)
			return tarballEvalResult{}, false, nil
		}
		return tarballEvalResult{}, false, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("warm cache integrity verification failed for %s@%s: %v", pkg, vm.version, err),
		}
	}
	if verifiedSHA != sha512Hex || verifiedSize != size {
		return tarballEvalResult{}, false, nil
	}
	if !keepOpen {
		closeFile = false
		_ = f.Close()
		f = nil
	}

	// Enforce fail-closed manifest identity parity on warm CAS hits so a shared
	// digest cannot serve an archive whose embedded package.json name or version
	// differs from the requested package@version.
	if s.cfg.FailMode == FailClosed {
		if err := validateManifestIdentityFields(pkg, vm.version, fp.HasManifest, fp.ManifestName, fp.ManifestVersion); err != nil {
			return tarballEvalResult{}, false, &httpStatusError{
				code: http.StatusUnprocessableEntity,
				msg:  fmt.Sprintf("manifest identity check failed for %s@%s: %v", pkg, vm.version, err),
			}
		}
	}
	addElapsedNs(&s.telemetry.casLookupVerifyNs, casLookupStart)

	start := time.Now()
	setStage, stopSlow := s.startSlowCheckTimer(pkg, vm.version, "checking release history")
	defer stopSlow()
	// A cached tarball was clean when it was stored, but OSV can flag the
	// version later, so every cache hit asks again (through the client cache).
	osvResult := s.startTargetLookup(ctx, pkg, vm.version)
	prevStart := time.Now()
	prevFP, baselineSource, baselineOSV, err := s.ensurePrevFingerprint(ctx, pkg, vm.version, meta, authHeaders, authScope)
	addElapsedNs(&s.telemetry.predecessorBaselineNs, prevStart)
	if err != nil {
		if refusal := refuseUncheckedBaseline(pkg, vm.version, err); refusal != nil {
			return tarballEvalResult{}, false, refusal
		}
		s.logger.Warn("predecessor baseline fetch failed", "pkg", pkg, "version", vm.version, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, false, &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("predecessor baseline unavailable for %s@%s (fail-closed): %v", pkg, vm.version, err),
			}
		}
		prevFP = nil
		baselineSource = "none"
		baselineOSV = ""
	}
	fpCopy := *fp
	// Bind cached fingerprint identity to the requested package@version so two
	// identities sharing a SHA-512 cannot evade blocklists or policy rules.
	fpCopy.Package = pkg
	fpCopy.Version = vm.version
	fpCopy.SHA512 = verifiedSHA
	delta := ComputeFullDelta(prevFP, &fpCopy)
	reconcileRegistryManifest(&delta, vm.manifest, &fpCopy)
	s.enrichWarnedFlowBaseline(&delta, fpCopy, prevFP, meta)
	setStage("checking dependency history")
	depHistStart := time.Now()
	if err := s.checkDependencyHistory(ctx, &delta, &fpCopy, authHeaders); err != nil {
		addElapsedNs(&s.telemetry.predecessorBaselineNs, depHistStart)
		return tarballEvalResult{}, false, err
	}
	addElapsedNs(&s.telemetry.predecessorBaselineNs, depHistStart)
	setStage("checking advisories")
	osvWaitStart := time.Now()
	advRes := <-osvResult
	addElapsedNs(&s.telemetry.osvTargetWaitNs, osvWaitStart)
	if err := s.applyTargetAdvisories(pkg, vm.version, advRes, &delta); err != nil {
		return tarballEvalResult{}, false, err
	}
	delta.LatencyMs = elapsedMs(start)
	if prevFP == nil {
		setStage("checking release history")
		agedStart := time.Now()
		established, err := s.hasAgedRelease(ctx, pkg, vm.version, meta)
		addElapsedNs(&s.telemetry.predecessorBaselineNs, agedStart)
		if err != nil {
			if refusal := refuseUncheckedBaseline(pkg, vm.version, err); refusal != nil {
				err = refusal
			}
			return tarballEvalResult{}, false, err
		}
		delta.Established = established
		if established {
			baselineSource = baselineUnverified
		}
	}

	approval, err := s.approvals.Resolve(pkg, vm.version, fpCopy.SHA512)
	if err != nil {
		return tarballEvalResult{}, false, err
	}

	// For a zero-delta update the engine asks OSV about prevFP to tell a
	// remediated CVE from one that persists. A cache hit runs on the
	// request's own context, so give the engine the detached context that
	// startTargetLookup and baselineMalware use: a client that hangs up must
	// not cut that lookup short and change what is recorded. The cold path
	// calls the engine on a detached context already.
	decision, err := s.decideTarget(context.WithoutCancel(ctx), delta, fpCopy, prevFP, approval, baselineSource, baselineOSV, true, advRes.fromCache)
	if err != nil {
		return tarballEvalResult{}, false, err
	}

	if decision.Decision == model.DecisionQuarantine {
		return tarballEvalResult{
			decision:       decision,
			baselineSource: baselineSource,
			baselineOSV:    baselineOSV,
			cacheHit:       true,
		}, true, nil
	}
	if f != nil {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return tarballEvalResult{}, false, err
		}
		closeFile = false
	}
	return tarballEvalResult{
		decision:       decision,
		tarballSHA512:  verifiedSHA,
		tarballSize:    verifiedSize,
		baselineSource: baselineSource,
		baselineOSV:    baselineOSV,
		cacheHit:       true,
		file:           f,
	}, true, nil
}

// ValidateTarballManifestIdentity verifies that an inspected tarball carries a
// package.json whose name and version match the expected package and version.
func ValidateTarballManifestIdentity(pkg, ver string, res *tarball.Result) error {
	return validateTarballManifestIdentity(pkg, ver, res)
}

func validateTarballManifestIdentity(pkg, ver string, res *tarball.Result) error {
	if res == nil {
		return validateManifestIdentityFields(pkg, ver, false, "", "")
	}
	return validateManifestIdentityFields(pkg, ver, res.HasPackage, res.PackageJSON.Name, res.PackageJSON.Version)
}

func validateManifestIdentityFields(pkg, ver string, hasPkg bool, rawName, rawVer string) error {
	if !hasPkg {
		return errors.New("tarball missing required package.json manifest")
	}
	gotName := strings.TrimSpace(rawName)
	wantName := strings.TrimSpace(pkg)
	if gotName == "" || !strings.EqualFold(gotName, wantName) {
		return fmt.Errorf("package.json name %q does not match requested package %q", gotName, wantName)
	}
	gotVer := strings.TrimPrefix(strings.TrimSpace(rawVer), "v")
	wantVer := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if gotVer == "" || gotVer != wantVer {
		return fmt.Errorf("package.json version %q does not match requested version %q", rawVer, ver)
	}
	return nil
}

// verifyTarballDownloadAuth confirms with upstream that the caller is entitled
// to download tarURL before serving shared CAS bytes on a warm hit. It probes
// with HEAD first and falls back to GET with Range: bytes=0-0 when upstream
// rejects HEAD (405/501) or returns 403 on a query-signed URL (such as an
// S3/GCS GET-only presigned redirect).
func (s *Server) verifyTarballDownloadAuth(
	ctx context.Context,
	pkg, ver, tarURL string,
	authHeaders http.Header,
) error {
	if tarURL == "" {
		return &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream packument missing tarball URL for %s@%s", pkg, ver),
		}
	}
	if err := s.validateTarballURL(tarURL); err != nil {
		return &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("disallowed tarball URL for %s@%s: %v", pkg, ver, err),
		}
	}
	releaseSlot, err := s.acquireFetchSlot(ctx)
	if err != nil {
		return &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy fetch concurrency saturated for %s@%s: %v", pkg, ver, err),
		}
	}
	defer releaseSlot()

	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()

	status, hasQuery, err := s.probeTarballAuth(reqCtx, http.MethodHead, tarURL, authHeaders, false)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNoContent {
		return nil
	}
	if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented || (status == http.StatusForbidden && hasQuery) {
		status, _, err = s.probeTarballAuth(reqCtx, http.MethodGet, tarURL, authHeaders, true)
		if err != nil {
			return err
		}
		if status == http.StatusOK || status == http.StatusPartialContent {
			return nil
		}
	}
	if status == http.StatusNotFound {
		return &httpStatusError{
			code: http.StatusNotFound,
			msg:  "package or tarball not found upstream",
		}
	}
	return &httpStatusError{
		code: http.StatusBadGateway,
		msg:  fmt.Sprintf("upstream returned HTTP %d", status),
	}
}

func (s *Server) probeTarballAuth(
	ctx context.Context,
	method, targetURL string,
	inHeaders http.Header,
	rangeFirstByte bool,
) (int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return 0, false, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("build upstream auth probe: %v", err),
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
	if rangeFirstByte {
		req.Header.Set("Range", "bytes=0-0")
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "douse-proxy/0.10")
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, false, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream auth probe failed: %v", err),
		}
	}
	defer resp.Body.Close()

	// Drain small responses so keep-alive connections can be reused, but
	// close without draining if a server ignored Range and returned a full 200.
	if method == http.MethodHead || resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}
	hasQuery := resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.RawQuery != ""
	return resp.StatusCode, hasQuery, nil
}

func (s *Server) skipFlowSummary() bool {
	return s.cfg.Engine != nil && s.cfg.Engine.FlowDiffMode() == flowdiff.ModeOff
}

// fingerprintUsable reports whether a cached fingerprint is fresh for the
// current analyzer revision and flow-diff configuration. A fingerprint cached
// while flow_diff was off (FlowSkipped) is refreshed when flow_diff is later
// enabled so shadow/warn/enforce never silently drop destination comparisons.
func (s *Server) fingerprintUsable(fp *model.Fingerprint) bool {
	if fp == nil || fp.AnalyzerVersion != capability.AnalyzerVersion {
		return false
	}
	if fp.FlowSkipped && !s.skipFlowSummary() {
		return false
	}
	return true
}

func (s *Server) fingerprintFromTarballResult(pkg, ver, sha512Hex string, res *tarball.Result) (model.Fingerprint, error) {
	return fingerprintFromTarballResultOpts(pkg, ver, sha512Hex, res, s.skipFlowSummary())
}

func fingerprintFromTarballResult(pkg, ver, sha512Hex string, res *tarball.Result) (model.Fingerprint, error) {
	return fingerprintFromTarballResultOpts(pkg, ver, sha512Hex, res, false)
}

func fingerprintFromTarballResultOpts(pkg, ver, sha512Hex string, res *tarball.Result, skipFlow bool) (model.Fingerprint, error) {
	fp, err := capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               sha512Hex,
		HasManifest:          res.HasPackage,
		ManifestName:         res.PackageJSON.Name,
		ManifestVersion:      res.PackageJSON.Version,
		HasPlatformTarget:    res.PackageJSON.HasPlatformTarget(),
		Scripts:              res.PackageJSON.Scripts,
		HasBindingGyp:        res.HasBindingGyp || res.PackageJSON.Gypfile,
		Files:                res.SourceFiles,
		FileTokenCounts:      res.FileTokenCounts,
		BinaryDigests:        res.BinaryDigests,
		ReachableFiles:       res.ReachableFiles,
		ExtraArtifacts:       res.MCPArtifacts,
		NativeBinaries:       res.NativeBinaries,
		WasmModules:          res.WasmModules,
		Dependencies:         res.PackageJSON.Dependencies,
		OptionalDependencies: res.PackageJSON.OptionalDependencies,
		PeerDependencies:     res.PackageJSON.PeerDependencies,
		SkipFlow:             skipFlow,
	})
	if err != nil {
		return fp, err
	}
	fp.InstallManifest = installManifestFromPackageJSON(res.PackageJSON)
	return fp, nil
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
		if res, hit, err := s.tryServeFromCAS(ctx, pkg, vm, cachedSHA, meta, authHeaders, authScope, false); err != nil {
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
	// Ask OSV about this exact version while the tarball downloads; the
	// answer is only needed at evaluation time.
	osvResult := s.startTargetLookup(ctx, pkg, vm.version)

	maxComp := s.cfg.TarballLimits.MaxCompressedBytes
	if maxComp <= 0 {
		maxComp = tarball.DefaultMaxCompressedBytes
	}
	// Each reservation and the fetch slot are also released by a deferred
	// call, so a panic cannot leak them. The singleflight turns a panic into an
	// error and the server keeps serving, but leaked bytes would stay reserved
	// for good, and as waiters are served in arrival order, a waiter that no
	// longer fits would hold up every request behind it. The explicit calls
	// below release earlier on the normal path; a second call does nothing.
	if err := s.inspectionRefusal(vm.integrity); err != nil {
		return tarballEvalResult{}, err
	}
	// Bound temporary files through evaluation. Predecessors have independent
	// slots so a target waiting for its baseline can always make progress.
	select {
	case s.targetStages <- struct{}{}:
		defer func() { <-s.targetStages }()
	case <-ctx.Done():
		return tarballEvalResult{}, &httpStatusError{code: http.StatusServiceUnavailable, msg: "inspection queue saturated"}
	}
	releaseSlot, err := s.acquireFetchSlot(ctx)
	if err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy fetch concurrency saturated for %s@%s: %v", pkg, vm.version, err),
		}
	}
	defer releaseSlot()

	start := time.Now()
	setStage, stopSlow := s.startSlowCheckTimer(pkg, vm.version, "inspecting package")
	defer stopSlow()
	s.metrics.upstreamFetches.Add(1)
	s.telemetry.tarballUpstreamFetches.Add(1)

	fetchStart := time.Now()
	archive, err := s.fetchUpstreamTarballStaged(ctx, pkg, vm, authHeaders, maxComp)
	addElapsedNs(&s.telemetry.tarballUpstreamFetchNs, fetchStart)
	releaseSlot()
	if err != nil {
		return tarballEvalResult{}, err
	}
	defer archive.Close()
	s.telemetry.tarballUpstreamBytes.Add(archive.Size())
	sha512Hex := archive.SHA512Hex()

	releaseInspect, err := s.reserveInspectionStaged(ctx, pkg, vm.version, sha512Hex, archive)
	if err != nil {
		return tarballEvalResult{}, err
	}
	defer releaseInspect()

	inspectStart := time.Now()
	res, err := s.inspectTarball(archive.Reader(), s.cfg.TarballLimits)
	if err != nil {
		addElapsedNs(&s.telemetry.tarballInspectNs, inspectStart)
		return tarballEvalResult{}, &httpStatusError{
			code: inspectionFailureStatus(err),
			msg:  fmt.Sprintf("tarball inspection failed for %s@%s: %v", pkg, vm.version, err),
		}
	}
	if s.cfg.FailMode == FailClosed {
		if err := validateTarballManifestIdentity(pkg, vm.version, res); err != nil {
			addElapsedNs(&s.telemetry.tarballInspectNs, inspectStart)
			return tarballEvalResult{}, &httpStatusError{
				code: http.StatusUnprocessableEntity,
				msg:  fmt.Sprintf("manifest identity check failed for %s@%s: %v", pkg, vm.version, err),
			}
		}
	}

	fp, err := s.fingerprintFromTarballResult(pkg, vm.version, sha512Hex, res)
	addElapsedNs(&s.telemetry.tarballInspectNs, inspectStart)
	if err != nil {
		s.rememberLimit(sha512Hex, err)
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusUnprocessableEntity,
			msg:  fmt.Sprintf("tarball inspection failed for %s@%s: %v", pkg, vm.version, err),
		}
	}
	fp.PublishedAt = vm.publishedAt
	if s.requiresWarmTarballAuth(pkg, vm, authScope) {
		fp.AuthGated = true
	}
	// Release the inspection budget before fetching the predecessor so primary
	// and predecessor work share the budget without deadlock.
	releaseInspect()

	setStage("checking release history")
	prevStart := time.Now()
	prevFP, baselineSource, baselineOSV, err := s.ensurePrevFingerprint(ctx, pkg, vm.version, meta, authHeaders, authScope)
	addElapsedNs(&s.telemetry.predecessorBaselineNs, prevStart)
	if err != nil {
		if refusal := refuseUncheckedBaseline(pkg, vm.version, err); refusal != nil {
			return tarballEvalResult{}, refusal
		}
		s.logger.Warn("predecessor baseline fetch failed", "pkg", pkg, "version", vm.version, "fail_mode", s.cfg.FailMode, "error", err)
		if s.cfg.FailMode == FailClosed {
			return tarballEvalResult{}, &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("predecessor baseline unavailable for %s@%s (fail-closed): %v", pkg, vm.version, err),
			}
		}
		prevFP = nil
		baselineSource = "none"
		baselineOSV = ""
	}
	delta := ComputeFullDelta(prevFP, &fp)
	reconcileRegistryManifest(&delta, vm.manifest, &fp)
	s.enrichWarnedFlowBaseline(&delta, fp, prevFP, meta)
	setStage("checking dependency history")
	depHistStart := time.Now()
	if err := s.checkDependencyHistory(ctx, &delta, &fp, authHeaders); err != nil {
		addElapsedNs(&s.telemetry.predecessorBaselineNs, depHistStart)
		return tarballEvalResult{}, err
	}
	addElapsedNs(&s.telemetry.predecessorBaselineNs, depHistStart)
	setStage("checking advisories")
	osvWaitStart := time.Now()
	advRes := <-osvResult
	addElapsedNs(&s.telemetry.osvTargetWaitNs, osvWaitStart)
	if err := s.applyTargetAdvisories(pkg, vm.version, advRes, &delta); err != nil {
		return tarballEvalResult{}, err
	}
	delta.LatencyMs = elapsedMs(start)
	if prevFP == nil {
		setStage("checking release history")
		agedStart := time.Now()
		established, err := s.hasAgedRelease(ctx, pkg, vm.version, meta)
		addElapsedNs(&s.telemetry.predecessorBaselineNs, agedStart)
		if err != nil {
			if refusal := refuseUncheckedBaseline(pkg, vm.version, err); refusal != nil {
				err = refusal
			}
			return tarballEvalResult{}, err
		}
		delta.Established = established
		if established {
			baselineSource = baselineUnverified
		}
	}

	approval, err := s.approvals.Resolve(pkg, vm.version, fp.SHA512)
	if err != nil {
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("read approval state: %v", err),
		}
	}

	decision, err := s.decideTarget(ctx, delta, fp, prevFP, approval, baselineSource, baselineOSV, false, advRes.fromCache)
	if err != nil {
		return tarballEvalResult{}, err
	}

	if decision.Decision == model.DecisionQuarantine {
		return tarballEvalResult{
			decision:       decision,
			baselineSource: baselineSource,
			baselineOSV:    baselineOSV,
		}, nil
	}

	// Only persist approved/allowed tarballs and fingerprints to CAS so
	// quarantined artifacts are never cached or indexed as safe predecessors.
	// Stream the verified staged archive directly into CAS using a bounded
	// 32 KiB buffer so cold responses never reload or retain full archives in heap.
	casCommitStart := time.Now()
	if _, _, err := s.cfg.Store.PutTarballFromReader(sha512Hex, archive.Reader()); err != nil {
		addElapsedNs(&s.telemetry.storeCASCommitNs, casCommitStart)
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("persist tarball in CAS: %v", err),
		}
	}
	if err := s.cfg.Store.PutFingerprint(fp); err != nil {
		addElapsedNs(&s.telemetry.storeCASCommitNs, casCommitStart)
		return tarballEvalResult{}, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("persist fingerprint in CAS: %v", err),
		}
	}
	addElapsedNs(&s.telemetry.storeCASCommitNs, casCommitStart)

	return tarballEvalResult{
		decision:       decision,
		tarballSHA512:  sha512Hex,
		tarballSize:    archive.Size(),
		baselineSource: baselineSource,
		baselineOSV:    baselineOSV,
	}, nil
}

// fetchUpstreamTarballStaged streams an upstream tarball through single-pass
// integrity verification and hybrid 1 MiB spill-to-disk staging so large
// archives never sit in Go heap.
func (s *Server) fetchUpstreamTarballStaged(
	ctx context.Context,
	pkg string,
	vm versionMeta,
	inHeaders http.Header,
	maxBytes int64,
) (*StagedTarball, error) {
	parsedTarget, err := url.Parse(strings.TrimSpace(vm.tarballURL))
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("invalid upstream URL: %v", err),
		}
	}
	if err := s.egress.validateURL(parsedTarget, false); err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  err.Error(),
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, vm.tarballURL, nil)
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("build upstream request: %v", err),
		}
	}

	sameOrigin := s.isSameUpstreamOrigin(vm.tarballURL)
	for k, vals := range inHeaders {
		if shouldSkipForwardHeader(k, sameOrigin) {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "douse-proxy/0.10")
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &httpStatusError{
			code: http.StatusNotFound,
			msg:  "package or tarball not found upstream",
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode),
		}
	}

	staged, err := StageTarballFromReader(reqCtx, resp.Body, StageTarballOptions{
		Dir:               s.cfg.Store.BaseDir(),
		MaxBytes:          maxBytes,
		ContentLengthHint: resp.ContentLength,
		Budget:            s.memBudget,
		ExpectedSRI:       vm.integrity,
		ExpectedShasum:    vm.shasum,
		RequireIntegrity:  s.cfg.FailMode == FailClosed,
	})
	if err != nil {
		if errors.Is(err, ErrTarballBudgetWait) {
			return nil, &httpStatusError{
				code: http.StatusServiceUnavailable,
				msg:  fmt.Sprintf("proxy memory budget saturated for %s@%s: %v", pkg, vm.version, err),
			}
		}
		if errors.Is(err, store.ErrIntegrityMismatch) {
			return nil, &httpStatusError{
				code: http.StatusBadGateway,
				msg:  fmt.Sprintf("integrity verification failed for %s@%s: %v", pkg, vm.version, err),
			}
		}
		if errors.Is(err, ErrTarballTooLarge) {
			return nil, &httpStatusError{
				code: http.StatusBadGateway,
				msg:  fmt.Sprintf("upstream payload exceeds %d byte limit", maxBytes),
				err:  err,
			}
		}
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("read upstream response: %v", err),
		}
	}
	return staged, nil
}

func verifyTarballIntegrityReader(r io.Reader, vm versionMeta, requireIntegrity bool) (string, int64, error) {
	if strings.TrimSpace(vm.integrity) != "" {
		return store.VerifySRIReader(r, vm.integrity)
	}
	if strings.TrimSpace(vm.shasum) != "" {
		return store.VerifySHA1HexReader(r, vm.shasum)
	}
	if requireIntegrity {
		return "", 0, fmt.Errorf("%w: packument missing dist.integrity and dist.shasum (fail-closed)", store.ErrIntegrityMismatch)
	}
	return store.SHA512HexReader(r)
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

func packCacheKeyForUpstream(upstreamURL, pkg string, headers http.Header) string {
	scope := packumentScopeHashForUpstream(upstreamURL, headers)
	if scope == "anon" {
		return pkg
	}
	return pkg + "|auth:" + scope
}

func (s *Server) packCacheKey(pkg string, headers http.Header) string {
	if s == nil {
		return packCacheKeyForUpstream("", pkg, headers)
	}
	return packCacheKeyForUpstream(s.cfg.UpstreamURL, pkg, headers)
}

func (s *Server) canUseDiskPackumentCache(h http.Header) bool {
	return s != nil &&
		s.cfg.Store != nil &&
		s.isCanonicalPublicNPM() &&
		isAnonymousPublicRequest(h) &&
		s.authScopeForRequest(h) == "anon"
}

// packumentMetaFromCached rebuilds packument metadata from its disk cache
// entry. It fails when a version refers to an install manifest the entry
// does not hold, so that the caller refetches the packument rather than
// deciding without it.
func packumentMetaFromCached(c *store.CachedPackumentMeta) (*packumentMeta, error) {
	if c == nil {
		return nil, nil
	}
	manifests := make([]string, len(c.Manifests))
	var manifestBytes int64
	for i, raw := range c.Manifests {
		manifests[i] = string(raw)
		manifestBytes += int64(len(raw))
	}
	distTags := make(map[string]string, len(c.DistTags))
	for k, v := range c.DistTags {
		distTags[k] = v
	}
	versions := make(map[string]versionMeta, len(c.Versions))
	for _, cv := range c.Versions {
		var pub time.Time
		if cv.PublishedAt != 0 {
			pub = time.Unix(0, cv.PublishedAt).UTC()
		}
		manifest := ""
		if cv.Manifest != 0 {
			if cv.Manifest < 0 || cv.Manifest > len(manifests) {
				return nil, fmt.Errorf("proxy: cached packument %s: version %s refers to missing install manifest %d", c.Package, cv.Version, cv.Manifest)
			}
			manifest = manifests[cv.Manifest-1]
		}
		versions[cv.Version] = versionMeta{
			version:     cv.Version,
			tarballURL:  cv.TarballURL,
			tarballFile: cv.TarballFile,
			integrity:   cv.Integrity,
			shasum:      cv.Shasum,
			publishedAt: pub,
			manifest:    manifest,
		}
	}
	return &packumentMeta{
		name:          c.Package,
		distTags:      distTags,
		versions:      versions,
		hasTimeMap:    c.HasTimeMap,
		fetchedAt:     time.Now(),
		manifestBytes: manifestBytes,
	}, nil
}

func cachedFromPackumentMeta(origin, etag string, upstreamBytes int64, meta *packumentMeta) store.CachedPackumentMeta {
	versions := make([]store.CachedPackumentVersion, 0, len(meta.versions))
	var manifests []json.RawMessage
	manifestIndex := make(map[string]int)
	for _, vm := range meta.versions {
		var pub int64
		if !vm.publishedAt.IsZero() {
			pub = vm.publishedAt.UTC().UnixNano()
		}
		manifest := 0
		if vm.manifest != "" {
			manifest = manifestIndex[vm.manifest]
			if manifest == 0 {
				manifests = append(manifests, json.RawMessage(vm.manifest))
				manifest = len(manifests)
				manifestIndex[vm.manifest] = manifest
			}
		}
		versions = append(versions, store.CachedPackumentVersion{
			Version:     vm.version,
			TarballURL:  vm.tarballURL,
			TarballFile: vm.tarballFile,
			Integrity:   vm.integrity,
			Shasum:      vm.shasum,
			PublishedAt: pub,
			Manifest:    manifest,
		})
	}
	distTags := make(map[string]string, len(meta.distTags))
	for k, v := range meta.distTags {
		distTags[k] = v
	}
	// Never persist a locally quarantined dist-tags.latest rewrite into the
	// upstream ETag-bound disk cache; quarantine filtering is always applied
	// live against the current decision store on every response.
	if meta.rewroteLatest && meta.upstreamLatest != "" {
		distTags["latest"] = meta.upstreamLatest
	}
	return store.CachedPackumentMeta{
		UpstreamOrigin: origin,
		Package:        meta.name,
		ETag:           etag,
		UpstreamBytes:  upstreamBytes,
		HasTimeMap:     meta.hasTimeMap,
		DistTags:       distTags,
		Versions:       versions,
		Manifests:      manifests,
	}
}

func (s *Server) diskPackumentFresh(fetchedAt time.Time) bool {
	if s.cfg.PackumentDiskTTL <= 0 || fetchedAt.IsZero() {
		return false
	}
	now := time.Now()
	if fetchedAt.After(now) {
		return false
	}
	return now.Sub(fetchedAt) < s.cfg.PackumentDiskTTL
}

func (s *Server) refreshSecurityPackument(ctx context.Context, pkg string, reqHeaders http.Header) (*packumentMeta, error) {
	cacheKey := s.packCacheKey(pkg, reqHeaders)
	val, err, _ := s.sf.Do("packument-refresh:"+cacheKey, func() (any, error) {
		sfCtx, cancel := detachContextWithTimeout(ctx, s.cfg.UpstreamTimeout)
		defer cancel()

		upstreamURL := s.cfg.UpstreamURL + "/" + pkg
		headers := s.cloneFullPackumentHeaders(reqHeaders)
		allowDisk := s.canUseDiskPackumentCache(reqHeaders)

		meta, err := s.fetchSecurityPackumentStreamOpts(sfCtx, pkg, upstreamURL, headers, s.cfg.MaxPackumentBytes, allowDisk, false)
		if err != nil {
			return nil, err
		}
		meta.fullDocument = true
		s.putPackumentCache(cacheKey, meta)
		return meta, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*packumentMeta), nil
}

func (s *Server) getOrFetchPackument(ctx context.Context, pkg string, reqHeaders http.Header) (*packumentMeta, error) {
	cacheKey := s.packCacheKey(pkg, reqHeaders)
	if meta, ok := s.getSecurityPackumentCache(cacheKey); ok {
		return meta, nil
	}

	val, err, _ := s.sf.Do("packument:"+cacheKey, func() (any, error) {
		if meta, ok := s.getSecurityPackumentCache(cacheKey); ok {
			return meta, nil
		}
		sfCtx, cancel := detachContextWithTimeout(ctx, s.cfg.UpstreamTimeout)
		defer cancel()

		upstreamURL := s.cfg.UpstreamURL + "/" + pkg
		// Always request full packument metadata (Accept: application/json) for
		// douse's own security decisions regardless of what Accept header the
		// client sent, so abbreviated install-v1+json clients (e.g. pnpm) cannot
		// strip the `time` map and bypass the 72h continuity anchor.
		headers := s.cloneFullPackumentHeaders(reqHeaders)
		allowDisk := s.canUseDiskPackumentCache(reqHeaders)

		meta, err := s.fetchSecurityPackumentStream(sfCtx, pkg, upstreamURL, headers, s.cfg.MaxPackumentBytes, allowDisk)
		if err != nil {
			return nil, err
		}
		meta.fullDocument = true
		s.putPackumentCache(cacheKey, meta)
		return meta, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*packumentMeta), nil
}

// getSecurityPackumentCache returns cached metadata only if it can back a
// security decision: it has publish times, or douse requested the full
// document itself. Anything else, such as the abbreviated view a client asked
// for, counts as a miss, so the caller fetches the full document.
func (s *Server) getSecurityPackumentCache(key string) (*packumentMeta, bool) {
	meta, ok := s.getPackumentCache(key)
	if !ok || (!meta.hasTimeMap && !meta.fullDocument) {
		return nil, false
	}
	return meta, true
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
	if prev, ok := s.packCache[pkg]; ok {
		s.packCacheBytes -= prev.approxBytes
		delete(s.packCache, pkg)
	}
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
	exp := now.Add(s.cfg.PackumentTTL)
	if meta.fromDiskFresh && !meta.diskFetchedAt.IsZero() && s.cfg.PackumentDiskTTL > 0 {
		if diskExp := meta.diskFetchedAt.Add(s.cfg.PackumentDiskTTL); diskExp.Before(exp) {
			exp = diskExp
		}
	}
	s.packCache[pkg] = cachedPackument{
		meta:        meta,
		expiresAt:   exp,
		approxBytes: entryBytes,
	}
	s.packCacheBytes += entryBytes
}

func estimatePackumentBytes(meta *packumentMeta) int64 {
	if meta == nil {
		return 0
	}
	var total int64 = 128 + int64(len(meta.name)) + meta.manifestBytes
	for k, v := range meta.distTags {
		total += int64(len(k) + len(v) + 32)
	}
	for k, vm := range meta.versions {
		total += int64(len(k) + len(vm.version) + len(vm.tarballURL) + len(vm.integrity) + len(vm.shasum) + 112)
	}
	return total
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

// smallPackumentReservation returns the per-request metadataBudget reservation
// and raw body ceiling for the concurrent small-packument fast path. With the
// default 64 MiB metadataBudget, up to 16 concurrent small packuments (<=2 MiB
// raw each, covering >99% of npm manifests) run in parallel while strictly
// staying within the 64 MiB ceiling.
func (s *Server) smallPackumentReservation(maxBytes int64) (reserve int64, rawCap int64) {
	limit := s.metadataBudget.Limit()
	if limit <= 0 {
		return 0, maxBytes
	}
	reserve = min(int64(4<<20), max(int64(256<<10), limit/16))
	if reserve > limit {
		reserve = limit
	}
	rawCap = min(maxBytes, max(reserve/2, min(maxBytes, int64(256<<10))))
	if reserve >= maxBytes {
		rawCap = maxBytes
	}
	return reserve, rawCap
}

// escalateToLargePackumentBudget releases the caller's small metadataBudget
// slice before acquiring the single-slot largePackSem and the full
// packumentBudgetReservation so concurrent small and large packuments (both
// 200 OK streams and 304 disk-cache revalidations) can never deadlock.
func (s *Server) escalateToLargePackumentBudget(ctx context.Context, pkg string, releaseSmall func()) (func(), error) {
	if releaseSmall != nil {
		releaseSmall()
	}
	select {
	case s.largePackSem <- struct{}{}:
	case <-ctx.Done():
		return nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy large-packument queue saturated for %s: %v", pkg, ctx.Err()),
		}
	}
	var largeSemOnce sync.Once
	releaseLargeSem := func() { largeSemOnce.Do(func() { <-s.largePackSem }) }

	releaseFull, err := s.metadataBudget.Acquire(ctx, s.packumentBudgetReservation())
	if err != nil {
		releaseLargeSem()
		return nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy memory budget saturated for large packument %s: %v", pkg, err),
		}
	}
	var fullOnce sync.Once
	return func() {
		fullOnce.Do(func() {
			releaseFull()
			releaseLargeSem()
		})
	}, nil
}

// fetchSecurityPackumentStream streams a full upstream packument through a
// constant 32 KiB buffer, extracting only dist-tags, time, and
// versions[*].dist without buffering READMEs/descriptions or requiring the
// large-packument disk-spill path. When allowDisk is true (canonical public
// anonymous requests only), conditional ETag peeking and 304 disk
// decompression/decoding run strictly inside metadataBudget admission and
// enforce the current process's maxBytes ceiling.
func (s *Server) fetchSecurityPackumentStream(
	ctx context.Context,
	pkg, targetURL string,
	inHeaders http.Header,
	maxBytes int64,
	allowDisk bool,
) (*packumentMeta, error) {
	return s.fetchSecurityPackumentStreamOpts(ctx, pkg, targetURL, inHeaders, maxBytes, allowDisk, allowDisk)
}

func (s *Server) fetchSecurityPackumentStreamOpts(
	ctx context.Context,
	pkg, targetURL string,
	inHeaders http.Header,
	maxBytes int64,
	allowDisk bool,
	allowFreshDisk bool,
) (*packumentMeta, error) {
	parsedTarget, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("invalid upstream URL: %v", err),
		}
	}
	if err := s.egress.validateURL(parsedTarget, false); err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  err.Error(),
		}
	}

	smallReserve, rawCap := s.smallPackumentReservation(maxBytes)
	releaseSmall, err := s.metadataBudget.Acquire(ctx, smallReserve)
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy memory budget saturated for packument %s: %v", pkg, err),
		}
	}
	heldRelease := releaseSmall
	defer func() {
		if heldRelease != nil {
			heldRelease()
		}
	}()

	var diskHdr store.PackumentDiskHeader
	var hadDiskMeta bool
	if allowDisk && s.cfg.Store != nil {
		if hdr, ok := s.cfg.Store.PeekPackumentMetaHeader(s.upstreamOrigin, pkg, maxBytes); ok {
			diskHdr = hdr
			hadDiskMeta = true
		}
	}
	if hadDiskMeta && allowFreshDisk && s.diskPackumentFresh(diskHdr.FetchedAt) {
		readCap := rawCap
		if diskHdr.PayloadSize > rawCap {
			rs := heldRelease
			heldRelease = nil
			combinedRelease, escErr := s.escalateToLargePackumentBudget(ctx, pkg, rs)
			if escErr != nil {
				return nil, escErr
			}
			heldRelease = combinedRelease
			if maxBytes > 0 {
				readCap = max(maxBytes*2, int64(4096))
			} else {
				readCap = 0
			}
		}
		diskEntry, diskErr := s.cfg.Store.GetPackumentMeta(s.upstreamOrigin, pkg, maxBytes, readCap)
		var meta *packumentMeta
		if diskErr == nil {
			meta, diskErr = packumentMetaFromCached(diskEntry)
		}
		if diskErr != nil {
			if heldRelease != nil {
				heldRelease()
				heldRelease = nil
			}
			return s.fetchSecurityPackumentStreamOpts(ctx, pkg, targetURL, inHeaders, maxBytes, false, false)
		}
		meta.fromDiskFresh = true
		meta.diskFetchedAt = diskHdr.FetchedAt
		s.telemetry.packumentDiskHits.Add(1)
		return meta, nil
	}

	releaseSlot, err := s.acquireFetchSlot(ctx)
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy fetch concurrency saturated for packument %s: %v", pkg, err),
		}
	}
	defer releaseSlot()

	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, &httpStatusError{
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
	if hadDiskMeta {
		req.Header.Set("If-None-Match", diskHdr.ETag)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "douse-proxy/0.10")
	}

	s.telemetry.securityPackumentFetches.Add(1)
	secStart := time.Now()
	defer func() { addElapsedNs(&s.telemetry.securityPackumentNs, secStart) }()

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		releaseSlot()
		if !hadDiskMeta {
			return nil, &httpStatusError{
				code: http.StatusBadGateway,
				msg:  fmt.Sprintf("upstream returned unexpected HTTP 304 for %s", pkg),
			}
		}
		readCap := rawCap
		if diskHdr.PayloadSize > rawCap {
			rs := heldRelease
			heldRelease = nil
			combinedRelease, escErr := s.escalateToLargePackumentBudget(ctx, pkg, rs)
			if escErr != nil {
				return nil, escErr
			}
			heldRelease = combinedRelease
			if maxBytes > 0 {
				readCap = max(maxBytes*2, int64(4096))
			} else {
				readCap = 0
			}
		}
		diskEntry, diskErr := s.cfg.Store.GetPackumentMeta(s.upstreamOrigin, pkg, maxBytes, readCap)
		var meta *packumentMeta
		if diskErr == nil {
			meta, diskErr = packumentMetaFromCached(diskEntry)
		}
		if diskErr != nil {
			// File was evicted, invalidated or unreadable between header
			// peek and 304: release all reservations cleanly and fall back
			// once to an unconditional 200 OK upstream fetch.
			if heldRelease != nil {
				heldRelease()
				heldRelease = nil
			}
			return s.fetchSecurityPackumentStreamOpts(ctx, pkg, targetURL, inHeaders, maxBytes, false, false)
		}
		s.telemetry.packumentRevalidated.Add(1)
		// Store a new tag when it names another representation, or refresh
		// FetchedAt when PackumentDiskTTL is active and the entry had expired.
		respETag := strings.TrimSpace(resp.Header.Get("ETag"))
		etagChanged := respETag != "" && !sameEntityTag(respETag, diskEntry.ETag)
		needsRefresh := s.cfg.PackumentDiskTTL > 0 && !s.diskPackumentFresh(diskHdr.FetchedAt)
		if allowDisk && (etagChanged || needsRefresh) {
			updated := *diskEntry
			if etagChanged {
				updated.ETag = respETag
			}
			updated.FetchedAt = time.Now().UTC()
			_ = s.cfg.Store.PutPackumentMeta(updated)
		}
		return meta, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &httpStatusError{
			code: http.StatusNotFound,
			msg:  "package or tarball not found upstream",
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode),
		}
	}

	var secBytes atomic.Int64
	doc, err := decodePackumentSecurityMeta(&countingReader{r: resp.Body, counter: &secBytes}, maxBytes, true)
	upstreamBytes := secBytes.Load()
	if upstreamBytes > 0 {
		s.telemetry.securityPackumentBytes.Add(upstreamBytes)
	}
	if err != nil {
		if errors.Is(err, ErrPackumentTooLarge) {
			return nil, &httpStatusError{
				code: http.StatusBadGateway,
				msg:  fmt.Sprintf("upstream payload exceeds %d byte limit", maxBytes),
			}
		}
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("proxy: decode security packument for %s: %v", pkg, err),
		}
	}
	releaseSlot()
	meta := buildPackumentMetaFromSecurityDoc(pkg, doc)
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	if allowDisk && s.cfg.Store != nil && etag != "" && meta != nil && meta.name == pkg && upstreamBytes > 0 {
		_ = s.cfg.Store.PutPackumentMeta(cachedFromPackumentMeta(s.upstreamOrigin, etag, upstreamBytes, meta))
	}
	return meta, nil
}

// fetchPackumentBudgeted fetches a packument using deadlock-free two-tier
// memory admission:
//  1. Small packuments (<= rawCap, ~2 MiB) stay on their small metadataBudget
//     slice so up to 16 packument fetches run in parallel.
//  2. Mega-packuments (> rawCap, e.g. next/aws-sdk) spill their initial bytes
//     to a temp file, release the small slice so no deadlock is possible,
//     acquire the single-slot largePackSem and full packument reservation, and
//     finish reading up to maxBytes.
//
// When allowDiskAbbrev is true (anonymous canonical public GET without query),
// conditional ETag peeking and HTTP 304 disk decompression run inside the same
// two-tier admission protocol (keeping the reservation held across caller
// parsing and rewriting) and enforce maxBytes.
//
// The caller MUST invoke the returned release function once parsing/rewriting
// of the returned bytes completes.
func (s *Server) fetchPackumentBudgeted(
	ctx context.Context,
	pkg, targetURL string,
	inHeaders http.Header,
	maxBytes int64,
	allowDiskAbbrev bool,
) ([]byte, upstreamFetchMeta, func(), error) {
	parsedTarget, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("invalid upstream URL: %v", err),
		}
	}
	if err := s.egress.validateURL(parsedTarget, false); err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  err.Error(),
		}
	}

	smallReserve, rawCap := s.smallPackumentReservation(maxBytes)
	releaseSmall, err := s.metadataBudget.Acquire(ctx, smallReserve)
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy memory budget saturated for packument %s: %v", pkg, err),
		}
	}
	heldRelease := releaseSmall
	success := false
	defer func() {
		if !success && heldRelease != nil {
			heldRelease()
		}
	}()

	var diskHdr store.PackumentDiskHeader
	var hadDiskAbbrev bool
	if allowDiskAbbrev && s.cfg.Store != nil {
		if hdr, ok := s.cfg.Store.PeekPackumentAbbrevHeader(s.upstreamOrigin, pkg, maxBytes); ok {
			diskHdr = hdr
			hadDiskAbbrev = true
		}
	}
	if hadDiskAbbrev && s.diskPackumentFresh(diskHdr.FetchedAt) {
		readCap := rawCap
		if maxBytes > 0 && (readCap <= 0 || maxBytes < readCap) {
			readCap = maxBytes
		}
		if diskHdr.PayloadSize > rawCap {
			rs := heldRelease
			heldRelease = nil
			combinedRelease, escErr := s.escalateToLargePackumentBudget(ctx, pkg, rs)
			if escErr != nil {
				return nil, upstreamFetchMeta{}, nil, escErr
			}
			heldRelease = combinedRelease
			readCap = maxBytes
		}
		et, ct, body, ok := s.cfg.Store.GetPackumentAbbrev(s.upstreamOrigin, pkg, readCap)
		if !ok {
			if heldRelease != nil {
				heldRelease()
				heldRelease = nil
			}
			return s.fetchPackumentBudgeted(ctx, pkg, targetURL, inHeaders, maxBytes, false)
		}
		s.telemetry.packumentDiskHits.Add(1)
		success = true
		return body, upstreamFetchMeta{
			contentType:     ct,
			etag:            et,
			fromDiskAbbrev:  true,
			fromDiskFresh:   true,
			diskFetchedAt:   diskHdr.FetchedAt,
			diskETag:        et,
			diskContentType: ct,
		}, heldRelease, nil
	}

	releaseSlot, err := s.acquireFetchSlot(ctx)
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy fetch concurrency saturated for packument %s: %v", pkg, err),
		}
	}
	defer releaseSlot()

	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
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
	if hadDiskAbbrev {
		req.Header.Set("If-None-Match", diskHdr.ETag)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "douse-proxy/0.10")
	}

	s.telemetry.packumentUpstreamFetches.Add(1)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		releaseSlot()
		respCT := resp.Header.Get("Content-Type")
		respETag := resp.Header.Get("ETag")
		if !hadDiskAbbrev {
			releaseSmall()
			heldRelease = nil
			success = true
			return nil, upstreamFetchMeta{
				contentType: respCT,
				etag:        respETag,
				notModified: true,
			}, func() {}, nil
		}
		readCap := rawCap
		if maxBytes > 0 && (readCap <= 0 || maxBytes < readCap) {
			readCap = maxBytes
		}
		if diskHdr.PayloadSize > rawCap {
			rs := heldRelease
			heldRelease = nil
			combinedRelease, escErr := s.escalateToLargePackumentBudget(ctx, pkg, rs)
			if escErr != nil {
				return nil, upstreamFetchMeta{}, nil, escErr
			}
			heldRelease = combinedRelease
			readCap = maxBytes
		}
		et, ct, body, ok := s.cfg.Store.GetPackumentAbbrev(s.upstreamOrigin, pkg, readCap)
		if !ok {
			// File was evicted or invalidated between header peek and 304:
			// release reservations cleanly and fall back once to an
			// unconditional 200 OK upstream fetch.
			if heldRelease != nil {
				heldRelease()
				heldRelease = nil
			}
			return s.fetchPackumentBudgeted(ctx, pkg, targetURL, inHeaders, maxBytes, false)
		}
		success = true
		return body, upstreamFetchMeta{
			contentType:     respCT,
			etag:            respETag,
			notModified:     true,
			fromDiskAbbrev:  true,
			diskWasStale:    !s.diskPackumentFresh(diskHdr.FetchedAt),
			diskETag:        et,
			diskContentType: ct,
		}, heldRelease, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusNotFound,
			msg:  "package or tarball not found upstream",
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode),
		}
	}

	upMeta := upstreamFetchMeta{
		contentType: resp.Header.Get("Content-Type"),
		etag:        resp.Header.Get("ETag"),
	}

	head, err := io.ReadAll(io.LimitReader(resp.Body, rawCap+1))
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("read upstream response: %v", err),
		}
	}
	if int64(len(head)) > maxBytes {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream payload exceeds %d byte limit", maxBytes),
		}
	}
	if int64(len(head)) <= rawCap {
		releaseSlot()
		success = true
		return head, upMeta, heldRelease, nil
	}

	// Mega-packument escalation: spill initial bytes to disk and release the
	// small metadataBudget slice before acquiring the single-slot largePackSem
	// and full reservation so concurrent packuments can never deadlock.
	spill, err := os.CreateTemp(s.cfg.Store.BaseDir(), ".packument-*.json")
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("stage large packument %s: %v", pkg, err),
		}
	}
	spillName := spill.Name()
	defer func() {
		_ = spill.Close()
		_ = os.Remove(spillName)
	}()
	headLen := int64(len(head))
	if _, err := spill.Write(head); err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("write staged packument %s: %v", pkg, err),
		}
	}
	head = nil
	rs := heldRelease
	heldRelease = nil
	combinedRelease, escErr := s.escalateToLargePackumentBudget(ctx, pkg, rs)
	if escErr != nil {
		return nil, upstreamFetchMeta{}, nil, escErr
	}
	heldRelease = combinedRelease

	remainingCap := maxBytes - headLen
	tail, err := io.ReadAll(io.LimitReader(resp.Body, remainingCap+1))
	if err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("read upstream response: %v", err),
		}
	}
	if int64(len(tail)) > remainingCap {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("upstream payload exceeds %d byte limit", maxBytes),
		}
	}
	releaseSlot()

	var full bytes.Buffer
	full.Grow(int(headLen) + len(tail))
	if _, err := spill.Seek(0, io.SeekStart); err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("rewind staged packument %s: %v", pkg, err),
		}
	}
	if _, err := io.Copy(&full, spill); err != nil {
		return nil, upstreamFetchMeta{}, nil, &httpStatusError{
			code: http.StatusInternalServerError,
			msg:  fmt.Sprintf("reload staged packument %s: %v", pkg, err),
		}
	}
	full.Write(tail)
	tail = nil

	success = true
	return full.Bytes(), upMeta, combinedRelease, nil
}

func (s *Server) packRespCacheKey(pkg string, headers http.Header, baseURL, rawQuery string) string {
	acceptKind := "abbr"
	if headers != nil {
		acc := strings.ToLower(headers.Get("Accept"))
		if acc != "" && !strings.Contains(acc, "install-v1") {
			acceptKind = "full"
		}
	}
	return s.packCacheKey(pkg, headers) + "|" + acceptKind + "|" + baseURL + "|" + rawQuery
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

func headerNonEmptyValues(h http.Header, key string) []string {
	if h == nil {
		return nil
	}
	raw := h.Values(key)
	if len(raw) == 0 {
		return nil
	}
	var out []string
	for _, v := range raw {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func hasRequestCredentials(h http.Header) bool {
	if h == nil {
		return false
	}
	return len(headerNonEmptyValues(h, "Authorization")) > 0 ||
		len(headerNonEmptyValues(h, "Cookie")) > 0 ||
		len(headerNonEmptyValues(h, "Npm-Otp")) > 0 ||
		len(headerNonEmptyValues(h, "Proxy-Authorization")) > 0
}

func (s *Server) isCanonicalPublicNPM() bool {
	return s != nil && IsCanonicalPublicNPMRegistry(s.cfg.UpstreamURL)
}

func isCanonicalPublicNPMTarballURL(pkg string, vm versionMeta) bool {
	return vm.tarballFile != "" &&
		vm.tarballURL == buildProxyTarballURL(canonicalPublicNPMRegistry, pkg, vm.tarballFile)
}

func (s *Server) requiresWarmTarballAuth(pkg string, vm versionMeta, authScope string) bool {
	if authScope != "anon" {
		return true
	}
	// On the canonical public npm registry, only tarballs served from the exact
	// canonical https://registry.npmjs.org/<pkg>/-/<file> origin qualify for
	// anonymous warm-CAS serving without download re-verification; off-origin
	// or custom-host tarball URLs remain auth-gated.
	if s.isCanonicalPublicNPM() && !isCanonicalPublicNPMTarballURL(pkg, vm) {
		return true
	}
	return false
}

// inertForwardedHeaders are request headers that the client packument path
// forwards upstream and that carry no credential: content negotiation and
// conditional requests, what npm and other package managers say about
// themselves, and what HTTP proxies and tracing in front of douse add. So do
// headers that start with "pacote-" or "x-b3-". They stay out of the
// packument scope, so they do not split the caches.
var inertForwardedHeaders = map[string]bool{
	"accept":                true,
	"accept-language":       true,
	"cache-control":         true,
	"pragma":                true,
	"if-none-match":         true,
	"if-modified-since":     true,
	"content-type":          true,
	"content-encoding":      true,
	"user-agent":            true,
	"referer":               true,
	"npm-command":           true,
	"npm-session":           true,
	"npm-scope":             true,
	"npm-in-ci":             true,
	"proxy-connection":      true,
	"forwarded":             true,
	"via":                   true,
	"x-forwarded-for":       true,
	"x-forwarded-host":      true,
	"x-forwarded-port":      true,
	"x-forwarded-proto":     true,
	"x-real-ip":             true,
	"x-request-id":          true,
	"x-correlation-id":      true,
	"traceparent":           true,
	"tracestate":            true,
	"baggage":               true,
	"b3":                    true,
	"x-amzn-trace-id":       true,
	"x-cloud-trace-context": true,
}

// otherForwardedCredentials returns the headers of h that the client
// packument path forwards upstream and that may carry a credential, besides
// those that authScopeHashForUpstream reads by name, as sorted "name: value"
// lines. A registry can take an API key in a header of its own.
func otherForwardedCredentials(h http.Header) []string {
	var out []string
	for name, vals := range h {
		lower := strings.ToLower(name)
		switch {
		case shouldSkipForwardHeader(lower, true), inertForwardedHeaders[lower],
			strings.HasPrefix(lower, "pacote-"), strings.HasPrefix(lower, "x-b3-"):
			continue
		case lower == "authorization", lower == "npm-auth-type", lower == "npm-otp":
			continue
		}
		for _, v := range vals {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, lower+": "+v)
			}
		}
	}
	slices.Sort(out)
	return out
}

func authScopeHashForUpstream(upstreamURL string, h http.Header) string {
	return scopeHashForUpstream(upstreamURL, h, nil)
}

// packumentScopeHashForUpstream is the scope of the in-memory packument
// caches. The client packument path forwards the client's own headers
// upstream, so this scope also covers every forwarded header that may carry a
// credential: a packument that a registry gave for an API key in a header of
// its own is not served to a request without that key. Tarball fetches and
// douse's own packument fetch forward only Authorization and Npm-Auth-Type, so
// the rest of the proxy keeps authScopeHashForUpstream.
func packumentScopeHashForUpstream(upstreamURL string, h http.Header) string {
	return scopeHashForUpstream(upstreamURL, h, otherForwardedCredentials(h))
}

func scopeHashForUpstream(upstreamURL string, h http.Header, other []string) string {
	if h == nil {
		return "anon"
	}
	auth := headerNonEmptyValues(h, "Authorization")
	cookie := headerNonEmptyValues(h, "Cookie")
	otp := headerNonEmptyValues(h, "Npm-Otp")
	proxyAuth := headerNonEmptyValues(h, "Proxy-Authorization")
	authType := headerNonEmptyValues(h, "Npm-Auth-Type")
	// Only on the canonical public npm registry is Npm-Auth-Type alone
	// (e.g. "web", emitted by npm on every public read) classified as anonymous.
	// Custom/private upstreams preserve conservative Npm-Auth-Type auth scoping.
	if len(auth) == 0 && len(cookie) == 0 && len(otp) == 0 && len(proxyAuth) == 0 && len(other) == 0 {
		if len(authType) == 0 || IsCanonicalPublicNPMRegistry(upstreamURL) {
			return "anon"
		}
	}
	hasher := sha256.New()
	var lenBuf [8]byte
	writeField := func(vals []string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(vals)))
		_, _ = hasher.Write(lenBuf[:])
		for _, v := range vals {
			binary.BigEndian.PutUint64(lenBuf[:], uint64(len(v)))
			_, _ = hasher.Write(lenBuf[:])
			_, _ = hasher.Write([]byte(v))
		}
	}
	writeField(auth)
	writeField(authType)
	writeField(cookie)
	writeField(otp)
	writeField(proxyAuth)
	if len(other) > 0 {
		// Left out when empty, so the scope of a request without such headers
		// is its authentication scope.
		writeField(other)
	}
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return hex.EncodeToString(sum[:16])
}

// authScopeHash preserves conservative authentication scoping (including
// Npm-Auth-Type) when no canonical public npm upstream context is established.
func authScopeHash(h http.Header) string {
	return authScopeHashForUpstream("", h)
}

func (s *Server) authScopeForRequest(h http.Header) string {
	if s == nil {
		return authScopeHash(h)
	}
	return authScopeHashForUpstream(s.cfg.UpstreamURL, h)
}

func cloneAuthHeadersForUpstream(upstreamURL string, h http.Header) http.Header {
	if h == nil {
		return nil
	}
	authVals := headerNonEmptyValues(h, "Authorization")
	authTypeVals := headerNonEmptyValues(h, "Npm-Auth-Type")
	if IsCanonicalPublicNPMRegistry(upstreamURL) {
		if len(authVals) == 0 {
			return nil
		}
	} else if len(authVals) == 0 && len(authTypeVals) == 0 {
		return nil
	}
	out := make(http.Header, 2)
	for _, v := range authVals {
		out.Add("Authorization", v)
	}
	for _, v := range authTypeVals {
		out.Add("Npm-Auth-Type", v)
	}
	return out
}

func (s *Server) cloneAuthHeaders(h http.Header) http.Header {
	if s == nil {
		return cloneAuthHeadersForUpstream("", h)
	}
	return cloneAuthHeadersForUpstream(s.cfg.UpstreamURL, h)
}

func (s *Server) tarballFlightKey(prefix, pkg, ver, digest, authScope string) string {
	sum := sha256.Sum256([]byte(s.upstreamOrigin + "\x00" + pkg + "\x00" + ver + "\x00" + digest + "\x00" + authScope))
	return prefix + ":" + hex.EncodeToString(sum[:])
}

func (s *Server) validateTarballURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid URL %q: %v", ErrSSRFBlocked, rawURL, err)
	}
	return s.egress.validateURL(parsed, true)
}

// acquireFetchSlot takes one of the MaxConcurrentFetches upstream fetch slots.
// Only the first call of the returned release frees the slot, so it can be
// deferred and also called as soon as the fetch is done.
func (s *Server) acquireFetchSlot(ctx context.Context) (func(), error) {
	select {
	case s.fetchSem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.fetchSem }) }, nil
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
		req.Header.Set("User-Agent", "douse-proxy/0.10")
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

// cloneFullPackumentHeaders builds upstream headers for douse's own security
// metadata fetch, forcing Accept: application/json (full packument with `time`)
// and carrying only authentication headers so client Accept choices never alter
// security enforcement.
func (s *Server) cloneFullPackumentHeaders(in http.Header) http.Header {
	out := make(http.Header, 3)
	out.Set("Accept", "application/json")
	if auth := s.cloneAuthHeaders(in); auth != nil {
		for k, vals := range auth {
			for _, v := range vals {
				out.Add(k, v)
			}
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
