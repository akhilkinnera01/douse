// Package eval implements an offline, deterministic, zero-network evaluation
// corpus and benchmark harness comparing capgate (Zero-Wait ΔCap) against
// plain 72h cooldown and single-version static scanning baselines.
package eval

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/capgate/internal/capability"
	"github.com/akhilkinnera01/capgate/internal/mcpdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/proxy"
	"github.com/akhilkinnera01/capgate/internal/singleflight"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

const (
	defaultConcurrency = 50
	cooldownHours      = 72.0
)

// Options configures an evaluation run.
type Options struct {
	Concurrency int
}

// CaseResult holds the per-case evaluation output across capgate and baselines.
type CaseResult struct {
	Name                   string
	Category               string
	ExpectedQuarantine     bool
	CapgateQuarantined     bool
	Cooldown72hQuarantined bool
	SingleScanQuarantined  bool
	Decision               model.DecisionKind
	AddedCaps              string
	LatencyMs              float64
	Reason                 string
}

// BaselineStats summarizes benign false-positive rate and attack recall for one strategy.
type BaselineStats struct {
	Name           string
	BenignFP       int
	BenignTotal    int
	BenignFPRate   float64
	AttackDetected int
	AttackTotal    int
	AttackRecall   float64
}

// Report contains the complete offline fixture smoke metrics, latency tiers,
// concurrency results, and per-case outcomes.
type Report struct {
	TotalBenign          int
	BenignFalsePositives int
	FalsePositiveRate    float64
	TotalMalicious       int
	MaliciousDetected    int
	Recall               float64
	P50ColdMs            float64
	P95ColdMs            float64
	P50CachedMs          float64
	ProxyColdP50Ms       float64
	ProxyColdP95Ms       float64
	ProxyWarmP50Ms       float64
	ProxyWarmP95Ms       float64
	ProxyIterations      int
	ConcurrencyWorkers   int
	UpstreamCalls        int
	SingleflightShared   int
	Cases                []CaseResult
	Baselines            []BaselineStats
}

// Run executes the full offline evaluation corpus, computes cold and cached
// latencies, compares baselines, and verifies singleflight request coalescing.
func Run(opts Options) (Report, error) {
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}

	fixtures, err := buildCorpus()
	if err != nil {
		return Report{}, err
	}

	tmpDir, err := os.MkdirTemp("", "capgate-eval-cas-*")
	if err != nil {
		return Report{}, fmt.Errorf("eval: create temp cas dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cas, err := store.New(tmpDir)
	if err != nil {
		return Report{}, fmt.Errorf("eval: init cas store: %w", err)
	}

	engine := policy.NewEngine(policy.DefaultOptions())
	limits := tarball.DefaultLimits()

	coldLatencies := make([]float64, 0, len(fixtures))
	cachedLatencies := make([]float64, 0, len(fixtures))
	results := make([]CaseResult, 0, len(fixtures))

	var (
		totalBenign    int
		totalMalicious int

		capgateBenignFP       int
		capgateAttackDetected int

		cooldownBenignFP       int
		cooldownAttackDetected int

		singleBenignFP       int
		singleAttackDetected int
	)

	for _, f := range fixtures {
		var prevFP *model.Fingerprint
		if f.prevTgz != nil {
			fp, err := fingerprintFromTarball(f.spec.Prev.Name, f.spec.Prev.Version, f.prevTgz, limits)
			if err != nil {
				return Report{}, fmt.Errorf("eval: inspect prev %s: %w", f.spec.Name, err)
			}
			prevFP = &fp
			if _, err := cas.PutTarball(fp.SHA512, f.prevTgz); err != nil {
				return Report{}, fmt.Errorf("eval: store prev tarball %s: %w", f.spec.Name, err)
			}
			if err := cas.PutFingerprint(fp); err != nil {
				return Report{}, fmt.Errorf("eval: store prev fingerprint %s: %w", f.spec.Name, err)
			}
		}

		// Measure cold end-to-end capgate pipeline for incoming v_next tarball.
		coldStart := time.Now()
		nextFP, delta, decision, err := evaluateTarball(
			engine,
			limits,
			f.spec.Next.Name,
			f.spec.Next.Version,
			f.nextTgz,
			prevFP,
			f.spec.CVEs,
		)
		coldMs := elapsedMs(coldStart)
		if err != nil {
			return Report{}, fmt.Errorf("eval: evaluate cold %s: %w", f.spec.Name, err)
		}
		coldLatencies = append(coldLatencies, coldMs)

		// Populate CAS for cached hit measurement.
		if _, err := cas.PutTarball(nextFP.SHA512, f.nextTgz); err != nil {
			return Report{}, fmt.Errorf("eval: store next tarball %s: %w", f.spec.Name, err)
		}
		if err := cas.PutFingerprint(nextFP); err != nil {
			return Report{}, fmt.Errorf("eval: store next fingerprint %s: %w", f.spec.Name, err)
		}

		// Measure cached CAS fingerprint lookup + delta + policy evaluation.
		cachedStart := time.Now()
		cachedNext, err := cas.GetFingerprint(nextFP.SHA512)
		if err != nil {
			return Report{}, fmt.Errorf("eval: get cached fingerprint %s: %w", f.spec.Name, err)
		}
		var cachedPrev *model.Fingerprint
		if prevFP != nil {
			cachedPrev, err = cas.GetFingerprint(prevFP.SHA512)
			if err != nil {
				return Report{}, fmt.Errorf("eval: get cached prev fingerprint %s: %w", f.spec.Name, err)
			}
		}
		cachedDelta := capability.ComputeDelta(cachedPrev, *cachedNext)
		if cachedPrev != nil {
			if diffs := mcpdiff.DiffArtifacts(cachedPrev.MCPArtifacts, cachedNext.MCPArtifacts); len(diffs) > 0 {
				cachedDelta.MCPDiffs = diffs
				cachedDelta.Added |= model.CapMCPRugPull
				cachedNext.Capabilities |= model.CapMCPRugPull
			}
		}
		cachedDec := engine.Evaluate(cachedDelta, *cachedNext, cachedPrev, nil, f.spec.CVEs)
		if cachedDec.Decision != decision.Decision {
			return Report{}, fmt.Errorf("eval: cached decision mismatch for %s: cold=%s cached=%s", f.spec.Name, decision.Decision, cachedDec.Decision)
		}
		cachedMs := elapsedMs(cachedStart)
		cachedLatencies = append(cachedLatencies, cachedMs)

		capgateQuarantined := decision.Decision == model.DecisionQuarantine
		cooldownQuarantined := f.spec.AgeHours < cooldownHours
		singleScanQuarantined := evalSingleVersionStatic(nextFP.Capabilities)

		if f.spec.ExpectedQuarantine {
			totalMalicious++
			if capgateQuarantined {
				capgateAttackDetected++
			}
			if cooldownQuarantined {
				cooldownAttackDetected++
			}
			if singleScanQuarantined {
				singleAttackDetected++
			}
		} else {
			totalBenign++
			if capgateQuarantined {
				capgateBenignFP++
			}
			if cooldownQuarantined {
				cooldownBenignFP++
			}
			if singleScanQuarantined {
				singleBenignFP++
			}
		}

		results = append(results, CaseResult{
			Name:                   f.spec.Name,
			Category:               f.spec.Category,
			ExpectedQuarantine:     f.spec.ExpectedQuarantine,
			CapgateQuarantined:     capgateQuarantined,
			Cooldown72hQuarantined: cooldownQuarantined,
			SingleScanQuarantined:  singleScanQuarantined,
			Decision:               decision.Decision,
			AddedCaps:              delta.Added.String(),
			LatencyMs:              coldMs,
			Reason:                 decision.Reason,
		})
	}

	upstreamCalls, sharedCount, err := runSingleflightCheck(concurrency, fixtures[0].nextTgz, fixtures[0].spec.Next.Name, fixtures[0].spec.Next.Version, limits)
	if err != nil {
		return Report{}, err
	}

	proxyColdP50, proxyColdP95, proxyWarmP50, proxyWarmP95, proxyIters, err := measureProxyLatencyTiers(fixtures)
	if err != nil {
		return Report{}, err
	}

	baselines := []BaselineStats{
		buildBaselineStats("Plain 72h Cooldown", cooldownBenignFP, totalBenign, cooldownAttackDetected, totalMalicious),
		buildBaselineStats("Single-Version Static Scanner", singleBenignFP, totalBenign, singleAttackDetected, totalMalicious),
		buildBaselineStats("capgate (Zero-Wait ΔCap)", capgateBenignFP, totalBenign, capgateAttackDetected, totalMalicious),
	}

	return Report{
		TotalBenign:          totalBenign,
		BenignFalsePositives: capgateBenignFP,
		FalsePositiveRate:    safeRate(capgateBenignFP, totalBenign),
		TotalMalicious:       totalMalicious,
		MaliciousDetected:    capgateAttackDetected,
		Recall:               safeRate(capgateAttackDetected, totalMalicious),
		P50ColdMs:            percentile(coldLatencies, 0.50),
		P95ColdMs:            percentile(coldLatencies, 0.95),
		P50CachedMs:          percentile(cachedLatencies, 0.50),
		ProxyColdP50Ms:       proxyColdP50,
		ProxyColdP95Ms:       proxyColdP95,
		ProxyWarmP50Ms:       proxyWarmP50,
		ProxyWarmP95Ms:       proxyWarmP95,
		ProxyIterations:      proxyIters,
		ConcurrencyWorkers:   concurrency,
		UpstreamCalls:        upstreamCalls,
		SingleflightShared:   sharedCount,
		Cases:                results,
		Baselines:            baselines,
	}, nil
}

// FormatMarkdown renders Report as a GitHub-flavored markdown smoke & latency summary.
func FormatMarkdown(r Report) string {
	var b strings.Builder

	b.WriteString("# capgate Offline Fixture Smoke & Latency Suite\n\n")
	b.WriteString("> **Scope Note:** Runs 21 deterministic synthetic regression fixtures for CI smoke verification and latency tier profiling (not an independent malware benchmark; use `bench/datadog/` and `capgate calibrate` for real-world evaluation).\n\n")
	b.WriteString("## Summary Metrics\n\n")
	fmt.Fprintf(&b, "- **Synthetic Benign Fixtures:** %d updates | False Positives: %d (%.1f%% FPR)\n",
		r.TotalBenign, r.BenignFalsePositives, r.FalsePositiveRate*100)
	fmt.Fprintf(&b, "- **Synthetic Attack Fixtures:** %d attacks | Detected: %d (%.1f%% Recall)\n",
		r.TotalMalicious, r.MaliciousDetected, r.Recall*100)
	fmt.Fprintf(&b, "- **Singleflight Coalescing (%d concurrent workers):** UpstreamCalls = %d, Shared = %d\n\n",
		r.ConcurrencyWorkers, r.UpstreamCalls, r.SingleflightShared)

	b.WriteString("## Latency Tiers (Analyzer-Only vs. Full-Stack HTTP Proxy)\n\n")
	b.WriteString("| Tier | Scope | p50 (ms) | p95 (ms) |\n")
	b.WriteString("| --- | --- | ---: | ---: |\n")
	fmt.Fprintf(&b, "| **Analyzer-Only (Cold)** | In-memory gzip/tar + lexer + ΔCap+ + policy | %.3f | %.3f |\n", r.P50ColdMs, r.P95ColdMs)
	fmt.Fprintf(&b, "| **Analyzer-Only (Cached CAS)** | CAS fingerprint load + ΔCap+ + policy (parity-verified) | %.3f | — |\n", r.P50CachedMs)
	fmt.Fprintf(&b, "| **Full-Stack Proxy (Cold, N=%d)** | Loopback HTTP + packument rewrite + SRI + analysis + CAS write + hash-chained audit | %.3f | %.3f |\n", r.ProxyIterations, r.ProxyColdP50Ms, r.ProxyColdP95Ms)
	fmt.Fprintf(&b, "| **Full-Stack Proxy (Warm, N=%d)** | Loopback HTTP + warm CAS hit + SRI + policy + hash-chained audit | %.3f | %.3f |\n\n", r.ProxyIterations, r.ProxyWarmP50Ms, r.ProxyWarmP95Ms)

	b.WriteString("## Baseline Comparison\n\n")
	b.WriteString("| Strategy | Benign FP | Benign FPR | Attacks Detected | Recall |\n")
	b.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
	for _, st := range r.Baselines {
		fmt.Fprintf(&b, "| %s | %d/%d | %.1f%% | %d/%d | %.1f%% |\n",
			st.Name, st.BenignFP, st.BenignTotal, st.BenignFPRate*100,
			st.AttackDetected, st.AttackTotal, st.AttackRecall*100)
	}

	b.WriteString("\n## Per-Case Results\n\n")
	b.WriteString("| Case | Category | Expected | capgate | 72h Cooldown | Static Scan | Added Caps | Latency (ms) | Decision |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
	for _, c := range r.Cases {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %.3f | `%s` |\n",
			c.Name,
			c.Category,
			boolLabel(c.ExpectedQuarantine),
			boolLabel(c.CapgateQuarantined),
			boolLabel(c.Cooldown72hQuarantined),
			boolLabel(c.SingleScanQuarantined),
			c.AddedCaps,
			c.LatencyMs,
			c.Decision,
		)
	}

	return b.String()
}

func evaluateTarball(
	engine *policy.Engine,
	limits tarball.Limits,
	pkg, ver string,
	tgzBytes []byte,
	prevFP *model.Fingerprint,
	cves []string,
) (model.Fingerprint, model.DeltaReport, model.PolicyDecision, error) {
	nextFP, err := fingerprintFromTarball(pkg, ver, tgzBytes, limits)
	if err != nil {
		return model.Fingerprint{}, model.DeltaReport{}, model.PolicyDecision{}, err
	}
	delta := capability.ComputeDelta(prevFP, nextFP)
	if prevFP != nil {
		if diffs := mcpdiff.DiffArtifacts(prevFP.MCPArtifacts, nextFP.MCPArtifacts); len(diffs) > 0 {
			delta.MCPDiffs = diffs
			delta.Added |= model.CapMCPRugPull
			nextFP.Capabilities |= model.CapMCPRugPull
		}
	}
	decision := engine.Evaluate(delta, nextFP, prevFP, nil, cves)
	return nextFP, delta, decision, nil
}

func fingerprintFromTarball(pkg, ver string, tgzBytes []byte, limits tarball.Limits) (model.Fingerprint, error) {
	return fingerprintFromTarballOpts(pkg, ver, tgzBytes, limits, false)
}

func fingerprintFromTarballOpts(pkg, ver string, tgzBytes []byte, limits tarball.Limits, skipFlow bool) (model.Fingerprint, error) {
	sha := store.SHA512Hex(tgzBytes)
	res, err := tarball.InspectBytes(tgzBytes, limits)
	if err != nil {
		return model.Fingerprint{}, err
	}
	if pkg == "" {
		pkg = res.PackageJSON.Name
	}
	if ver == "" {
		ver = res.PackageJSON.Version
	}
	return capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               sha,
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
		SkipFlow:             skipFlow,
	})
}

// evalSingleVersionStatic models a naive single-version static scanner that
// quarantines any version exhibiting NET_EGRESS+ENV_ACCESS or CODE_EXEC
// regardless of whether those capabilities existed in the previous version.
func evalSingleVersionStatic(caps model.Capability) bool {
	return caps.Has(model.CapNetEgress|model.CapEnvAccess) || caps.Has(model.CapCodeExec)
}

func runSingleflightCheck(concurrency int, tgzBytes []byte, pkg, ver string, limits tarball.Limits) (int, int, error) {
	var (
		group         singleflight.Group
		upstreamCalls atomic.Int64
		readyWG       sync.WaitGroup
		doneWG        sync.WaitGroup
		releaseCh     = make(chan struct{})
		errs          = make([]error, concurrency)
		sharedFlags   = make([]bool, concurrency)
	)

	readyWG.Add(concurrency)
	doneWG.Add(concurrency)
	key := fmt.Sprintf("%s@%s", pkg, ver)

	for i := 0; i < concurrency; i++ {
		go func(idx int) {
			defer doneWG.Done()
			readyWG.Done()
			<-releaseCh

			val, err, shared := group.Do(key, func() (any, error) {
				upstreamCalls.Add(1)
				// Hold the in-flight call long enough for all concurrent callers under -race
				// to coalesce on the single active entry while executing real inspection work.
				time.Sleep(25 * time.Millisecond)
				return fingerprintFromTarball(pkg, ver, tgzBytes, limits)
			})
			if err != nil {
				errs[idx] = err
				return
			}
			if _, ok := val.(model.Fingerprint); !ok {
				errs[idx] = fmt.Errorf("eval: unexpected singleflight result type %T", val)
				return
			}
			sharedFlags[idx] = shared
		}(i)
	}

	readyWG.Wait()
	close(releaseCh)
	doneWG.Wait()

	for _, err := range errs {
		if err != nil {
			return 0, 0, err
		}
	}

	calls := int(upstreamCalls.Load())
	if concurrency > 1 && calls == 1 {
		for idx, s := range sharedFlags {
			if !s {
				return 0, 0, fmt.Errorf("eval: worker %d observed shared=false despite %d concurrent callers", idx, concurrency)
			}
		}
	}

	sharedCount := concurrency - calls
	if sharedCount < 0 {
		sharedCount = 0
	}
	return calls, sharedCount, nil
}

func buildBaselineStats(name string, benignFP, benignTotal, attackDetected, attackTotal int) BaselineStats {
	return BaselineStats{
		Name:           name,
		BenignFP:       benignFP,
		BenignTotal:    benignTotal,
		BenignFPRate:   safeRate(benignFP, benignTotal),
		AttackDetected: attackDetected,
		AttackTotal:    attackTotal,
		AttackRecall:   safeRate(attackDetected, attackTotal),
	}
}

func percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	if len(sorted) == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := p * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Nanoseconds()) / 1e6
}

func safeRate(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

func boolLabel(quarantined bool) string {
	if quarantined {
		return "QUARANTINE"
	}
	return "ALLOW"
}

// measureProxyLatencyTiers benchmarks real full-stack HTTP proxy requests over
// loopback (packument fetch/rewrite, authoritative SRI verification, streaming
// tarball inspection, ΔCap+ evaluation, CAS persistence, and SHA-256 audit
// chain append) for both cold-cache misses and warm-cache hits across the
// benign fixtures.
func measureProxyLatencyTiers(fixtures []builtFixture) (coldP50, coldP95, warmP50, warmP95 float64, count int, err error) {
	type pkgEntry struct {
		name    string
		prevVer string
		nextVer string
		prevTgz []byte
		nextTgz []byte
	}
	var benign []pkgEntry
	for _, f := range fixtures {
		if f.spec.ExpectedQuarantine || f.prevTgz == nil {
			continue
		}
		benign = append(benign, pkgEntry{
			name:    f.spec.Next.Name,
			prevVer: f.spec.Prev.Version,
			nextVer: f.spec.Next.Version,
			prevTgz: f.prevTgz,
			nextTgz: f.nextTgz,
		})
	}
	if len(benign) == 0 {
		return 0, 0, 0, 0, 0, nil
	}

	sriOf := func(b []byte) string {
		sum := sha512.Sum512(b)
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	}

	byPkg := make(map[string]pkgEntry, len(benign))
	tarballs := make(map[string][]byte, len(benign)*2)
	for _, b := range benign {
		byPkg[b.name] = b
		tarballs[fmt.Sprintf("/%s/-/%s-%s.tgz", b.name, b.name, b.prevVer)] = b.prevTgz
		tarballs[fmt.Sprintf("/%s/-/%s-%s.tgz", b.name, b.name, b.nextVer)] = b.nextTgz
	}

	// The seeded predecessors are established releases, published two weeks
	// before the version under test.
	prevPublishedAt := time.Now().UTC().Add(-14 * 24 * time.Hour)

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := tarballs[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
			return
		}
		pkg := strings.TrimPrefix(r.URL.Path, "/")
		entry, ok := byPkg[pkg]
		if !ok {
			http.NotFound(w, r)
			return
		}
		now := time.Now().UTC()
		doc := map[string]any{
			"name": entry.name,
			"dist-tags": map[string]string{
				"latest": entry.nextVer,
			},
			"time": map[string]string{
				entry.prevVer: prevPublishedAt.Format(time.RFC3339),
				entry.nextVer: now.Format(time.RFC3339),
			},
			"versions": map[string]any{
				entry.prevVer: map[string]any{
					"name":    entry.name,
					"version": entry.prevVer,
					"dist": map[string]string{
						"tarball":   fmt.Sprintf("%s/%s/-/%s-%s.tgz", upstream.URL, entry.name, entry.name, entry.prevVer),
						"integrity": sriOf(entry.prevTgz),
					},
				},
				entry.nextVer: map[string]any{
					"name":    entry.name,
					"version": entry.nextVer,
					"dist": map[string]string{
						"tarball":   fmt.Sprintf("%s/%s/-/%s-%s.tgz", upstream.URL, entry.name, entry.name, entry.nextVer),
						"integrity": sriOf(entry.nextTgz),
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer upstream.Close()

	tmpDir, err := os.MkdirTemp("", "capgate-eval-proxy-*")
	if err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("eval: create proxy temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	st, err := store.New(tmpDir)
	if err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("eval: init proxy store: %w", err)
	}
	engine := policy.NewEngine(policy.DefaultOptions())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("eval: listen proxy: %w", err)
	}
	proxyURL := "http://" + ln.Addr().String()
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:          upstream.URL,
		ListenAddr:           ln.Addr().String(),
		PublicBaseURL:        proxyURL,
		Store:                st,
		Engine:               engine,
		FailMode:             proxy.FailClosed,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		_ = ln.Close()
		return 0, 0, 0, 0, 0, fmt.Errorf("eval: new proxy server: %w", err)
	}
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.StartListener(ln)
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-srvErrCh
	}()

	client := &http.Client{Timeout: 15 * time.Second}
	fetchOK := func(url string) error {
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(io.Discard, resp.Body)
		closeErr := resp.Body.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s returned HTTP %d", url, resp.StatusCode)
		}
		return nil
	}

	coldSamples := make([]float64, 0, len(benign))
	warmSamples := make([]float64, 0, len(benign))
	limits := tarball.DefaultLimits()

	for _, b := range benign {
		// Seed trusted predecessor directly in CAS (representing a previously admitted
		// baseline) so v_next measures the real steady-state HTTP proxy update path.
		prevFP, err := fingerprintFromTarball(b.name, b.prevVer, b.prevTgz, limits)
		if err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy seed fingerprint %s@%s: %w", b.name, b.prevVer, err)
		}
		// Store the packument's publish time with the fingerprint, as the proxy
		// does when it inspects a release.
		prevFP.PublishedAt = prevPublishedAt
		if _, err := st.PutTarball(prevFP.SHA512, b.prevTgz); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy seed tarball %s@%s: %w", b.name, b.prevVer, err)
		}
		if err := st.PutFingerprint(prevFP); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy seed fp %s@%s: %w", b.name, b.prevVer, err)
		}
		if err := st.PutDecision(model.DecisionRecord{
			Package:   b.name,
			Version:   b.prevVer,
			SHA512:    prevFP.SHA512,
			State:     model.TrustAdmitted,
			Reason:    "trusted evaluation baseline",
			UpdatedAt: time.Now().UTC(),
		}); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy seed decision %s@%s: %w", b.name, b.prevVer, err)
		}

		// Cold full-stack proxy request: packument fetch/rewrite + tarball fetch +
		// SRI verify + gzip/tar/lexer/ΔCap+ + CAS write + SHA-256 audit append.
		nextURL := fmt.Sprintf("%s/%s/-/%s-%s.tgz", proxyURL, b.name, b.name, b.nextVer)
		coldStart := time.Now()
		if err := fetchOK(fmt.Sprintf("%s/%s", proxyURL, b.name)); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy cold packument %s: %w", b.name, err)
		}
		if err := fetchOK(nextURL); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy cold %s@%s: %w", b.name, b.nextVer, err)
		}
		coldSamples = append(coldSamples, elapsedMs(coldStart))

		// Warm full-stack proxy request: warm CAS hit + warm SRI verify + policy + audit append.
		warmStart := time.Now()
		if err := fetchOK(nextURL); err != nil {
			return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy warm %s@%s: %w", b.name, b.nextVer, err)
		}
		warmSamples = append(warmSamples, elapsedMs(warmStart))
	}

	if _, err := st.VerifyAuditChain(); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("eval: proxy audit chain verify failed: %w", err)
	}

	return percentile(coldSamples, 0.50),
		percentile(coldSamples, 0.95),
		percentile(warmSamples, 0.50),
		percentile(warmSamples, 0.95),
		len(benign),
		nil
}
