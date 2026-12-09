package eval

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/semver"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// DefaultAdversarialBenignPackages is a curated set of high-churn, capability-rich
// real-world npm packages (HTTP clients, bundlers, AI/MCP SDKs, frameworks, CLIs)
// used for zero-execution false-positive calibration.
var DefaultAdversarialBenignPackages = []string{
	"lodash",
	"zod",
	"axios",
	"express",
	"chalk",
	"commander",
	"dotenv",
	"ws",
	"esbuild",
	"vite",
	"react-dom",
	"@anthropic-ai/sdk",
	"@modelcontextprotocol/sdk",
}

// CalibrateOptions configures a zero-execution live npm calibration run.
type CalibrateOptions struct {
	FlowDiff       flowdiff.Mode
	RegistryURL    string
	Packages       []string
	PairsPerPkg    int
	Profile        policy.Profile
	RequestTimeout time.Duration
	Concurrency    int
}

// CalibratePairResult records the outcome of evaluating one real consecutive
// release pair (prev -> next) without executing any JavaScript.
type CalibratePairResult struct {
	FlowBaseline string              `json:"flow_baseline,omitempty"`
	FlowFindings []model.FlowFinding `json:"flow_findings,omitempty"`
	Package      string              `json:"package"`
	PrevVersion  string              `json:"prev_version"`
	NewVersion   string              `json:"new_version"`
	Decision     model.DecisionKind  `json:"decision"`
	AddedCaps    string              `json:"added_caps"`
	Reason       string              `json:"reason"`
	Forensics    []string            `json:"forensics,omitempty"`
	InspectMs    float64             `json:"inspect_ms"`
	TarballKB    float64             `json:"tarball_kb"`
}

// CalibrateReport summarizes a real-world zero-execution calibration run.
// Errors are tracked explicitly in AttemptedPackages, FailedPackages, ErrorCount,
// and EffectiveFailureRate so drop-outs are never hidden from headline metrics.
type CalibrateReport struct {
	FlowDiff             flowdiff.Mode         `json:"flow_diff"`
	RegistryURL          string                `json:"registry_url"`
	Profile              policy.Profile        `json:"profile"`
	AttemptedPackages    int                   `json:"attempted_packages"`
	EvaluatedPackages    int                   `json:"evaluated_packages"`
	FailedPackages       int                   `json:"failed_packages"`
	CompletionRate       float64               `json:"completion_rate"`
	TotalPairs           int                   `json:"total_pairs"`
	ErrorCount           int                   `json:"error_count"`
	FastLaneCount        int                   `json:"fast_lane_count"`
	WarnCount            int                   `json:"warn_count"`
	QuarantineCount      int                   `json:"quarantine_count"`
	FalsePosRate         float64               `json:"false_positive_rate"`
	EffectiveFailureRate float64               `json:"effective_failure_rate"`
	FPRClopperPearson95  [2]float64            `json:"fpr_clopper_pearson_95"`
	FPRWilson95          [2]float64            `json:"fpr_wilson_95"`
	P50InspectMs         float64               `json:"p50_inspect_ms"`
	P95InspectMs         float64               `json:"p95_inspect_ms"`
	P99InspectMs         float64               `json:"p99_inspect_ms"`
	Errors               []string              `json:"errors,omitempty"`
	Pairs                []CalibratePairResult `json:"pairs"`
}

type registryPackument struct {
	Name     string                     `json:"name"`
	Versions map[string]registryVersion `json:"versions"`
}

type registryVersion struct {
	Version string `json:"version"`
	Dist    struct {
		Tarball   string `json:"tarball"`
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

// RunCalibration fetches consecutive stable npm release pairs from RegistryURL
// and runs static tarball + capability-delta + policy analysis with zero code execution.
func RunCalibration(ctx context.Context, opts CalibrateOptions) (CalibrateReport, error) {
	regURL := strings.TrimRight(strings.TrimSpace(opts.RegistryURL), "/")
	if regURL == "" {
		regURL = "https://registry.npmjs.org"
	}
	pkgs := opts.Packages
	if len(pkgs) == 0 {
		pkgs = DefaultAdversarialBenignPackages
	}
	pairsPerPkg := opts.PairsPerPkg
	if pairsPerPkg <= 0 {
		pairsPerPkg = 3
	}
	timeout := opts.RequestTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	if concurrency > len(pkgs) {
		concurrency = len(pkgs)
	}
	if concurrency < 1 {
		concurrency = 1
	}
	profOpts, err := policy.OptionsForProfile(opts.Profile)
	if err != nil {
		return CalibrateReport{}, err
	}
	if opts.FlowDiff != "" {
		mode, err := flowdiff.ParseMode(string(opts.FlowDiff))
		if err != nil {
			return CalibrateReport{}, err
		}
		profOpts.FlowDiff = mode
	}
	engine := policy.NewEngine(profOpts)
	limits := tarball.DefaultLimits()
	client, err := newCalibrateHTTPClient(regURL, timeout)
	if err != nil {
		return CalibrateReport{}, err
	}

	type pkgOutcome struct {
		pairs  []CalibratePairResult
		errors []string
	}
	outcomes := make([]pkgOutcome, len(pkgs))

	workCh := make(chan int, len(pkgs))
	for idx := range pkgs {
		workCh <- idx
	}
	close(workCh)

	var wg sync.WaitGroup
	wg.Add(concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			for idx := range workCh {
				pkg := pkgs[idx]
				var out pkgOutcome
				pack, err := fetchPackument(ctx, client, regURL, pkg)
				if err != nil {
					out.errors = append(out.errors, fmt.Sprintf("%s: fetch packument: %v", pkg, err))
					outcomes[idx] = out
					continue
				}

				vers := selectRecentStableVersions(pack.Versions, pairsPerPkg+1)
				if len(vers) < 2 {
					out.errors = append(out.errors, fmt.Sprintf("%s: fewer than 2 stable versions available", pkg))
					outcomes[idx] = out
					continue
				}

				// Cache fingerprints per version so adjacent pairs reuse prevFP without re-downloading.
				fpCache := make(map[string]model.Fingerprint, len(vers))
				sizeCache := make(map[string]int, len(vers))
				inspectMsCache := make(map[string]float64, len(vers))

				fetchAndFP := func(ver string) (model.Fingerprint, int, float64, error) {
					if fp, ok := fpCache[ver]; ok {
						return fp, sizeCache[ver], inspectMsCache[ver], nil
					}
					rv := pack.Versions[ver]
					if rv.Dist.Tarball == "" {
						return model.Fingerprint{}, 0, 0, fmt.Errorf("missing tarball URL")
					}
					tgz, err := fetchTarballBytes(ctx, client, rv.Dist.Tarball, limits.MaxCompressedBytes)
					if err != nil {
						return model.Fingerprint{}, 0, 0, err
					}
					if rv.Dist.Integrity != "" {
						if _, err := store.VerifySRI(tgz, rv.Dist.Integrity); err != nil {
							return model.Fingerprint{}, 0, 0, err
						}
					} else if rv.Dist.Shasum != "" {
						if err := store.VerifySHA1Hex(tgz, rv.Dist.Shasum); err != nil {
							return model.Fingerprint{}, 0, 0, err
						}
					} else {
						return model.Fingerprint{}, 0, 0, fmt.Errorf("missing dist.integrity and dist.shasum (fail-closed)")
					}

					start := time.Now()
					fp, err := fingerprintFromTarballOpts(pkg, ver, tgz, limits, profOpts.FlowDiff == flowdiff.ModeOff)
					ms := elapsedMs(start)
					if err != nil {
						return model.Fingerprint{}, 0, 0, err
					}
					fpCache[ver] = fp
					sizeCache[ver] = len(tgz)
					inspectMsCache[ver] = ms
					return fp, len(tgz), ms, nil
				}

				for i := 0; i+1 < len(vers); i++ {
					prevVer := vers[i]
					nextVer := vers[i+1]

					prevFP, _, _, err := fetchAndFP(prevVer)
					if err != nil {
						out.errors = append(out.errors, fmt.Sprintf("%s@%s: %v", pkg, prevVer, err))
						continue
					}
					nextFP, nextBytes, nextMs, err := fetchAndFP(nextVer)
					if err != nil {
						out.errors = append(out.errors, fmt.Sprintf("%s@%s: %v", pkg, nextVer, err))
						continue
					}

					deltaStart := time.Now()
					nextCopy := nextFP
					delta := proxy.ComputeFullDelta(&prevFP, &nextCopy)
					dec := engine.Evaluate(delta, nextCopy, &prevFP, nil, nil)
					totalMs := nextMs + elapsedMs(deltaStart)

					out.pairs = append(out.pairs, CalibratePairResult{
						FlowBaseline: dec.Delta.FlowBaseline, FlowFindings: dec.Delta.FlowFindings,
						Package:     pkg,
						PrevVersion: prevVer,
						NewVersion:  nextVer,
						Decision:    dec.Decision,
						AddedCaps:   delta.Added.String(),
						Reason:      dec.Reason,
						Forensics:   dec.ForensicLines,
						InspectMs:   totalMs,
						TarballKB:   float64(nextBytes) / 1024.0,
					})
				}
				outcomes[idx] = out
			}
		}()
	}
	wg.Wait()

	report := CalibrateReport{
		FlowDiff:          profOpts.FlowDiff,
		RegistryURL:       regURL,
		Profile:           profOpts.Profile,
		AttemptedPackages: len(pkgs),
	}
	var latencies []float64
	for _, out := range outcomes {
		if len(out.pairs) > 0 {
			report.EvaluatedPackages++
		} else {
			report.FailedPackages++
		}
		report.Errors = append(report.Errors, out.errors...)
		for _, p := range out.pairs {
			report.TotalPairs++
			latencies = append(latencies, p.InspectMs)
			switch p.Decision {
			case model.DecisionAllowFastLane:
				report.FastLaneCount++
			case model.DecisionAllowWarn:
				report.WarnCount++
			case model.DecisionQuarantine:
				report.QuarantineCount++
			}
			report.Pairs = append(report.Pairs, p)
		}
	}
	report.ErrorCount = len(report.Errors)
	report.CompletionRate = safeRate(report.EvaluatedPackages, report.AttemptedPackages)

	if report.TotalPairs == 0 {
		return report, fmt.Errorf("eval: calibration evaluated 0 release pairs (%d errors)", len(report.Errors))
	}
	report.FalsePosRate = safeRate(report.QuarantineCount, report.TotalPairs)
	report.EffectiveFailureRate = safeRate(report.QuarantineCount+report.ErrorCount, report.TotalPairs+report.ErrorCount)
	cpLow, cpHigh := ClopperPearsonCI95(report.QuarantineCount, report.TotalPairs)
	report.FPRClopperPearson95 = [2]float64{cpLow, cpHigh}
	wLow, wHigh := WilsonCI95(report.QuarantineCount, report.TotalPairs)
	report.FPRWilson95 = [2]float64{wLow, wHigh}
	report.P50InspectMs = percentile(latencies, 0.50)
	report.P95InspectMs = percentile(latencies, 0.95)
	report.P99InspectMs = percentile(latencies, 0.99)
	return report, nil
}

func newCalibrateHTTPClient(regURL string, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(regURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("eval: invalid registry URL %q", regURL)
	}
	host := strings.ToLower(u.Hostname())
	allowLoopback := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
		allowLoopback = true
	}
	allowHTTP := strings.EqualFold(u.Scheme, "http") && allowLoopback
	if strings.EqualFold(u.Scheme, "http") && !allowHTTP {
		return nil, errors.New("eval: non-loopback registry URL must use https://")
	}

	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			addr := ap.Addr().Unmap()
			if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
				return fmt.Errorf("eval: blocked disallowed IP %s", addr)
			}
			if addr.IsPrivate() {
				return fmt.Errorf("eval: blocked private IP %s", addr)
			}
			if addr.IsLoopback() && !allowLoopback {
				return fmt.Errorf("eval: blocked loopback IP %s", addr)
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("eval: exceeded max 5 redirects")
			}
			prev := via[len(via)-1]
			if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("eval: refused HTTPS to HTTP redirect downgrade")
			}
			return nil
		},
	}, nil
}

// FormatCalibrationMarkdown formats a CalibrateReport as GitHub-flavored markdown.
func FormatCalibrationMarkdown(r CalibrateReport) string {
	var b strings.Builder
	b.WriteString("# douse Real-World Adversarial Benign Calibration\n\n")
	fmt.Fprintf(&b, "- **Registry:** `%s` | **Profile:** `%s`\n", r.RegistryURL, r.Profile)
	fmt.Fprintf(&b, "- **Packages:** %d/%d completed (**%.1f%%**; %d failed, %d total errors)\n",
		r.EvaluatedPackages, r.AttemptedPackages, r.CompletionRate*100, r.FailedPackages, r.ErrorCount)
	fmt.Fprintf(&b, "- **Evaluated Release Pairs:** %d | **Fast-Lane:** %d | **Warn:** %d | **Quarantined (FP):** %d (**%.2f%% FPR**; exact 95%% Clopper-Pearson CI `[%.2f%%, %.2f%%]`, Wilson 95%% CI `[%.2f%%, %.2f%%]`)\n",
		r.TotalPairs, r.FastLaneCount, r.WarnCount, r.QuarantineCount, r.FalsePosRate*100,
		r.FPRClopperPearson95[0]*100, r.FPRClopperPearson95[1]*100,
		r.FPRWilson95[0]*100, r.FPRWilson95[1]*100)
	fmt.Fprintf(&b, "- **Effective Failure Rate (Quarantines + Errors / Pairs + Errors):** %.2f%% (%d/%d)\n",
		r.EffectiveFailureRate*100, r.QuarantineCount+r.ErrorCount, r.TotalPairs+r.ErrorCount)
	fmt.Fprintf(&b, "- **Static Analysis Latency (Tarball + Lexer + ΔCap+ + Policy):** p50 = %.2f ms, p95 = %.2f ms, p99 = %.2f ms\n\n",
		r.P50InspectMs, r.P95InspectMs, r.P99InspectMs)

	b.WriteString("| Package | Release Pair | Size (KB) | Added Caps | Inspect (ms) | Decision |\n")
	b.WriteString("| --- | --- | ---: | --- | ---: | --- |\n")
	for _, p := range r.Pairs {
		fmt.Fprintf(&b, "| `%s` | `%s -> %s` | %.1f | %s | %.2f | `%s` |\n",
			p.Package, p.PrevVersion, p.NewVersion, p.TarballKB, p.AddedCaps, p.InspectMs, p.Decision)
	}
	if len(r.Errors) > 0 {
		b.WriteString("\n### Skipped / Errors\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	return b.String()
}

func fetchPackument(ctx context.Context, client *http.Client, regURL, pkg string) (*registryPackument, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, regURL+"/"+pkg, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json, application/json;q=0.9")
	req.Header.Set("User-Agent", "douse-calibrate/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	var pack registryPackument
	if err := json.Unmarshal(body, &pack); err != nil {
		return nil, err
	}
	return &pack, nil
}

func fetchTarballBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "douse-calibrate/0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tarball HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("tarball exceeds %d byte cap", maxBytes)
	}
	return data, nil
}

func selectRecentStableVersions(versions map[string]registryVersion, count int) []string {
	var stable []string
	for v := range versions {
		if semver.IsStable(v) {
			stable = append(stable, v)
		}
	}
	slices.SortFunc(stable, func(a, b string) int {
		return cmp.Or(semver.Compare(a, b), strings.Compare(a, b))
	})
	if len(stable) > count {
		stable = stable[len(stable)-count:]
	}
	return slices.Clone(stable)
}

func compareCalSemver(a, b string) int {
	ap := strings.Split(strings.TrimPrefix(a, "v"), ".")
	bp := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := max(len(ap), len(bp))
	for i := range n {
		var ai, bi int
		if i < len(ap) {
			ai, _ = strconv.Atoi(ap[i])
		}
		if i < len(bp) {
			bi, _ = strconv.Atoi(bp[i])
		}
		if ai != bi {
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a, b)
}
