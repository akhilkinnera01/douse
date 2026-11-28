package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/capability"
	"github.com/akhilkinnera01/capgate/internal/mcpdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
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
	RegistryURL    string
	Packages       []string
	PairsPerPkg    int
	Profile        policy.Profile
	RequestTimeout time.Duration
}

// CalibratePairResult records the outcome of evaluating one real consecutive
// release pair (prev -> next) without executing any JavaScript.
type CalibratePairResult struct {
	Package     string             `json:"package"`
	PrevVersion string             `json:"prev_version"`
	NewVersion  string             `json:"new_version"`
	Decision    model.DecisionKind `json:"decision"`
	AddedCaps   string             `json:"added_caps"`
	Reason      string             `json:"reason"`
	Forensics   []string           `json:"forensics,omitempty"`
	InspectMs   float64            `json:"inspect_ms"`
	TarballKB   float64            `json:"tarball_kb"`
}

// CalibrateReport summarizes a real-world zero-execution calibration run.
type CalibrateReport struct {
	RegistryURL    string                `json:"registry_url"`
	Profile        policy.Profile        `json:"profile"`
	TotalPairs     int                   `json:"total_pairs"`
	FastLaneCount  int                   `json:"fast_lane_count"`
	WarnCount      int                   `json:"warn_count"`
	QuarantineCount int                  `json:"quarantine_count"`
	FalsePosRate   float64               `json:"false_positive_rate"`
	P50InspectMs   float64               `json:"p50_inspect_ms"`
	P95InspectMs   float64               `json:"p95_inspect_ms"`
	Errors         []string              `json:"errors,omitempty"`
	Pairs          []CalibratePairResult `json:"pairs"`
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
	profOpts, err := policy.OptionsForProfile(opts.Profile)
	if err != nil {
		return CalibrateReport{}, err
	}
	engine := policy.NewEngine(profOpts)
	limits := tarball.DefaultLimits()
	client := &http.Client{Timeout: timeout}

	report := CalibrateReport{
		RegistryURL: regURL,
		Profile:     profOpts.Profile,
	}
	var latencies []float64

	for _, pkg := range pkgs {
		pack, err := fetchPackument(ctx, client, regURL, pkg)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("%s: fetch packument: %v", pkg, err))
			continue
		}

		vers := selectRecentStableVersions(pack.Versions, pairsPerPkg+1)
		if len(vers) < 2 {
			report.Errors = append(report.Errors, fmt.Sprintf("%s: fewer than 2 stable versions available", pkg))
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
			}

			start := time.Now()
			fp, err := fingerprintFromTarball(pkg, ver, tgz, limits)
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
				report.Errors = append(report.Errors, fmt.Sprintf("%s@%s: %v", pkg, prevVer, err))
				continue
			}
			nextFP, nextBytes, nextMs, err := fetchAndFP(nextVer)
			if err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("%s@%s: %v", pkg, nextVer, err))
				continue
			}

			deltaStart := time.Now()
			delta := capability.ComputeDelta(&prevFP, nextFP)
			if diffs := mcpdiff.DiffArtifacts(prevFP.MCPArtifacts, nextFP.MCPArtifacts); len(diffs) > 0 {
				delta.MCPDiffs = diffs
				delta.Added |= model.CapMCPRugPull
				nextFP.Capabilities |= model.CapMCPRugPull
			}
			dec := engine.Evaluate(delta, nextFP, &prevFP, nil, nil)
			totalMs := nextMs + elapsedMs(deltaStart)

			report.TotalPairs++
			latencies = append(latencies, totalMs)
			switch dec.Decision {
			case model.DecisionAllowFastLane:
				report.FastLaneCount++
			case model.DecisionAllowWarn:
				report.WarnCount++
			case model.DecisionQuarantine:
				report.QuarantineCount++
			}

			report.Pairs = append(report.Pairs, CalibratePairResult{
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
	}

	report.FalsePosRate = safeRate(report.QuarantineCount, report.TotalPairs)
	report.P50InspectMs = percentile(latencies, 0.50)
	report.P95InspectMs = percentile(latencies, 0.95)
	return report, nil
}

// FormatCalibrationMarkdown formats a CalibrateReport as GitHub-flavored markdown.
func FormatCalibrationMarkdown(r CalibrateReport) string {
	var b strings.Builder
	b.WriteString("# capgate Real-World Adversarial Benign Calibration\n\n")
	fmt.Fprintf(&b, "- **Registry:** `%s` | **Profile:** `%s`\n", r.RegistryURL, r.Profile)
	fmt.Fprintf(&b, "- **Evaluated Release Pairs:** %d | **Fast-Lane:** %d | **Warn:** %d | **Quarantined (FP):** %d (**%.1f%% FPR**)\n",
		r.TotalPairs, r.FastLaneCount, r.WarnCount, r.QuarantineCount, r.FalsePosRate*100)
	fmt.Fprintf(&b, "- **Static Analysis Latency (Tarball + Lexer + ΔCap + Policy):** p50 = %.2f ms, p95 = %.2f ms\n\n",
		r.P50InspectMs, r.P95InspectMs)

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
	req.Header.Set("User-Agent", "capgate-calibrate/0.3")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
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
	req.Header.Set("User-Agent", "capgate-calibrate/0.3")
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
		if strings.Contains(v, "-") {
			continue
		}
		stable = append(stable, v)
	}
	sort.Slice(stable, func(i, j int) bool {
		return compareCalSemver(stable[i], stable[j]) < 0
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
