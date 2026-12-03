package eval

import (
	"slices"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/mcpdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

func TestRun_ZeroFPFullRecallAndBaselines(t *testing.T) {
	report, err := Run(Options{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if report.TotalBenign != 10 {
		t.Errorf("TotalBenign = %d, want 10", report.TotalBenign)
	}
	if report.TotalMalicious != 11 {
		t.Errorf("TotalMalicious = %d, want 11", report.TotalMalicious)
	}
	if len(report.Cases) != 21 {
		t.Fatalf("len(Cases) = %d, want 21", len(report.Cases))
	}

	if report.BenignFalsePositives != 0 || report.FalsePositiveRate != 0 {
		t.Errorf("douse false positives = %d (rate %.3f), want 0", report.BenignFalsePositives, report.FalsePositiveRate)
	}
	if report.MaliciousDetected != 11 || report.Recall != 1.0 {
		t.Errorf("douse recall = %d/11 (%.3f), want 11/11 (1.0)", report.MaliciousDetected, report.Recall)
	}

	// A sub-tick measurement can legitimately be zero. Check the reported
	// median against the 21 fixture measurements instead of clock resolution.
	cold := make([]float64, len(report.Cases))
	for i, c := range report.Cases {
		if c.LatencyMs < 0 {
			t.Fatalf("%s: negative cold latency %f", c.Name, c.LatencyMs)
		}
		cold[i] = c.LatencyMs
	}
	slices.Sort(cold)
	if want := cold[len(cold)/2]; report.P50ColdMs != want {
		t.Errorf("P50ColdMs = %f, want median %f", report.P50ColdMs, want)
	}
	if report.P95ColdMs < report.P50ColdMs {
		t.Errorf("P95ColdMs (%f) < P50ColdMs (%f)", report.P95ColdMs, report.P50ColdMs)
	}
	if report.P50CachedMs <= 0 {
		t.Errorf("P50CachedMs = %f, want > 0", report.P50CachedMs)
	}
	if report.ProxyIterations != 10 {
		t.Errorf("ProxyIterations = %d, want 10", report.ProxyIterations)
	}
	if report.ProxyColdP50Ms <= 0 || report.ProxyColdP95Ms < report.ProxyColdP50Ms {
		t.Errorf("unexpected ProxyCold latencies: p50=%f p95=%f", report.ProxyColdP50Ms, report.ProxyColdP95Ms)
	}
	if report.ProxyWarmP50Ms <= 0 || report.ProxyWarmP95Ms < report.ProxyWarmP50Ms {
		t.Errorf("unexpected ProxyWarm latencies: p50=%f p95=%f", report.ProxyWarmP50Ms, report.ProxyWarmP95Ms)
	}

	if report.ConcurrencyWorkers != defaultConcurrency {
		t.Errorf("ConcurrencyWorkers = %d, want %d", report.ConcurrencyWorkers, defaultConcurrency)
	}
	if report.UpstreamCalls != 1 {
		t.Errorf("UpstreamCalls = %d, want 1", report.UpstreamCalls)
	}
	if report.SingleflightShared != defaultConcurrency-1 {
		t.Errorf("SingleflightShared = %d, want %d", report.SingleflightShared, defaultConcurrency-1)
	}

	byName := make(map[string]CaseResult, len(report.Cases))
	for _, c := range report.Cases {
		byName[c.Name] = c
	}

	// Emergency CVE patch published 5m ago must be fast-laned by douse and blocked by 72h cooldown.
	cveCase, ok := byName["emergency-cve-patch"]
	if !ok {
		t.Fatalf("missing emergency-cve-patch case")
	}
	if cveCase.Decision != model.DecisionAllowFastLane {
		t.Errorf("emergency-cve-patch decision = %s, want %s", cveCase.Decision, model.DecisionAllowFastLane)
	}
	if !strings.Contains(cveCase.Reason, "CVE-2026-0142") {
		t.Errorf("emergency-cve-patch reason %q missing CVE context", cveCase.Reason)
	}
	if !cveCase.Cooldown72hQuarantined {
		t.Errorf("expected Plain 72h Cooldown to false-positive block emergency-cve-patch")
	}
	if !cveCase.SingleScanQuarantined {
		t.Errorf("expected Single-Version Static Scanner to false-positive block emergency-cve-patch")
	}

	// Sleeper (>72h old) must be quarantined by douse and missed by Plain 72h Cooldown.
	sleeper, ok := byName["sleeper-provenance"]
	if !ok {
		t.Fatalf("missing sleeper-provenance case")
	}
	if !sleeper.DouseQuarantined || sleeper.Decision != model.DecisionQuarantine {
		t.Errorf("sleeper-provenance should be quarantined by douse, got %s", sleeper.Decision)
	}
	if sleeper.Cooldown72hQuarantined {
		t.Errorf("expected Plain 72h Cooldown to miss sleeper-provenance (>72h old)")
	}
	if !strings.Contains(sleeper.AddedCaps, "SECRET_PATHS") || !strings.Contains(sleeper.AddedCaps, "NET_EGRESS") {
		t.Errorf("sleeper-provenance AddedCaps = %q, want SECRET_PATHS and NET_EGRESS", sleeper.AddedCaps)
	}

	// Verify specific capability deltas across benign MCP update and all remaining attack fixtures.
	if c := byName["mcp-markdown-server"]; c.Decision != model.DecisionAllowFastLane || c.AddedCaps != "NONE" {
		t.Errorf("mcp-markdown-server = (%s, %s), want (ALLOW_FAST_LANE, NONE)", c.Decision, c.AddedCaps)
	}
	if c := byName["shai-hulud-worm"]; c.Decision != model.DecisionQuarantine || !strings.Contains(c.AddedCaps, "ENV_ACCESS") || !strings.Contains(c.AddedCaps, "NET_EGRESS") {
		t.Errorf("shai-hulud-worm = (%s, %s), want QUARANTINE with ENV_ACCESS,NET_EGRESS", c.Decision, c.AddedCaps)
	}
	if c := byName["phantom-gyp-miasma"]; c.Decision != model.DecisionQuarantine || !strings.Contains(c.AddedCaps, "PHANTOM_GYP") {
		t.Errorf("phantom-gyp-miasma = (%s, %s), want QUARANTINE with PHANTOM_GYP", c.Decision, c.AddedCaps)
	}
	if c := byName["obfuscated-eval"]; c.Decision != model.DecisionQuarantine || !strings.Contains(c.AddedCaps, "CODE_EXEC") || !strings.Contains(c.AddedCaps, "OBFUSCATION") {
		t.Errorf("obfuscated-eval = (%s, %s), want QUARANTINE with CODE_EXEC,OBFUSCATION", c.Decision, c.AddedCaps)
	}
	if c := byName["slopsquat-expresss"]; c.Decision != model.DecisionQuarantine || !strings.Contains(c.Reason, "slopsquatting") {
		t.Errorf("slopsquat-expresss = (%s, %q), want QUARANTINE citing slopsquatting", c.Decision, c.Reason)
	}
	if c := byName["mcp-rug-pull"]; c.Decision != model.DecisionQuarantine || !strings.Contains(c.Reason, "MCP rug-pull") {
		t.Errorf("mcp-rug-pull = (%s, %q), want QUARANTINE citing MCP rug-pull", c.Decision, c.Reason)
	}

	t.Logf("\n%s", FormatMarkdown(report))

	// Verify baseline stats match expected behavior across all 3 strategies.
	if len(report.Baselines) != 3 {
		t.Fatalf("len(Baselines) = %d, want 3", len(report.Baselines))
	}
	baselineByName := make(map[string]BaselineStats, len(report.Baselines))
	for _, b := range report.Baselines {
		baselineByName[b.Name] = b
	}

	cooldown := baselineByName["Plain 72h Cooldown"]
	if cooldown.BenignFP == 0 || cooldown.AttackDetected != 7 {
		t.Errorf("unexpected Plain 72h Cooldown baseline: %+v", cooldown)
	}

	staticScan := baselineByName["Single-Version Static Scanner"]
	if staticScan.BenignFP < 3 || staticScan.AttackDetected >= 11 {
		t.Errorf("unexpected Single-Version Static Scanner baseline: %+v", staticScan)
	}

	douseStats := baselineByName["douse (Zero-Wait ΔCap)"]
	if douseStats.BenignFP != 0 || douseStats.AttackDetected != 11 {
		t.Errorf("unexpected douse baseline: %+v", douseStats)
	}
}

func TestRun_CustomConcurrencyAndMarkdown(t *testing.T) {
	report, err := Run(Options{Concurrency: 25})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if report.ConcurrencyWorkers != 25 {
		t.Errorf("ConcurrencyWorkers = %d, want 25", report.ConcurrencyWorkers)
	}
	if report.UpstreamCalls != 1 {
		t.Errorf("UpstreamCalls = %d, want 1", report.UpstreamCalls)
	}
	if report.SingleflightShared != 24 {
		t.Errorf("SingleflightShared = %d, want 24", report.SingleflightShared)
	}

	md := FormatMarkdown(report)
	for _, needle := range []string{
		"# douse Offline Fixture Smoke & Latency Suite",
		"Full-Stack Proxy (Cold",
		"Full-Stack Proxy (Warm",
		"Plain 72h Cooldown",
		"Single-Version Static Scanner",
		"douse (Zero-Wait ΔCap)",
		"emergency-cve-patch",
		"shai-hulud-worm",
		"phantom-gyp-miasma",
		"sleeper-provenance",
		"obfuscated-eval",
		"slopsquat-expresss",
		"mcp-rug-pull",
	} {
		if !strings.Contains(md, needle) {
			t.Errorf("FormatMarkdown output missing %q", needle)
		}
	}
}

func BenchmarkEvalPipeline(b *testing.B) {
	fixtures, err := buildCorpus()
	if err != nil {
		b.Fatalf("buildCorpus failed: %v", err)
	}

	engine := policy.NewEngine(policy.DefaultOptions())
	limits := tarball.DefaultLimits()

	prevFPs := make([]*model.Fingerprint, len(fixtures))
	for i, f := range fixtures {
		if f.prevTgz != nil {
			fp, err := fingerprintFromTarball(f.spec.Prev.Name, f.spec.Prev.Version, f.prevTgz, limits)
			if err != nil {
				b.Fatalf("inspect prev %s: %v", f.spec.Name, err)
			}
			prevFPs[i] = &fp
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		for i, f := range fixtures {
			nextFP, err := fingerprintFromTarball(f.spec.Next.Name, f.spec.Next.Version, f.nextTgz, limits)
			if err != nil {
				b.Fatalf("inspect next %s: %v", f.spec.Name, err)
			}
			delta := capability.ComputeDelta(prevFPs[i], nextFP)
			if prevFPs[i] != nil {
				delta.MCPDiffs = mcpdiff.DiffArtifacts(prevFPs[i].MCPArtifacts, nextFP.MCPArtifacts)
			}
			dec := engine.Evaluate(delta, nextFP, prevFPs[i], nil, f.spec.CVEs)
			if (dec.Decision == model.DecisionQuarantine) != f.spec.ExpectedQuarantine {
				b.Fatalf("unexpected decision %s for %s", dec.Decision, f.spec.Name)
			}
		}
	}
}
