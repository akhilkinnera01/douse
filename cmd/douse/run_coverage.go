package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/store"
)

const maxUnobservedCoverageSample = 10

// RunCoverage reports truthful per-run inspection coverage.
//
// Proxy-observed fields count distinct tarball artifacts actually processed by
// Douse during this run. Installed-tree fields reconcile the post-run
// node_modules/.package-lock.json against digest-bound proxy observations
// (auditing only; never preventive enforcement, and never inferred from an npm
// cache hit or on-disk CAS entry alone).
type RunCoverage struct {
	ObservedEvaluatedCurrentPolicy int  `json:"observed_evaluated_current_policy"`
	ObservedEvaluatedFresh         int  `json:"observed_evaluated_fresh"`
	ObservedEvaluatedWarmCAS       int  `json:"observed_evaluated_warm_cas"`
	ObservedPriorVerdictReused     int  `json:"observed_prior_verdict_reused"`
	ObservedQuarantined            int  `json:"observed_quarantined,omitempty"`
	TrackingTruncated              bool `json:"tracking_truncated,omitempty"`

	InstalledTreeSource       string   `json:"installed_tree_source"`
	InstalledArtifacts        int      `json:"installed_artifacts"`
	InstalledEvaluatedCurrent int      `json:"installed_evaluated_current_policy"`
	InstalledEvaluatedFresh   int      `json:"installed_evaluated_fresh"`
	InstalledEvaluatedWarmCAS int      `json:"installed_evaluated_warm_cas"`
	InstalledPriorVerdict     int      `json:"installed_prior_verdict_reused"`
	InstalledUnobserved       int      `json:"installed_unobserved"`
	InstalledUnobservedSample []string `json:"installed_unobserved_sample,omitempty"`
}

// RunTiming records wall-clock stage durations (in ms) for a `douse run` invocation.
type RunTiming struct {
	TotalMs             float64 `json:"total_ms"`
	ConfigProbeMs       float64 `json:"config_probe_ms"`
	ProxyStartupMs      float64 `json:"proxy_startup_ms"`
	ChildCommandMs      float64 `json:"child_command_ms"`
	ProxyShutdownMs     float64 `json:"proxy_shutdown_ms"`
	LockfileNormalizeMs float64 `json:"lockfile_normalize_ms"`
	CoverageAuditMs     float64 `json:"coverage_audit_ms"`
}

// RunResources records Go runtime memory/GC stats, process CPU/RSS, and disk
// I/O counters observed for a `douse run` invocation.
type RunResources struct {
	ChildUserCPUMs      float64 `json:"child_user_cpu_ms"`
	ChildSystemCPUMs    float64 `json:"child_system_cpu_ms"`
	DouseUserCPUMs      float64 `json:"douse_user_cpu_ms,omitempty"`
	DouseSystemCPUMs    float64 `json:"douse_system_cpu_ms,omitempty"`
	DouseMaxRSSBytes    int64   `json:"douse_max_rss_bytes,omitempty"`
	ChildrenUserCPUMs   float64 `json:"children_user_cpu_ms,omitempty"`
	ChildrenSystemCPUMs float64 `json:"children_system_cpu_ms,omitempty"`
	ChildrenMaxRSSBytes int64   `json:"children_max_rss_bytes,omitempty"`
	DouseIORCharBytes   int64   `json:"douse_io_rchar_bytes,omitempty"`
	DouseIOWCharBytes   int64   `json:"douse_io_wchar_bytes,omitempty"`
	DouseIOReadBytes    int64   `json:"douse_io_read_bytes,omitempty"`
	DouseIOWriteBytes   int64   `json:"douse_io_write_bytes,omitempty"`
	DouseIOSysCR        int64   `json:"douse_io_syscr,omitempty"`
	DouseIOSysCW        int64   `json:"douse_io_syscw,omitempty"`
	GoHeapAllocBytes    uint64  `json:"go_heap_alloc_bytes"`
	GoHeapInuseBytes    uint64  `json:"go_heap_inuse_bytes"`
	GoTotalAllocBytes   uint64  `json:"go_total_alloc_bytes"`
	GoSysBytes          uint64  `json:"go_sys_bytes"`
	GoNumGC             uint32  `json:"go_num_gc"`
	GoGCPauseTotalMs    float64 `json:"go_gc_pause_total_ms"`
}

func roundDurationMs(d time.Duration) float64 {
	return math.Round(float64(d.Nanoseconds())/1e3) / 1e3
}

func captureRunResources(cmd *exec.Cmd) RunResources {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	res := RunResources{
		GoHeapAllocBytes:  ms.HeapAlloc,
		GoHeapInuseBytes:  ms.HeapInuse,
		GoTotalAllocBytes: ms.TotalAlloc,
		GoSysBytes:        ms.Sys,
		GoNumGC:           ms.NumGC,
		GoGCPauseTotalMs:  roundDurationMs(time.Duration(ms.PauseTotalNs)),
	}
	if cmd != nil && cmd.ProcessState != nil {
		res.ChildUserCPUMs = roundDurationMs(cmd.ProcessState.UserTime())
		res.ChildSystemCPUMs = roundDurationMs(cmd.ProcessState.SystemTime())
	}
	populateOSRunResources(&res)
	return res
}

func isPublicOrListenerResolvedURL(resolved, proxyURL string) bool {
	resolved = strings.TrimSpace(resolved)
	if resolved == "" {
		return true
	}
	if proxyURL != "" && strings.HasPrefix(resolved, proxyURL+"/") {
		return true
	}
	u, err := url.Parse(resolved)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return proxy.IsCanonicalPublicNPMRegistry(u.Scheme + "://" + u.Host)
}

func auditRunCoverage(lockRoot, proxyURL string, isGlobal bool, srv *proxy.Server, summary proxy.RunSummary) RunCoverage {
	cov := RunCoverage{
		ObservedEvaluatedCurrentPolicy: summary.ObservedEvaluatedFresh + summary.ObservedEvaluatedWarmCAS,
		ObservedEvaluatedFresh:         summary.ObservedEvaluatedFresh,
		ObservedEvaluatedWarmCAS:       summary.ObservedEvaluatedWarmCAS,
		ObservedPriorVerdictReused:     summary.ObservedPriorVerdictReused,
		ObservedQuarantined:            summary.ObservedQuarantined,
		TrackingTruncated:              summary.CoverageTrackingTruncated,
		InstalledTreeSource:            "none",
	}
	if isGlobal || srv == nil {
		return cov
	}
	if strings.TrimSpace(lockRoot) == "" {
		lockRoot = "."
	}
	root, err := os.OpenRoot(lockRoot)
	if err != nil {
		return cov
	}
	defer root.Close()

	hiddenLock := filepath.Join("node_modules", ".package-lock.json")
	info, err := root.Lstat(hiddenLock)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			cov.InstalledTreeSource = "unreadable"
		}
		return cov
	}
	if !info.Mode().IsRegular() || info.Size() > maxLockSize {
		cov.InstalledTreeSource = "unreadable"
		return cov
	}
	f, err := root.Open(hiddenLock)
	if err != nil {
		cov.InstalledTreeSource = "unreadable"
		return cov
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLockSize+1))
	_ = f.Close()
	if err != nil || len(raw) > maxLockSize {
		cov.InstalledTreeSource = "unreadable"
		return cov
	}
	lf, err := lockdiff.ParseLockfile(raw)
	if err != nil {
		cov.InstalledTreeSource = "unreadable"
		return cov
	}

	cov.InstalledTreeSource = "node_modules/.package-lock.json"

	type dedupEntry struct {
		entry lockdiff.Entry
	}
	seen := make(map[[32]byte]dedupEntry, len(lf.Entries))
	order := make([][32]byte, 0, len(lf.Entries))
	for _, e := range lf.Entries {
		digestTok := ""
		if e.SHA512 != "" {
			digestTok = "sha512:" + strings.ToLower(strings.TrimSpace(e.SHA512))
		} else if sriTok := store.CanonicalSRIToken(e.Integrity); sriTok != "" {
			digestTok = sriTok
		}
		var keyParts [5]string
		if digestTok != "" {
			keyParts = [5]string{e.Package, e.Version, digestTok, "", ""}
		} else {
			keyParts = [5]string{e.Package, e.Version, "", e.Resolved, e.Path}
		}
		kb, _ := json.Marshal(keyParts)
		key := sha256.Sum256(kb)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = dedupEntry{entry: e}
		order = append(order, key)
	}

	var unobservedNames []string
	for _, key := range order {
		e := seen[key].entry
		cov.InstalledArtifacts++
		if !isPublicOrListenerResolvedURL(e.Resolved, proxyURL) {
			cov.InstalledUnobserved++
			unobservedNames = append(unobservedNames, formatInstalledArtifactLabel(e))
			continue
		}
		kind, ok := srv.LookupObservedArtifact(e.Package, e.Version, e.SHA512, e.Integrity)
		if !ok {
			cov.InstalledUnobserved++
			unobservedNames = append(unobservedNames, formatInstalledArtifactLabel(e))
			continue
		}
		switch kind {
		case proxy.CoverageEvaluatedFresh:
			cov.InstalledEvaluatedFresh++
			cov.InstalledEvaluatedCurrent++
		case proxy.CoverageEvaluatedWarmCAS:
			cov.InstalledEvaluatedWarmCAS++
			cov.InstalledEvaluatedCurrent++
		case proxy.CoveragePriorVerdictReused:
			cov.InstalledPriorVerdict++
		default:
			cov.InstalledUnobserved++
			unobservedNames = append(unobservedNames, formatInstalledArtifactLabel(e))
		}
	}
	if len(unobservedNames) > 0 {
		sort.Strings(unobservedNames)
		if len(unobservedNames) > maxUnobservedCoverageSample {
			unobservedNames = unobservedNames[:maxUnobservedCoverageSample]
		}
		cov.InstalledUnobservedSample = unobservedNames
	}
	return cov
}

func formatInstalledArtifactLabel(e lockdiff.Entry) string {
	if e.Version != "" {
		return fmt.Sprintf("%s@%s", e.Package, e.Version)
	}
	return e.Package
}

func printRunCoverageLine(w io.Writer, cov RunCoverage) {
	switch cov.InstalledTreeSource {
	case "node_modules/.package-lock.json":
		fmt.Fprintf(w, "[douse] coverage (post-run node_modules audit): installed=%d evaluated_current_policy=%d (fresh=%d, warm_cas=%d) prior_verdict_reused=%d unobserved=%d",
			cov.InstalledArtifacts, cov.InstalledEvaluatedCurrent, cov.InstalledEvaluatedFresh, cov.InstalledEvaluatedWarmCAS, cov.InstalledPriorVerdict, cov.InstalledUnobserved)
		if cov.InstalledUnobserved > 0 {
			fmt.Fprint(w, " (not fetched through Douse on this run: e.g. npm cache, existing node_modules, or scoped registry)")
		}
		if cov.TrackingTruncated {
			fmt.Fprint(w, " [coverage tracking limit reached]")
		}
		fmt.Fprintln(w)
	case "unreadable":
		fmt.Fprintf(w, "[douse] coverage (proxy): evaluated_current_policy=%d (fresh=%d, warm_cas=%d) prior_verdict_reused=%d (node_modules/.package-lock.json unreadable; installed-tree audit skipped)\n",
			cov.ObservedEvaluatedCurrentPolicy, cov.ObservedEvaluatedFresh, cov.ObservedEvaluatedWarmCAS, cov.ObservedPriorVerdictReused)
	default:
		if cov.ObservedEvaluatedCurrentPolicy > 0 || cov.ObservedQuarantined > 0 {
			fmt.Fprintf(w, "[douse] coverage (proxy): evaluated_current_policy=%d (fresh=%d, warm_cas=%d) prior_verdict_reused=%d",
				cov.ObservedEvaluatedCurrentPolicy, cov.ObservedEvaluatedFresh, cov.ObservedEvaluatedWarmCAS, cov.ObservedPriorVerdictReused)
			if cov.ObservedQuarantined > 0 {
				fmt.Fprintf(w, " quarantined=%d", cov.ObservedQuarantined)
			}
			fmt.Fprintln(w)
		}
	}
}
