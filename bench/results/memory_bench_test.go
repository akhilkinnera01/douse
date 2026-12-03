//go:build linux && memorybench

package results_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

type memStatsRow struct {
	Workload         string  `json:"workload"`
	MaxMemoryMB      int64   `json:"max_memory_mb"`
	VmHWMMiB         float64 `json:"vm_hwm_mib"`
	PeakHeapAllocMiB float64 `json:"peak_heap_alloc_mib"`
	EndHeapAllocMiB  float64 `json:"end_heap_alloc_mib"`
	TotalAllocMiB    float64 `json:"total_alloc_mib"`
	NumGC            uint32  `json:"num_gc"`
	GCPauseTotalMs   float64 `json:"gc_pause_total_ms"`
	ElapsedMs        int64   `json:"elapsed_ms"`
	ColdMs           int64   `json:"cold_ms,omitempty"`
	WarmMs           int64   `json:"warm_ms,omitempty"`
}

func readMemVmHWMKiB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func samplePeakHeap(done <-chan struct{}) <-chan uint64 {
	ch := make(chan uint64, 1)
	go func() {
		var peak uint64
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-done:
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peak {
					peak = ms.HeapAlloc
				}
				ch <- peak
				return
			case <-tk.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peak {
					peak = ms.HeapAlloc
				}
			}
		}
	}()
	return ch
}

type fixtureInfo struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	BaseVer     string `json:"base_ver"`
	HeadVer     string `json:"head_ver"`
	BaseSRI     string `json:"base_sri"`
	HeadSRI     string `json:"head_sri"`
	BaseTarURL  string `json:"base_tar_url"`
	HeadTarURL  string `json:"head_tar_url"`
	TarballSize int    `json:"tarball_size"`
}

type manifestFile struct {
	BaseURL       string        `json:"base_url"`
	PackumentSize int           `json:"packument_size"`
	Fixtures      []fixtureInfo `json:"fixtures"`
}

// The registry runs in its own process. Every invocation measures just one
// scanner/workload/limit combination, including the loopback HTTP client.
func TestMemoryBenchChild(t *testing.T) {
	manifest := os.Getenv("DOUSE_MEM_MANIFEST")
	if manifest == "" {
		t.Skip("run via run_memory.py")
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var m manifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Fixtures) != 16 {
		t.Fatalf("want 16 fixture entries, got %d", len(m.Fixtures))
	}
	limit, err := strconv.ParseInt(os.Getenv("DOUSE_MEM_LIMIT"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if limit > 0 {
		debug.SetMemoryLimit(limit << 20)
	}
	row := memStatsRow{Workload: os.Getenv("DOUSE_MEM_KIND"), MaxMemoryMB: limit}
	done := make(chan struct{})
	peakCh := samplePeakHeap(done)
	t0 := time.Now()
	switch row.Workload {
	case "lockdiff":
		runLockdiff(t, m)
	case "proxy":
		row.ColdMs, row.WarmMs = runProxy(t, m)
	default:
		t.Fatalf("unknown workload %q", row.Workload)
	}
	row.ElapsedMs = time.Since(t0).Milliseconds()
	close(done)
	peak := <-peakCh
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	const mib = 1024 * 1024
	row.VmHWMMiB = float64(readMemVmHWMKiB()) / 1024
	row.PeakHeapAllocMiB = float64(peak) / mib
	row.EndHeapAllocMiB = float64(ms.HeapAlloc) / mib
	row.TotalAllocMiB = float64(ms.TotalAlloc) / mib
	row.NumGC = ms.NumGC
	row.GCPauseTotalMs = float64(ms.PauseTotalNs) / 1e6
	if row.VmHWMMiB <= 0 {
		t.Fatal("missing Linux VmHWM")
	}
	out, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("DOUSE_MEM_OUT"), out, 0600); err != nil {
		t.Fatal(err)
	}
}

func runLockdiff(t *testing.T, m manifestFile) {
	baseLF := lockdiff.Lockfile{LockfileVersion: 3}
	headLF := lockdiff.Lockfile{LockfileVersion: 3}
	for _, fx := range m.Fixtures {
		headLF.Entries = append(headLF.Entries, lockdiff.Entry{
			Path:      "node_modules/" + fx.Name,
			Package:   fx.Name,
			Version:   fx.HeadVer,
			Resolved:  fx.HeadTarURL,
			Integrity: fx.HeadSRI,
			SHA512:    lockdiff.ParseIntegritySHA512(fx.HeadSRI),
		})
		if fx.Kind == "upgrade" {
			baseLF.Entries = append(baseLF.Entries, lockdiff.Entry{
				Path:      "node_modules/" + fx.Name,
				Package:   fx.Name,
				Version:   fx.BaseVer,
				Resolved:  fx.BaseTarURL,
				Integrity: fx.BaseSRI,
				SHA512:    lockdiff.ParseIntegritySHA512(fx.BaseSRI),
			})
		}
	}

	opts, err := policy.OptionsForProfile(policy.ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	opts.FlowDiff = flowdiff.ModeWarn
	engine := policy.NewEngine(opts)

	rep, err := lockdiff.Evaluate(context.Background(), baseLF, headLF, lockdiff.Options{
		RegistryURL:      m.BaseURL,
		AllowPrivate:     true,
		Concurrency:      8,
		FetchTimeout:     60 * time.Second,
		MaxInFlightBytes: 256 << 20,
		TarballLimits:    tarball.DefaultLimits(),
		Engine:           engine,
		Profile:          policy.ProfileBalanced,
		FlowDiff:         flowdiff.ModeWarn,
	})

	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalChanged != len(m.Fixtures) || rep.Errors != 0 || rep.Allowed != len(m.Fixtures) {
		t.Fatalf("evaluated %d changes with %d allowed and %d errors", rep.TotalChanged, rep.Allowed, rep.Errors)
	}
}

func runProxy(t *testing.T, m manifestFile) (int64, int64) {
	tmpDir := t.TempDir()
	st, err := store.NewWithOptions(tmpDir, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	osvClient := osv.NewClient(osv.Options{BaseURL: m.BaseURL})
	pOpts, err := policy.OptionsForProfile(policy.ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	pOpts.OSVClient = osvClient
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:          m.BaseURL,
		AllowPrivateUpstream: true,
		Store:                st,
		Engine:               policy.NewEngine(pOpts),
		OSVClient:            osvClient,
		FailMode:             proxy.FailClosed,
		MaxConcurrentFetches: 8,
		MaxInFlightBytes:     256 << 20,
		TarballLimits:        tarball.DefaultLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	client := &http.Client{Timeout: 90 * time.Second}
	fetch := func(url string, want int64) error {
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			defer resp.Body.Close()
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			return fmt.Errorf("%s returned HTTP %d: %s", url, resp.StatusCode, msg)
		}
		n, readErr := io.Copy(io.Discard, resp.Body)
		if err := errors.Join(readErr, resp.Body.Close()); err != nil {
			return err
		}
		if resp.StatusCode != 200 || n <= 0 || (want > 0 && n != want) {
			return fmt.Errorf("%s returned HTTP %d, %d bytes (expected %d)", url, resp.StatusCode, n, want)
		}
		return nil
	}
	batch := func(cold bool) int64 {
		start := time.Now()
		var wg sync.WaitGroup
		for _, fx := range m.Fixtures[:8] {
			wg.Go(func() {
				if cold {
					if err := fetch(ts.URL+"/"+fx.Name, 0); err != nil {
						t.Error(err)
						return
					}
				}
				if err := fetch(fmt.Sprintf("%s/%s/-/%s-%s.tgz", ts.URL, fx.Name, fx.Name, fx.HeadVer), int64(fx.TarballSize)); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		return time.Since(start).Milliseconds()
	}
	cold, warm := batch(true), batch(false)
	for _, pattern := range []string{".inspection-*", ".packument-*"} {
		files, err := filepath.Glob(filepath.Join(tmpDir, pattern))
		if err != nil || len(files) > 0 {
			t.Fatalf("staging files %v (error %v)", files, err)
		}
	}
	return cold, warm
}
