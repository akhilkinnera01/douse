//go:build throughputbench

package results_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/store"
)

type synthPkg struct {
	name string
	ver  string
	tgz  []byte
	sri  string
}

func makeSynthTarball(name, ver string, targetBytes int) synthPkg {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	manifest := fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js"}`, name, ver)
	writeEntry := func(p string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{
			Name: "package/" + p,
			Mode: 0o644,
			Size: int64(len(body)),
		})
		_, _ = tw.Write(body)
	}
	writeEntry("package.json", []byte(manifest))

	// Generate realistic benign JS modules (~targetBytes uncompressed)
	var js strings.Builder
	js.WriteString("'use strict';\n")
	for i := 0; js.Len() < targetBytes; i++ {
		fmt.Fprintf(&js, "export function transformItem%d(input, factor) { const base = Number(input || 0); return (base * (factor || %d)) + %d; }\n", i, (i%7)+1, i%31)
	}
	writeEntry("index.js", []byte(js.String()))
	_ = tw.Close()
	_ = gz.Close()

	raw := buf.Bytes()
	sum := sha512.Sum512(raw)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	return synthPkg{name: name, ver: ver, tgz: raw, sri: sri}
}

func makeLargeSpillTarball(name, ver string, compressedTargetBytes int) synthPkg {
	// Include pseudo-random non-compressible asset bytes inside a provably safe .png/.woff2 header?
	// No: include realistic benign JS + high-variance JSON data (~2.5 MiB compressed) that exceeds the 1 MiB spill threshold.
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	tw := tar.NewWriter(gz)
	manifest := fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js"}`, name, ver)
	writeEntry := func(p string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{
			Name: "package/" + p,
			Mode: 0o644,
			Size: int64(len(body)),
		})
		_, _ = tw.Write(body)
	}
	writeEntry("package.json", []byte(manifest))
	writeEntry("index.js", []byte("export const version = '1.0.0';\nexport function ok(x) { return x + 1; }\n"))
	// Large JSON dataset (<= 16 MiB single file, > 1 MiB compressed with NoCompression)
	var jb bytes.Buffer
	jb.WriteString(`{"records":[`)
	for i := 0; jb.Len() < compressedTargetBytes; i++ {
		if i > 0 {
			jb.WriteByte(',')
		}
		fmt.Fprintf(&jb, `{"id":%d,"tag":"item-%06d","val":%d}`, i, i, (i*31)%997)
	}
	jb.WriteString(`]}`)
	writeEntry("data/catalog.json", jb.Bytes())
	_ = tw.Close()
	_ = gz.Close()

	raw := buf.Bytes()
	sum := sha512.Sum512(raw)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	return synthPkg{name: name, ver: ver, tgz: raw, sri: sri}
}

func readVmHWMKiB() int64 {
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

func rusageCPUSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	u := float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6
	s := float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
	return u + s
}

func percentileMs(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	idx := int(float64(len(cp))*p/100.0+0.999999) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(int(cp[idx]*100)) / 100
}

type concurrencyRow struct {
	Concurrency     int     `json:"concurrency"`
	TotalPackages   int     `json:"total_packages"`
	Allowed         int     `json:"allowed"`
	Errors          int     `json:"errors"`
	WallSeconds     float64 `json:"wall_seconds"`
	PackagesPerSec  float64 `json:"packages_per_sec"`
	P50Ms           float64 `json:"p50_ms"`
	P95Ms           float64 `json:"p95_ms"`
	P99Ms           float64 `json:"p99_ms"`
	CPUUtilization  float64 `json:"cpu_cores_used"`
	CPUPercentTotal float64 `json:"cpu_pct_of_machine"`
}

type saturationRow struct {
	Label           string  `json:"label"`
	BudgetMB        int64   `json:"max_inflight_mb"`
	Concurrency     int     `json:"concurrency"`
	TarballCount    int     `json:"tarball_count"`
	TarballSizeMiB  float64 `json:"tarball_size_mib"`
	Allowed         int     `json:"allowed"`
	BudgetRefused   int     `json:"http_502_503"`
	WallSeconds     float64 `json:"wall_seconds"`
	PackagesPerSec  float64 `json:"packages_per_sec"`
	P50Ms           float64 `json:"p50_ms"`
	P95Ms           float64 `json:"p95_ms"`
	PeakSpillDiskMB float64 `json:"peak_spill_disk_mib"`
	EndHeapMiB      float64 `json:"end_heap_mib"`
	TotalAllocMiB   float64 `json:"total_alloc_mib"`
	NumGC           uint32  `json:"num_gc"`
	GCPauseTotalMs  float64 `json:"gc_pause_total_ms"`
	VmHWMMiB        float64 `json:"vm_hwm_mib"`
}

func TestAnalyzer21ThroughputAndSaturation(t *testing.T) {
	debug.SetMemoryLimit(384 << 20)

	// Build 64 distinct realistic benign packages (~120 KiB JS each)
	const nPkgs = 64
	pkgs := make([]synthPkg, nPkgs)
	pkgMap := make(map[string]synthPkg, nPkgs)
	for i := 0; i < nPkgs; i++ {
		name := fmt.Sprintf("bench-mod-%02d", i)
		p := makeSynthTarball(name, "1.0.0", 120<<10)
		pkgs[i] = p
		pkgMap[name] = p
	}

	// Build 16 distinct large packages (~4 MiB compressed each -> triggers 1 MiB disk spill)
	const nLarge = 16
	largePkgs := make([]synthPkg, nLarge)
	largeMap := make(map[string]synthPkg, nLarge)
	for i := 0; i < nLarge; i++ {
		name := fmt.Sprintf("bench-large-%02d", i)
		p := makeLargeSpillTarball(name, "1.0.0", 4<<20)
		largePkgs[i] = p
		largeMap[name] = p
	}

	var upstreamURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if strings.Contains(p, "/-/") {
			parts := strings.SplitN(p, "/-/", 2)
			name := parts[0]
			if sp, ok := pkgMap[name]; ok {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(sp.tgz)))
				_, _ = w.Write(sp.tgz)
				return
			}
			if sp, ok := largeMap[name]; ok {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(sp.tgz)))
				_, _ = w.Write(sp.tgz)
				return
			}
			http.NotFound(w, r)
			return
		}
		var sp synthPkg
		var ok bool
		if sp, ok = pkgMap[p]; !ok {
			sp, ok = largeMap[p]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		doc := map[string]any{
			"name":      sp.name,
			"dist-tags": map[string]string{"latest": sp.ver},
			"time": map[string]string{
				"created": "2025-01-01T00:00:00.000Z",
				sp.ver:    "2026-01-01T00:00:00.000Z",
			},
			"versions": map[string]any{
				sp.ver: map[string]any{
					"name":    sp.name,
					"version": sp.ver,
					"dist": map[string]any{
						"tarball":   fmt.Sprintf("%s/%s/-/%s-%s.tgz", upstreamURL, sp.name, sp.name, sp.ver),
						"integrity": sp.sri,
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer upstream.Close()
	upstreamURL = upstream.URL

	runSweep := func(conc int) concurrencyRow {
		dir := t.TempDir()
		st, err := store.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		eng := policy.NewEngine(policy.DefaultOptions())
		srv, err := proxy.NewServer(proxy.Config{
			UpstreamURL:          upstream.URL,
			ListenAddr:           "127.0.0.1:0",
			Store:                st,
			Engine:               eng,
			AllowPrivateUpstream: true,
			MaxConcurrentFetches: 32,
			MaxInFlightBytes:     320 << 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		client := &http.Client{
			Transport: &http.Transport{MaxIdleConnsPerHost: 64, MaxConnsPerHost: 64},
			Timeout:   60 * time.Second,
		}

		jobs := make(chan synthPkg, nPkgs)
		for _, sp := range pkgs {
			jobs <- sp
		}
		close(jobs)

		var mu sync.Mutex
		lats := make([]float64, 0, nPkgs)
		var allowed, errs int64

		cpu0 := rusageCPUSeconds()
		t0 := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < conc; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for sp := range jobs {
					rt0 := time.Now()
					resp, err := client.Get(fmt.Sprintf("%s/%s/-/%s-%s.tgz", ts.URL, sp.name, sp.name, sp.ver))
					if err != nil {
						atomic.AddInt64(&errs, 1)
						continue
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					ms := float64(time.Since(rt0).Microseconds()) / 1000.0
					if resp.StatusCode == http.StatusOK {
						atomic.AddInt64(&allowed, 1)
					} else {
						atomic.AddInt64(&errs, 1)
					}
					mu.Lock()
					lats = append(lats, ms)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Seconds()
		cpuDelta := rusageCPUSeconds() - cpu0
		cores := cpuDelta / wall
		return concurrencyRow{
			Concurrency:     conc,
			TotalPackages:   nPkgs,
			Allowed:         int(allowed),
			Errors:          int(errs),
			WallSeconds:     float64(int(wall*1000)) / 1000,
			PackagesPerSec:  float64(int((float64(allowed)/wall)*10)) / 10,
			P50Ms:           percentileMs(lats, 50),
			P95Ms:           percentileMs(lats, 95),
			P99Ms:           percentileMs(lats, 99),
			CPUUtilization:  float64(int(cores*100)) / 100,
			CPUPercentTotal: float64(int((cores/float64(runtime.NumCPU()))*1000)) / 10,
		}
	}

	concurrencies := []int{1, 2, 4, 8, 16, 32}
	sweep := make([]concurrencyRow, 0, len(concurrencies))
	for _, c := range concurrencies {
		row := runSweep(c)
		t.Logf("concurrency=%2d  pkg/s=%6.1f  p50=%6.2fms  p95=%6.2fms  p99=%6.2fms  cpu=%.2f cores",
			row.Concurrency, row.PackagesPerSec, row.P50Ms, row.P95Ms, row.P99Ms, row.CPUUtilization)
		sweep = append(sweep, row)
	}

	// Budget saturation & disk spill test (16 concurrent 4 MiB tarballs)
	runSaturation := func(label string, budgetMB int64) saturationRow {
		dir := t.TempDir()
		st, err := store.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		eng := policy.NewEngine(policy.DefaultOptions())
		srv, err := proxy.NewServer(proxy.Config{
			UpstreamURL:          upstream.URL,
			ListenAddr:           "127.0.0.1:0",
			Store:                st,
			Engine:               eng,
			AllowPrivateUpstream: true,
			MaxConcurrentFetches: 16,
			MaxInFlightBytes:     budgetMB << 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		client := &http.Client{
			Transport: &http.Transport{MaxIdleConnsPerHost: 32, MaxConnsPerHost: 32},
			Timeout:   60 * time.Second,
		}

		// Monitor peak temporary spill bytes in dir and /tmp while requests run
		var peakSpill int64
		doneMon := make(chan struct{})
		go func() {
			tk := time.NewTicker(5 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-doneMon:
					return
				case <-tk.C:
					var cur int64
					_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
						if err == nil && !info.IsDir() && strings.HasPrefix(filepath.Base(p), ".inspection-") {
							cur += info.Size()
						}
						return nil
					})
					if cur > atomic.LoadInt64(&peakSpill) {
						atomic.StoreInt64(&peakSpill, cur)
					}
				}
			}
		}()

		runtime.GC()
		var msBefore, msAfter runtime.MemStats
		runtime.ReadMemStats(&msBefore)
		t0 := time.Now()

		var mu sync.Mutex
		lats := make([]float64, 0, nLarge)
		var allowed, refused int64
		var wg sync.WaitGroup
		for _, sp := range largePkgs {
			sp := sp
			wg.Add(1)
			go func() {
				defer wg.Done()
				rt0 := time.Now()
				resp, err := client.Get(fmt.Sprintf("%s/%s/-/%s-%s.tgz", ts.URL, sp.name, sp.name, sp.ver))
				if err != nil {
					atomic.AddInt64(&refused, 1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				ms := float64(time.Since(rt0).Microseconds()) / 1000.0
				if resp.StatusCode == http.StatusOK {
					atomic.AddInt64(&allowed, 1)
				} else {
					atomic.AddInt64(&refused, 1)
				}
				mu.Lock()
				lats = append(lats, ms)
				mu.Unlock()
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Seconds()
		close(doneMon)
		runtime.ReadMemStats(&msAfter)

		return saturationRow{
			Label:           label,
			BudgetMB:        budgetMB,
			Concurrency:     nLarge,
			TarballCount:    nLarge,
			TarballSizeMiB:  float64(int(float64(len(largePkgs[0].tgz))/(1024*1024)*100)) / 100,
			Allowed:         int(allowed),
			BudgetRefused:   int(refused),
			WallSeconds:     float64(int(wall*1000)) / 1000,
			PackagesPerSec:  float64(int((float64(allowed)/wall)*10)) / 10,
			P50Ms:           percentileMs(lats, 50),
			P95Ms:           percentileMs(lats, 95),
			PeakSpillDiskMB: float64(int(float64(atomic.LoadInt64(&peakSpill))/(1024*1024)*100)) / 100,
			EndHeapMiB:      float64(int(float64(msAfter.HeapAlloc)/(1024*1024)*10)) / 10,
			TotalAllocMiB:   float64(int(float64(msAfter.TotalAlloc-msBefore.TotalAlloc)/(1024*1024)*10)) / 10,
			NumGC:           msAfter.NumGC - msBefore.NumGC,
			GCPauseTotalMs:  float64(int(float64(msAfter.PauseTotalNs-msBefore.PauseTotalNs)/1e4)) / 100,
			VmHWMMiB:        float64(int(float64(readVmHWMKiB())/1024.0*10)) / 10,
		}
	}

	satRows := []saturationRow{
		runSaturation("default_budget_320mib", 320),
		runSaturation("tight_budget_128mib", 128),
		runSaturation("saturated_budget_80mib", 80),
	}
	for _, sr := range satRows {
		t.Logf("saturation %-22s budget=%3dMiB allowed=%2d refused=%2d pkg/s=%5.1f p50=%6.1fms spill=%.2fMiB totalAlloc=%.1fMiB gc=%d(%.2fms) vmHWM=%.1fMiB",
			sr.Label, sr.BudgetMB, sr.Allowed, sr.BudgetRefused, sr.PackagesPerSec, sr.P50Ms, sr.PeakSpillDiskMB, sr.TotalAllocMiB, sr.NumGC, sr.GCPauseTotalMs, sr.VmHWMMiB)
	}

	out := map[string]any{
		"timestamp_utc":        time.Now().UTC().Format(time.RFC3339),
		"go_version":           runtime.Version(),
		"goos":                 runtime.GOOS,
		"goarch":               runtime.GOARCH,
		"num_cpu":              runtime.NumCPU(),
		"concurrency_sweep":    sweep,
		"budget_saturation":    satRows,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	outPath := os.Getenv("DOUSE_THROUGHPUT_OUT")
	if outPath == "" {
		outPath = "analyzer21_throughput.json"
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
