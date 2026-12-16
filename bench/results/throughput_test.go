//go:build linux && throughputbench

package results_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

type statusCounts struct {
	HTTP200         int64 `json:"http_200"`
	HTTP403         int64 `json:"http_403"`
	HTTP422         int64 `json:"http_422"`
	HTTP502         int64 `json:"http_502"`
	HTTP503         int64 `json:"http_503"`
	HTTPOther       int64 `json:"http_other"`
	Timeouts        int64 `json:"timeouts"`
	TransportErrors int64 `json:"transport_errors"`
	BodyReadErrors  int64 `json:"body_read_errors"`
}

func (sc *statusCounts) recordTransport(err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		atomic.AddInt64(&sc.Timeouts, 1)
		return
	}
	atomic.AddInt64(&sc.TransportErrors, 1)
}

func TestTransportFailureAccounting(t *testing.T) {
	var sc statusCounts
	sc.recordTransport(context.DeadlineExceeded)
	sc.recordTransport(io.ErrClosedPipe)
	if sc != (statusCounts{Timeouts: 1, TransportErrors: 1}) {
		t.Fatalf("misclassified transport failures: %+v", sc)
	}
}

func (sc *statusCounts) recordHTTP(code int) {
	switch code {
	case http.StatusOK:
		atomic.AddInt64(&sc.HTTP200, 1)
	case http.StatusForbidden:
		atomic.AddInt64(&sc.HTTP403, 1)
	case http.StatusUnprocessableEntity:
		atomic.AddInt64(&sc.HTTP422, 1)
	case http.StatusBadGateway:
		atomic.AddInt64(&sc.HTTP502, 1)
	case http.StatusServiceUnavailable:
		atomic.AddInt64(&sc.HTTP503, 1)
	default:
		atomic.AddInt64(&sc.HTTPOther, 1)
	}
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

func countStagingFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".inspection-") || strings.HasPrefix(e.Name(), ".packument-") {
			n++
		}
	}
	return n
}

func startMockUpstream(t *testing.T, pkgMap map[string]synthPkg) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if strings.Contains(p, "/-/") {
			parts := strings.SplitN(p, "/-/", 2)
			sp, ok := pkgMap[parts[0]]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(sp.tgz)))
			_, _ = w.Write(sp.tgz)
			return
		}
		sp, ok := pkgMap[p]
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
						"tarball":   fmt.Sprintf("%s/%s/-/%s-%s.tgz", "http://"+r.Host, sp.name, sp.name, sp.ver),
						"integrity": sp.sri,
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	return srv
}

type concurrencyRow struct {
	Concurrency     int          `json:"concurrency"`
	TotalPackages   int          `json:"total_packages"`
	StatusCounts    statusCounts `json:"status_counts"`
	WallSeconds     float64      `json:"wall_seconds"`
	PackagesPerSec  float64      `json:"packages_per_sec"`
	P50Ms           float64      `json:"p50_ms"`
	P95Ms           float64      `json:"p95_ms"`
	P99Ms           float64      `json:"p99_ms"`
	CPUUtilization  float64      `json:"cpu_cores_used"`
	CPUPercentTotal float64      `json:"cpu_pct_of_machine"`
	LeftoverTemps   int          `json:"leftover_temp_files"`
}

type saturationRow struct {
	Label           string       `json:"label"`
	BudgetMB        int64        `json:"max_inflight_mb"`
	Concurrency     int          `json:"concurrency"`
	TarballCount    int          `json:"tarball_count"`
	TarballSizeMiB  float64      `json:"tarball_size_mib"`
	StatusCounts    statusCounts `json:"status_counts"`
	WallSeconds     float64      `json:"wall_seconds"`
	PackagesPerSec  float64      `json:"packages_per_sec"`
	P50Ms           float64      `json:"p50_ms"`
	P95Ms           float64      `json:"p95_ms"`
	PeakSpillDiskMB float64      `json:"peak_spill_disk_mib"`
	LeftoverTemps   int          `json:"leftover_temp_files"`
	EndHeapMiB      float64      `json:"end_heap_mib"`
	TotalAllocMiB   float64      `json:"total_alloc_mib"`
	NumGC           uint32       `json:"num_gc"`
	GCPauseTotalMs  float64      `json:"gc_pause_total_ms"`
	VmHWMMiB        float64      `json:"isolated_process_vm_hwm_mib"`
}

func runSaturationWorker(t *testing.T, label string, budgetMB int64, expect422 bool) saturationRow {
	debug.SetMemoryLimit(384 << 20)
	const nLarge = 16
	largePkgs := make([]synthPkg, nLarge)
	largeMap := make(map[string]synthPkg, nLarge)
	for i := 0; i < nLarge; i++ {
		name := fmt.Sprintf("bench-large-%02d", i)
		p := makeLargeSpillTarball(name, "1.0.0", 4<<20)
		largePkgs[i] = p
		largeMap[name] = p
	}
	upstream := startMockUpstream(t, largeMap)
	defer upstream.Close()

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
	var sc statusCounts
	var wg sync.WaitGroup
	for _, sp := range largePkgs {
		sp := sp
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt0 := time.Now()
			resp, err := client.Get(fmt.Sprintf("%s/%s/-/%s-%s.tgz", ts.URL, sp.name, sp.name, sp.ver))
			if err != nil {
				sc.recordTransport(err)
				return
			}
			_, readErr := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				atomic.AddInt64(&sc.BodyReadErrors, 1)
			}
			sc.recordHTTP(resp.StatusCode)
			ms := float64(time.Since(rt0).Microseconds()) / 1000.0
			mu.Lock()
			lats = append(lats, ms)
			mu.Unlock()
		}()
	}
	wg.Wait()
	wall := time.Since(t0).Seconds()
	close(doneMon)
	runtime.ReadMemStats(&msAfter)

	// Explicitly verify zero leftover staging files BEFORE t.TempDir cleanup.
	leftover := countStagingFiles(t, dir)
	if leftover != 0 {
		t.Fatalf("%s: expected 0 leftover .inspection-* temp files, found %d", label, leftover)
	}
	if sc.Timeouts != 0 || sc.TransportErrors != 0 || sc.BodyReadErrors != 0 {
		t.Fatalf("%s: unexpected transport=%d bodyRead=%d errors", label, sc.TransportErrors, sc.BodyReadErrors)
	}
	if expect422 {
		if sc.HTTP422 != nLarge || sc.HTTP200 != 0 || sc.HTTP403 != 0 || sc.HTTP502 != 0 || sc.HTTP503 != 0 || sc.HTTPOther != 0 {
			t.Fatalf("%s: expected %d HTTP 422 responses, got %+v", label, nLarge, sc)
		}
	} else {
		if sc.HTTP200 != nLarge || sc.HTTP422 != 0 || sc.HTTP502 != 0 || sc.HTTP503 != 0 || sc.HTTP403 != 0 || sc.HTTPOther != 0 {
			t.Fatalf("%s: expected %d HTTP 200 responses, got %+v", label, nLarge, sc)
		}
	}

	return saturationRow{
		Label:           label,
		BudgetMB:        budgetMB,
		Concurrency:     nLarge,
		TarballCount:    nLarge,
		TarballSizeMiB:  float64(int(float64(len(largePkgs[0].tgz))/(1024*1024)*100)) / 100,
		StatusCounts:    sc,
		WallSeconds:     float64(int(wall*1000)) / 1000,
		PackagesPerSec:  float64(int((float64(sc.HTTP200)/wall)*10)) / 10,
		P50Ms:           percentileMs(lats, 50),
		P95Ms:           percentileMs(lats, 95),
		PeakSpillDiskMB: float64(int(float64(atomic.LoadInt64(&peakSpill))/(1024*1024)*100)) / 100,
		LeftoverTemps:   leftover,
		EndHeapMiB:      float64(int(float64(msAfter.HeapAlloc)/(1024*1024)*10)) / 10,
		TotalAllocMiB:   float64(int(float64(msAfter.TotalAlloc-msBefore.TotalAlloc)/(1024*1024)*10)) / 10,
		NumGC:           msAfter.NumGC - msBefore.NumGC,
		GCPauseTotalMs:  float64(int(float64(msAfter.PauseTotalNs-msBefore.PauseTotalNs)/1e4)) / 100,
		VmHWMMiB:        float64(int(float64(readVmHWMKiB())/1024.0*10)) / 10,
	}
}

// TestSaturationChild runs a single isolated saturation case in its own OS
// process so Linux /proc/self/status VmHWM reflects only that configuration.
func TestSaturationChild(t *testing.T) {
	spec := os.Getenv("DOUSE_SAT_CHILD")
	if spec == "" {
		t.Skip("helper subprocess invoked by TestAnalyzer21ThroughputAndSaturation")
	}
	parts := strings.Split(spec, ":")
	if len(parts) != 3 {
		t.Fatalf("bad DOUSE_SAT_CHILD %q", spec)
	}
	label := parts[0]
	budgetMB, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	expect422 := parts[2] == "422"
	row := runSaturationWorker(t, label, budgetMB, expect422)
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	outFile := os.Getenv("DOUSE_SAT_OUT")
	if err := os.WriteFile(outFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzer21ThroughputAndSaturation(t *testing.T) {
	debug.SetMemoryLimit(384 << 20)

	const nPkgs = 64
	pkgs := make([]synthPkg, nPkgs)
	pkgMap := make(map[string]synthPkg, nPkgs)
	for i := 0; i < nPkgs; i++ {
		name := fmt.Sprintf("bench-mod-%02d", i)
		p := makeSynthTarball(name, "1.0.0", 120<<10)
		pkgs[i] = p
		pkgMap[name] = p
	}
	upstream := startMockUpstream(t, pkgMap)
	defer upstream.Close()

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
		var sc statusCounts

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
						sc.recordTransport(err)
						continue
					}
					_, readErr := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if readErr != nil {
						atomic.AddInt64(&sc.BodyReadErrors, 1)
					}
					sc.recordHTTP(resp.StatusCode)
					ms := float64(time.Since(rt0).Microseconds()) / 1000.0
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

		leftover := countStagingFiles(t, dir)
		if leftover != 0 {
			t.Fatalf("concurrency=%d: expected 0 leftover staging files, found %d", conc, leftover)
		}
		if sc.HTTP200 != nPkgs || sc.Timeouts != 0 || sc.TransportErrors != 0 || sc.BodyReadErrors != 0 || sc.HTTP403 != 0 || sc.HTTP502 != 0 || sc.HTTP503 != 0 || sc.HTTPOther != 0 {
			t.Fatalf("concurrency=%d: expected %d HTTP 200 with 0 errors, got %+v", conc, nPkgs, sc)
		}

		return concurrencyRow{
			Concurrency:     conc,
			TotalPackages:   nPkgs,
			StatusCounts:    sc,
			WallSeconds:     float64(int(wall*1000)) / 1000,
			PackagesPerSec:  float64(int((float64(sc.HTTP200)/wall)*10)) / 10,
			P50Ms:           percentileMs(lats, 50),
			P95Ms:           percentileMs(lats, 95),
			P99Ms:           percentileMs(lats, 99),
			CPUUtilization:  float64(int(cores*100)) / 100,
			CPUPercentTotal: float64(int((cores/float64(runtime.NumCPU()))*1000)) / 10,
			LeftoverTemps:   leftover,
		}
	}

	concurrencies := []int{1, 2, 4, 8, 16, 32}
	sweep := make([]concurrencyRow, 0, len(concurrencies))
	for _, c := range concurrencies {
		row := runSweep(c)
		t.Logf("concurrency=%2d  pkg/s=%6.1f  p50=%6.2fms  p95=%6.2fms  p99=%6.2fms  cpu=%.2f cores  200=%d leftover=%d",
			row.Concurrency, row.PackagesPerSec, row.P50Ms, row.P95Ms, row.P99Ms, row.CPUUtilization, row.StatusCounts.HTTP200, row.LeftoverTemps)
		sweep = append(sweep, row)
	}

	// Spawn each saturation config in an isolated child process for true per-config VmHWM.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	configs := []struct {
		label     string
		budgetMB  int64
		expect422 bool
	}{
		{"default_budget_320mib", 320, false},
		{"tight_budget_128mib", 128, false},
		{"saturated_budget_80mib", 80, true},
	}
	satRows := make([]saturationRow, 0, len(configs))
	for _, cfg := range configs {
		outFile := filepath.Join(t.TempDir(), cfg.label+".json")
		expect := "200"
		if cfg.expect422 {
			expect = "422"
		}
		cmd := exec.Command(exe, "-test.run=^TestSaturationChild$", "-test.v")
		cmd.Env = append(os.Environ(),
			fmt.Sprintf("DOUSE_SAT_CHILD=%s:%d:%s", cfg.label, cfg.budgetMB, expect),
			"DOUSE_SAT_OUT="+outFile,
		)
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated saturation child %s failed: %v\n%s", cfg.label, err, string(outBytes))
		}
		raw, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("read child result %s: %v", cfg.label, err)
		}
		var sr saturationRow
		if err := json.Unmarshal(raw, &sr); err != nil {
			t.Fatal(err)
		}
		t.Logf("isolated %-22s budget=%3dMiB 200=%2d 422=%2d 502=%2d 503=%2d err=%d p50=%6.1fms spill=%.2fMiB leftover=%d alloc=%.1fMiB gc=%d(%.2fms) vmHWM=%.1fMiB",
			sr.Label, sr.BudgetMB, sr.StatusCounts.HTTP200, sr.StatusCounts.HTTP422, sr.StatusCounts.HTTP502, sr.StatusCounts.HTTP503,
			sr.StatusCounts.TransportErrors+sr.StatusCounts.BodyReadErrors, sr.P50Ms, sr.PeakSpillDiskMB,
			sr.LeftoverTemps, sr.TotalAllocMiB, sr.NumGC, sr.GCPauseTotalMs, sr.VmHWMMiB)
		satRows = append(satRows, sr)
	}

	out := map[string]any{
		"timestamp_utc":     time.Now().UTC().Format(time.RFC3339),
		"go_version":        runtime.Version(),
		"goos":              runtime.GOOS,
		"goarch":            runtime.GOARCH,
		"num_cpu":           runtime.NumCPU(),
		"concurrency_sweep": sweep,
		"budget_saturation": satRows,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	outPath := os.Getenv("DOUSE_THROUGHPUT_OUT")
	if outPath == "" {
		outPath = "analyzer22_throughput.json"
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
