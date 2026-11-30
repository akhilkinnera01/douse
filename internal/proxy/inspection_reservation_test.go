package proxy

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/tarball"
)

// liveHeap reads the heap the last garbage collection found live.
func liveHeap() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

// peakLiveHeapGrowth runs f with collections frequent enough for the live
// heap they report to follow f's working set, and returns how far that
// grew. Sampling can miss the very top, so the result never exceeds the
// true peak.
func peakLiveHeapGrowth(f func()) uint64 {
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	base := liveHeap()
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if h := liveHeap(); h > peak.Load() {
				peak.Store(h)
			}
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Microsecond):
			}
		}
	}()
	f()
	runtime.GC() // what f kept, which is live at its end
	if h := liveHeap(); h > peak.Load() {
		peak.Store(h)
	}
	close(stop)
	wg.Wait()
	return peak.Load() - min(peak.Load(), base)
}

// repeatf returns f(0), f(1) and so on up to f(n-1), joined.
func repeatf(n int, f func(i int) string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(f(i))
	}
	return b.String()
}

// TestInspectionReservationCoversMeasuredHeap checks, for archives that each
// push one term of the reservation, that inspecting and fingerprinting them
// holds no more than inspectionReservation charges, and that the stats it
// is computed from are the same whether Scan or Inspect reports them.
func TestInspectionReservationCoversMeasuredHeap(t *testing.T) {
	// Not parallel: it measures the process's heap.
	if testing.Short() {
		t.Skip("measures heap during analysis of several megabytes")
	}
	scripts := make(map[string]string)
	for i := range 50_000 {
		scripts[fmt.Sprintf("s%d", i)] = ""
	}
	longPaths := make(map[string]string)
	for i := range 1000 {
		name := fmt.Sprintf("lib/%04d/", i)
		longPaths[name+strings.Repeat("p", 1000-len(name))+".js"] = "a;"
	}
	cases := []struct {
		name    string
		scripts map[string]string
		files   map[string]string
	}{
		{"one-character statements", nil, map[string]string{"index.js": strings.Repeat("a;", 100_000)}},
		{"member chains", nil, map[string]string{"index.js": repeatf(100_000, func(i int) string { return fmt.Sprintf(".m%d", i) })}},
		{"one long string", nil, map[string]string{"index.js": `var s = "` + strings.Repeat("QUJD", 512<<10) + `";`}},
		{"egress hosts", nil, map[string]string{"index.js": repeatf(2000, func(i int) string {
			return fmt.Sprintf("fetch(\"https://%s%d.example.net/x\");\n", strings.Repeat("h", 230), i)
		})}},
		{"tool text full of URLs", nil, map[string]string{"index.js": repeatf(2, func(i int) string {
			return fmt.Sprintf("server.tool(\"t%d\", %q);\n", i, repeatf(4000, func(j int) string { return fmt.Sprintf("http://a.example/%d_%d ", i, j) }))
		})}},
		{"lifecycle scripts", scripts, map[string]string{"index.js": "a;"}},
		{"agent artifact URLs", nil, map[string]string{"index.js": "a;", "llms.txt": repeatf(25_000, func(i int) string { return fmt.Sprintf("http://u%d.example ", i) })}},
		{"many long paths", nil, longPaths},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tgz := buildTestTarball(t, "measured", "1.0.0", tc.scripts, tc.files)
			stats, err := tarball.ScanBytes(tgz, tarball.Limits{})
			if err != nil {
				t.Fatalf("ScanBytes: %v", err)
			}
			charge := inspectionReservation(len(tgz), stats)

			var res *tarball.Result
			var inspectErr, fpErr error
			grew := peakLiveHeapGrowth(func() {
				res, inspectErr = tarball.InspectBytes(tgz, tarball.Limits{})
				if inspectErr == nil {
					_, fpErr = fingerprintFromTarballResult("measured", "1.0.0", "sha", res)
				}
			})
			if inspectErr != nil || fpErr != nil {
				t.Fatalf("inspect: %v, fingerprint: %v", inspectErr, fpErr)
			}
			if res.Stats != stats {
				t.Fatalf("Scan stats %+v differ from Inspect stats %+v", stats, res.Stats)
			}
			// The charge also covers the download, which was live before.
			if held := int64(grew) + int64(len(tgz)); held > charge {
				t.Fatalf("inspection held %d bytes, more than its reservation of %d (stats %+v)", held, charge, stats)
			}
		})
	}
}

// TestInspectionReservationTermsCoverTheirGrowth checks the terms of
// inspectionReservation one at a time, which comparing an archive's heap
// with its reservation cannot do: the base, the cap on what the fingerprint
// keeps and the other terms leave room that a term priced too low hides in.
// So each case inspects two archives that differ in what one term prices,
// and checks that the reservation grows at least as much as the heap does
// from one to the other.
func TestInspectionReservationTermsCoverTheirGrowth(t *testing.T) {
	// Not parallel: it measures the process's heap.
	if testing.Short() {
		t.Skip("measures heap during analysis of several megabytes")
	}
	measure := func(t *testing.T, scripts, files map[string]string) (held, charge int64) {
		t.Helper()
		tgz := buildTestTarball(t, "measured", "1.0.0", scripts, files)
		stats, err := tarball.ScanBytes(tgz, tarball.Limits{})
		if err != nil {
			t.Fatalf("ScanBytes: %v", err)
		}
		var inspectErr, fpErr error
		grew := peakLiveHeapGrowth(func() {
			var res *tarball.Result
			res, inspectErr = tarball.InspectBytes(tgz, tarball.Limits{})
			if inspectErr == nil {
				_, fpErr = fingerprintFromTarballResult("measured", "1.0.0", "sha", res)
			}
		})
		if inspectErr != nil || fpErr != nil {
			t.Fatalf("inspect: %v, fingerprint: %v", inspectErr, fpErr)
		}
		// The charge also covers the download, which was live before.
		return int64(grew) + int64(len(tgz)), inspectionReservation(len(tgz), stats)
	}
	cases := []struct {
		term         string
		small, large int
		archive      func(n int) (scripts, files map[string]string)
	}{
		// Both files have enough tokens for the fingerprint's share to be
		// at its cap, so only the largest file's tokens and size grow.
		{"tokens of the largest file", 30_000, 330_000, func(n int) (map[string]string, map[string]string) {
			return nil, map[string]string{"index.js": "a" + repeatf(n, func(i int) string { return fmt.Sprintf(".m%d", i%1000) })}
		}},
		{"entries", 1000, 11_000, func(n int) (map[string]string, map[string]string) {
			files := map[string]string{"index.js": "a;"}
			for i := range n {
				files[fmt.Sprintf("data/%05d.bin", i)] = ""
			}
			return nil, files
		}},
		{"package.json", 10_000, 110_000, func(n int) (map[string]string, map[string]string) {
			scripts := make(map[string]string, n)
			for i := range n {
				scripts[fmt.Sprintf("s%d", i)] = ""
			}
			return scripts, map[string]string{"index.js": "a;"}
		}},
		{"agent artifacts", 5000, 55_000, func(n int) (map[string]string, map[string]string) {
			return nil, map[string]string{"index.js": "a;", "llms.txt": repeatf(n, func(i int) string { return fmt.Sprintf("http://u%d.example ", i) })}
		}},
		// Every eval call is kept as evidence, up to the 20,000 items a
		// fingerprint keeps in the larger archive.
		{"what the fingerprint keeps", 10, 100, func(n int) (map[string]string, map[string]string) {
			files := make(map[string]string, n)
			for i := range n {
				files[fmt.Sprintf("lib/f%04d.js", i)] = strings.Repeat("eval(x);\n", 200)
			}
			return nil, files
		}},
	}
	for _, tc := range cases {
		t.Run(tc.term, func(t *testing.T) {
			scripts, files := tc.archive(tc.small)
			heldSmall, chargeSmall := measure(t, scripts, files)
			scripts, files = tc.archive(tc.large)
			heldLarge, chargeLarge := measure(t, scripts, files)
			if grew, charged := heldLarge-heldSmall, chargeLarge-chargeSmall; grew > charged {
				t.Fatalf("inspection held %d bytes more for the larger archive, but its reservation is only %d bytes more", grew, charged)
			}
		})
	}
}
