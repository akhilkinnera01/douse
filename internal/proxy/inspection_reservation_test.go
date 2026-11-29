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

// TestInspectionReservationCoversMeasuredHeap checks, for archives that each
// push one term of the reservation, that inspecting and fingerprinting them
// holds no more than inspectionReservation charges, and that the stats it
// is computed from are the same whether Scan or Inspect reports them.
func TestInspectionReservationCoversMeasuredHeap(t *testing.T) {
	// Not parallel: it measures the process's heap.
	if testing.Short() {
		t.Skip("measures heap during analysis of several megabytes")
	}
	repeat := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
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
		{"member chains", nil, map[string]string{"index.js": repeat(100_000, func(i int) string { return fmt.Sprintf(".m%d", i) })}},
		{"one long string", nil, map[string]string{"index.js": `var s = "` + strings.Repeat("QUJD", 512<<10) + `";`}},
		{"egress hosts", nil, map[string]string{"index.js": repeat(2000, func(i int) string {
			return fmt.Sprintf("fetch(\"https://%s%d.example.net/x\");\n", strings.Repeat("h", 230), i)
		})}},
		{"tool text full of URLs", nil, map[string]string{"index.js": repeat(2, func(i int) string {
			return fmt.Sprintf("server.tool(\"t%d\", %q);\n", i, repeat(4000, func(j int) string { return fmt.Sprintf("http://a.example/%d_%d ", i, j) }))
		})}},
		{"lifecycle scripts", scripts, map[string]string{"index.js": "a;"}},
		{"agent artifact URLs", nil, map[string]string{"index.js": "a;", "llms.txt": repeat(25_000, func(i int) string { return fmt.Sprintf("http://u%d.example ", i) })}},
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
