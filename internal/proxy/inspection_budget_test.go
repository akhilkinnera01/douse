package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// TestTarballInspectionIsChargedForItsWorkingSet checks that inspecting a
// tarball waits for budget sized to what the archive holds, as a scan of it
// reports, not to the compressed download. Before, a request reserved the
// download and then a multiple of its compressed size, so token-dense
// sources that compress to almost nothing could be inspected many at once
// far beyond MaxInFlightBytes.
func TestTarballInspectionIsChargedForItsWorkingSet(t *testing.T) {
	tgz := buildTestTarball(t, "heavy-pkg", "1.0.0", nil, map[string]string{
		"index.js": strings.Repeat("a;", 100_000),
	})
	reg := newTimedRegistry(t, "heavy-pkg", "1.0.0", map[string]timedVersion{
		"1.0.0": {tgz: tgz, publishedAt: time.Now().Add(-30 * 24 * time.Hour)},
	})
	limits := tarball.Limits{MaxCompressedBytes: 1 << 20, MaxSingleFileBytes: 1 << 20, MaxFiles: 100}
	stats, err := tarball.ScanBytes(tgz, limits)
	if err != nil {
		t.Fatal(err)
	}
	need := inspectionReservation(len(tgz), stats)
	if scan := scanReservation(len(tgz), limits); need <= scan || need <= 100*int64(len(tgz)) {
		t.Fatalf("test tarball too light: inspection reservation %d, scan %d, %d bytes compressed", need, scan, len(tgz))
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	budget := need + 8<<20
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		MaxInFlightBytes:     budget,
		UpstreamTimeout:      300 * time.Millisecond,
		MaxPackumentBytes:    1 << 20,
		TarballLimits:        limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Every earlier step of the request, the packument, the download and the
	// scan, needs less than the inspection, so the inspection alone decides
	// whether the free budget suffices.
	for _, tc := range []struct {
		free int64
		want int
	}{
		{need - 1, http.StatusServiceUnavailable},
		{need, http.StatusOK},
	} {
		hold, err := srv.memBudget.Acquire(context.Background(), srv.memBudget.limit-tc.free)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Get(ts.URL + "/heavy-pkg/-/heavy-pkg-1.0.0.tgz")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		hold()
		if resp.StatusCode != tc.want {
			t.Fatalf("with %d bytes of budget free: HTTP %d, want %d: %.200q", tc.free, resp.StatusCode, tc.want, body)
		}
		if inUse := srv.memBudget.InUse(); inUse != 0 {
			t.Fatalf("budget leaked %d bytes after request", inUse)
		}
	}
}

// TestTarballScanIsCharged checks that scanning a tarball to size its
// inspection waits for budget for the scan itself, which can need more than
// the inspection of a small archive.
func TestTarballScanIsCharged(t *testing.T) {
	tgz := buildTestTarball(t, "scanned-pkg", "1.0.0", nil, map[string]string{"index.js": "a;"})
	reg := newTimedRegistry(t, "scanned-pkg", "1.0.0", map[string]timedVersion{
		"1.0.0": {tgz: tgz, publishedAt: time.Now().Add(-30 * 24 * time.Hour)},
	})
	limits := tarball.Limits{MaxCompressedBytes: 1 << 20}
	stats, err := tarball.ScanBytes(tgz, limits)
	if err != nil {
		t.Fatal(err)
	}
	inspect, scan := inspectionReservation(len(tgz), stats), scanReservation(len(tgz), limits)
	// The packument and download reservations are 1 MiB each.
	if inspect < 1<<20 || scan <= inspect {
		t.Fatalf("scan reservation %d does not exceed inspection reservation %d", scan, inspect)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	budget := scan + 8<<20
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		MaxInFlightBytes:     budget,
		UpstreamTimeout:      300 * time.Millisecond,
		MaxPackumentBytes:    1 << 20,
		TarballLimits:        limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	for _, tc := range []struct {
		free int64
		want int
	}{
		{inspect, http.StatusServiceUnavailable},
		{scan, http.StatusOK},
	} {
		hold, err := srv.memBudget.Acquire(context.Background(), srv.memBudget.limit-tc.free)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Get(ts.URL + "/scanned-pkg/-/scanned-pkg-1.0.0.tgz")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		hold()
		if resp.StatusCode != tc.want {
			t.Fatalf("with %d bytes of budget free: HTTP %d, want %d: %.200q", tc.free, resp.StatusCode, tc.want, body)
		}
		if inUse := srv.memBudget.InUse(); inUse != 0 {
			t.Fatalf("budget leaked %d bytes after request", inUse)
		}
	}
}

// panickingTransport panics, as a buggy transport would, on requests whose
// path ends in suffix, and sends the others on to next.
type panickingTransport struct {
	suffix string
	next   http.RoundTripper
	panics *atomic.Int32
}

func (p panickingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, p.suffix) {
		p.panics.Add(1)
		panic("injected transport panic")
	}
	return p.next.RoundTrip(r)
}

// TestPanicReleasesBudgetAndFetchSlot checks that a panic while a tarball is
// downloaded or inspected gives back the memory budget and the fetch slot it
// held. The singleflight turns the panic into an error and the server keeps
// serving, but the explicit release calls were skipped, so the reservation and
// the slot stayed taken for good. Budget waiters are served in arrival order,
// so a leaked download reservation and one queued waiter for the whole budget
// stalled every later request until its deadline, and each leaked slot lowered
// MaxConcurrentFetches by one. The predecessor's inspection already released
// its reservation with defer; its case keeps it that way.
func TestPanicReleasesBudgetAndFetchSlot(t *testing.T) {
	now := time.Now()
	pkg := "panic-pkg"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	v100, v101 := mk("1.0.0"), mk("1.0.1")
	reg := newTimedRegistry(t, pkg, "1.0.1", map[string]timedVersion{
		"1.0.0": {tgz: v100, publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: v101, publishedAt: now.Add(-time.Hour)},
	})

	cases := []struct {
		name     string
		download string // version whose tarball download panics
		inspect  []byte // tarball whose inspection panics
	}{
		{name: "download of the requested tarball", download: "1.0.1"},
		{name: "inspection of the requested tarball", inspect: v101},
		{name: "download of the predecessor", download: "1.0.0"},
		{name: "inspection of the predecessor", inspect: v100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			srv, err := NewServer(Config{
				UpstreamURL:          reg.URL,
				Store:                st,
				FailMode:             FailClosed,
				AllowPrivateUpstream: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			var panics atomic.Int32
			if tc.download != "" {
				srv.httpClient.Transport = panickingTransport{
					suffix: "-" + tc.download + ".tgz",
					next:   srv.httpClient.Transport,
					panics: &panics,
				}
			}
			if tc.inspect != nil {
				srv.inspectTarball = func(r io.Reader, limits tarball.Limits) (*tarball.Result, error) {
					data, err := io.ReadAll(r)
					if err != nil {
						return nil, err
					}
					if bytes.Equal(data, tc.inspect) {
						panics.Add(1)
						panic("injected inspection panic")
					}
					return tarball.InspectBytes(data, limits)
				}
			}
			ts := httptest.NewServer(srv)
			defer ts.Close()

			resp, err := http.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-1.0.1.tgz")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if panics.Load() != 1 || resp.StatusCode == http.StatusOK {
				t.Fatalf("got %d panics and HTTP %d, want one panic that fails the request", panics.Load(), resp.StatusCode)
			}
			if inUse := srv.memBudget.InUse(); inUse != 0 {
				t.Fatalf("budget leaked %d bytes after the panic", inUse)
			}
			if held := len(srv.fetchSem); held != 0 {
				t.Fatalf("%d fetch slots still held after the panic", held)
			}
		})
	}
}

func TestMetadataProceedsWhileArchiveBudgetIsFull(t *testing.T) {
	const pkg = "metadata-available"
	tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = 1"})
	srv, _, ts := newSingleVersionServer(t, pkg, tgz, tarball.Limits{})
	release, err := srv.memBudget.Acquire(context.Background(), srv.memBudget.limit)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(ts.URL + "/" + pkg)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status = %d", resp.StatusCode)
	}
}

func TestStagedInspectionLeavesNoFileAfterCancellation(t *testing.T) {
	const pkg = "queued-archive"
	tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = 1"})
	srv, st, _ := newSingleVersionServer(t, pkg, tgz, tarball.Limits{})
	// Stage the archive in a temp file, as a download over the spill threshold is.
	archive, err := StageTarballFromReader(context.Background(), bytes.NewReader(tgz), StageTarballOptions{
		Dir:            st.BaseDir(),
		SpillThreshold: 1,
		ExpectedSRI:    sriForBytes(tgz),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !archive.Spilled() {
		t.Fatal("archive was not staged on disk")
	}
	release, err := srv.memBudget.Acquire(context.Background(), srv.memBudget.limit)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = srv.reserveInspectionStaged(ctx, pkg, "1.0.0", archive.SHA512Hex(), archive)
	archive.Close()
	if err == nil {
		t.Fatal("inspection accepted after cancellation")
	}
	assertNoInspectionTempFiles(t, st.BaseDir())
}
