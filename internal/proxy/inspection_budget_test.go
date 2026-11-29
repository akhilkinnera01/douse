package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

func TestInspectionReservationScalesWithCompressedSize(t *testing.T) {
	if got := inspectionReservation(0); got != 0 {
		t.Fatalf("inspectionReservation(0) = %d, want 0", got)
	}
	if got, want := inspectionReservation(1<<20), int64(inspectionMemoryFactor)<<20; got != want {
		t.Fatalf("inspectionReservation(1 MiB) = %d, want %d", got, want)
	}
}

// TestTarballInspectionIsChargedForItsWorkingSet checks that decompressing and
// lexing a tarball waits for budget sized to that working set, not just to the
// compressed download. Before, a request only ever reserved the download, so
// many large packages could be inspected at once far beyond MaxInFlightBytes.
func TestTarballInspectionIsChargedForItsWorkingSet(t *testing.T) {
	noise := make([]byte, 200<<10)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	tgz := buildTestTarball(t, "heavy-pkg", "1.0.0", nil, map[string]string{
		"index.js": `module.exports = "` + hex.EncodeToString(noise) + `";`,
	})
	reg := newTimedRegistry(t, "heavy-pkg", "1.0.0", map[string]timedVersion{
		"1.0.0": {tgz: tgz, publishedAt: time.Now().Add(-30 * 24 * time.Hour)},
	})

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const budget = 64 << 20
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		MaxInFlightBytes:     budget,
		UpstreamTimeout:      300 * time.Millisecond,
		MaxPackumentBytes:    1 << 20,
		TarballLimits:        tarball.Limits{MaxCompressedBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	need := inspectionReservation(len(tgz))
	if need <= 2<<20 {
		t.Fatalf("test tarball too small: inspection reservation %d", need)
	}
	// Leave room for the 1 MiB packument and download reservations but not
	// for inspection.
	hold, err := srv.memBudget.Acquire(context.Background(), budget-(2<<20))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(ts.URL + "/heavy-pkg/-/heavy-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("inspection ran without budget for its working set: HTTP %d, want 503", resp.StatusCode)
	}

	hold()
	resp, err = http.Get(ts.URL + "/heavy-pkg/-/heavy-pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with budget free: HTTP %d, want 200", resp.StatusCode)
	}
	if inUse := srv.memBudget.InUse(); inUse != 0 {
		t.Fatalf("budget leaked %d bytes after request", inUse)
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
				srv.inspectTarball = func(data []byte, limits tarball.Limits) (*tarball.Result, error) {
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
