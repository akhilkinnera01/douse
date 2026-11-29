package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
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
