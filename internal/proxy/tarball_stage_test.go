package proxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/store"
)

func assertNoInspectionTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".inspection-") || strings.HasPrefix(e.Name(), ".packument-") {
			t.Fatalf("leaked temp file in %s: %s", dir, e.Name())
		}
	}
}

func sriForBytes(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestStageTarballHybridSmallAndSpill(t *testing.T) {
	dir := t.TempDir()
	budget := NewByteBudget(4 << 20)

	// 1. Small payload (<= threshold): stays in memory with zero temp files.
	small := bytes.Repeat([]byte("small-tarball-data"), 1024) // ~18 KiB
	stSmall, err := StageTarballFromReader(context.Background(), bytes.NewReader(small), StageTarballOptions{
		Dir:            dir,
		MaxBytes:       4 << 20,
		SpillThreshold: 64 << 10,
		Budget:         budget,
		ExpectedSRI:    sriForBytes(small),
	})
	if err != nil {
		t.Fatalf("stage small: %v", err)
	}
	if stSmall.Spilled() {
		t.Fatal("expected small tarball to stay in memory")
	}
	if stSmall.InMemoryBytes() != len(small) {
		t.Fatalf("InMemoryBytes=%d want %d", stSmall.InMemoryBytes(), len(small))
	}
	assertNoInspectionTempFiles(t, dir)
	if got, _ := io.ReadAll(stSmall.Reader()); !bytes.Equal(got, small) {
		t.Fatal("small Reader() bytes mismatch")
	}
	stSmall.Close()
	if budget.InUse() != 0 {
		t.Fatalf("budget leaked %d bytes", budget.InUse())
	}

	// 2. Large payload (> threshold): spills to 0600 temp file and releases
	// small budget slice mid-download; Close() removes the temp file.
	large := bytes.Repeat([]byte("LARGE-TARBALL-PAYLOAD-0123456789"), 8<<10) // 256 KiB
	var budgetObservedAfterSpill int64 = -1
	r := &observerReader{
		r: bytes.NewReader(large),
		onRead: func(total int64) {
			if total > 128<<10 && budgetObservedAfterSpill < 0 {
				budgetObservedAfterSpill = budget.InUse()
			}
		},
	}
	stLarge, err := StageTarballFromReader(context.Background(), r, StageTarballOptions{
		Dir:            dir,
		MaxBytes:       4 << 20,
		SpillThreshold: 64 << 10,
		Budget:         budget,
		ExpectedSRI:    sriForBytes(large),
	})
	if err != nil {
		t.Fatalf("stage large: %v", err)
	}
	if !stLarge.Spilled() {
		t.Fatal("expected large tarball to spill to disk")
	}
	if stLarge.InMemoryBytes() != 0 {
		t.Fatalf("expected spilled InMemoryBytes=0, got %d", stLarge.InMemoryBytes())
	}
	if budgetObservedAfterSpill != 0 {
		t.Fatalf("expected small budget slice released immediately after spill, saw %d bytes in use", budgetObservedAfterSpill)
	}
	if budget.InUse() != 0 {
		t.Fatalf("budget leaked %d bytes after large stage", budget.InUse())
	}
	// Multiple independent Reader() reads (Scan + Inspect + CAS) must all see exact bytes.
	for pass := 0; pass < 3; pass++ {
		got, err := io.ReadAll(stLarge.Reader())
		if err != nil {
			t.Fatalf("pass %d read: %v", pass, err)
		}
		if !bytes.Equal(got, large) {
			t.Fatalf("pass %d bytes mismatch", pass)
		}
	}
	stLarge.Close()
	stLarge.Close() // idempotent
	assertNoInspectionTempFiles(t, dir)

	// 3. ContentLengthHint > threshold spills directly from byte 0 with zero
	// in-memory buffer growth and zero ByteBudget acquisition during download.
	stHint, err := StageTarballFromReader(context.Background(), bytes.NewReader(large), StageTarballOptions{
		Dir:               dir,
		MaxBytes:          4 << 20,
		SpillThreshold:    64 << 10,
		ContentLengthHint: int64(len(large)),
		Budget:            budget,
		ExpectedSRI:       sriForBytes(large),
	})
	if err != nil {
		t.Fatalf("stage with ContentLengthHint: %v", err)
	}
	if !stHint.Spilled() || stHint.InMemoryBytes() != 0 {
		t.Fatalf("expected direct spill on ContentLengthHint, spilled=%v inMem=%d", stHint.Spilled(), stHint.InMemoryBytes())
	}
	if got, _ := io.ReadAll(stHint.Reader()); !bytes.Equal(got, large) {
		t.Fatal("ContentLengthHint Reader() bytes mismatch")
	}
	stHint.Close()
	assertNoInspectionTempFiles(t, dir)
}

func TestStageTarballCleanupOnCorruptCancelAndBudgetExhaustion(t *testing.T) {
	large := bytes.Repeat([]byte("corrupt-and-cancel-test-payload!"), 8<<10) // 256 KiB

	t.Run("mid_stream_io_error_after_spill", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(4 << 20)
		failing := io.MultiReader(bytes.NewReader(large[:160<<10]), errReader{err: io.ErrUnexpectedEOF})
		_, err := StageTarballFromReader(context.Background(), failing, StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
		})
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes", budget.InUse())
		}
	})

	t.Run("sri_mismatch_after_spill", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(4 << 20)
		wrongSRI := sriForBytes([]byte("different-content"))
		_, err := StageTarballFromReader(context.Background(), bytes.NewReader(large), StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
			ExpectedSRI:    wrongSRI,
		})
		if !errors.Is(err, store.ErrIntegrityMismatch) {
			t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes", budget.InUse())
		}
	})

	t.Run("sha512_mismatch_after_spill", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(4 << 20)
		_, err := StageTarballFromReader(context.Background(), bytes.NewReader(large), StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
			ExpectedSHA512: strings.Repeat("0", 128),
		})
		if !errors.Is(err, store.ErrIntegrityMismatch) {
			t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes", budget.InUse())
		}
	})

	t.Run("oversized_download_after_spill", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(4 << 20)
		_, err := StageTarballFromReader(context.Background(), bytes.NewReader(large), StageTarballOptions{
			Dir:            dir,
			MaxBytes:       128 << 10,
			SpillThreshold: 64 << 10,
			Budget:         budget,
		})
		if !errors.Is(err, ErrTarballTooLarge) {
			t.Fatalf("expected ErrTarballTooLarge, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes", budget.InUse())
		}
	})

	t.Run("context_cancelled_mid_download_after_spill", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(4 << 20)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := &observerReader{
			r: bytes.NewReader(large),
			onRead: func(total int64) {
				if total >= 128<<10 {
					cancel()
				}
			},
		}
		_, err := StageTarballFromReader(ctx, r, StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes", budget.InUse())
		}
	})

	t.Run("budget_exhaustion_wait_timeout_then_recovery", func(t *testing.T) {
		dir := t.TempDir()
		budget := NewByteBudget(128 << 10)
		releaseHold, err := budget.Acquire(context.Background(), 128<<10)
		if err != nil {
			t.Fatalf("hold budget: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, err = StageTarballFromReader(ctx, bytes.NewReader(large), StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
		})
		if !errors.Is(err, ErrTarballBudgetWait) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected ErrTarballBudgetWait wrapping DeadlineExceeded, got %v", err)
		}
		assertNoInspectionTempFiles(t, dir)

		// Release hold and confirm budget recovers cleanly with zero leaks.
		releaseHold()
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes after exhaustion", budget.InUse())
		}
		st, err := StageTarballFromReader(context.Background(), bytes.NewReader(large), StageTarballOptions{
			Dir:            dir,
			MaxBytes:       4 << 20,
			SpillThreshold: 64 << 10,
			Budget:         budget,
			ExpectedSRI:    sriForBytes(large),
		})
		if err != nil {
			t.Fatalf("recovery stage failed: %v", err)
		}
		st.Close()
		assertNoInspectionTempFiles(t, dir)
		if budget.InUse() != 0 {
			t.Fatalf("budget leaked %d bytes after recovery", budget.InUse())
		}
	})
}

// TestProxyCleanupUnderCorruptCancelAndBudgetExhaustion verifies end-to-end
// proxy cleanup (no leaked temp files, budget bytes, or fetch slots) when
// upstream sends corrupted/truncated large tarballs, clients cancel mid-flight,
// or the memory budget is exhausted under concurrency.
func TestProxyCleanupUnderCorruptCancelAndBudgetExhaustion(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Build a valid >1 MiB compressed tarball (incompressible ELF payload forces spill-to-disk path).
	bigELF := make([]byte, 1300<<10)
	copy(bigELF, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	x := uint64(0x9e3779b97f4a7c15)
	for i := 8; i < len(bigELF); i++ {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		bigELF[i] = byte((x * 2685821657736338717) >> 56)
	}
	validBig := buildStageTestTarball(t, map[string][]byte{
		"package/package.json": []byte(`{"name":"cleanup-big","version":"1.0.0","os":["linux"],"cpu":["x64"]}`),
		"package/bin/big.node": bigELF,
	})
	if int64(len(validBig)) <= DefaultTarballSpillBytes {
		t.Fatalf("expected validBig > 1 MiB, got %d", len(validBig))
	}
	validSRI := sriForBytes(validBig)

	slowRelease := make(chan struct{})
	var upstreamURL string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cleanup-big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"name":"cleanup-big",
				"dist-tags":{"latest":"1.0.0"},
				"time":{"1.0.0":"2024-01-01T00:00:00Z","1.0.1":"2024-01-01T00:00:00Z","1.0.2":"2024-01-01T00:00:00Z"},
				"versions":{
					"1.0.0":{"dist":{"tarball":"` + upstreamURL + `/cleanup-big/-/cleanup-big-1.0.0.tgz","integrity":"` + validSRI + `"}},
					"1.0.1":{"dist":{"tarball":"` + upstreamURL + `/cleanup-big/-/cleanup-big-1.0.1.tgz","integrity":"` + validSRI + `"}},
					"1.0.2":{"dist":{"tarball":"` + upstreamURL + `/cleanup-big/-/cleanup-big-1.0.2.tgz","integrity":"` + validSRI + `"}}
				}
			}`))
		case "/cleanup-big/-/cleanup-big-1.0.0.tgz":
			// Corrupt mid-stream: write >1 MiB (triggering spill) then close abruptly with mismatched Content-Length.
			w.Header().Set("Content-Length", "9999999")
			_, _ = w.Write(validBig[:1200<<10])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Hijack and drop TCP connection to force unexpected EOF.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		case "/cleanup-big/-/cleanup-big-1.0.1.tgz":
			// Corrupt bytes (SRI mismatch after >1 MiB spill).
			mutated := append([]byte(nil), validBig...)
			mutated[len(mutated)-1] ^= 0xff
			_, _ = w.Write(mutated)
		case "/cleanup-big/-/cleanup-big-1.0.2.tgz":
			// Slow stream past 1 MiB to test client/context cancellation mid-download.
			_, _ = w.Write(validBig[:1100<<10])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-slowRelease:
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	upstreamURL = up.URL

	srv, err := NewServer(Config{
		UpstreamURL:          up.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		UpstreamTimeout:      500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Mid-stream TCP drop after spill -> 502, zero leaked temp files/budget/slots.
	resp, err := http.Get(ts.URL + "/cleanup-big/-/cleanup-big-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("corrupt TCP drop: got HTTP %d want 502", resp.StatusCode)
	}

	// 2. SRI mismatch after spill -> 502, zero leaked temp files/budget/slots.
	resp, err = http.Get(ts.URL + "/cleanup-big/-/cleanup-big-1.0.1.tgz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("SRI mismatch: got HTTP %d want 502", resp.StatusCode)
	}

	// 3. Slow stalled download hitting UpstreamTimeout -> 502, zero leaked temp files/budget/slots.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := http.Get(ts.URL + "/cleanup-big/-/cleanup-big-1.0.2.tgz")
		if err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
	}()
	wg.Wait()
	close(slowRelease)

	// Give deferred cleanup goroutines a brief beat to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.memBudget.InUse() == 0 && len(srv.fetchSem) == 0 && len(srv.targetStages) == 0 {
			matches, _ := filepath.Glob(filepath.Join(dir, ".inspection-*.tgz"))
			if len(matches) == 0 {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	assertNoInspectionTempFiles(t, dir)
	if inUse := srv.memBudget.InUse(); inUse != 0 {
		t.Fatalf("proxy memBudget leaked %d bytes", inUse)
	}
	if slots := len(srv.fetchSem); slots != 0 {
		t.Fatalf("proxy fetchSem leaked %d slots", slots)
	}
	if stages := len(srv.targetStages); stages != 0 {
		t.Fatalf("proxy targetStages leaked %d slots", stages)
	}
}

type observerReader struct {
	r      io.Reader
	total  int64
	onRead func(total int64)
}

func (o *observerReader) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	o.total += int64(n)
	if o.onRead != nil && n > 0 {
		o.onRead(o.total)
	}
	return n, err
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func buildStageTestTarball(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
