package proxy

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/lexer"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// byteBudget enforces a global byte-weighted in-flight memory budget across
// concurrent tarball downloads and archive inspections (CG-13), supporting
// backpressure and context cancellation without third-party dependencies.
//
// Waiters are served in arrival order. A request that cannot fit queues behind
// everyone already waiting, and only the oldest waiter may take budget, so a
// steady stream of small reservations cannot keep a large one waiting forever.
type byteBudget struct {
	limit int64

	mu      sync.Mutex
	inUse   int64
	waiters list.List // *budgetWaiter, oldest first
}

type budgetWaiter struct {
	weight int64
	// ready is closed once the waiter's weight has been added to inUse.
	ready chan struct{}
}

// ByteBudget enforces a global byte-weighted in-flight memory budget across
// concurrent tarball downloads and archive inspections.
type ByteBudget = byteBudget

// NewByteBudget constructs a ByteBudget with limit bytes (<= 0 disables).
func NewByteBudget(limit int64) *ByteBudget {
	return newByteBudget(limit)
}

// Limit returns the configured budget ceiling in bytes.
func (b *byteBudget) Limit() int64 {
	if b == nil {
		return 0
	}
	return b.limit
}

// HasHeadroom reports whether the budget currently has at least minFree bytes
// unallocated and no waiters queued.
func (b *byteBudget) HasHeadroom(minFree int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waiters.Len() == 0 && b.limit-b.inUse >= minFree
}

// ScanReservation estimates the memory budget weight required to scan a
// compressed archive of size compressed bytes under limits.
func ScanReservation(compressed int, limits tarball.Limits) int64 {
	return scanReservation(compressed, limits)
}

// InspectionReservation estimates the memory budget weight required to inspect
// and fingerprint a compressed archive whose scan returned st.
func InspectionReservation(compressed int, st tarball.Stats) int64 {
	return inspectionReservation(compressed, st)
}

func newByteBudget(limit int64) *byteBudget {
	if limit <= 0 {
		return nil
	}
	return &byteBudget{limit: limit}
}

// Acquire reserves weight bytes (clamped to limit so a single valid artifact
// never deadlocks the pool) or returns ctx.Err() if cancelled while waiting.
// It takes budget immediately only when nobody is queued and the weight fits;
// otherwise it waits its turn.
func (b *byteBudget) Acquire(ctx context.Context, weight int64) (func(), error) {
	if b == nil || weight <= 0 {
		return func() {}, nil
	}
	if weight > b.limit {
		weight = b.limit
	}

	b.mu.Lock()
	if b.waiters.Len() == 0 && b.inUse+weight <= b.limit {
		b.inUse += weight
		b.mu.Unlock()
		return b.releaser(weight), nil
	}
	w := &budgetWaiter{weight: weight, ready: make(chan struct{})}
	elem := b.waiters.PushBack(w)
	b.mu.Unlock()

	select {
	case <-w.ready:
		return b.releaser(weight), nil
	case <-ctx.Done():
		b.mu.Lock()
		select {
		case <-w.ready:
			// Granted while the context ended. Give the bytes back.
			b.inUse -= weight
		default:
			b.waiters.Remove(elem)
		}
		// Either way the queue head may now fit.
		b.grantLocked()
		b.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (b *byteBudget) releaser(weight int64) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			b.release(weight)
		})
	}
}

func (b *byteBudget) release(weight int64) {
	b.mu.Lock()
	b.inUse -= weight
	if b.inUse < 0 {
		b.inUse = 0
	}
	b.grantLocked()
	b.mu.Unlock()
}

// grantLocked hands budget to queued waiters in order, stopping at the first
// one that does not fit so that nobody behind it can jump the queue. The
// caller must hold b.mu.
func (b *byteBudget) grantLocked() {
	for {
		front := b.waiters.Front()
		if front == nil {
			return
		}
		w := front.Value.(*budgetWaiter)
		if b.inUse+w.weight > b.limit {
			return
		}
		b.inUse += w.weight
		b.waiters.Remove(front)
		close(w.ready)
	}
}

func (b *byteBudget) InUse() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inUse
}

// Inspecting a tarball holds the download, what Inspect keeps of the
// archive, the working set of analyzing its largest source file, and what
// the fingerprint keeps. inspectionReservation prices each from the archive's
// tarball.Stats at the most it cost in the cases measured for #42: crafted
// archives that push every term to its limit, and 28 large npm packages.
//
// What it prices is the live heap, the objects a collection finds in use. At
// its peak, that came to 84% to 100% of the reservation from run to run for
// the closest crafted archive, 2,000 files at the evidence cap, and to 73%
// for the closest real package. It is an estimate, not a bound. The
// allocator rounds each kept file up to a size class, which RetainedBytes
// does not count and which adds a quarter to a file just over 32 KiB.
// Between collections the heap also holds garbage, which under the default
// GOGC took it past the reservation for most of the npm packages, and to 2.4
// times it for a crafted archive. The soft memory limit that douse run and
// start set (--max-memory-mb) bounds the heap as a whole, by collecting more
// often as it nears the limit.
const (
	// inspectionBase covers the gzip and tar readers, which read a PAX
	// header of up to 1 MiB whole, and the fingerprint's fixed state.
	inspectionBase = 4 << 20
	// bytesPerEntry covers the map entries and slack around each kept path
	// (measured at most 312).
	bytesPerEntry = 384
	// bytesPerDecodedByte covers decoding package.json, whose maps the
	// fingerprint copies, and finding the URLs in agent artifacts (measured
	// at most 11 and 7 times their size).
	bytesPerDecodedByte = 14
	// bytesPerToken and bytesPerFileByte cover analyzing the largest source
	// file: its token slice and per-token state (measured at most 88 bytes a
	// token, and 94 under the race detector), and the strings its tokens and
	// constant folds copy, which the fold budget keeps under four times the
	// file's size.
	bytesPerToken    = 104
	bytesPerFileByte = 4
	// The evidence, egress hosts and MCP tools a fingerprint keeps grow with
	// the tokens and string data analyzed (measured at most 553 bytes a
	// token), up to what the fingerprint's caps let all of them hold
	// together (measured at most 26 MB).
	outputBytesPerToken = 640
	outputBytesPerByte  = 4
	maxOutputBytes      = 32 << 20
)

// scanReservation is the in-flight budget weight charged while a downloaded
// tarball of compressed bytes is scanned to size its inspection.
func scanReservation(compressed int, limits tarball.Limits) int64 {
	return int64(compressed) + tarball.ScanMemory(limits)
}

// inspectionReservation is the in-flight budget weight charged while a
// downloaded tarball of compressed bytes, whose scan reported st, is
// inspected and fingerprinted. It follows what the archive holds rather than
// its compressed size, which says little: 16 MiB of one-character statements
// compresses to 16 KiB. An estimate larger than the archive budget is refused. The tarball limits
// bound what that can use: the token limits bound the analysis of its source
// files, and the size limits its manifest, agent artifacts and kept files.
func inspectionReservation(compressed int, st tarball.Stats) int64 {
	outputs := min(maxOutputBytes, st.SourceTokens*outputBytesPerToken+st.SourceBytes*outputBytesPerByte)
	return int64(compressed) + inspectionBase +
		st.RetainedBytes + st.ScratchBytes + st.ModuleReferenceBytes + int64(st.Entries)*bytesPerEntry +
		(st.ManifestBytes+st.ArtifactBytes)*bytesPerDecodedByte +
		int64(st.MaxFileTokens)*bytesPerToken + st.MaxFileBytes*bytesPerFileByte +
		outputs
}

// stagedArchive holds verified bytes on disk across changes of reservation.
type stagedArchive struct {
	*os.File
	size int
}

func stageArchive(dir string, data []byte) (*stagedArchive, error) {
	f, err := os.CreateTemp(dir, ".inspection-*.tgz")
	if err != nil {
		return nil, err
	}
	archive := &stagedArchive{File: f, size: len(data)}
	if _, err := f.Write(data); err != nil {
		archive.remove()
		return nil, err
	}
	return archive, nil
}

func (a *stagedArchive) remove() {
	a.Close()
	os.Remove(a.Name())
}

func cleanupStaleTempFiles(dir string, maxAge time.Duration, logger *slog.Logger) {
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		isStaged := (strings.HasPrefix(name, ".inspection-") && strings.HasSuffix(name, ".tgz")) ||
			(strings.HasPrefix(name, ".packument-") && strings.HasSuffix(name, ".json")) ||
			strings.HasPrefix(name, "douse-modules-") ||
			strings.HasPrefix(name, "capgate-modules-")
		if !isStaged {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err == nil {
			removed++
		}
	}
	if removed > 0 && logger != nil {
		logger.Info("cleaned up stale staged temp files on startup", "count", removed, "dir", dir)
	}
}

func (s *Server) minInFlightHintMB(requiredArchiveBytes int64) int64 {
	total := requiredArchiveBytes
	if s.metadataBudget != nil && s.metadataBudget.limit > 0 {
		total += s.metadataBudget.limit
	}
	const mib = int64(1 << 20)
	return (total + mib - 1) / mib
}

// reserveInspection charges the in-flight budget for inspecting tgz, the
// downloaded tarball of pkg@version, and returns the release. It first
// charges for a scan of the archive, which tells what inspection will hold,
// then trades that charge for the inspection's, never holding one while
// waiting for the other. An archive the scan rejects, such as one over the
// token limits, fails as Inspect would fail it, without being inspected.
// Errors are *httpStatusError.
func (s *Server) reserveInspection(ctx context.Context, pkg, version, digest string, archive *stagedArchive) (func(), error) {
	staged := &StagedTarball{
		file: archive.File,
		size: int64(archive.size),
	}
	return s.reserveInspectionStaged(ctx, pkg, version, digest, staged)
}

func (s *Server) reserveInspectionStaged(ctx context.Context, pkg, version, digest string, archive *StagedTarball) (func(), error) {
	saturated := func(err error) error {
		return &httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  fmt.Sprintf("proxy memory budget saturated for %s@%s: %v", pkg, version, err),
		}
	}
	limits := s.cfg.TarballLimits
	inMem := archive.InMemoryBytes()
	scanWeight := scanReservation(inMem, limits)
	if scanWeight > s.memBudget.limit {
		err := fmt.Errorf("%w: archive scan requires %d estimated bytes, archive budget %d (raise --max-inflight-mb to at least %d)", tarball.ErrLimitExceeded, scanWeight, s.memBudget.limit, s.minInFlightHintMB(scanWeight))
		s.rememberLimit(digest, err)
		return nil, &httpStatusError{code: http.StatusBadGateway, msg: err.Error()}
	}
	release, err := s.memBudget.Acquire(ctx, scanWeight)
	if err != nil {
		return nil, saturated(err)
	}
	// Released when the scan returns or panics: the singleflight recovers
	// from a panic, and a leaked charge would stay taken until a restart.
	stats, err := func() (tarball.Stats, error) {
		defer release()
		return tarball.Scan(archive.Reader(), limits)
	}()
	if err != nil {
		s.rememberLimit(digest, err)
		return nil, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  fmt.Sprintf("tarball inspection failed for %s@%s: %v", pkg, version, err),
		}
	}
	weight := inspectionReservation(inMem, stats)
	if weight > s.memBudget.limit {
		err := fmt.Errorf("%w: inspection requires %d estimated bytes, archive budget %d (raise --max-inflight-mb to at least %d)", tarball.ErrLimitExceeded, weight, s.memBudget.limit, s.minInFlightHintMB(weight))
		s.rememberLimit(digest, err)
		return nil, &httpStatusError{code: http.StatusBadGateway, msg: err.Error()}
	}
	release, err = s.memBudget.Acquire(ctx, weight)
	if err != nil {
		return nil, saturated(err)
	}
	return release, nil
}

// Remember only deterministic analysis limits for verified content. Each
// process has fixed limits, so a configuration change starts with an empty cache.
func (s *Server) rememberLimit(digest string, err error) {
	if !errors.Is(err, tarball.ErrLimitExceeded) && !errors.Is(err, capability.ErrAnalysisLimit) &&
		!errors.Is(err, capability.ErrFingerprintLimit) && !errors.Is(err, lexer.ErrFoldLimit) {
		return
	}
	s.refusalMu.Lock()
	defer s.refusalMu.Unlock()
	if len(s.refusedUntil) >= 1024 {
		// Expire the oldest entry to bound memory without invalidating other refusals.
		var oldest string
		for key, until := range s.refusedUntil {
			if oldest == "" || until.Before(s.refusedUntil[oldest]) {
				oldest = key
			}
		}
		delete(s.refusedUntil, oldest)
	}
	s.refusedUntil[digest] = time.Now().Add(30 * time.Second)
}

func (s *Server) inspectionRefusal(integrity string) error {
	digest := parseSHA512FromSRI(integrity)
	if digest == "" {
		return nil
	}
	s.refusalMu.Lock()
	defer s.refusalMu.Unlock()
	if time.Now().Before(s.refusedUntil[digest]) {
		return &httpStatusError{code: http.StatusBadGateway, msg: "archive exceeds inspection limits (cached refusal)"}
	}
	delete(s.refusedUntil, digest)
	return nil
}
