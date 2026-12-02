package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/akhilkinnera01/capgate/internal/store"
)

const (
	// DefaultTarballSpillBytes is the size threshold above which streaming
	// tarball downloads spill from memory to a private 0600 temp file on disk.
	// Most npm tarballs (<= 1 MiB) stay on the zero-syscall fast path while
	// large packages (e.g. esbuild, sharp, @next/swc, typescript) never retain
	// multi-megabyte compressed buffers on the Go heap.
	DefaultTarballSpillBytes int64 = 1 << 20
)

// ErrTarballTooLarge indicates a streamed tarball exceeded MaxBytes.
var ErrTarballTooLarge = errors.New("tarball exceeds max compressed size")

// ErrTarballBudgetWait indicates waiting on the download memory budget failed
// (for example, due to context cancellation or deadline expiration).
var ErrTarballBudgetWait = errors.New("tarball download memory budget wait failed")

// StageTarballOptions configures StageTarballFromReader.
type StageTarballOptions struct {
	Dir               string
	MaxBytes          int64
	SpillThreshold    int64
	ContentLengthHint int64 // optional untrusted Content-Length hint; > SpillThreshold spills from byte 0
	Budget            *ByteBudget
	ExpectedSRI       string
	ExpectedSHA512    string
	ExpectedShasum    string
	RequireIntegrity  bool
}

// StagedTarball holds a verified downloaded archive either in a small in-memory
// buffer (<= SpillThreshold) or in a private 0600 temp file on disk. Callers
// MUST invoke Close when finished; Close is idempotent.
type StagedTarball struct {
	mem       []byte
	file      *os.File
	size      int64
	sha512Hex string
	closeOnce sync.Once
}

// Size returns the verified compressed tarball size in bytes.
func (s *StagedTarball) Size() int64 {
	if s == nil {
		return 0
	}
	return s.size
}

// InMemoryBytes returns the number of compressed bytes held on the Go heap
// (0 when spilled to disk).
func (s *StagedTarball) InMemoryBytes() int {
	if s == nil || s.file != nil {
		return 0
	}
	return len(s.mem)
}

// Spilled reports whether the tarball was spilled to a temporary file on disk.
func (s *StagedTarball) Spilled() bool {
	return s != nil && s.file != nil
}

// SHA512Hex returns the verified lowercase hexadecimal SHA-512 digest.
func (s *StagedTarball) SHA512Hex() string {
	if s == nil {
		return ""
	}
	return s.sha512Hex
}

// Reader returns an independent io.Reader over the verified tarball bytes.
// Spilled tarballs stream directly from the already-open file descriptor via
// io.NewSectionReader (zero heap reload, zero path-reopen TOCTOU).
func (s *StagedTarball) Reader() io.Reader {
	if s == nil {
		return bytes.NewReader(nil)
	}
	if s.file != nil {
		return io.NewSectionReader(s.file, 0, s.size)
	}
	return bytes.NewReader(s.mem)
}

// Close releases any in-memory buffer and closes + deletes any spilled temp
// file. Safe to call multiple times.
func (s *StagedTarball) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.mem = nil
		if s.file != nil {
			name := s.file.Name()
			_ = s.file.Close()
			_ = os.Remove(name)
			s.file = nil
		}
	})
}

type ctxCheckReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxCheckReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

type spillSink struct {
	dir       string
	maxBytes  int64
	threshold int64
	onSpill   func()

	mem      []byte
	file     *os.File
	written  int64
	exceeded bool
}

func (w *spillSink) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.maxBytes > 0 && w.written+int64(len(p)) > w.maxBytes {
		w.exceeded = true
		return 0, fmt.Errorf("%w (%d bytes)", ErrTarballTooLarge, w.maxBytes)
	}
	if w.file == nil && w.written+int64(len(p)) <= w.threshold {
		w.mem = append(w.mem, p...)
		w.written += int64(len(p))
		return len(p), nil
	}
	if w.file == nil {
		f, err := os.CreateTemp(w.dir, ".inspection-*.tgz")
		if err != nil {
			return 0, fmt.Errorf("create staged tarball temp file: %w", err)
		}
		if len(w.mem) > 0 {
			if _, err := f.Write(w.mem); err != nil {
				name := f.Name()
				_ = f.Close()
				_ = os.Remove(name)
				return 0, fmt.Errorf("spill staged tarball: %w", err)
			}
			w.mem = nil
		}
		w.file = f
		if w.onSpill != nil {
			w.onSpill()
		}
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	if err != nil {
		return n, fmt.Errorf("write staged tarball: %w", err)
	}
	return n, nil
}

func (w *spillSink) abort() {
	w.mem = nil
	if w.file != nil {
		name := w.file.Name()
		_ = w.file.Close()
		_ = os.Remove(name)
		w.file = nil
	}
}

// StageTarballFromReader streams a compressed tarball from r in a single pass,
// computing and verifying integrity digests on the fly while bounding heap
// usage via hybrid 1 MiB spill-to-disk staging. On any error, cancellation,
// budget failure, size violation, or integrity mismatch, any created temp file
// is immediately closed and removed and any budget reservation is released.
func StageTarballFromReader(ctx context.Context, r io.Reader, opts StageTarballOptions) (*StagedTarball, error) {
	if r == nil {
		return nil, errors.New("nil tarball reader")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultTarballSpillBytes * 48
	}
	threshold := opts.SpillThreshold
	if threshold <= 0 {
		threshold = DefaultTarballSpillBytes
	}
	if threshold > maxBytes {
		threshold = maxBytes
	}
	// If the HTTP response already advertises Content-Length > threshold, spill
	// directly to a 0600 temp file from byte 0 to avoid allocating and discarding
	// a ~1-2 MiB in-memory slice. MaxBytes is always enforced on actual bytes read.
	if opts.ContentLengthHint > threshold {
		threshold = 0
	}

	var releaseSmall func()
	if opts.Budget != nil && opts.Budget.Limit() > 0 {
		if threshold > opts.Budget.Limit() {
			// Budget is smaller than the in-memory fast-path threshold: spill
			// directly to disk from byte 0 so download heap stays ~32 KiB.
			threshold = 0
		} else if threshold > 0 {
			rel, err := opts.Budget.Acquire(ctx, threshold)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrTarballBudgetWait, err)
			}
			releaseSmall = rel
			defer releaseSmall()
		}
	}

	sink := spillSink{
		dir:       opts.Dir,
		maxBytes:  maxBytes,
		threshold: threshold,
		onSpill:   releaseSmall,
	}
	committed := false
	defer func() {
		if !committed {
			sink.abort()
		}
	}()

	src := io.TeeReader(ctxCheckReader{ctx: ctx, r: r}, &sink)

	var (
		sha512Hex string
		err       error
	)
	switch {
	case strings.TrimSpace(opts.ExpectedSRI) != "":
		sha512Hex, _, err = store.VerifySRIReader(src, opts.ExpectedSRI)
	case strings.TrimSpace(opts.ExpectedShasum) != "":
		sha512Hex, _, err = store.VerifySHA1HexReader(src, opts.ExpectedShasum)
	case opts.RequireIntegrity:
		return nil, fmt.Errorf("%w: packument missing dist.integrity and dist.shasum (fail-closed)", store.ErrIntegrityMismatch)
	default:
		sha512Hex, _, err = store.SHA512HexReader(src)
	}
	if err != nil {
		if sink.exceeded {
			return nil, fmt.Errorf("%w (%d bytes)", ErrTarballTooLarge, maxBytes)
		}
		return nil, err
	}
	if want := strings.TrimSpace(opts.ExpectedSHA512); want != "" && !strings.EqualFold(sha512Hex, want) {
		gotPrefix := sha512Hex
		if len(gotPrefix) > 16 {
			gotPrefix = gotPrefix[:16]
		}
		wantPrefix := want
		if len(wantPrefix) > 16 {
			wantPrefix = wantPrefix[:16]
		}
		return nil, fmt.Errorf("%w: sha512 mismatch: expected=%s got=%s", store.ErrIntegrityMismatch, wantPrefix, gotPrefix)
	}

	committed = true
	return &StagedTarball{
		mem:       sink.mem,
		file:      sink.file,
		size:      sink.written,
		sha512Hex: sha512Hex,
	}, nil
}
