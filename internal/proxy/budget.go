package proxy

import (
	"context"
	"sync"
)

// byteBudget enforces a global byte-weighted in-flight memory budget across
// concurrent tarball downloads and archive inspections (CG-13), supporting
// backpressure and context cancellation without third-party dependencies.
type byteBudget struct {
	limit int64

	mu     sync.Mutex
	inUse  int64
	notify chan struct{}
}

func newByteBudget(limit int64) *byteBudget {
	if limit <= 0 {
		return nil
	}
	return &byteBudget{
		limit:  limit,
		notify: make(chan struct{}),
	}
}

// Acquire reserves weight bytes (clamped to limit so a single valid artifact
// never deadlocks the pool) or returns ctx.Err() if cancelled while waiting.
func (b *byteBudget) Acquire(ctx context.Context, weight int64) (func(), error) {
	if b == nil || weight <= 0 {
		return func() {}, nil
	}
	if weight > b.limit {
		weight = b.limit
	}

	for {
		b.mu.Lock()
		if b.inUse+weight <= b.limit {
			b.inUse += weight
			b.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					b.release(weight)
				})
			}, nil
		}
		waitCh := b.notify
		b.mu.Unlock()

		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (b *byteBudget) release(weight int64) {
	b.mu.Lock()
	b.inUse -= weight
	if b.inUse < 0 {
		b.inUse = 0
	}
	close(b.notify)
	b.notify = make(chan struct{})
	b.mu.Unlock()
}

func (b *byteBudget) InUse() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inUse
}

// inspectionMemoryFactor approximates peak heap per compressed byte while a
// tarball is held decompressed and lexed. Heap profiles of real cold installs
// (next, typescript, the AWS SDK) show the unpacked sources plus their token
// streams reaching well over ten times the gzip size.
//
// This is an estimate for typical packages, not a bound. Highly compressible
// sources that lex into many tokens can use hundreds of times their
// uncompressed size: a 16 KiB tarball with a 16 MiB file of one-character
// statements grows the heap by about 5 GB. Only the archive limits bound that
// today; a real cap needs inspection to stop holding every token at once.
const inspectionMemoryFactor = 16

// inspectionReservation is the in-flight budget weight charged while a
// downloaded tarball of compressed bytes is decompressed, inspected and
// fingerprinted. The budget clamps it to its limit, so one very large package
// still proceeds, alone.
func inspectionReservation(compressed int) int64 {
	if compressed <= 0 {
		return 0
	}
	return int64(compressed) * inspectionMemoryFactor
}
