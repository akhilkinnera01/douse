package proxy

import (
	"container/list"
	"context"
	"sync"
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
