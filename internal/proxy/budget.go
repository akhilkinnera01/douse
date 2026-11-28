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
