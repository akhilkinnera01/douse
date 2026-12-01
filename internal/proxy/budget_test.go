package proxy

import (
	"context"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// queued reports how many acquisitions are waiting for budget.
func (b *byteBudget) queued() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waiters.Len()
}

func waitForQueued(t *testing.T, b *byteBudget, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.queued() != n {
		if time.Now().After(deadline) {
			t.Fatalf("queue length stayed %d, want %d", b.queued(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// acquireAsync starts an acquisition and returns a channel that delivers its
// releaser, or nil if the acquisition failed.
func acquireAsync(ctx context.Context, b *byteBudget, weight int64) <-chan func() {
	got := make(chan func(), 1)
	go func() {
		release, err := b.Acquire(ctx, weight)
		if err != nil {
			got <- nil
			return
		}
		got <- release
	}()
	return got
}

func TestByteBudgetSmallAcquisitionsCannotJumpQueuedLargeOne(t *testing.T) {
	b := newByteBudget(100)
	holder, err := b.Acquire(context.Background(), 60)
	if err != nil {
		t.Fatal(err)
	}

	large := acquireAsync(context.Background(), b, 100)
	waitForQueued(t, b, 1)

	// 40 bytes are free, so a small request would fit, but it arrived after
	// the large one and must wait behind it.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if release, err := b.Acquire(ctx, 10); err == nil {
		release()
		t.Fatal("small acquisition jumped ahead of a queued full-size one")
	}

	holder()
	select {
	case release := <-large:
		if release == nil {
			t.Fatal("full-size acquisition failed")
		}
		if got := b.InUse(); got != 100 {
			t.Fatalf("InUse = %d after granting full-size reservation, want 100", got)
		}
		release()
	case <-time.After(5 * time.Second):
		t.Fatal("full-size acquisition not granted after the holder released")
	}
	if got := b.InUse(); got != 0 {
		t.Fatalf("InUse = %d after all releases, want 0", got)
	}
}

func TestByteBudgetCancelledHeadWakesTheNextWaiter(t *testing.T) {
	b := newByteBudget(100)
	holder, err := b.Acquire(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	defer holder()

	headCtx, cancelHead := context.WithCancel(context.Background())
	head := acquireAsync(headCtx, b, 100)
	waitForQueued(t, b, 1)
	next := acquireAsync(context.Background(), b, 40)
	waitForQueued(t, b, 2)

	// The next waiter fits in the free 50 bytes but is blocked by the head.
	// When the head gives up, the next waiter must be granted without
	// waiting for anyone to release.
	cancelHead()
	if release := <-head; release != nil {
		t.Fatal("cancelled acquisition reported success")
	}
	select {
	case release := <-next:
		if release == nil {
			t.Fatal("next acquisition failed")
		}
		if got := b.InUse(); got != 90 {
			t.Fatalf("InUse = %d, want 90", got)
		}
		release()
	case <-time.After(5 * time.Second):
		t.Fatal("next waiter not woken after the head was cancelled")
	}
	if got := b.queued(); got != 0 {
		t.Fatalf("%d waiters left queued", got)
	}
}

func TestByteBudgetReservationEqualToLimitDoesNotDeadlock(t *testing.T) {
	b := newByteBudget(100)
	whole, err := b.Acquire(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}

	// Oversized requests are clamped to the limit, so each can run alone.
	second := acquireAsync(context.Background(), b, 250)
	waitForQueued(t, b, 1)
	third := acquireAsync(context.Background(), b, 100)
	waitForQueued(t, b, 2)

	whole()
	for i, ch := range []<-chan func(){second, third} {
		select {
		case release := <-ch:
			if release == nil {
				t.Fatalf("waiter %d failed", i+1)
			}
			if got := b.InUse(); got != 100 {
				t.Fatalf("InUse = %d while waiter %d holds the whole budget, want 100", got, i+1)
			}
			release()
		case <-time.After(5 * time.Second):
			t.Fatalf("waiter %d never granted", i+1)
		}
	}
	if got := b.InUse(); got != 0 {
		t.Fatalf("InUse = %d after all releases, want 0", got)
	}
}

// TestByteBudgetSmallStreamCannotStarveFullSizeAcquisition reproduces the
// starvation a full-size inspection reservation suffered under steady small
// traffic. With wake-everyone waiting, every release let the small requests
// grab the freed bytes again before the large waiter saw an empty budget, so
// a large package could time out with 503 while small ones kept being served.
func TestByteBudgetSmallStreamCannotStarveFullSizeAcquisition(t *testing.T) {
	const limit = 1000
	b := newByteBudget(limit)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var smallServed atomic.Int64
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				release, err := b.Acquire(context.Background(), 200)
				if err != nil {
					t.Error(err)
					return
				}
				smallServed.Add(1)
				time.Sleep(200 * time.Microsecond)
				release()
			}
		}()
	}
	defer func() {
		close(stop)
		wg.Wait()
		if got := b.InUse(); got != 0 {
			t.Errorf("InUse = %d after the stream stopped, want 0", got)
		}
	}()

	// Let the stream saturate the budget before the large request arrives.
	deadline := time.Now().Add(5 * time.Second)
	for smallServed.Load() < 50 {
		if time.Now().After(deadline) {
			t.Fatal("small stream made no progress")
		}
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	release, err := b.Acquire(ctx, limit)
	if err != nil {
		t.Fatalf("full-size acquisition starved by small traffic: %v", err)
	}
	if got := b.InUse(); got != limit {
		t.Fatalf("InUse = %d while holding the full budget, want %d", got, limit)
	}
	release()

	// The stream keeps going afterwards.
	after := smallServed.Load()
	deadline = time.Now().Add(5 * time.Second)
	for smallServed.Load() < after+50 {
		if time.Now().After(deadline) {
			t.Fatal("small stream stalled after the full-size acquisition")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestByteBudgetConcurrentUseKeepsAccounting mixes acquisitions of every size
// with cancellations, including ones that race with being granted, and checks
// that the budget is never oversubscribed, no waiter is left behind and every
// byte comes back.
func TestByteBudgetConcurrentUseKeepsAccounting(t *testing.T) {
	const limit = 1000
	b := newByteBudget(limit)

	var held atomic.Int64
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(g), 1))
			for range 300 {
				weight := 1 + rng.Int64N(limit+200)
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rng.IntN(300))*time.Microsecond)
				release, err := b.Acquire(ctx, weight)
				cancel()
				if err != nil {
					continue
				}
				clamped := min(weight, limit)
				if now := held.Add(clamped); now > limit {
					t.Errorf("budget oversubscribed: %d bytes held, limit %d", now, limit)
				}
				time.Sleep(time.Duration(rng.IntN(50)) * time.Microsecond)
				held.Add(-clamped)
				release()
				release() // releasing twice must not return the bytes twice
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("acquirers hung: %d queued, %d bytes in use", b.queued(), b.InUse())
	}
	if got := b.InUse(); got != 0 {
		t.Fatalf("InUse = %d after all releases, want 0", got)
	}
	if got := b.queued(); got != 0 {
		t.Fatalf("%d waiters left queued", got)
	}
}
