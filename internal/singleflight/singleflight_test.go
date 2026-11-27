package singleflight

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGroupCoalesces50Goroutines(t *testing.T) {
	t.Parallel()

	var g Group
	var calls atomic.Int32
	gate := make(chan struct{})

	const workers = 50
	var wg sync.WaitGroup
	wg.Add(workers)

	type result struct {
		val    any
		err    error
		shared bool
	}
	results := make([]result, workers)

	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			val, err, shared := g.Do("lodash@4.17.21", func() (any, error) {
				calls.Add(1)
				<-gate
				return "sha512-ok", nil
			})
			results[idx] = result{val: val, err: err, shared: shared}
		}(i)
	}

	// Wait until the first goroutine has entered fn.
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for fn to start")
		}
		time.Sleep(time.Millisecond)
	}
	// Give the other 49 goroutines a brief moment to queue behind the in-flight call.
	time.Sleep(15 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected fn to execute exactly once, executed %d times", got)
	}

	sharedCount := 0
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("goroutine %d unexpected error: %v", i, r.err)
		}
		if r.val != "sha512-ok" {
			t.Fatalf("goroutine %d got val %v, want sha512-ok", i, r.val)
		}
		if r.shared {
			sharedCount++
		}
	}
	if sharedCount == 0 {
		t.Fatal("expected shared=true on coalesced callers")
	}

	// Subsequent call after completion should execute fn again.
	val, err, shared := g.Do("lodash@4.17.21", func() (any, error) {
		calls.Add(1)
		return "sha512-second", nil
	})
	if err != nil || val != "sha512-second" || shared {
		t.Fatalf("unexpected post-flight result: val=%v err=%v shared=%v", val, err, shared)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total calls after sequential retry, got %d", got)
	}
}

func TestGroupDistinctKeysRunConcurrently(t *testing.T) {
	t.Parallel()

	var g Group
	var active atomic.Int32
	var maxActive atomic.Int32
	barrier := make(chan struct{})

	var wg sync.WaitGroup
	for _, key := range []string{"pkg-a", "pkg-b", "pkg-c"} {
		wg.Add(1)
		go func(k string) {
			defer wg.Done()
			_, err, _ := g.Do(k, func() (any, error) {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				<-barrier
				active.Add(-1)
				return k, nil
			})
			if err != nil {
				t.Errorf("unexpected error for %s: %v", k, err)
			}
		}(key)
	}

	deadline := time.Now().Add(2 * time.Second)
	for maxActive.Load() < 3 {
		if time.Now().After(deadline) {
			close(barrier)
			t.Fatalf("expected 3 distinct keys to run concurrently, maxActive=%d", maxActive.Load())
		}
		time.Sleep(time.Millisecond)
	}
	close(barrier)
	wg.Wait()
}

func TestGroupPanicDoesNotDeadlockWaiters(t *testing.T) {
	t.Parallel()

	var g Group
	entered := make(chan struct{})
	release := make(chan struct{})

	const waiters = 15
	var wg sync.WaitGroup
	wg.Add(waiters)
	errs := make([]error, waiters)

	for i := range waiters {
		go func(idx int) {
			defer wg.Done()
			_, err, _ := g.Do("panic-key", func() (any, error) {
				close(entered)
				<-release
				panic("unexpected boom")
			})
			errs[idx] = err
		}(i)
	}

	<-entered
	time.Sleep(15 * time.Millisecond)
	close(release)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("waiters deadlocked after panic inside fn")
	}

	for i, err := range errs {
		if err == nil {
			t.Fatalf("goroutine %d expected panic error, got nil", i)
		}
		var pe *PanicError
		if !errors.As(err, &pe) {
			t.Fatalf("goroutine %d expected *PanicError, got %T (%v)", i, err, err)
		}
		if !strings.Contains(err.Error(), "unexpected boom") {
			t.Fatalf("goroutine %d error missing panic value: %v", i, err)
		}
	}

	// Key must be cleaned up so a subsequent call succeeds.
	val, err, shared := g.Do("panic-key", func() (any, error) {
		return "recovered-ok", nil
	})
	if err != nil || val != "recovered-ok" || shared {
		t.Fatalf("expected clean recovery after panic, got val=%v err=%v shared=%v", val, err, shared)
	}
}

func TestGroupGoexitDoesNotDeadlockWaiters(t *testing.T) {
	t.Parallel()

	var g Group
	entered := make(chan struct{})
	release := make(chan struct{})
	var owner atomic.Int32
	owner.Store(-1)

	var wg sync.WaitGroup
	wg.Add(3)
	errs := make([]error, 3)

	for i := range 3 {
		go func(idx int) {
			defer wg.Done()
			_, err, _ := g.Do("goexit-key", func() (any, error) {
				owner.Store(int32(idx))
				close(entered)
				<-release
				runtime.Goexit()
				return nil, nil
			})
			errs[idx] = err
		}(i)
	}

	<-entered
	time.Sleep(10 * time.Millisecond)
	close(release)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("waiters deadlocked after runtime.Goexit inside fn")
	}

	ownerIdx := int(owner.Load())
	for i, err := range errs {
		if i == ownerIdx {
			continue
		}
		if !errors.Is(err, errGoexit) {
			t.Fatalf("waiter goroutine %d expected errGoexit, got %v", i, err)
		}
	}

	val, err, shared := g.Do("goexit-key", func() (any, error) {
		return "after-goexit", nil
	})
	if err != nil || val != "after-goexit" || shared {
		t.Fatalf("expected clean recovery after Goexit, got val=%v err=%v shared=%v", val, err, shared)
	}
}

func TestGroupForget(t *testing.T) {
	t.Parallel()

	var g Group
	entered := make(chan struct{})
	release := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _ = g.Do("forget-key", func() (any, error) {
			close(entered)
			<-release
			return "old", nil
		})
	}()

	<-entered
	g.Forget("forget-key")

	val, err, shared := g.Do("forget-key", func() (any, error) {
		return "new", nil
	})
	if err != nil || val != "new" || shared {
		t.Fatalf("expected fresh execution after Forget, got val=%v err=%v shared=%v", val, err, shared)
	}

	close(release)
	wg.Wait()
}
