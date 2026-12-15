package osv

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

// gate holds requests until it is released and reports each arrival.
type gate struct {
	arrived chan struct{}
	open    chan struct{}
	once    sync.Once
}

func newGate() *gate {
	return &gate{arrived: make(chan struct{}, 256), open: make(chan struct{})}
}

func (g *gate) wait(r *http.Request) {
	g.arrived <- struct{}{}
	select {
	case <-g.open:
	case <-r.Context().Done():
	}
}

func (g *gate) release() { g.once.Do(func() { close(g.open) }) }

func waitCached(t *testing.T, c *Client, pkgs ...PackageVersion) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for _, pv := range pkgs {
		for {
			if _, ok := c.getCached(pv.Key()); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was never cached", pv.Key())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// A LookupBatch caller that gives up stops waiting at once, while a Lookup
// that joined one of its keys still gets the batch's answer.
func TestClient_LookupBatch_CallerThatGivesUpDoesNotFailJoinedLookups(t *testing.T) {
	g := newGate()
	f := &fakeOSV{batch: func(w http.ResponseWriter, r *http.Request, queries []queryRequest) {
		g.wait(r)
		writeCleanBatch(w, len(queries))
	}}
	srv := f.start(t)
	t.Cleanup(g.release)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 5 * time.Second})

	pkgs := packageVersions(4, "pkg-%d")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	batchErr := make(chan error, 1)
	go func() {
		_, err := client.LookupBatch(ctx, pkgs)
		batchErr <- err
	}()
	<-g.arrived

	lookupErr := make(chan error, 1)
	go func() {
		adv, err := client.Lookup(context.Background(), "pkg-0", "1.0.0")
		if err == nil && adv.hasFindings() {
			err = fmt.Errorf("unexpected findings %+v", adv)
		}
		lookupErr <- err
	}()

	cancel()
	select {
	case err := <-batchErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected LookupBatch to stop with context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LookupBatch kept waiting after its context was cancelled")
	}

	g.release()
	select {
	case err := <-lookupErr:
		if err != nil {
			t.Fatalf("the joined Lookup failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the joined Lookup never got an answer")
	}
	waitCached(t, client, pkgs...)
	if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 1 || s != 0 {
		t.Fatalf("expected the one batch to answer everyone, got %d batch and %d single queries", b, s)
	}
}

// A batched Lookup whose caller gives up returns at once, and the query it
// joined still completes and fills the cache for the next caller.
func TestClient_Lookup_WaiterThatGivesUpDoesNotCancelTheQuery(t *testing.T) {
	g := newGate()
	f := &fakeOSV{single: func(w http.ResponseWriter, r *http.Request, _ queryRequest) {
		g.wait(r)
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}}
	srv := f.start(t)
	t.Cleanup(g.release)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 5 * time.Second})
	client.maxSingles = 0 // no lookup may go alone, so this one is batched

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.Lookup(ctx, "solo", "1.0.0")
		done <- err
	}()
	<-g.arrived
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Lookup kept waiting after its context was cancelled")
	}

	g.release()
	waitCached(t, client, PackageVersion{Package: "solo", Version: "1.0.0"})
	if got := f.singleCalls.Load(); got != 1 {
		t.Fatalf("expected one query, got %d", got)
	}
}
