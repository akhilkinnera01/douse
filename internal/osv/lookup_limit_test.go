package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Lookups below the limit each go straight to /v1/query, however close
// together they arrive: a batch would cost every release it reports an
// advisory for a second round trip.
func TestClient_Lookup_SendsSingleQueriesBelowTheLimit(t *testing.T) {
	const n = 24
	var arrived atomic.Int32
	all := make(chan struct{})
	f := &fakeOSV{single: func(w http.ResponseWriter, r *http.Request, _ queryRequest) {
		if arrived.Add(1) == n {
			close(all)
		}
		// Hold each query until all of them are in flight, so that the
		// lookups certainly overlap.
		select {
		case <-all:
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 5 * time.Second})

	var wg sync.WaitGroup
	for _, pv := range packageVersions(n, "pkg-%d") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Lookup(context.Background(), pv.Package, pv.Version); err != nil {
				t.Errorf("Lookup(%s): %v", pv.Key(), err)
			}
		}()
	}
	wg.Wait()
	if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 0 || s != n {
		t.Fatalf("got %d batch and %d single queries, want 0 and %d", b, s, n)
	}
}

// Once maxSingles queries are in flight, further lookups wait a moment and
// go out together in one /v1/querybatch, without waiting for the queries in
// flight. A release the batch reports an advisory for is hydrated through
// /v1/query.
func TestClient_Lookup_BatchesOnlyTheLookupsOverTheLimit(t *testing.T) {
	g := newGate()
	t.Cleanup(g.release)
	f := &fakeOSV{}
	f.single = func(w http.ResponseWriter, r *http.Request, q queryRequest) {
		switch {
		case strings.HasPrefix(q.Package.Name, "slow-"):
			g.wait(r)
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		case q.Package.Name == "hit":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-2222-3333-4444","aliases":["CVE-2026-2000"]}]}`))
		default:
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		}
	}
	f.batch = func(w http.ResponseWriter, _ *http.Request, queries []queryRequest) {
		results := make([]batchResultEntry, len(queries))
		for i, q := range queries {
			if q.Package.Name == "hit" {
				results[i].Vulns = []struct {
					ID string `json:"id"`
				}{{ID: "GHSA-2222-3333-4444"}}
			}
		}
		_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
	}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 5 * time.Second})
	client.maxSingles = 2
	client.batchWindow = 200 * time.Millisecond

	slowDone := make(chan error, 2)
	for _, name := range []string{"slow-0", "slow-1"} {
		go func() {
			_, err := client.Lookup(context.Background(), name, "1.0.0")
			slowDone <- err
		}()
	}
	<-g.arrived
	<-g.arrived

	overflow := append(packageVersions(5, "clean-%d"), PackageVersion{Package: "hit", Version: "1.0.0"})
	results := make([]Advisories, len(overflow))
	var wg sync.WaitGroup
	for i, pv := range overflow {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if results[i], err = client.Lookup(context.Background(), pv.Package, pv.Version); err != nil {
				t.Errorf("Lookup(%s): %v", pv.Key(), err)
			}
		}()
	}
	wg.Wait() // answered while both single slots are still taken

	if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 1 || s != 3 {
		t.Fatalf("got %d batch and %d single queries, want 1 batch and 3 singles (two held, one hydration)", b, s)
	}
	if hit := results[len(results)-1]; len(hit.Vulns) != 1 || hit.Vulns[0] != "CVE-2026-2000" {
		t.Fatalf("the reported advisory was not hydrated: %+v", hit)
	}

	g.release()
	for range 2 {
		if err := <-slowDone; err != nil {
			t.Fatalf("slow lookup: %v", err)
		}
	}
	if n := client.singles.Load(); n != 0 {
		t.Fatalf("%d single slots still taken after every query ended", n)
	}
}

// While batches are backed off, lookups over the limit are not held back:
// they go to /v1/query like the rest.
func TestClient_Lookup_QueriesSinglyWhileBatchesAreBackedOff(t *testing.T) {
	f := &fakeOSV{}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 5 * time.Second})
	client.maxSingles = 0
	client.backOffBatch(time.Minute)

	var wg sync.WaitGroup
	for _, pv := range packageVersions(6, "pkg-%d") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Lookup(context.Background(), pv.Package, pv.Version); err != nil {
				t.Errorf("Lookup(%s): %v", pv.Key(), err)
			}
		}()
	}
	wg.Wait()
	if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 0 || s != 6 {
		t.Fatalf("got %d batch and %d single queries, want 0 and 6", b, s)
	}
}
