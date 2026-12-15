package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeOSV stands in for the OSV API. batch answers /v1/querybatch and single
// answers /v1/query, and each counts its calls. A nil batch answers every
// query clean, and a nil single answers every package clean.
type fakeOSV struct {
	batchCalls  atomic.Int32
	singleCalls atomic.Int32
	batch       func(w http.ResponseWriter, r *http.Request, queries []queryRequest)
	single      func(w http.ResponseWriter, r *http.Request, q queryRequest)
}

func (f *fakeOSV) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			f.batchCalls.Add(1)
			var req batchQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode batch request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if f.batch == nil {
				writeCleanBatch(w, len(req.Queries))
				return
			}
			f.batch(w, r, req.Queries)
		case "/v1/query":
			f.singleCalls.Add(1)
			var q queryRequest
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Errorf("decode query request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if f.single == nil {
				_, _ = w.Write([]byte(`{"vulns":[]}`))
				return
			}
			f.single(w, r, q)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeCleanBatch(w http.ResponseWriter, n int) {
	_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: make([]batchResultEntry, n)})
}

func packageVersions(n int, format string) []PackageVersion {
	out := make([]PackageVersion, n)
	for i := range out {
		out[i] = PackageVersion{Package: fmt.Sprintf(format, i), Version: "1.0.0"}
	}
	return out
}

// Whatever goes wrong with a batch, each package it carried is still looked
// up, through /v1/query, and the answers are those of single lookups.
func TestClient_LookupBatch_FallsBackToSingleQueriesWhenABatchFails(t *testing.T) {
	cases := []struct {
		name        string
		batch       func(w http.ResponseWriter, r *http.Request, queries []queryRequest)
		unsupported bool
	}{
		{name: "server error", batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			w.WriteHeader(http.StatusInternalServerError)
		}},
		{name: "rate limited", batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			w.WriteHeader(http.StatusTooManyRequests)
		}},
		{name: "undecodable body", batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			_, _ = w.Write([]byte(`{"results":[`))
		}},
		{name: "too few results", batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			_, _ = w.Write([]byte(`{"results":[{}]}`))
		}},
		{name: "timeout", batch: func(_ http.ResponseWriter, r *http.Request, _ []queryRequest) {
			<-r.Context().Done()
		}},
		{name: "not found", unsupported: true, batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			w.WriteHeader(http.StatusNotFound)
		}},
		{name: "no results", unsupported: true, batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			_, _ = w.Write([]byte(`{}`))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOSV{
				batch: tc.batch,
				single: func(w http.ResponseWriter, _ *http.Request, q queryRequest) {
					if q.Package.Name == "b" {
						_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-1000"]}]}`))
						return
					}
					_, _ = w.Write([]byte(`{"vulns":[]}`))
				},
			}
			srv := f.start(t)
			client := NewClient(Options{BaseURL: srv.URL, Timeout: 300 * time.Millisecond})
			now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
			client.now = func() time.Time { return now }
			pkgs := []PackageVersion{{Package: "a", Version: "1.0.0"}, {Package: "b", Version: "1.0.0"}, {Package: "c", Version: "1.0.0"}}

			res, err := client.LookupBatch(context.Background(), pkgs)
			if err != nil {
				t.Fatalf("LookupBatch failed: %v", err)
			}
			if len(res) != 3 {
				t.Fatalf("expected 3 answers, got %d: %+v", len(res), res)
			}
			if got := res["b@1.0.0"].Vulns; !slices.Equal(got, []string{"CVE-2026-1000"}) {
				t.Fatalf("expected b's single lookup to list CVE-2026-1000, got %+v", res["b@1.0.0"])
			}
			if res["a@1.0.0"].hasFindings() || res["c@1.0.0"].hasFindings() {
				t.Fatalf("expected a and c clean, got %+v", res)
			}
			if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 1 || s != 3 {
				t.Fatalf("expected 1 batch and 3 single queries, got %d and %d", b, s)
			}
			backoff := batchFailureBackoff
			if tc.unsupported {
				backoff = batchUnsupportedBackoff
			}
			if got, want := time.Unix(0, client.batchRetryAt.Load()), now.Add(backoff); !got.Equal(want) {
				t.Fatalf("batches resume at %v, want %v (a %v backoff)", got.UTC(), want, backoff)
			}

			// The single answers are complete, so they are cached.
			if _, err := client.LookupBatch(context.Background(), pkgs); err != nil {
				t.Fatalf("second LookupBatch failed: %v", err)
			}
			if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 1 || s != 3 {
				t.Fatalf("expected the second call to be served from the cache, got %d batch and %d single queries", b, s)
			}
		})
	}
}

// Once a chunk fails, the packages of that chunk and of every later one are
// looked up singly, and the batch endpoint is not tried again in that call.
func TestClient_LookupBatch_FallsBackFromTheFirstFailedChunk(t *testing.T) {
	f := &fakeOSV{}
	f.batch = func(w http.ResponseWriter, _ *http.Request, queries []queryRequest) {
		if f.batchCalls.Load() > 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeCleanBatch(w, len(queries))
	}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})

	pkgs := packageVersions(600, "pkg-%03d")
	res, err := client.LookupBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("LookupBatch failed: %v", err)
	}
	if len(res) != len(pkgs) {
		t.Fatalf("expected %d answers, got %d", len(pkgs), len(res))
	}
	if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != 2 || s != int32(len(pkgs)-maxBatchQueries) {
		t.Fatalf("expected 2 batch queries and %d single queries, got %d and %d", len(pkgs)-maxBatchQueries, b, s)
	}
}

// After a fallback each package succeeds or fails on its own query, and
// scattered failures do not stop the others from being looked up.
func TestClient_LookupBatch_FallbackFailsOnlyThePackagesWhoseQueryFails(t *testing.T) {
	f := &fakeOSV{
		batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			w.WriteHeader(http.StatusInternalServerError)
		},
	}
	failing := func(name string) bool {
		var i int
		_, _ = fmt.Sscanf(name, "pkg-%d", &i)
		return i%4 == 0
	}
	f.single = func(w http.ResponseWriter, _ *http.Request, q queryRequest) {
		if failing(q.Package.Name) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})

	pkgs := packageVersions(40, "pkg-%02d")
	res, err := client.LookupBatch(context.Background(), pkgs)
	if err == nil {
		t.Fatal("expected the failed single queries to be reported")
	}
	if got := f.singleCalls.Load(); got != int32(len(pkgs)) {
		t.Fatalf("expected every package queried, got %d single queries", got)
	}
	for _, pv := range pkgs {
		_, answered := res[pv.Key()]
		_, cached := client.getCached(pv.Key())
		if want := !failing(pv.Package); answered != want || cached != want {
			t.Fatalf("%s: answered=%v cached=%v, want %v", pv.Key(), answered, cached, want)
		}
	}
}

// When OSV itself is down, the fallback stops sending queries after a run of
// failures instead of waiting out a timeout for every remaining package.
func TestClient_LookupBatch_OutageStopsTheFallbackEarly(t *testing.T) {
	f := &fakeOSV{
		batch: func(w http.ResponseWriter, _ *http.Request, _ []queryRequest) {
			w.WriteHeader(http.StatusServiceUnavailable)
		},
		single: func(w http.ResponseWriter, _ *http.Request, _ queryRequest) {
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	}
	srv := f.start(t)
	client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})

	pkgs := packageVersions(200, "pkg-%03d")
	res, err := client.LookupBatch(context.Background(), pkgs)
	if err == nil {
		t.Fatal("expected an error while OSV is down")
	}
	if len(res) != 0 {
		t.Fatalf("expected no answers, got %d", len(res))
	}
	// At most the queries in flight when the limit was reached complete
	// after it.
	if got := f.singleCalls.Load(); got < fallbackFailureLimit || got >= 2*fallbackFailureLimit {
		t.Fatalf("expected between %d and %d single queries, got %d", fallbackFailureLimit, 2*fallbackFailureLimit-1, got)
	}
	for _, pv := range pkgs {
		if _, ok := client.getCached(pv.Key()); ok {
			t.Fatalf("%s must not be cached", pv.Key())
		}
	}
}

// testClock is a settable clock for Client.now.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// A batch endpoint that failed is left alone for its backoff and then tried
// again, never given up on for the life of the client.
func TestClient_BatchEndpointIsTriedAgainAfterItsBackoff(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		backoff time.Duration
	}{
		{name: "unsupported", status: http.StatusNotFound, backoff: batchUnsupportedBackoff},
		{name: "failed", status: http.StatusBadGateway, backoff: batchFailureBackoff},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOSV{}
			f.batch = func(w http.ResponseWriter, _ *http.Request, queries []queryRequest) {
				if f.batchCalls.Load() == 1 {
					w.WriteHeader(tc.status)
					return
				}
				writeCleanBatch(w, len(queries))
			}
			srv := f.start(t)
			clock := &testClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
			client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second, CacheTTL: 24 * time.Hour})
			client.now = clock.Now

			lookup := func(prefix string) {
				t.Helper()
				res, err := client.LookupBatch(context.Background(), packageVersions(5, prefix+"-%d"))
				if err != nil || len(res) != 5 {
					t.Fatalf("LookupBatch(%s) = %d answers, %v", prefix, len(res), err)
				}
			}
			counts := func(wantBatch, wantSingle int32) {
				t.Helper()
				if b, s := f.batchCalls.Load(), f.singleCalls.Load(); b != wantBatch || s != wantSingle {
					t.Fatalf("got %d batch and %d single queries, want %d and %d", b, s, wantBatch, wantSingle)
				}
			}

			lookup("first") // the batch fails and its packages are queried singly
			counts(1, 5)
			clock.Advance(tc.backoff - time.Second)
			lookup("during") // still backed off: single queries only
			counts(1, 10)
			clock.Advance(time.Second)
			lookup("after") // the backoff is over: one batch again
			counts(2, 10)
		})
	}
}
