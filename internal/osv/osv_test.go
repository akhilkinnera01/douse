package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClient_QueryNPM_AndTTLCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/query" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req queryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Package.Ecosystem != "npm" || req.Package.Name != "lodash" || req.Version != "4.17.20" {
			t.Errorf("unexpected payload: %+v", req)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"vulns": [
				{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"]},
				{"id": "CVE-2020-28500"},
				{"id": "GHSA-dup", "aliases": ["CVE-2021-23337"]}
			]
		}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	client := NewClient(Options{
		BaseURL:  srv.URL,
		Timeout:  500 * time.Millisecond,
		CacheTTL: 5 * time.Minute,
	})
	client.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cves, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cves) != 2 || cves[0] != "CVE-2021-23337" || cves[1] != "CVE-2020-28500" {
		t.Fatalf("unexpected cves: %v", cves)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}

	// Mutating returned slice must not corrupt cached entry.
	cves[0] = "MUTATED"

	// Second call within TTL must hit cache, not server.
	cves2, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected cached error: %v", err)
	}
	if cves2[0] != "CVE-2021-23337" {
		t.Fatalf("cache was mutated: %v", cves2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (1 server hit total), got %d", hits.Load())
	}

	// Advance clock past CacheTTL; third call must re-query server.
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()

	cves3, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected post-TTL error: %v", err)
	}
	if len(cves3) != 2 || hits.Load() != 2 {
		t.Fatalf("expected re-fetch after TTL expiration; hits=%d, cves=%v", hits.Load(), cves3)
	}
}

func TestClient_FailOpenOnTimeoutAndOffline(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	client := NewClient(Options{
		BaseURL: slowSrv.URL,
		Timeout: 30 * time.Millisecond,
	})

	start := time.Now()
	cves, err := client.QueryNPM(context.Background(), "express", "4.19.0")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if cves != nil {
		t.Fatalf("expected nil CVEs on timeout fail-open, got %v", cves)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected bounded timeout near 30ms, took %v", elapsed)
	}

	// Non-200 status also fails open without caching failure.
	var errHits atomic.Int32
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if errHits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2026-9999"}]}`))
	}))
	defer errSrv.Close()

	client2 := NewClient(Options{BaseURL: errSrv.URL, Timeout: time.Second})
	if cves, err := client2.QueryNPM(context.Background(), "axios", "1.7.0"); err == nil || cves != nil {
		t.Fatalf("expected fail-open on 503, got cves=%v err=%v", cves, err)
	}
	cves, err = client2.QueryNPM(context.Background(), "axios", "1.7.0")
	if err != nil || len(cves) != 1 || cves[0] != "CVE-2026-9999" {
		t.Fatalf("expected transient error not to be cached, got cves=%v err=%v", cves, err)
	}
}

func TestClient_ConcurrentQueries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pkg := "zod"
			if idx%2 == 0 {
				pkg = "chalk"
			}
			cves, err := client.QueryNPM(context.Background(), pkg, "1.0.0")
			if err != nil || len(cves) != 0 {
				t.Errorf("concurrent query failed: cves=%v err=%v", cves, err)
			}
		}(i)
	}
	wg.Wait()
}
