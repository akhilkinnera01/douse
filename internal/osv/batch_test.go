package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClient_LookupBatch_ChunkingCacheAndHydration(t *testing.T) {
	var batchHits atomic.Int32
	var queryHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			batchHits.Add(1)
			var req batchQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode batch request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]batchResultEntry, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.Name + "@" + q.Version {
				case "evil-pkg@1.0.0":
					results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "MAL-2026-9999"}}
				case "vuln-pkg@2.0.0":
					results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "GHSA-aaaa-bbbb-cccc"}}
				}
			}
			_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})

		case "/v1/query":
			queryHits.Add(1)
			var req queryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode query request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch req.Package.Name + "@" + req.Version {
			case "evil-pkg@1.0.0":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-9999"}]}`))
			case "vuln-pkg@2.0.0":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-12345"]}]}`))
			default:
				_, _ = w.Write([]byte(`{"vulns":[]}`))
			}

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(Options{
		BaseURL:  srv.URL,
		Timeout:  2 * time.Second,
		CacheTTL: 5 * time.Minute,
	})

	// Build 300 unique packages + 2 duplicates to exercise multi-chunk batching (>256).
	pkgs := make([]PackageVersion, 0, 302)
	pkgs = append(pkgs,
		PackageVersion{Package: "evil-pkg", Version: "1.0.0"},
		PackageVersion{Package: "evil-pkg", Version: "1.0.0"}, // duplicate
		PackageVersion{Package: "vuln-pkg", Version: "2.0.0"},
		PackageVersion{Package: "", Version: "1.0.0"}, // ignored
	)
	for i := 0; i < 298; i++ {
		pkgs = append(pkgs, PackageVersion{
			Package: fmt.Sprintf("clean-pkg-%03d", i),
			Version: "1.0.0",
		})
	}

	res, err := client.LookupBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("LookupBatch failed: %v", err)
	}
	if len(res) != 300 {
		t.Fatalf("expected 300 unique entries, got %d", len(res))
	}
	// 300 / 256 = 2 batch calls; only 2 affected packages hydrated via /v1/query!
	if got := batchHits.Load(); got != 2 {
		t.Fatalf("expected 2 /v1/querybatch requests, got %d", got)
	}
	if got := queryHits.Load(); got != 2 {
		t.Fatalf("expected 2 /v1/query hydration requests, got %d", got)
	}

	evil := res["evil-pkg@1.0.0"]
	if len(evil.Malware) != 1 || evil.Malware[0] != "MAL-2026-9999" {
		t.Fatalf("expected MAL-2026-9999 for evil-pkg, got %+v", evil)
	}
	vuln := res["vuln-pkg@2.0.0"]
	if len(vuln.Vulns) != 1 || vuln.Vulns[0] != "CVE-2026-12345" {
		t.Fatalf("expected hydrated CVE-2026-12345 for vuln-pkg, got %+v", vuln)
	}
	clean := res["clean-pkg-000@1.0.0"]
	if len(clean.Malware) != 0 || len(clean.Vulns) != 0 {
		t.Fatalf("expected clean-pkg-000 clean, got %+v", clean)
	}

	// Second call must hit cache exclusively (0 new HTTP requests).
	res2, err := client.LookupBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("second LookupBatch failed: %v", err)
	}
	if len(res2) != 300 || batchHits.Load() != 2 || queryHits.Load() != 2 {
		t.Fatalf("expected full cache hit: len=%d batchHits=%d queryHits=%d", len(res2), batchHits.Load(), queryHits.Load())
	}
}

func TestClient_LookupBatch_PreservesMalwareStubOnHydrationFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"MAL-2026-7777"}]}]}`))
		case "/v1/query":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	res, err := client.LookupBatch(context.Background(), []PackageVersion{{Package: "bad-pkg", Version: "1.0.0"}})
	if err == nil {
		t.Fatal("expected hydration error, got nil")
	}
	adv := res["bad-pkg@1.0.0"]
	if len(adv.Malware) != 1 || adv.Malware[0] != "MAL-2026-7777" {
		t.Fatalf("expected fallback malware stub MAL-2026-7777 preserved on hydration error, got %+v", adv)
	}
}

func TestClient_LookupBatch_ResultCountMismatchFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	_, err := client.LookupBatch(context.Background(), []PackageVersion{
		{Package: "a", Version: "1.0.0"},
		{Package: "b", Version: "1.0.0"},
	})
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected count mismatch error, got %v", err)
	}
}

func TestClient_Lookup_MicroBatchesConcurrentRequestsAndHydratesHits(t *testing.T) {
	var batchHits atomic.Int32
	var queryHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			batchHits.Add(1)
			var req batchQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode batch request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]batchResultEntry, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.Name + "@" + q.Version {
				case "evil-pkg@1.0.0":
					results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "MAL-2026-1111"}}
				case "cve-pkg@2.0.0":
					results[i].Vulns = []struct {
						ID string `json:"id"`
					}{{ID: "GHSA-1234-5678-9999"}}
				case "paged-pkg@3.0.0":
					// Empty vulns with next_page_token MUST hydrate via /v1/query, never cache clean.
					results[i].NextPageToken = "page-2"
				}
			}
			_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
		case "/v1/query":
			queryHits.Add(1)
			var req queryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode query request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch req.Package.Name + "@" + req.Version {
			case "evil-pkg@1.0.0":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-1111"}]}`))
			case "cve-pkg@2.0.0":
				_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-1234-5678-9999","aliases":["CVE-2026-4242"]}]}`))
			case "paged-pkg@3.0.0":
				if req.PageToken == "" {
					_, _ = w.Write([]byte(`{"next_page_token":"p2","vulns":[]}`))
				} else {
					_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-3333"}]}`))
				}
			default:
				_, _ = w.Write([]byte(`{"vulns":[]}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})
	type reqItem struct {
		pkg string
		ver string
	}
	items := []reqItem{
		{"evil-pkg", "1.0.0"},
		{"evil-pkg", "1.0.0"}, // duplicate coalesced in-flight
		{"cve-pkg", "2.0.0"},
		{"paged-pkg", "3.0.0"},
	}
	for i := 0; i < 20; i++ {
		items = append(items, reqItem{fmt.Sprintf("clean-%02d", i), "1.0.0"})
	}

	start := make(chan struct{})
	results := make([]Advisories, len(items))
	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func(idx int, pkg, ver string) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = client.Lookup(context.Background(), pkg, ver)
		}(i, it.pkg, it.ver)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("item %d (%s@%s) failed: %v", i, items[i].pkg, items[i].ver, err)
		}
	}
	if len(results[0].Malware) != 1 || results[0].Malware[0] != "MAL-2026-1111" {
		t.Fatalf("expected MAL-2026-1111, got %+v", results[0])
	}
	if len(results[1].Malware) != 1 || results[1].Malware[0] != "MAL-2026-1111" {
		t.Fatalf("expected duplicate waiter to get MAL-2026-1111, got %+v", results[1])
	}
	// Mutating one caller's result must not affect another waiter or the cache.
	results[0].Malware[0] = "MUTATED"
	if results[1].Malware[0] != "MAL-2026-1111" {
		t.Fatalf("waiters shared backing slice: %+v", results[1])
	}
	if len(results[2].Vulns) != 1 || results[2].Vulns[0] != "CVE-2026-4242" {
		t.Fatalf("expected hydrated CVE-2026-4242, got %+v", results[2])
	}
	if len(results[3].Malware) != 1 || results[3].Malware[0] != "MAL-2026-3333" {
		t.Fatalf("expected paginated hydration to find MAL-2026-3333, got %+v", results[3])
	}
	for i := 4; i < len(items); i++ {
		if len(results[i].Malware) != 0 || len(results[i].Vulns) != 0 {
			t.Fatalf("expected clean result for item %d, got %+v", i, results[i])
		}
	}
	if got := batchHits.Load(); got == 0 || got > 2 {
		t.Fatalf("expected concurrent lookups coalesced into 1-2 /v1/querybatch calls, got %d", got)
	}
	// evil-pkg (1 page) + cve-pkg (1 page) + paged-pkg (2 pages) = 4 /v1/query calls.
	if got := queryHits.Load(); got != 4 {
		t.Fatalf("expected exactly 4 /v1/query hydration pages, got %d", got)
	}
	httpReqs, _ := client.Stats()
	if httpReqs != int64(batchHits.Load()+queryHits.Load()) {
		t.Fatalf("Stats() httpRequests = %d, want %d", httpReqs, batchHits.Load()+queryHits.Load())
	}
}

func TestClient_Lookup_MicroBatchFallbackAndFailClosed(t *testing.T) {
	t.Run("404 querybatch falls back cleanly to /v1/query", func(t *testing.T) {
		var batchHits, queryHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				batchHits.Add(1)
				http.NotFound(w, r)
				return
			}
			queryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		}))
		defer srv.Close()

		client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				adv, err := client.Lookup(context.Background(), fmt.Sprintf("pkg-%d", idx), "1.0.0")
				if err != nil || len(adv.Malware) != 0 || len(adv.Vulns) != 0 {
					t.Errorf("pkg-%d failed: adv=%+v err=%v", idx, adv, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if queryHits.Load() != 4 {
			t.Fatalf("expected 4 fallback /v1/query calls, got %d (batchHits=%d)", queryHits.Load(), batchHits.Load())
		}
		if !client.batchUnsupported.Load() {
			t.Fatalf("expected client to remember querybatch is unsupported after 404")
		}
	})

	t.Run("500 querybatch fails closed without caching", func(t *testing.T) {
		var fail atomic.Bool
		fail.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req batchQueryRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]batchResultEntry, len(req.Queries))
				_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
				return
			}
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		}))
		defer srv.Close()

		client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
		start := make(chan struct{})
		var wg sync.WaitGroup
		var errCount atomic.Int32
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				if _, err := client.Lookup(context.Background(), fmt.Sprintf("fail-%d", idx), "1.0.0"); err != nil {
					errCount.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if errCount.Load() != 4 {
			t.Fatalf("expected all 4 concurrent callers to fail closed on 500, got %d errors", errCount.Load())
		}

		// Recovery must succeed because errors are never cached.
		fail.Store(false)
		for i := 0; i < 4; i++ {
			if _, err := client.Lookup(context.Background(), fmt.Sprintf("fail-%d", i), "1.0.0"); err != nil {
				t.Fatalf("recovery lookup fail-%d failed: %v", i, err)
			}
		}
	})

	t.Run("result count mismatch fails closed without setting batchUnsupported or caching", func(t *testing.T) {
		var mismatch atomic.Bool
		mismatch.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				if mismatch.Load() {
					_, _ = w.Write([]byte(`{"results":[]}`))
					return
				}
				var req batchQueryRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]batchResultEntry, len(req.Queries))
				_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
				return
			}
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		}))
		defer srv.Close()

		client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
		start := make(chan struct{})
		var wg sync.WaitGroup
		var errCount atomic.Int32
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				if _, err := client.Lookup(context.Background(), fmt.Sprintf("mm-%d", idx), "1.0.0"); err != nil && strings.Contains(err.Error(), "mismatch") {
					errCount.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if errCount.Load() != 4 {
			t.Fatalf("expected 4 mismatch errors, got %d", errCount.Load())
		}
		if client.batchUnsupported.Load() {
			t.Fatal("count mismatch must not permanently disable querybatch")
		}
		// Must not have cached anything on mismatch.
		mismatch.Store(false)
		for i := 0; i < 4; i++ {
			if _, ok := client.getCached(fmt.Sprintf("mm-%d@1.0.0", i)); ok {
				t.Fatalf("mm-%d must not be cached after mismatch error", i)
			}
		}
	})

	t.Run("hydration failure preserves valid and malformed MAL stubs without caching", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req batchQueryRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]batchResultEntry, len(req.Queries))
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "mal-pkg":
						results[i].Vulns = []struct {
							ID string `json:"id"`
						}{{ID: "MAL-2026-8888"}}
					case "mal-bad-id":
						results[i].Vulns = []struct {
							ID string `json:"id"`
						}{{ID: "MAL-bad\nid"}}
					}
				}
				_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
		start := make(chan struct{})
		var wg sync.WaitGroup
		var malAdv Advisories
		var malErr error
		var badID string
		var badFound bool
		var badErr error
		wg.Add(4)
		go func() {
			defer wg.Done()
			<-start
			malAdv, malErr = client.Lookup(context.Background(), "mal-pkg", "1.0.0")
		}()
		go func() {
			defer wg.Done()
			<-start
			badID, badFound, badErr = client.HasMalwareAdvisory(context.Background(), "mal-bad-id", "1.0.0")
		}()
		for i := 0; i < 2; i++ {
			go func(idx int) {
				defer wg.Done()
				<-start
				_, _ = client.Lookup(context.Background(), fmt.Sprintf("clean-pkg-%d", idx), "1.0.0")
			}(i)
		}
		close(start)
		wg.Wait()
		if malErr == nil {
			t.Fatal("expected hydration error for mal-pkg")
		}
		if len(malAdv.Malware) != 1 || malAdv.Malware[0] != "MAL-2026-8888" {
			t.Fatalf("expected MAL-2026-8888 preserved on hydration failure, got %+v", malAdv)
		}
		if badErr == nil || !badFound || badID != InvalidIDLabel {
			t.Fatalf("expected malformed MAL-* stub preserved as %q on hydration failure, got id=%q found=%v err=%v", InvalidIDLabel, badID, badFound, badErr)
		}
		if _, ok := client.getCached("mal-pkg@1.0.0"); ok {
			t.Fatal("failed hydration must never enter cache")
		}
	})

	t.Run("cancelled waiters during batch window skip outbound HTTP", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		}))
		defer srv.Close()

		client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := client.Lookup(ctx, "canceled-pkg", "1.0.0")
			done <- err
		}()
		cancel()
		if err := <-done; err == nil {
			t.Fatal("expected cancellation error")
		}
		time.Sleep(20 * time.Millisecond)
		if got := hits.Load(); got != 0 {
			t.Fatalf("expected 0 outbound HTTP calls for cancelled waiter, got %d", got)
		}
	})
}

func TestClient_Lookup_CoalescesOntoInflightLookupBatch(t *testing.T) {
	var batchHits, queryHits atomic.Int32
	inBatch := make(chan struct{})
	releaseBatch := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
			batchHits.Add(1)
			close(inBatch)
			<-releaseBatch
			var req batchQueryRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]batchResultEntry, len(req.Queries))
			_ = json.NewEncoder(w).Encode(batchQueryResponse{Results: results})
			return
		}
		queryHits.Add(1)
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: 2 * time.Second})
	pkgs := []PackageVersion{
		{Package: "a", Version: "1.0.0"},
		{Package: "b", Version: "1.0.0"},
		{Package: "c", Version: "1.0.0"},
		{Package: "d", Version: "1.0.0"},
	}

	batchDone := make(chan error, 1)
	go func() {
		_, err := client.LookupBatch(context.Background(), pkgs)
		batchDone <- err
	}()
	<-inBatch

	// Start concurrent Lookup calls while LookupBatch is in flight; every one
	// must join the in-flight batch entry with zero extra HTTP requests.
	var wg sync.WaitGroup
	for _, pv := range pkgs {
		wg.Add(1)
		go func(p PackageVersion) {
			defer wg.Done()
			adv, err := client.Lookup(context.Background(), p.Package, p.Version)
			if err != nil || len(adv.Malware) != 0 || len(adv.Vulns) != 0 {
				t.Errorf("Lookup %s failed: adv=%+v err=%v", p.Key(), adv, err)
			}
		}(pv)
	}
	time.Sleep(15 * time.Millisecond)
	close(releaseBatch)
	wg.Wait()
	if err := <-batchDone; err != nil {
		t.Fatalf("LookupBatch failed: %v", err)
	}
	if batchHits.Load() != 1 || queryHits.Load() != 0 {
		t.Fatalf("expected 1 /v1/querybatch and 0 /v1/query calls, got batch=%d query=%d", batchHits.Load(), queryHits.Load())
	}
}
