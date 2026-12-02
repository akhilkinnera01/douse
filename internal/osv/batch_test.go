package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
