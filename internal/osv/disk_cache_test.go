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

type memDiskCache struct {
	mu   sync.Mutex
	data map[string]map[string]CachedEntry
}

func newMemDiskCache() *memDiskCache {
	return &memDiskCache{data: make(map[string]map[string]CachedEntry)}
}

func (m *memDiskCache) LoadOSVCache(endpoint string) (map[string]CachedEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.data[endpoint]
	out := make(map[string]CachedEntry, len(src))
	for k, v := range src {
		out[k] = CachedEntry{Advisories: v.Advisories.clone(), FetchedAt: v.FetchedAt, ExpiresAt: v.ExpiresAt}
	}
	return out, nil
}

func (m *memDiskCache) MergeOSVCache(endpoint string, updates map[string]CachedEntry, deletes []string, maxEntries int, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst := m.data[endpoint]
	if dst == nil {
		dst = make(map[string]CachedEntry)
		m.data[endpoint] = dst
	}
	for k, v := range dst {
		if !now.Before(v.ExpiresAt) {
			delete(dst, k)
		}
	}
	for _, k := range deletes {
		delete(dst, k)
	}
	for k, v := range updates {
		if now.Before(v.ExpiresAt) {
			dst[k] = CachedEntry{Advisories: v.Advisories.clone(), FetchedAt: v.FetchedAt, ExpiresAt: v.ExpiresAt}
		}
	}
	return nil
}

func TestDiskCacheWarmHitFreshAndInvalidate(t *testing.T) {
	var hits atomic.Int64
	var failReq atomic.Bool
	var flagMalware atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failReq.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var req queryRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		vulns := []map[string]any{}
		if req.Package.Name == "evil" && flagMalware.Load() {
			vulns = append(vulns, map[string]any{"id": "MAL-2026-12345"})
		} else if req.Package.Name == "vuln" {
			vulns = append(vulns, map[string]any{"id": "GHSA-aaaa-bbbb-cccc", "aliases": []string{"CVE-2026-4242"}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"vulns": vulns})
	}))
	defer srv.Close()

	disk := newMemDiskCache()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	c1 := NewClient(Options{BaseURL: srv.URL, CacheTTL: 10 * time.Minute, DiskCache: disk})
	c1.now = func() time.Time { return now }

	// 1. Cold lookup queries HTTP and flushes to disk cache.
	adv, fromCache, err := c1.LookupCached(context.Background(), "vuln", "1.0.0")
	if err != nil || fromCache || len(adv.Vulns) != 1 || adv.Vulns[0] != "CVE-2026-4242" {
		t.Fatalf("cold LookupCached = (%+v, fromCache=%v, err=%v)", adv, fromCache, err)
	}
	if _, _, err := c1.LookupCached(context.Background(), "evil", "1.0.0"); err != nil {
		t.Fatalf("cold evil lookup failed: %v", err)
	}
	// Failed lookup must NOT be cached or persisted.
	failReq.Store(true)
	if _, err := c1.Lookup(context.Background(), "broken", "1.0.0"); err == nil {
		t.Fatal("expected error for failing OSV lookup")
	}
	failReq.Store(false)

	if err := c1.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("cold HTTP hits = %d, want 3", got)
	}

	// 2. Fresh second client hits disk cache with 0 HTTP requests.
	c2 := NewClient(Options{BaseURL: srv.URL, CacheTTL: 10 * time.Minute, DiskCache: disk})
	c2.now = func() time.Time { return now.Add(2 * time.Minute) }

	adv2, fromCache2, err := c2.LookupCached(context.Background(), "vuln", "1.0.0")
	if err != nil || !fromCache2 || len(adv2.Vulns) != 1 || adv2.Vulns[0] != "CVE-2026-4242" {
		t.Fatalf("warm LookupCached = (%+v, fromCache=%v, err=%v)", adv2, fromCache2, err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("warm hit must not send HTTP request; total hits = %d, want 3", got)
	}
	httpReqs, cacheHits := c2.Stats()
	if httpReqs != 0 || cacheHits != 1 {
		t.Fatalf("c2.Stats() = (%d, %d), want (0, 1)", httpReqs, cacheHits)
	}

	// Failed lookup from c1 was never persisted, so c2 must query HTTP for it.
	if _, fromCacheBroken, err := c2.LookupCached(context.Background(), "broken", "1.0.0"); err != nil || fromCacheBroken {
		t.Fatalf("expected broken@1.0.0 to miss disk cache; fromCache=%v err=%v", fromCacheBroken, err)
	}
	if got := hits.Load(); got != 4 {
		t.Fatalf("expected 1 HTTP call for previously failed lookup, hits = %d", got)
	}

	// 3. LookupFresh / HasMalwareAdvisoryFresh bypasses warm disk cache and refreshes it.
	flagMalware.Store(true)
	malID, isMal, err := c2.HasMalwareAdvisoryFresh(context.Background(), "evil", "1.0.0")
	if err != nil || !isMal || malID != "MAL-2026-12345" {
		t.Fatalf("HasMalwareAdvisoryFresh = (%q, %v, %v), want MAL-2026-12345", malID, isMal, err)
	}
	if got := hits.Load(); got != 5 {
		t.Fatalf("HasMalwareAdvisoryFresh must query live HTTP, hits = %d", got)
	}
	if err := c2.Flush(); err != nil {
		t.Fatalf("c2.Flush: %v", err)
	}

	// 4. Invalidate deletes from both memory and disk upon Flush.
	c2.Invalidate("vuln", "1.0.0")
	if err := c2.Flush(); err != nil {
		t.Fatalf("c2.Flush after invalidate: %v", err)
	}
	c3 := NewClient(Options{BaseURL: srv.URL, CacheTTL: 10 * time.Minute, DiskCache: disk})
	c3.now = func() time.Time { return now.Add(3 * time.Minute) }
	if _, fromCache3, err := c3.LookupCached(context.Background(), "vuln", "1.0.0"); err != nil || fromCache3 {
		t.Fatalf("expected invalidated entry to miss disk cache; fromCache=%v err=%v", fromCache3, err)
	}
}

func TestDiskCacheRejectsTamperedTimestampsAndSanitizesIDs(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"vulns": []any{}})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	disk := newMemDiskCache()
	disk.data[srv.URL] = map[string]CachedEntry{
		// Valid timestamps with malformed IDs: served from disk, IDs sanitized.
		"sanitized@1.0.0": {
			Advisories: Advisories{
				Malware:        []string{"MAL-2026-1", "bad\nid", "MAL-2026-1"},
				Vulns:          []string{"CVE-2026-1", "bad space"},
				MalwareOmitted: -5,
				VulnsOmitted:   -3,
			},
			FetchedAt: now.Add(-1 * time.Minute),
			ExpiresAt: now.Add(4 * time.Minute),
		},
		// Far-future expiration (year 2099): MUST be rejected and purged, NEVER clamped.
		"far-future@1.0.0": {
			Advisories: Advisories{},
			FetchedAt:  now.Add(-1 * time.Minute),
			ExpiresAt:  now.Add(365 * 24 * time.Hour),
		},
		// Future-dated FetchedAt: MUST be rejected and purged.
		"future-fetch@1.0.0": {
			Advisories: Advisories{},
			FetchedAt:  now.Add(2 * time.Minute),
			ExpiresAt:  now.Add(4 * time.Minute),
		},
		// Missing FetchedAt (zero time): MUST be rejected and purged.
		"missing-fetch@1.0.0": {
			Advisories: Advisories{},
			ExpiresAt:  now.Add(4 * time.Minute),
		},
		// Expiration exceeding FetchedAt + CacheTTL: MUST be rejected and purged.
		"over-ttl@1.0.0": {
			Advisories: Advisories{},
			FetchedAt:  now.Add(-2 * time.Minute),
			ExpiresAt:  now.Add(4 * time.Minute), // 6m > 5m CacheTTL
		},
	}

	cur := now
	c := NewClient(Options{BaseURL: srv.URL, CacheTTL: 5 * time.Minute, DiskCache: disk})
	c.now = func() time.Time { return cur }

	// 1. Valid entry hits disk cache and sanitizes IDs.
	adv, fromCache, err := c.LookupCached(context.Background(), "sanitized", "1.0.0")
	if err != nil || !fromCache {
		t.Fatalf("expected sanitized disk hit, got fromCache=%v err=%v", fromCache, err)
	}
	if len(adv.Malware) != 1 || adv.Malware[0] != "MAL-2026-1" || adv.MalwareOmitted != 1 {
		t.Fatalf("malformed malware IDs not sanitized cleanly: %+v", adv)
	}
	if len(adv.Vulns) != 1 || adv.Vulns[0] != "CVE-2026-1" || adv.VulnsOmitted != 1 {
		t.Fatalf("malformed vuln IDs not sanitized cleanly: %+v", adv)
	}

	// 2. Flush purges every tampered entry from disk before any lookup for them.
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	loadedAfterFlush, err := disk.LoadOSVCache(srv.URL)
	if err != nil {
		t.Fatalf("LoadOSVCache: %v", err)
	}
	for _, bad := range []string{"far-future@1.0.0", "future-fetch@1.0.0", "missing-fetch@1.0.0", "over-ttl@1.0.0"} {
		if _, exists := loadedAfterFlush[bad]; exists {
			t.Fatalf("tampered entry %s must be purged from disk on Flush", bad)
		}
	}

	// 3. Even before Flush on a fresh client, tampered entries MUST miss disk
	//    cache immediately and query live HTTP (never clamped to CacheTTL).
	disk2 := newMemDiskCache()
	disk2.data[srv.URL] = map[string]CachedEntry{
		"far-future@1.0.0": {
			Advisories: Advisories{},
			FetchedAt:  now.Add(-1 * time.Minute),
			ExpiresAt:  now.Add(365 * 24 * time.Hour),
		},
		"future-fetch@1.0.0": {
			Advisories: Advisories{},
			FetchedAt:  now.Add(2 * time.Minute),
			ExpiresAt:  now.Add(4 * time.Minute),
		},
		"missing-fetch@1.0.0": {
			Advisories: Advisories{},
			ExpiresAt:  now.Add(4 * time.Minute),
		},
	}
	c2 := NewClient(Options{BaseURL: srv.URL, CacheTTL: 5 * time.Minute, DiskCache: disk2})
	c2.now = func() time.Time { return cur }

	for _, pkg := range []string{"far-future", "future-fetch", "missing-fetch"} {
		_, fromDisk, err := c2.LookupCached(context.Background(), pkg, "1.0.0")
		if err != nil || fromDisk {
			t.Fatalf("tampered %s@1.0.0 must miss disk cache and hit HTTP: fromCache=%v err=%v", pkg, fromDisk, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 live HTTP queries for 3 tampered entries, got %d", hits.Load())
	}

	// 4. Advancing past sanitized@1.0.0's true ExpiresAt expires it and hits HTTP.
	cur = now.Add(5 * time.Minute)
	_, fromCacheAfter, err := c.LookupCached(context.Background(), "sanitized", "1.0.0")
	if err != nil || fromCacheAfter || hits.Load() != 4 {
		t.Fatalf("expired valid disk entry must query live HTTP: fromCache=%v hits=%d err=%v", fromCacheAfter, hits.Load(), err)
	}
}

func TestOptionsMaxConcurrentSinglesConfiguresLimit(t *testing.T) {
	cDefault := NewClient(Options{})
	if cDefault.maxSingles != maxConcurrentSingles {
		t.Fatalf("default maxSingles = %d, want %d", cDefault.maxSingles, maxConcurrentSingles)
	}
	cCustom := NewClient(Options{MaxConcurrentSingles: 4})
	if cCustom.maxSingles != 4 {
		t.Fatalf("custom maxSingles = %d, want 4", cCustom.maxSingles)
	}
}
