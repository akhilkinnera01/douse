package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/osv"
)

func TestOSVCacheRoundTripScopingAndEviction(t *testing.T) {
	dir := t.TempDir()
	stA, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	updates := map[string]osv.CachedEntry{
		"lodash@4.17.21": {
			Advisories: osv.Advisories{Vulns: []string{"CVE-2026-0001"}},
			FetchedAt:  now,
			ExpiresAt:  now.Add(10 * time.Minute),
		},
		"expired@1.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now.Add(-10 * time.Minute),
			ExpiresAt:  now.Add(-1 * time.Second),
		},
		"clean@2.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now,
			ExpiresAt:  now.Add(5 * time.Minute),
		},
		"future-fetch@1.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now.Add(1 * time.Minute),
			ExpiresAt:  now.Add(10 * time.Minute),
		},
		"over-24h@1.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now,
			ExpiresAt:  now.Add(48 * time.Hour),
		},
		"missing-fetch@1.0.0": {
			Advisories: osv.Advisories{},
			ExpiresAt:  now.Add(10 * time.Minute),
		},
	}

	if err := stA.MergeOSVCache("https://API.OSV.DEV/", updates, nil, 100, now); err != nil {
		t.Fatalf("MergeOSVCache: %v", err)
	}

	// Normalized endpoint lookup from a second Store instance must hit.
	loaded, err := stB.LoadOSVCache("https://api.osv.dev")
	if err != nil {
		t.Fatalf("LoadOSVCache: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("loaded len = %d, want 2 (expired pruned): %+v", len(loaded), loaded)
	}
	if _, ok := loaded["expired@1.0.0"]; ok {
		t.Fatal("expired entry must not be persisted")
	}
	if got := loaded["lodash@4.17.21"].Advisories.Vulns; len(got) != 1 || got[0] != "CVE-2026-0001" {
		t.Fatalf("lodash advisories = %+v, want [CVE-2026-0001]", got)
	}

	// Different endpoint must remain isolated.
	other, err := stB.LoadOSVCache("https://mirror.example.internal")
	if err != nil {
		t.Fatalf("LoadOSVCache(other): %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("other endpoint returned %d entries, want 0", len(other))
	}

	// Eviction caps total entries and retains the latest-expiring ones.
	more := map[string]osv.CachedEntry{
		"newest@3.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now,
			ExpiresAt:  now.Add(20 * time.Minute),
		},
	}
	if err := stB.MergeOSVCache("https://api.osv.dev", more, nil, 2, now); err != nil {
		t.Fatalf("MergeOSVCache(evict): %v", err)
	}
	loaded, err = stA.LoadOSVCache("https://api.osv.dev")
	if err != nil {
		t.Fatalf("LoadOSVCache after evict: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("loaded after evict len = %d, want 2: %+v", len(loaded), loaded)
	}
	if _, ok := loaded["clean@2.0.0"]; ok {
		t.Fatal("earliest-expiring entry clean@2.0.0 should have been evicted")
	}
	if _, ok := loaded["lodash@4.17.21"]; !ok {
		t.Fatal("expected lodash@4.17.21 to survive eviction")
	}
	if _, ok := loaded["newest@3.0.0"]; !ok {
		t.Fatal("expected newest@3.0.0 to survive eviction")
	}

	// DeleteOSVCacheKey deletes the targeted key across all endpoint cache files.
	if err := stA.DeleteOSVCacheKey("lodash@4.17.21"); err != nil {
		t.Fatalf("DeleteOSVCacheKey: %v", err)
	}
	loaded, err = stB.LoadOSVCache("https://api.osv.dev")
	if err != nil {
		t.Fatalf("LoadOSVCache after delete: %v", err)
	}
	if _, ok := loaded["lodash@4.17.21"]; ok {
		t.Fatal("lodash@4.17.21 should have been deleted by DeleteOSVCacheKey")
	}
	if _, ok := loaded["newest@3.0.0"]; !ok {
		t.Fatal("sibling key newest@3.0.0 must remain after DeleteOSVCacheKey")
	}

	// Schema v1 cache files without fetched_at must be ignored.
	cachePath := stA.osvCachePath(normalizeOSVEndpoint("https://api.osv.dev"))
	if err := os.WriteFile(cachePath, []byte(`{"schema_version":1,"endpoint":"https://api.osv.dev","entries":{"legacy@1.0.0":{"advisories":{},"expires_at":"2099-01-01T00:00:00Z"}}}`), filePerm); err != nil {
		t.Fatal(err)
	}
	loaded, err = stB.LoadOSVCache("https://api.osv.dev")
	if err != nil || len(loaded) != 0 {
		t.Fatalf("schema v1 cache file returned (%+v, %v), want empty nil", loaded, err)
	}

	// Corrupt cache file must degrade safely to an empty cache.
	if err := os.WriteFile(cachePath, []byte("{corrupt-json"), filePerm); err != nil {
		t.Fatal(err)
	}
	loaded, err = stB.LoadOSVCache("https://api.osv.dev")
	if err != nil || len(loaded) != 0 {
		t.Fatalf("corrupt cache file returned (%+v, %v), want empty nil", loaded, err)
	}
}

func TestOSVCacheConcurrentMergesPreserveDisjointUpdates(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("pkg-%d@1.0.0", id)
			err := st.MergeOSVCache("https://api.osv.dev", map[string]osv.CachedEntry{
				key: {
					Advisories: osv.Advisories{},
					FetchedAt:  now,
					ExpiresAt:  now.Add(10 * time.Minute),
				},
			}, nil, 4096, now)
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent MergeOSVCache failed: %v", err)
	}
	loaded, err := st.LoadOSVCache("https://api.osv.dev")
	if err != nil {
		t.Fatalf("LoadOSVCache: %v", err)
	}
	if len(loaded) != workers {
		t.Fatalf("loaded len = %d, want %d (concurrent updates must merge cleanly)", len(loaded), workers)
	}
}

func TestPackumentHeaderPeeksFetchedAt(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://registry.npmjs.org"
	ts := time.Date(2026, 12, 21, 15, 30, 45, 123456000, time.UTC)
	if err := st.PutPackumentMeta(CachedPackumentMeta{
		UpstreamOrigin: origin,
		Package:        "fresh-meta",
		ETag:           `W/"m1"`,
		UpstreamBytes:  1024,
		FetchedAt:      ts,
		HasTimeMap:     true,
		DistTags:       map[string]string{"latest": "1.0.0"},
		Versions:       []CachedPackumentVersion{{Version: "1.0.0", TarballFile: "fresh-meta-1.0.0.tgz"}},
	}); err != nil {
		t.Fatalf("PutPackumentMeta: %v", err)
	}
	hdr, ok := st.PeekPackumentMetaHeader(origin, "fresh-meta", 4096)
	if !ok {
		t.Fatal("PeekPackumentMetaHeader failed")
	}
	if !hdr.FetchedAt.Equal(ts) {
		t.Fatalf("meta FetchedAt = %v, want %v", hdr.FetchedAt, ts)
	}

	if err := st.PutPackumentAbbrev(origin, "fresh-meta", `W/"a1"`, "application/vnd.npm.install-v1+json", []byte(`{"name":"fresh-meta"}`)); err != nil {
		t.Fatalf("PutPackumentAbbrev: %v", err)
	}
	abbrHdr, ok := st.PeekPackumentAbbrevHeader(origin, "fresh-meta", 4096)
	if !ok {
		t.Fatal("PeekPackumentAbbrevHeader failed")
	}
	if abbrHdr.FetchedAt.IsZero() {
		t.Fatal("expected non-zero FetchedAt in PeekPackumentAbbrevHeader")
	}

	// Verify osv-cache directory does not exist when untouched.
	if _, err := os.Stat(filepath.Join(dir, osvCacheDirName)); !os.IsNotExist(err) {
		t.Fatalf("expected osv-cache dir absent when unused, got err=%v", err)
	}
}
