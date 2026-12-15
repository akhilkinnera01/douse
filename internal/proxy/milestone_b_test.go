package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

func TestB1_StreamingRewriterPreservesFieldsAndHandlesEdgeCases(t *testing.T) {
	// Put "versions" before "time", include escaped strings, numbers, arrays,
	// empty dist object, dist without tarball key, and quarantined latest.
	raw := []byte(`{
		"name": "@scope/demo",
		"description": "hello \"world\" \u2603",
		"keywords": ["a", "b", 123, true, null],
		"dist-tags": {"latest": "2.0.0", "next": "2.1.0-beta.1"},
		"versions": {
			"1.0.0": {
				"name": "@scope/demo",
				"version": "1.0.0",
				"customNested": {"x": [1, 2, {"y": "z"}]},
				"dist": {
					"shasum": "abc123",
					"tarball": "https://registry.npmjs.org/@scope/demo/-/demo-1.0.0.tgz",
					"integrity": "sha512-aaa=="
				}
			},
			"1.5.0": {
				"name": "@scope/demo",
				"version": "1.5.0",
				"dist": {
					"shasum": "def456"
				}
			},
			"1.6.0": {
				"name": "@scope/demo",
				"version": "1.6.0",
				"dist": {}
			},
			"2.0.0": {
				"name": "@scope/demo",
				"version": "2.0.0",
				"dist": {
					"tarball": "https://registry.npmjs.org/@scope/demo/-/demo-2.0.0.tgz",
					"integrity": "sha512-bbb=="
				}
			}
		},
		"time": {
			"1.0.0": "2024-01-01T00:00:00.000Z",
			"1.5.0": "2024-06-01T00:00:00.000Z",
			"1.6.0": "2024-07-01T00:00:00.000Z",
			"2.0.0": "2025-01-01T00:00:00.000Z"
		}
	}`)

	isQuar := func(pkg, ver, sha string) bool {
		return pkg == "@scope/demo" && ver == "2.0.0"
	}

	rewritten, meta, err := parseAndRewritePackument("@scope/demo", raw, "http://127.0.0.1:4873", isQuar)
	if err != nil {
		t.Fatalf("parseAndRewritePackument: %v", err)
	}
	if !meta.hasTimeMap {
		t.Fatal("expected hasTimeMap=true when time appears after versions")
	}
	if meta.versions["1.0.0"].publishedAt.IsZero() {
		t.Fatal("expected 1.0.0 publishedAt to be populated")
	}
	if meta.upstreamLatest != "2.0.0" || !meta.rewroteLatest {
		t.Fatalf("expected upstreamLatest=2.0.0 rewroteLatest=true, got %q %v", meta.upstreamLatest, meta.rewroteLatest)
	}
	if meta.distTags["latest"] != "1.6.0" {
		t.Fatalf("meta.distTags[latest] = %q, want 1.6.0", meta.distTags["latest"])
	}

	var doc map[string]any
	if err := json.Unmarshal(rewritten, &doc); err != nil {
		t.Fatalf("rewritten output is not valid JSON: %v\n%s", err, string(rewritten))
	}
	if doc["description"] != "hello \"world\" \u2603" {
		t.Fatalf("description corrupted: %#v", doc["description"])
	}
	distTags := doc["dist-tags"].(map[string]any)
	if distTags["latest"] != "1.6.0" {
		t.Fatalf("rewritten dist-tags.latest = %v, want 1.6.0", distTags["latest"])
	}
	versions := doc["versions"].(map[string]any)
	for ver, wantFile := range map[string]string{
		"1.0.0": "demo-1.0.0.tgz",
		"1.5.0": "demo-1.5.0.tgz",
		"1.6.0": "demo-1.6.0.tgz",
		"2.0.0": "demo-2.0.0.tgz",
	} {
		vObj := versions[ver].(map[string]any)
		dist := vObj["dist"].(map[string]any)
		wantURL := "http://127.0.0.1:4873/@scope/demo/-/" + wantFile
		if dist["tarball"] != wantURL {
			t.Fatalf("version %s dist.tarball = %v, want %s", ver, dist["tarball"], wantURL)
		}
	}

	// Invalid inputs must fail cleanly.
	for _, bad := range []string{"", "   ", "[]", `{"broken": `} {
		if _, _, err := parseAndRewritePackument("bad", []byte(bad), "http://127.0.0.1:4873", nil); err == nil {
			t.Fatalf("expected error for invalid JSON %q", bad)
		}
	}
}

func TestB1_PackumentCacheHitETag304AndEpochInvalidation(t *testing.T) {
	var upstreamHits atomic.Int32
	var sawIfNoneMatch atomic.Int32
	var sawBogusClientETag atomic.Bool

	packBody := []byte(`{
		"name": "etag-pkg",
		"dist-tags": {"latest": "2.0.0"},
		"time": {
			"1.0.0": "2024-01-01T00:00:00.000Z",
			"2.0.0": "2025-01-01T00:00:00.000Z"
		},
		"versions": {
			"1.0.0": {"name": "etag-pkg", "version": "1.0.0", "dist": {"tarball": "https://registry.npmjs.org/etag-pkg/-/etag-pkg-1.0.0.tgz"}},
			"2.0.0": {"name": "etag-pkg", "version": "2.0.0", "dist": {"tarball": "https://registry.npmjs.org/etag-pkg/-/etag-pkg-2.0.0.tgz"}}
		}
	}`)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		inm := r.Header.Get("If-None-Match")
		if inm == `"bogus-client-etag"` {
			sawBogusClientETag.Store(true)
		}
		if inm == `"etag-v1"` {
			sawIfNoneMatch.Add(1)
			w.Header().Set("ETag", `"etag-v1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"etag-v1"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(packBody)
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		Store:                st,
		PackumentTTL:         60 * time.Millisecond,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxyTS := httptest.NewServer(srv)
	defer proxyTS.Close()

	getPack := func(extraHeaders map[string]string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, proxyTS.URL+"/etag-pkg", nil)
		req.Header.Set("Accept", "application/json")
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET packument: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		var doc map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatalf("decode packument: %v", err)
		}
		return resp, doc
	}

	// 1. Cold MISS (also verify client's bogus If-None-Match is stripped).
	resp1, doc1 := getPack(map[string]string{"If-None-Match": `"bogus-client-etag"`})
	if got := resp1.Header.Get("X-Douse-Packument-Cache"); got != "MISS" {
		t.Fatalf("1st cache header = %q, want MISS", got)
	}
	if sawBogusClientETag.Load() {
		t.Fatal("proxy forwarded client If-None-Match header upstream on cache miss")
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
	}
	if doc1["dist-tags"].(map[string]any)["latest"] != "2.0.0" {
		t.Fatalf("initial latest = %v, want 2.0.0", doc1["dist-tags"])
	}

	// 2. Warm HIT within TTL (zero upstream calls).
	resp2, _ := getPack(nil)
	if got := resp2.Header.Get("X-Douse-Packument-Cache"); got != "HIT" {
		t.Fatalf("2nd cache header = %q, want HIT", got)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstreamHits after HIT = %d, want 1", upstreamHits.Load())
	}

	// 3. After TTL expiry, proxy revalidates via If-None-Match -> 304 -> REVALIDATED.
	time.Sleep(80 * time.Millisecond)
	resp3, doc3 := getPack(nil)
	if got := resp3.Header.Get("X-Douse-Packument-Cache"); got != "REVALIDATED" {
		t.Fatalf("3rd cache header = %q, want REVALIDATED", got)
	}
	if sawIfNoneMatch.Load() != 1 {
		t.Fatalf("expected 1 conditional If-None-Match revalidation, got %d", sawIfNoneMatch.Load())
	}
	if doc3["dist-tags"].(map[string]any)["latest"] != "2.0.0" {
		t.Fatalf("revalidated latest = %v, want 2.0.0", doc3["dist-tags"])
	}

	// 4. Mark 2.0.0 quarantined -> decisionEpoch increments -> cache invalidated immediately!
	srv.markQuarantined("etag-pkg", "2.0.0", "deadbeef")
	resp4, doc4 := getPack(nil)
	if got := resp4.Header.Get("X-Douse-Packument-Cache"); got != "MISS" {
		t.Fatalf("4th cache header after quarantine = %q, want MISS", got)
	}
	if doc4["dist-tags"].(map[string]any)["latest"] != "1.0.0" {
		t.Fatalf("latest after quarantine = %v, want 1.0.0", doc4["dist-tags"])
	}
}

func TestB1_PackumentRespectsMemBudget(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"tiny","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/tiny/-/tiny-1.0.0.tgz"}}}}`))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		Store:                st,
		MaxInFlightBytes:     2 << 20, // 2 MiB
		MaxPackumentBytes:    1 << 20, // 1 MiB
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Exhaust the entire global byteBudget.
	release, err := srv.metadataBudget.Acquire(context.Background(), 2<<20)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/tiny", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status when memBudget saturated = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestB1_StreamingRewriterLowAllocOnLargePackument(t *testing.T) {
	// Synthesize a ~4 MiB packument (200 versions with realistic metadata/readme)
	// and verify single-pass streaming rewrite allocates well under 4x input size
	// (vs 10-14x for map[string]any AST round-trip).
	var sb strings.Builder
	sb.Grow(4 << 20)
	sb.WriteString(`{"name":"big-pkg","dist-tags":{"latest":"1.0.199"},"readme":"`)
	sb.WriteString(strings.Repeat("documentation line for big package. ", 5000))
	sb.WriteString(`","time":{`)
	for i := range 200 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"1.0.%d":"2025-01-01T00:00:00.000Z"`, i)
	}
	sb.WriteString(`},"versions":{`)
	pad := strings.Repeat("abcdefghij", 1800) // ~18 KB per version * 200 ~= 3.6 MB
	for i := range 200 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb,
			`"1.0.%d":{"name":"big-pkg","version":"1.0.%d","description":"%s","dependencies":{"a":"^1.0.0","b":"^2.0.0"},"dist":{"shasum":"0123456789abcdef","integrity":"sha512-test==","tarball":"https://registry.npmjs.org/big-pkg/-/big-pkg-1.0.%d.tgz"}}`,
			i, i, pad, i,
		)
	}
	sb.WriteString(`}}`)
	raw := []byte(sb.String())

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	rewritten, meta, err := parseAndRewritePackument("big-pkg", raw, "http://127.0.0.1:4873", nil)
	if err != nil {
		t.Fatalf("parseAndRewritePackument: %v", err)
	}
	runtime.ReadMemStats(&after)

	if len(meta.versions) != 200 {
		t.Fatalf("versions parsed = %d, want 200", len(meta.versions))
	}
	if !json.Valid(rewritten) {
		t.Fatal("rewritten large packument is invalid JSON")
	}
	if !strings.Contains(string(rewritten), "http://127.0.0.1:4873/big-pkg/-/big-pkg-1.0.199.tgz") {
		t.Fatal("expected rewritten tarball URL for latest version")
	}

	allocBytes := after.TotalAlloc - before.TotalAlloc
	ratio := float64(allocBytes) / float64(len(raw))
	t.Logf("raw=%d bytes, totalAlloc=%d bytes (%.2fx)", len(raw), allocBytes, ratio)
	// Single output copy (~1x) + small metadata maps/patches should stay well under 3.5x.
	if ratio > 3.5 {
		t.Fatalf("allocation ratio %.2fx exceeded streaming budget 3.5x (raw=%d alloc=%d)", ratio, len(raw), allocBytes)
	}
}

func TestB2_SafeDefaultsAndPartialTarballLimits(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	srv, err := NewServer(Config{
		Store: st,
		TarballLimits: tarball.Limits{
			MaxFiles: 25000, // set only one field; remaining fields must receive defaults
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.cfg.MaxPackumentBytes != 64<<20 {
		t.Fatalf("default MaxPackumentBytes = %d, want 64 MiB", srv.cfg.MaxPackumentBytes)
	}
	if srv.cfg.TarballLimits.MaxFiles != 25000 {
		t.Fatalf("MaxFiles = %d, want 25000", srv.cfg.TarballLimits.MaxFiles)
	}
	if srv.cfg.TarballLimits.MaxCompressedBytes != 48<<20 {
		t.Fatalf("MaxCompressedBytes = %d, want 48 MiB", srv.cfg.TarballLimits.MaxCompressedBytes)
	}
	if srv.cfg.TarballLimits.MaxUncompressedBytes != 256<<20 {
		t.Fatalf("MaxUncompressedBytes = %d, want 256 MiB", srv.cfg.TarballLimits.MaxUncompressedBytes)
	}
	if srv.cfg.TarballLimits.MaxSingleFileBytes != 16<<20 {
		t.Fatalf("MaxSingleFileBytes = %d, want 16 MiB", srv.cfg.TarballLimits.MaxSingleFileBytes)
	}
}
