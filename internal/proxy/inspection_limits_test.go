package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// foldBombSource folds into 128 MiB of strings: constant propagation copies
// the 64 KiB constant into the concatenation once per use.
func foldBombSource() string {
	return `const a = "` + strings.Repeat("x", 64<<10) + `";` + "\n" +
		"console.log(" + strings.TrimSuffix(strings.Repeat("a + ", 2048), " + ") + ");\n"
}

// manyHostsSource names one more distinct egress host than a fingerprint
// keeps.
func manyHostsSource() string {
	var b strings.Builder
	for i := range 10_001 {
		fmt.Fprintf(&b, "fetch(\"https://h%d.example.net/\");\n", i)
	}
	return b.String()
}

// tokenDenseSource is the archive of #42: 16 MiB of one-character
// statements, which compresses to about 16 KiB and lexes to 16.8M tokens.
func tokenDenseSource() string { return strings.Repeat("a;", 8<<20) }

// TestOverLimitAnalysisIsRefusedLikeAnOverLimitTarball checks that an archive
// whose analysis would exceed its limits fails exactly as one over the byte
// limits always has, in either fail mode: HTTP 422 naming the failed
// inspection, an operator approval does not let it through, nothing is
// audited, cached or recorded, and the memory budget is released.
func TestOverLimitAnalysisIsRefusedLikeAnOverLimitTarball(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		limits tarball.Limits
		want   string
	}{
		{"file over the byte limit", map[string]string{"index.js": strings.Repeat("a;", 4096)}, tarball.Limits{MaxSingleFileBytes: 4096}, "size 8192 exceeds limit 4096"},
		{"file over the token limit", map[string]string{"index.js": strings.Repeat("a;", 4096)}, tarball.Limits{MaxFileTokens: 4096}, "has 8192 tokens, limit 4096"},
		{"archive over the token limit", map[string]string{"a.js": strings.Repeat("a;", 2048), "b.js": strings.Repeat("a;", 2048)}, tarball.Limits{MaxArchiveTokens: 6000}, "source files exceed 6000 tokens"},
		{"token-dense file under the default limits", map[string]string{"index.js": tokenDenseSource()}, tarball.Limits{}, "has 16777216 tokens, limit 4000000"},
		{"folds over the budget", map[string]string{"index.js": foldBombSource()}, tarball.Limits{}, "folded strings exceed limit"},
		{"egress hosts over the cap", map[string]string{"index.js": manyHostsSource()}, tarball.Limits{}, "more than 10000 egress hosts"},
	}
	for _, tc := range cases {
		for _, mode := range []FailMode{FailClosed, FailOpen} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				const pkg = "over-limit"
				tgz := buildTestTarball(t, pkg, "1.0.0", nil, tc.files)
				sha := store.SHA512Hex(tgz)
				reg := newTimedRegistry(t, pkg, "1.0.0", map[string]timedVersion{
					"1.0.0": {tgz: tgz, publishedAt: time.Now().Add(-30 * 24 * time.Hour)},
				})
				st, err := store.New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := st.PutApproval(model.ApprovalRecord{
					Package:    pkg,
					Version:    "1.0.0",
					SHA512:     sha,
					ApprovedBy: "test",
					Reason:     "an approval must not skip analysis",
				}); err != nil {
					t.Fatal(err)
				}
				srv, err := NewServer(Config{
					UpstreamURL:          reg.URL,
					Store:                st,
					FailMode:             mode,
					AllowPrivateUpstream: true,
					UpstreamTimeout:      5 * time.Second,
					TarballLimits:        tc.limits,
				})
				if err != nil {
					t.Fatal(err)
				}
				ts := httptest.NewServer(srv)
				defer ts.Close()

				resp, err := http.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-1.0.0.tgz")
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusUnprocessableEntity {
					t.Fatalf("HTTP %d, want 422: %s", resp.StatusCode, body)
				}
				if !strings.Contains(string(body), "tarball inspection failed") || !strings.Contains(string(body), tc.want) {
					t.Fatalf("body %s does not report the failed inspection (%q)", body, tc.want)
				}
				beforeRetry := srv.metrics.upstreamFetches.Load()
				retry, err := http.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-1.0.0.tgz")
				if err != nil {
					t.Fatal(err)
				}
				retry.Body.Close()
				if retry.StatusCode != http.StatusUnprocessableEntity || srv.metrics.upstreamFetches.Load() != beforeRetry {
					t.Fatalf("retry fetched an unchanged refused archive or returned %d", retry.StatusCode)
				}
				if events, err := st.QueryAudit(10); err != nil || len(events) != 0 {
					t.Fatalf("audit events = %d (err %v), want none", len(events), err)
				}
				if ok, _ := st.HasTarball(sha); ok {
					t.Fatal("refused tarball was cached")
				}
				if ok, _ := st.HasFingerprint(sha); ok {
					t.Fatal("refused tarball was fingerprinted")
				}
				if rec, err := st.GetDecision(pkg, "1.0.0"); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("decision recorded for refused tarball: %+v (err %v)", rec, err)
				}
				if inUse := srv.memBudget.InUse(); inUse != 0 {
					t.Fatalf("budget leaked %d bytes", inUse)
				}
			})
		}
	}
}

// newSingleVersionServer serves pkg@1.0.0 from tgz through a proxy with the
// given limits.
func newSingleVersionServer(t *testing.T, pkg string, tgz []byte, limits tarball.Limits) (*Server, *store.Store, *httptest.Server) {
	t.Helper()
	reg := newTimedRegistry(t, pkg, "1.0.0", map[string]timedVersion{
		"1.0.0": {tgz: tgz, publishedAt: time.Now().Add(-30 * 24 * time.Hour)},
	})
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          reg.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		UpstreamTimeout:      30 * time.Second,
		TarballLimits:        limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, st, ts
}

// TestTokenDenseTarballIsRefusedWithinMemoryBound is the regression test for
// #42. Inspecting the 16 KiB tarball of tokenDenseSource allocated about
// 7.6 GB and grew the heap by about 4 GB. Under the default limits the
// proxy refuses it as over the token limit after counting its tokens in one
// pass, and everything the request allocates, which bounds how far it grows
// the heap, stays within a few times the 16 MiB file.
func TestTokenDenseTarballIsRefusedWithinMemoryBound(t *testing.T) {
	// Not parallel: it measures the process's allocations.
	const pkg = "token-dense"
	tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": tokenDenseSource()})
	if len(tgz) > 64<<10 {
		t.Fatalf("tarball is %d bytes, want one that compresses like the reported one", len(tgz))
	}
	srv, _, ts := newSingleVersionServer(t, pkg, tgz, tarball.Limits{})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	resp, err := http.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	runtime.ReadMemStats(&after)

	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), "has 16777216 tokens, limit 4000000") {
		t.Fatalf("HTTP %d %.200q, want 422 for a file over the token limit", resp.StatusCode, body)
	}
	const bound = 64 << 20
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > bound {
		t.Fatalf("refusing the tarball allocated %d bytes, want at most %d", alloc, bound)
	}
	if inUse := srv.memBudget.InUse(); inUse != 0 {
		t.Fatalf("budget leaked %d bytes", inUse)
	}
}

// TestFileAtTheTokenLimitIsFullyAnalyzed checks that a file with exactly as
// many tokens as the limit is analyzed to its last token: the limits refuse
// a package, they never cut its analysis short.
func TestFileAtTheTokenLimitIsFullyAnalyzed(t *testing.T) {
	const pkg = "at-limit"
	// Newlines are not tokens: 2045*2 + 1 + 5 = 4096 tokens, eval on line 2047.
	src := strings.Repeat("a;\n", 2045) + ";\n" + "eval(x);\n"
	limits := tarball.Limits{MaxFileTokens: 4096}
	tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": src})
	if stats, err := tarball.ScanBytes(tgz, limits); err != nil || stats.MaxFileTokens != limits.MaxFileTokens {
		t.Fatalf("fixture: stats %+v, err %v; want a file of exactly %d tokens", stats, err, limits.MaxFileTokens)
	}
	_, st, ts := newSingleVersionServer(t, pkg, tgz, limits)
	// Approved, so that the tarball is served and its fingerprint kept
	// whatever the analysis finds.
	sha := store.SHA512Hex(tgz)
	if err := st.PutApproval(model.ApprovalRecord{Package: pkg, Version: "1.0.0", SHA512: sha, ApprovedBy: "test", Reason: "keep the fingerprint"}); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("file at the token limit: HTTP %d, want 200: %.200q", resp.StatusCode, body)
	}
	fp, err := st.GetFingerprint(sha)
	if err != nil {
		t.Fatalf("no fingerprint for the analyzed tarball: %v", err)
	}
	found := false
	for _, ev := range fp.Evidence {
		found = found || (ev.Capability == model.CapCodeExec && ev.File == "package/index.js" && ev.Line == 2047)
	}
	if !fp.Capabilities.Has(model.CapCodeExec) || !found {
		t.Fatalf("eval on the file's last line not found: caps %s, evidence %+v", fp.Capabilities, fp.Evidence)
	}
}
