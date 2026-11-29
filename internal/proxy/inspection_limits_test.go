package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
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

// TestOverLimitAnalysisIsRefusedLikeAnOverLimitTarball checks that an archive
// whose analysis would exceed its limits fails exactly as one over the byte
// limits always has, in either fail mode: HTTP 502 naming the failed
// inspection, an operator approval does not let it through, nothing is
// audited, cached or recorded, and the memory budget is released.
func TestOverLimitAnalysisIsRefusedLikeAnOverLimitTarball(t *testing.T) {
	cases := []struct {
		name   string
		src    string
		limits tarball.Limits
		want   string
	}{
		{"file over the byte limit", strings.Repeat("a;", 4096), tarball.Limits{MaxSingleFileBytes: 4096}, "size 8192 exceeds limit 4096"},
		{"file over the token limit", strings.Repeat("a;", 4096), tarball.Limits{MaxFileTokens: 4096}, "has 8192 tokens, limit 4096"},
		{"folds over the budget", foldBombSource(), tarball.Limits{}, "folded strings exceed limit"},
		{"egress hosts over the cap", manyHostsSource(), tarball.Limits{}, "more than 10000 egress hosts"},
	}
	for _, tc := range cases {
		for _, mode := range []FailMode{FailClosed, FailOpen} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				const pkg = "over-limit"
				tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": tc.src})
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
				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("HTTP %d, want 502: %s", resp.StatusCode, body)
				}
				if !strings.Contains(string(body), "tarball inspection failed") || !strings.Contains(string(body), tc.want) {
					t.Fatalf("body %s does not report the failed inspection (%q)", body, tc.want)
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
