//go:build profilebench

package results

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/store"
)

func buildProfileTarball(tb testing.TB, pkg, ver string, numFiles int) ([]byte, string, string) {
	tb.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name, body string) {
		hdr := &tar.Header{
			Name:    "package/" + name,
			Mode:    0o644,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			tb.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			tb.Fatal(err)
		}
	}
	add("package.json", fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js"}`, pkg, ver))
	for i := range numFiles {
		var sb strings.Builder
		fmt.Fprintf(&sb, "// module %d\n", i)
		for j := range 40 {
			fmt.Fprintf(&sb, "export function fn_%d_%d(a, b) { const x = a + b + %d; return x * 2; }\n", i, j, j)
		}
		add(fmt.Sprintf("dist/mod_%02d.js", i), sb.String())
	}
	add("index.js", "module.exports = require('./dist/mod_00.js');\n")
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		tb.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha512.Sum512(raw)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	return raw, sri, hex.EncodeToString(sum[:])
}

func buildLargeProfilePackument(origin, pkg string, versions int, tarSRI string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, `{"name":%q,"dist-tags":{"latest":"1.%d.0"},"time":{`, pkg, versions-1)
	for i := range versions {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"1.%d.0":"2023-01-01T00:00:00Z"`, i)
	}
	sb.WriteString(`},"versions":{`)
	for i := range versions {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"1.%d.0":{"name":%q,"version":"1.%d.0","dependencies":{"dep-a":"^1.0.0","dep-b":"^2.0.0"},"dist":{"tarball":"%s/%s/-/%s-1.%d.0.tgz","integrity":%q}}`,
			i, pkg, i, origin, pkg, pkg, i, tarSRI)
	}
	sb.WriteString(`}}`)
	return []byte(sb.String())
}

// BenchmarkHotPathWarmCASHit profiles steady-state warm CAS tarball handling
// (integrity re-verification, fingerprint load, baseline check, OSV check,
// policy evaluation, audit fsync, durable decision rewrite, and delivery).
func BenchmarkHotPathWarmCASHit(b *testing.B) {
	tarBytes, sri, _ := buildProfileTarball(b, "prof-warm", "1.0.0", 20)
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/prof-warm":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"prof-warm","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"prof-warm","version":"1.0.0","dist":{"tarball":"%s/prof-warm/-/prof-warm-1.0.0.tgz","integrity":%q}}}}`, up.URL, sri)
		case "/prof-warm/-/prof-warm-1.0.0.tgz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:          up.URL,
		Store:                st,
		OSVClient:            osv.NewClient(osv.Options{BaseURL: osvSrv.URL}),
		AllowPrivateUpstream: true,
		TrackRunSummary:      true,
	})
	if err != nil {
		b.Fatal(err)
	}

	// Prime CAS once.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/prof-warm/-/prof-warm-1.0.0.tgz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("prime status=%d body=%s", rec.Code, rec.Body.String())
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/prof-warm/-/prof-warm-1.0.0.tgz", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("warm hit status=%d", rec.Code)
		}
	}
}

// BenchmarkHotPathColdCASInspect profiles full cold-path tarball fetch,
// decompression, JS lexing/capability/flowdiff extraction, policy evaluation,
// and CAS/audit/decision persistence.
func BenchmarkHotPathColdCASInspect(b *testing.B) {
	tarBytes, sri, _ := buildProfileTarball(b, "prof-cold", "1.0.0", 20)
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/prof-cold":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"prof-cold","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"prof-cold","version":"1.0.0","dist":{"tarball":"%s/prof-cold/-/prof-cold-1.0.0.tgz","integrity":%q}}}}`, up.URL, sri)
		case "/prof-cold/-/prof-cold-1.0.0.tgz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		st, err := store.New(b.TempDir())
		if err != nil {
			b.Fatal(err)
		}
		srv, err := proxy.NewServer(proxy.Config{
			UpstreamURL:          up.URL,
			Store:                st,
			OSVClient:            osv.NewClient(osv.Options{BaseURL: osvSrv.URL}),
			AllowPrivateUpstream: true,
		})
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()

		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/prof-cold/-/prof-cold-1.0.0.tgz", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("cold status=%d", rec.Code)
		}
	}
}

// BenchmarkHotPathLargePackumentRewrite profiles parsing and rewriting a
// 500-version packument on cache miss (representative of popular npm packages).
func BenchmarkHotPathLargePackumentRewrite(b *testing.B) {
	_, sri, _ := buildProfileTarball(b, "prof-pack", "1.0.0", 1)
	var packBody []byte
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(packBody)
	}))
	defer up.Close()
	packBody = buildLargeProfilePackument(up.URL, "prof-pack", 500, sri)

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:          up.URL,
		Store:                st,
		PackumentTTL:         time.Nanosecond,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/prof-pack", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("packument status=%d", rec.Code)
		}
	}
}

// BenchmarkHotPathStoreAuditAndDecisionCommit isolates the per-package durable
// commit cost (hash-chained audit.jsonl append+fsync + decisions.json rewrite+fsync).
func BenchmarkHotPathStoreAuditAndDecisionCommit(b *testing.B) {
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	_, _, sha := buildProfileTarball(b, "prof-store", "1.0.0", 1)
	// Pre-populate 100 existing decisions to reflect a realistic warm store.
	for i := range 100 {
		_ = st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
			Package: fmt.Sprintf("dep-%03d", i),
			Version: "1.0.0",
			SHA512:  sha,
			State:   model.TrustAdmitted,
			Reason:  "seed",
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		pkg := fmt.Sprintf("dep-%03d", i%100)
		if err := st.AppendAudit(model.AuditEvent{
			Package:    pkg,
			NewVersion: "1.0.0",
			SHA512:     sha,
			Decision:   model.DecisionAllowFastLane,
			OSVStatus:  model.OSVAnswered,
			CacheHit:   true,
			Reason:     "fast-lane",
		}); err != nil {
			b.Fatal(err)
		}
		if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
			Package: pkg,
			Version: "1.0.0",
			SHA512:  sha,
			State:   model.TrustAdmitted,
			Reason:  "fast-lane",
		}); err != nil {
			b.Fatal(err)
		}
	}
}
