package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
)

// TestPackumentHostValidationAndRewriteLimit verifies Report Finding #2:
// standalone Host header validation bounds origin length and syntax, invalid
// X-Forwarded-Proto values are ignored, fixed PublicBaseURL remains compatible,
// and packument rewriting enforces a cumulative output size cap before
// allocating the rewritten buffer.
func TestPackumentHostValidationAndRewriteLimit(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tiny":
			_, _ = io.WriteString(w, `{"name":"tiny","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/tiny/-/tiny-1.0.0.tgz"}}}}`)
		case "/amplify":
			// Many compact versions without dist.tarball so rewriting inserts
			// a full proxy URL into every version, triggering the rewrite cap.
			var sb strings.Builder
			sb.WriteString(`{"name":"amplify","dist-tags":{"latest":"1.0.0"},"versions":{`)
			for i := range 250 {
				if i > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `"1.0.%d":{"dist":{}}`, i)
			}
			sb.WriteString(`}}`)
			_, _ = io.WriteString(w, sb.String())
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Both proxies listen on all interfaces, as behind a reverse proxy: one
	// on a loopback address would refuse every Host name but loopback ones.
	srv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		ListenAddr:           "0.0.0.0:4873",
		Store:                st,
		MaxPackumentBytes:    8192,
		TrustProxyHeaders:    true,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Oversized and malformed Host headers are rejected with 400 before
	// reaching upstream.
	badHosts := []string{
		strings.Repeat("a", 60000) + ".example:4873",
		strings.Repeat("b", maxOriginHostLen+1),
		"evil.example/path",
		"user@evil.example",
		"evil.example?x=1",
		"evil.example#frag",
		"host with spaces",
		"localhost:",
		"localhost:99999",
		"localhost:0",
	}
	for _, host := range badHosts {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/tiny", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Host=%q (len=%d): status=%d, want 400", host[:min(len(host), 40)], len(host), rec.Code)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("invalid Host headers should never reach upstream; hits=%d", upstreamHits.Load())
	}

	// 2. Disallowed X-Forwarded-Proto values are ignored; http/https are accepted.
	reqBadProto := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/tiny", nil)
	reqBadProto.Host = "douse.local:4873"
	reqBadProto.Header.Set("X-Forwarded-Proto", "javascript")
	recBadProto := httptest.NewRecorder()
	srv.ServeHTTP(recBadProto, reqBadProto)
	if recBadProto.Code != http.StatusOK {
		t.Fatalf("bad X-Forwarded-Proto fallback status=%d, want 200", recBadProto.Code)
	}
	if !strings.Contains(recBadProto.Body.String(), `"http://douse.local:4873/tiny/-/tiny-1.0.0.tgz"`) {
		t.Fatalf("expected http fallback scheme, got body=%s", recBadProto.Body.String())
	}

	// 3. Amplification packument exceeds rewritten output size limit and fails 502.
	reqAmp := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/amplify", nil)
	reqAmp.Host = strings.Repeat("h", 200) + ".example:4873"
	recAmp := httptest.NewRecorder()
	srv.ServeHTTP(recAmp, reqAmp)
	if recAmp.Code != http.StatusBadGateway || !strings.Contains(recAmp.Body.String(), "exceeds size limit") {
		t.Fatalf("amplified packument: status=%d body=%s, want 502 size limit error", recAmp.Code, recAmp.Body.String())
	}

	// Direct unit check on parseAndRewritePackumentWithLimit error wrapping.
	raw := []byte(`{"name":"demo","versions":{"1.0.0":{"dist":{}},"1.0.1":{"dist":{}}}}`)
	if _, _, err := parseAndRewritePackumentWithLimit("demo", raw, "http://douse.local:4873", 120, nil); !errors.Is(err, ErrPackumentRewriteLimit) {
		t.Fatalf("parseAndRewritePackumentWithLimit err = %v, want ErrPackumentRewriteLimit", err)
	}

	// 4. Fixed PublicBaseURL stays compatible even with long/unusual client Host.
	fixedSrv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		ListenAddr:           "0.0.0.0:4873",
		PublicBaseURL:        "https://registry-proxy.corp.internal/npm",
		Store:                st,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqFixed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/tiny", nil)
	reqFixed.Host = strings.Repeat("x", 1000)
	recFixed := httptest.NewRecorder()
	fixedSrv.ServeHTTP(recFixed, reqFixed)
	if recFixed.Code != http.StatusOK || !strings.Contains(recFixed.Body.String(), `"https://registry-proxy.corp.internal/npm/tiny/-/tiny-1.0.0.tgz"`) {
		t.Fatalf("fixed PublicBaseURL: status=%d body=%s", recFixed.Code, recFixed.Body.String())
	}
}

type blockingChunkWriter struct {
	hdr        http.Header
	code       int
	buf        bytes.Buffer
	maxChunk   int
	firstWrite chan struct{}
	once       sync.Once
	release    <-chan struct{}
}

func newBlockingChunkWriter(release <-chan struct{}) *blockingChunkWriter {
	return &blockingChunkWriter{
		hdr:        make(http.Header),
		firstWrite: make(chan struct{}),
		release:    release,
	}
}

func (w *blockingChunkWriter) Header() http.Header { return w.hdr }
func (w *blockingChunkWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}
func (w *blockingChunkWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if len(p) > w.maxChunk {
		w.maxChunk = len(p)
	}
	w.once.Do(func() {
		close(w.firstWrite)
		<-w.release
	})
	return w.buf.Write(p)
}

// TestTarballStreamingUnderSlowWritersAndConcurrentInstalls verifies Report
// Finding #3: cold and warm tarball responses stream in bounded <=32 KiB chunks
// directly from CAS without holding archive buffers or leaking memBudget while
// slow clients stall, allowing unrelated installs to proceed concurrently.
func TestTarballStreamingUnderSlowWritersAndConcurrentInstalls(t *testing.T) {
	// Build a ~220 KiB compressible-but-chunked archive (> 32 KiB compressed) so
	// streaming spans multiple 32 KiB buffer writes.
	var pseudoRand bytes.Buffer
	x := uint32(0x12345678)
	for range 120000 {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		pseudoRand.WriteByte(byte('a' + (x % 26)))
	}
	largeTgz := buildTestTarball(t, "stream-pkg", "1.0.0", nil, map[string]string{
		"index.js":   "module.exports = 1;\n",
		"README.txt": pseudoRand.String(),
	})
	if len(largeTgz) <= 64<<10 {
		t.Fatalf("expected compressed test tarball > 64 KiB for multi-chunk streaming, got %d bytes", len(largeTgz))
	}
	otherTgz := buildTestTarball(t, "other-pkg", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = 'other';\n",
	})

	reg := newMockRegistry()
	defer reg.close()
	reg.addPackage(&mockPackage{
		name:   "stream-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/stream-pkg/-/stream-pkg-1.0.0.tgz", tgzBytes: largeTgz},
		},
	})
	reg.addPackage(&mockPackage{
		name:   "other-pkg",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/other-pkg/-/other-pkg-1.0.0.tgz", tgzBytes: otherTgz},
		},
	})

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          reg.srv.URL,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cold download through a slow writer paused mid-body.
	coldRelease := make(chan struct{})
	coldWriter := newBlockingChunkWriter(coldRelease)
	var coldWG sync.WaitGroup
	coldWG.Add(1)
	go func() {
		defer coldWG.Done()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/stream-pkg/-/stream-pkg-1.0.0.tgz", nil)
		srv.ServeHTTP(coldWriter, req)
	}()

	<-coldWriter.firstWrite
	if got := srv.memBudget.InUse(); got != 0 {
		close(coldRelease)
		t.Fatalf("memBudget.InUse() during stalled cold write = %d, want 0 (streamed from CAS)", got)
	}
	close(coldRelease)
	coldWG.Wait()

	if coldWriter.code != http.StatusOK || !bytes.Equal(coldWriter.buf.Bytes(), largeTgz) {
		t.Fatalf("cold streamed tarball mismatch: code=%d got=%d want=%d", coldWriter.code, coldWriter.buf.Len(), len(largeTgz))
	}
	if coldWriter.maxChunk > 32<<10 {
		t.Fatalf("cold response wrote chunk of %d bytes, want <= 32 KiB", coldWriter.maxChunk)
	}

	// 2. Four concurrent slow warm writers stalled mid-stream while an unrelated
	// cold install succeeds concurrently.
	warmRelease := make(chan struct{})
	writers := make([]*blockingChunkWriter, 4)
	var warmWG sync.WaitGroup
	for i := range writers {
		writers[i] = newBlockingChunkWriter(warmRelease)
		warmWG.Add(1)
		go func(w *blockingChunkWriter) {
			defer warmWG.Done()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/stream-pkg/-/stream-pkg-1.0.0.tgz", nil)
			srv.ServeHTTP(w, req)
		}(writers[i])
	}
	for _, w := range writers {
		<-w.firstWrite
	}
	if got := srv.memBudget.InUse(); got != 0 {
		close(warmRelease)
		t.Fatalf("memBudget.InUse() during 4 stalled warm writes = %d, want 0", got)
	}

	// Unrelated install completes while all 4 slow writers remain paused.
	otherRec := httptest.NewRecorder()
	srv.ServeHTTP(otherRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/other-pkg/-/other-pkg-1.0.0.tgz", nil))
	if otherRec.Code != http.StatusOK || !bytes.Equal(otherRec.Body.Bytes(), otherTgz) {
		close(warmRelease)
		t.Fatalf("concurrent unrelated install failed: code=%d len=%d", otherRec.Code, otherRec.Body.Len())
	}

	close(warmRelease)
	warmWG.Wait()

	for i, w := range writers {
		if w.code != http.StatusOK || !bytes.Equal(w.buf.Bytes(), largeTgz) {
			t.Fatalf("warm writer %d mismatch: code=%d got=%d want=%d", i, w.code, w.buf.Len(), len(largeTgz))
		}
		if w.maxChunk > 32<<10 {
			t.Fatalf("warm writer %d chunk = %d bytes, want <= 32 KiB", i, w.maxChunk)
		}
	}

	// 3. HEAD request returns Content-Length and empty body cleanly.
	headRec := httptest.NewRecorder()
	srv.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "http://127.0.0.1:4873/stream-pkg/-/stream-pkg-1.0.0.tgz", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Length") != fmt.Sprintf("%d", len(largeTgz)) {
		t.Fatalf("HEAD warm tarball: code=%d bodyLen=%d cl=%q", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Length"))
	}
}

// TestAuditAndSearchPassthroughShareMetadataBudgetAndReleaseOnCancel verifies
// Report Finding #5: audit and search passthrough requests share the global
// metadataBudget and fetch concurrency slots, fail cleanly with 503 when
// cancelled under saturation, do not block archive downloads, and return all
// reservations on completion or cancellation.
func TestAuditAndSearchPassthroughShareMetadataBudgetAndReleaseOnCancel(t *testing.T) {
	searchEntered := make(chan struct{}, 1)
	releaseSearch := make(chan struct{})

	upstream := http.NewServeMux()
	upstream.HandleFunc("/-/v1/search", func(w http.ResponseWriter, r *http.Request) {
		select {
		case searchEntered <- struct{}{}:
		default:
		}
		select {
		case <-releaseSearch:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"objects":[]}`)
	})
	upstream.HandleFunc("/-/npm/v1/security/advisories/bulk", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	})
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// MaxInFlightBytes=64 MiB -> metadataBudget.Limit() = 16 MiB (1 search slot).
	srv, err := NewServer(Config{
		UpstreamURL:          upstreamSrv.URL,
		Store:                st,
		MaxInFlightBytes:     64 << 20,
		MaxPackumentBytes:    16 << 20,
		AllowPrivateUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start one in-flight search request that holds the entire 16 MiB metadataBudget.
	var searchWG sync.WaitGroup
	searchRec := httptest.NewRecorder()
	searchWG.Add(1)
	go func() {
		defer searchWG.Done()
		srv.ServeHTTP(searchRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/-/v1/search?text=test", nil))
	}()
	<-searchEntered

	if inUse := srv.metadataBudget.InUse(); inUse != srv.metadataBudget.Limit() {
		close(releaseSearch)
		t.Fatalf("metadataBudget.InUse() during search = %d, want %d", inUse, srv.metadataBudget.Limit())
	}
	if archInUse := srv.memBudget.InUse(); archInUse != 0 {
		close(releaseSearch)
		t.Fatalf("archive memBudget should stay unaffected by passthrough; InUse=%d", archInUse)
	}

	// A second concurrent search and an audit request must wait on metadataBudget
	// and fail with 503 when their contexts expire.
	ctxSearch, cancelSearch := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelSearch()
	recSearch2 := httptest.NewRecorder()
	srv.ServeHTTP(recSearch2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/-/v1/search?text=blocked", nil).WithContext(ctxSearch))
	if recSearch2.Code != http.StatusServiceUnavailable {
		close(releaseSearch)
		t.Fatalf("concurrent search under saturated metadataBudget: status=%d, want 503", recSearch2.Code)
	}

	ctxAudit, cancelAudit := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelAudit()
	recAudit := httptest.NewRecorder()
	auditReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4873/-/npm/v1/security/advisories/bulk", strings.NewReader(`{"lodash":["4.17.21"]}`)).WithContext(ctxAudit)
	srv.ServeHTTP(recAudit, auditReq)
	if recAudit.Code != http.StatusServiceUnavailable {
		close(releaseSearch)
		t.Fatalf("concurrent audit under saturated metadataBudget: status=%d, want 503", recAudit.Code)
	}

	// Oversized audit Content-Length still fast-fails 413 even while metadataBudget is full.
	recBig := httptest.NewRecorder()
	bigReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4873/-/npm/v1/security/advisories/bulk", bytes.NewReader(bytes.Repeat([]byte("a"), maxPassthroughReqBytes+1)))
	srv.ServeHTTP(recBig, bigReq)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		close(releaseSearch)
		t.Fatalf("oversized audit fast-fail: status=%d, want 413", recBig.Code)
	}

	// Release first search and confirm budget drains back to 0 cleanly.
	close(releaseSearch)
	searchWG.Wait()
	if searchRec.Code != http.StatusOK {
		t.Fatalf("first search status=%d, want 200", searchRec.Code)
	}
	if inUse := srv.metadataBudget.InUse(); inUse != 0 {
		t.Fatalf("metadataBudget.InUse() after completion = %d, want 0", inUse)
	}

	// Follow-up audit succeeds and releases its reservation completely.
	recAuditOK := httptest.NewRecorder()
	srv.ServeHTTP(recAuditOK, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4873/-/npm/v1/security/advisories/bulk", strings.NewReader(`{"lodash":["4.17.21"]}`)))
	if recAuditOK.Code != http.StatusOK {
		t.Fatalf("audit after release: status=%d body=%s, want 200", recAuditOK.Code, recAuditOK.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(recAuditOK.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("audit response invalid JSON: %v", err)
	}
	if inUse := srv.metadataBudget.InUse(); inUse != 0 {
		t.Fatalf("metadataBudget.InUse() after audit = %d, want 0", inUse)
	}
}
