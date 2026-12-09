package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
)

// buildBinaryBombTarball builds a package that ships n native binaries under
// long paths. With no predecessor every binary counts as changed, and the
// policy engine names each one in its reason.
func buildBinaryBombTarball(t *testing.T, pkg, ver string, n, pathLen int) []byte {
	t.Helper()
	files := make(map[string]string, n)
	for i := range n {
		files[fmt.Sprintf("bin/%s-%05d.node", strings.Repeat("d", pathLen), i)] = "\x7fELF"
	}
	return buildTestTarball(t, pkg, ver, nil, files)
}

func TestOversizedQuarantineReasonDoesNotBreakTheNextRun(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()
	bomb := buildBinaryBombTarball(t, "binary-bomb", "1.0.0", 1200, 900)
	benign := buildTestTarball(t, "after-bomb", "1.0.0", nil, map[string]string{"index.js": "module.exports = 1;\n"})
	reg.addPackage(&mockPackage{name: "binary-bomb", latest: "1.0.0", versions: map[string]mockVersion{
		"1.0.0": {tarballPath: "/binary-bomb/-/binary-bomb-1.0.0.tgz", tgzBytes: bomb},
	}})
	reg.addPackage(&mockPackage{name: "after-bomb", latest: "1.0.0", versions: map[string]mockVersion{
		"1.0.0": {tarballPath: "/after-bomb/-/after-bomb-1.0.0.tgz", tgzBytes: benign},
	}})

	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: st, FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	resp, err := http.Get(ts.URL + "/binary-bomb/-/binary-bomb-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ts.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bomb status = %d, want 403: %.300s", resp.StatusCode, body)
	}
	var refusal QuarantineResponse
	if err := json.Unmarshal(body, &refusal); err != nil {
		t.Fatal(err)
	}
	if len(refusal.Reason) < 1<<20 {
		t.Fatalf("the reason is only %d bytes; the test needs one over the old 1 MiB tail limit", len(refusal.Reason))
	}

	// The audit record keeps a bounded reason that names the full one, which
	// the 403 response carries, by its length and digest.
	data, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded model.AuditEvent
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		if len(line) > store.MaxAuditLineBytes {
			t.Fatalf("audit line of %d bytes, want at most %d", len(line), store.MaxAuditLineBytes)
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := json.Unmarshal(line, &recorded); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte(refusal.Reason))
	marker := fmt.Sprintf(" [truncated: %d bytes, sha256 %s]", len(refusal.Reason), hex.EncodeToString(sum[:]))
	if recorded.Decision != model.DecisionQuarantine || !recorded.Truncated || !strings.HasSuffix(recorded.Reason, marker) {
		t.Fatalf("audit record: decision=%s truncated=%v reason ends %q, want the marker %q", recorded.Decision, recorded.Truncated, recorded.Reason[max(len(recorded.Reason)-120, 0):], marker)
	}
	if rec, err := st.GetDecision("binary-bomb", "1.0.0"); err != nil || len(rec.Reason) > store.MaxReasonBytes {
		t.Fatalf("durable decision: %v, reason of %d bytes", err, len(rec.Reason))
	}

	// The next run on the data directory: fail-closed startup verifies the
	// chain, and the next decision appends to it.
	st2, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(Config{UpstreamURL: reg.srv.URL, Store: st2, FailMode: FailClosed})
	if err != nil {
		t.Fatalf("fail-closed startup after the bomb = %v", err)
	}
	ts2 := httptest.NewServer(srv2)
	defer ts2.Close()
	resp2, err := http.Get(ts2.URL + "/after-bomb/-/after-bomb-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !bytes.Equal(body2, benign) {
		t.Fatalf("request after the bomb: status %d: %.300s", resp2.StatusCode, body2)
	}
	res, err := st2.VerifyAuditChain()
	if err != nil || !res.Valid || res.ChainedEvents != 2 {
		t.Fatalf("VerifyAuditChain = %+v, %v; want 2 valid chained events", res, err)
	}
}
