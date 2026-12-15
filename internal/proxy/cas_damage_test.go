package proxy

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/akhilkinnera01/douse/internal/store"
)

// A same-size file planted at the CAS path of a tarball before its first
// request used to survive the cold path: the proxy inspected the real archive,
// kept the planted file because one was already there, and served it. Every
// later request then failed with 502 on the warm path, because the cached file
// never matched the packument again. The proxy must serve only verified bytes,
// and an entry that is damaged after it was stored must heal by fetching the
// archive again.
func TestProxyServesOnlyCASFilesThatMatchTheirDigest(t *testing.T) {
	reg := newMockRegistry()
	defer reg.close()
	tgz := buildTestTarball(t, "cas-probe", "1.0.0", nil, map[string]string{"index.js": "module.exports = 1;\n"})
	reg.addPackage(&mockPackage{
		name:   "cas-probe",
		latest: "1.0.0",
		versions: map[string]mockVersion{
			"1.0.0": {tarballPath: "/cas-probe/-/cas-probe-1.0.0.tgz", tgzBytes: tgz},
		},
	})
	_, st, ts := newTestProxy(t, reg.srv.URL)
	sha := store.SHA512Hex(tgz)
	path, err := st.TarballPath(sha)
	if err != nil {
		t.Fatal(err)
	}
	plant := func() {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Repeat([]byte("X"), len(tgz)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(step string, wantUpstream int64) {
		t.Helper()
		resp, err := http.Get(ts.URL + "/cas-probe/-/cas-probe-1.0.0.tgz")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, tgz) {
			t.Fatalf("%s: HTTP %d, served the verified archive=%v, served the planted file=%v: %s",
				step, resp.StatusCode, bytes.Equal(body, tgz), bytes.Equal(body, bytes.Repeat([]byte("X"), len(tgz))), body)
		}
		if got := reg.tarballRequests.Load(); got != wantUpstream {
			t.Fatalf("%s: %d upstream tarball fetches, want %d", step, got, wantUpstream)
		}
		if cached, err := st.GetTarball(sha); err != nil || !bytes.Equal(cached, tgz) {
			t.Fatalf("%s: the CAS file does not hold the verified archive (err %v)", step, err)
		}
	}

	plant()
	get("cold request over a planted file", 1)
	plant()
	get("warm request over a damaged file", 2)
	get("warm request", 2)
}
