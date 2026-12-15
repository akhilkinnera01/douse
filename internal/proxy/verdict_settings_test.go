package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

// verdictFixture serves one aged release of one package and an OSV endpoint
// whose answer the test can flip to a malware advisory.
type verdictFixture struct {
	pkg, version string
	tarball      []byte
	sha512Hex    string
	upstream     *httptest.Server
	osv          *httptest.Server
	osvMalware   atomic.Bool
	dataDir      string
}

func newVerdictFixture(t *testing.T, pkg string) *verdictFixture {
	t.Helper()
	f := &verdictFixture{pkg: pkg, version: "1.0.0", dataDir: t.TempDir()}
	f.tarball = buildTestTarball(t, pkg, f.version, nil, map[string]string{
		"index.js": "module.exports = () => 42;\n",
	})
	sri := sriSHA512(f.tarball)
	f.sha512Hex = parseSHA512FromSRI(sri)
	f.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + pkg:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":%q},"time":{%q:"2020-01-01T00:00:00Z"},"versions":{%q:{"name":%q,"version":%q,"dist":{"tarball":"%s/%s/-/%s-%s.tgz","integrity":%q}}}}`,
				pkg, f.version, f.version, f.version, pkg, f.version, f.upstream.URL, pkg, pkg, f.version, sri)
		case "/" + pkg + "/-/" + pkg + "-" + f.version + ".tgz":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(f.tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.upstream.Close)
	f.osv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if f.osvMalware.Load() {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-0001","summary":"malicious code"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(f.osv.Close)
	return f
}

// server opens the fixture's data directory under the given policy. With
// osvOn false it runs without OSV, like --osv=false. Each tweak changes the
// proxy configuration before the server is built.
func (f *verdictFixture) server(t *testing.T, profile policy.Profile, osvOn bool, mutate func(*policy.Options), tweaks ...func(*Config)) *Server {
	t.Helper()
	st, err := store.New(f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var client *osv.Client
	if osvOn {
		client = osv.NewClient(osv.Options{BaseURL: f.osv.URL})
	}
	opts, err := policy.OptionsForProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	opts.OSVClient = client
	if mutate != nil {
		mutate(&opts)
	}
	cfg := Config{
		UpstreamURL:          f.upstream.URL,
		Store:                st,
		Engine:               policy.NewEngine(opts),
		OSVClient:            client,
		AllowPrivateUpstream: true,
		TrackRunSummary:      true,
	}
	for _, tweak := range tweaks {
		tweak(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// fetch requests the fixture's tarball through srv and returns the status.
func (f *verdictFixture) fetch(t *testing.T, srv *Server) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+f.pkg+"/-/"+f.pkg+"-"+f.version+".tgz", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w.Code
}

func (f *verdictFixture) record(t *testing.T, srv *Server) *model.DecisionRecord {
	t.Helper()
	rec, err := srv.cfg.Store.GetDecision(f.pkg, f.version)
	if err != nil {
		t.Fatalf("no verdict on record for %s@%s: %v", f.pkg, f.version, err)
	}
	return rec
}

func TestDurableVerdictRecordsItsSettings(t *testing.T) {
	f := newVerdictFixture(t, "settings-demo")

	balanced := f.server(t, policy.ProfileBalanced, true, nil)
	if code := f.fetch(t, balanced); code != http.StatusOK {
		t.Fatalf("cold fetch status %d", code)
	}
	rec := f.record(t, balanced)
	if rec.PolicyDigest == "" || rec.PolicyDigest != balanced.PolicyDigest() {
		t.Fatalf("verdict records digest %q, want this server's %q", rec.PolicyDigest, balanced.PolicyDigest())
	}
	if rec.AnalyzerVersion != capability.AnalyzerVersion {
		t.Fatalf("verdict records analyzer revision %d, want %d", rec.AnalyzerVersion, capability.AnalyzerVersion)
	}
	if rec.OSVStatus != model.OSVAnswered {
		t.Fatalf("verdict records OSV status %q, want %q", rec.OSVStatus, model.OSVAnswered)
	}
	if rec.SHA512 != f.sha512Hex || rec.State != model.TrustAdmitted {
		t.Fatalf("unexpected verdict %+v", rec)
	}

	// The same verdict reached on a warm hit under another policy must be
	// written again, so the record names the settings of the latest verdict.
	strict := f.server(t, policy.ProfileStrict, true, nil)
	if strict.PolicyDigest() == balanced.PolicyDigest() {
		t.Fatal("strict and balanced must not share a digest")
	}
	if code := f.fetch(t, strict); code != http.StatusOK {
		t.Fatalf("warm fetch under strict status %d", code)
	}
	if rec := f.record(t, strict); rec.PolicyDigest != strict.PolicyDigest() {
		t.Fatalf("warm verdict under strict left digest %q on record, want %q", rec.PolicyDigest, strict.PolicyDigest())
	}

	// A verdict reached with OSV off says so.
	noOSV := f.server(t, policy.ProfileStrict, false, nil)
	if code := f.fetch(t, noOSV); code != http.StatusOK {
		t.Fatalf("warm fetch without OSV status %d", code)
	}
	if rec := f.record(t, noOSV); rec.OSVStatus != model.OSVDisabled {
		t.Fatalf("verdict without OSV records %q, want %q", rec.OSVStatus, model.OSVDisabled)
	}

	// The blocklist is checked live, so it does not change the digest; the
	// fail mode and the missing publish time setting, which change
	// verdicts, do.
	blocked := f.server(t, policy.ProfileStrict, false, func(o *policy.Options) {
		o.BlockedPackages = []string{"some-other-pkg"}
	})
	if blocked.PolicyDigest() != noOSV.PolicyDigest() {
		t.Fatal("a blocklist entry must not change the verdict digest")
	}
	own := verdictSettingsDigest(noOSV.cfg.Engine, FailClosed, false)
	if !strings.EqualFold(noOSV.PolicyDigest(), own) {
		t.Fatal("PolicyDigest must be the digest of the server's own settings")
	}
	if verdictSettingsDigest(noOSV.cfg.Engine, FailClosed, true) == own {
		t.Fatal("allowing missing publish timestamps must change the verdict digest")
	}
	if verdictSettingsDigest(noOSV.cfg.Engine, FailOpen, false) == own {
		t.Fatal("the fail mode must change the verdict digest")
	}
}
