package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

func TestWarmDiskCacheEliminatesOSVAndPackumentRequestsAndPreservesSecurity(t *testing.T) {
	const pkg = "warm-cache-pkg"
	now := time.Now().UTC()
	tgz100 := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "module.exports = () => 1;\n"})
	tgz101 := buildTestTarball(t, pkg, "1.0.1", nil, map[string]string{"index.js": "module.exports = () => 2;\n"})
	tgz102 := buildTestTarball(t, pkg, "1.0.2", nil, map[string]string{"index.js": "module.exports = () => 3;\n"})
	sri100 := sriSHA512(tgz100)
	sri101 := sriSHA512(tgz101)
	sri102 := sriSHA512(tgz102)

	var (
		has102   atomic.Bool
		abbrReqs atomic.Int64
		fullReqs atomic.Int64
		tgzReqs  atomic.Int64
		authReqs atomic.Int64
	)

	npmHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + pkg:
			isAbbr := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "install-v1")
			if r.Header.Get("Authorization") != "" {
				authReqs.Add(1)
			} else if isAbbr {
				abbrReqs.Add(1)
			} else {
				fullReqs.Add(1)
			}
			etag := `W/"warm-v1"`
			if has102.Load() {
				etag = `W/"warm-v2"`
			}
			if r.Header.Get("If-None-Match") == etag {
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			if isAbbr {
				w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
			} else {
				w.Header().Set("Content-Type", "application/json")
			}
			latest := "1.0.1"
			versions := map[string]any{
				"1.0.0": map[string]any{
					"name": pkg, "version": "1.0.0",
					"dist": map[string]string{
						"tarball":   "https://registry.npmjs.org/" + pkg + "/-/" + pkg + "-1.0.0.tgz",
						"integrity": sri100,
					},
				},
				"1.0.1": map[string]any{
					"name": pkg, "version": "1.0.1",
					"dist": map[string]string{
						"tarball":   "https://registry.npmjs.org/" + pkg + "/-/" + pkg + "-1.0.1.tgz",
						"integrity": sri101,
					},
				},
			}
			times := map[string]string{
				"1.0.0": now.Add(-60 * 24 * time.Hour).Format(time.RFC3339),
				"1.0.1": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
			}
			if has102.Load() {
				latest = "1.0.2"
				versions["1.0.2"] = map[string]any{
					"name": pkg, "version": "1.0.2",
					"dist": map[string]string{
						"tarball":   "https://registry.npmjs.org/" + pkg + "/-/" + pkg + "-1.0.2.tgz",
						"integrity": sri102,
					},
				}
				times["1.0.2"] = now.Add(-5 * time.Minute).Format(time.RFC3339)
			}
			doc := map[string]any{
				"name":      pkg,
				"dist-tags": map[string]string{"latest": latest},
				"versions":  versions,
			}
			if !isAbbr {
				doc["time"] = times
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/" + pkg + "/-/" + pkg + "-1.0.0.tgz":
			tgzReqs.Add(1)
			_, _ = w.Write(tgz100)
		case "/" + pkg + "/-/" + pkg + "-1.0.1.tgz":
			tgzReqs.Add(1)
			_, _ = w.Write(tgz101)
		case "/" + pkg + "/-/" + pkg + "-1.0.2.tgz":
			tgzReqs.Add(1)
			_, _ = w.Write(tgz102)
		default:
			http.NotFound(w, r)
		}
	})

	mockClient := &http.Client{
		Transport: mockHostRoundTripper{
			hosts: map[string]http.Handler{"registry.npmjs.org": npmHandler},
		},
	}

	fake := newFakeOSV(t)
	dataDir := t.TempDir()

	newWarmServer := func() (*Server, *store.Store, *httptest.Server) {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		osvClient := osv.NewClient(osv.Options{
			BaseURL:   fake.srv.URL,
			Timeout:   2 * time.Second,
			CacheTTL:  10 * time.Minute,
			DiskCache: st,
		})
		opts, err := policy.OptionsForProfile(policy.ProfileBalanced)
		if err != nil {
			t.Fatal(err)
		}
		opts.OSVClient = osvClient
		srv, err := NewServer(Config{
			UpstreamURL:      "https://registry.npmjs.org",
			HTTPClient:       mockClient,
			Store:            st,
			Engine:           policy.NewEngine(opts),
			OSVClient:        osvClient,
			PackumentDiskTTL: 30 * time.Second,
			FailMode:         FailClosed,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		t.Cleanup(func() {
			ts.Close()
			_ = srv.Shutdown(context.Background())
		})
		return srv, st, ts
	}

	// 1. Cold process populates CAS, disk packument cache (abbr + meta), and disk OSV cache on shutdown.
	srv1, _, ts1 := newWarmServer()
	reqAbbr, _ := http.NewRequest(http.MethodGet, ts1.URL+"/"+pkg, nil)
	reqAbbr.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp, err := http.DefaultClient.Do(reqAbbr)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cold abbrev packument failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	resp, err = http.Get(ts1.URL + "/" + pkg + "/-/" + pkg + "-1.0.1.tgz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cold tarball 1.0.1 failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if err := srv1.Shutdown(context.Background()); err != nil {
		t.Fatalf("srv1.Shutdown: %v", err)
	}
	ts1.Close()

	if abbrReqs.Load() != 1 || fullReqs.Load() != 1 {
		t.Fatalf("expected 1 abbr + 1 full upstream packument on cold run, got abbr=%d full=%d", abbrReqs.Load(), fullReqs.Load())
	}
	coldOSVQueries := fake.queriesFor(pkg, "1.0.1") + fake.queriesFor(pkg, "1.0.0")
	if coldOSVQueries < 2 {
		t.Fatalf("expected cold OSV queries for target + baseline, got %d", coldOSVQueries)
	}

	// 2. Warm second process (empty in-memory caches, different baseURL) serves with
	//    0 upstream packument fetches, 0 tarball fetches, and 0 OSV HTTP requests.
	abbrBefore := abbrReqs.Load()
	fullBefore := fullReqs.Load()
	tgzBefore := tgzReqs.Load()
	osvTargetBefore := fake.queriesFor(pkg, "1.0.1")
	osvBaseBefore := fake.queriesFor(pkg, "1.0.0")

	srv2, _, ts2 := newWarmServer()
	reqAbbr2, _ := http.NewRequest(http.MethodGet, ts2.URL+"/"+pkg, nil)
	reqAbbr2.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp2, err := http.DefaultClient.Do(reqAbbr2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("warm abbrev packument failed: err=%v resp=%v", err, resp2)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if got := resp2.Header.Get("X-Douse-Packument-Cache"); got != "HIT" {
		t.Fatalf("expected X-Douse-Packument-Cache=HIT on warm disk packument, got %q", got)
	}
	if !strings.Contains(string(body2), ts2.URL+"/"+pkg+"/-/"+pkg+"-1.0.1.tgz") {
		t.Fatalf("warm disk packument did not rewrite tarball URL to process 2 baseURL %s", ts2.URL)
	}

	respTgz2, err := http.Get(ts2.URL + "/" + pkg + "/-/" + pkg + "-1.0.1.tgz")
	if err != nil || respTgz2.StatusCode != http.StatusOK {
		t.Fatalf("warm tarball 1.0.1 failed: err=%v resp=%v", err, respTgz2)
	}
	_, _ = io.ReadAll(respTgz2.Body)
	_ = respTgz2.Body.Close()

	if abbrReqs.Load() != abbrBefore || fullReqs.Load() != fullBefore || tgzReqs.Load() != tgzBefore {
		t.Fatalf("warm run made unexpected upstream requests: abbr +%d, full +%d, tgz +%d",
			abbrReqs.Load()-abbrBefore, fullReqs.Load()-fullBefore, tgzReqs.Load()-tgzBefore)
	}
	if fake.queriesFor(pkg, "1.0.1") != osvTargetBefore || fake.queriesFor(pkg, "1.0.0") != osvBaseBefore {
		t.Fatalf("warm run made unexpected OSV HTTP queries: target +%d, base +%d",
			fake.queriesFor(pkg, "1.0.1")-osvTargetBefore, fake.queriesFor(pkg, "1.0.0")-osvBaseBefore)
	}
	tel := srv2.Telemetry()
	if tel.PackumentDiskHits < 2 || tel.PackumentUpstreamFetches != 0 || tel.SecurityPackumentFetches != 0 || tel.OSVHTTPRequests != 0 || tel.OSVCacheHits < 2 {
		t.Fatalf("unexpected warm telemetry: %+v", tel)
	}

	// 3. Authenticated request must NEVER use disk packument cache.
	reqAuth, _ := http.NewRequest(http.MethodGet, ts2.URL+"/"+pkg, nil)
	reqAuth.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	reqAuth.Header.Set("Authorization", "Bearer secret-token")
	respAuth, err := http.DefaultClient.Do(reqAuth)
	if err != nil || respAuth.StatusCode != http.StatusOK {
		t.Fatalf("authenticated packument failed: err=%v resp=%v", err, respAuth)
	}
	_, _ = io.ReadAll(respAuth.Body)
	_ = respAuth.Body.Close()
	if authReqs.Load() != 1 {
		t.Fatalf("authenticated request must hit upstream directly, authReqs=%d", authReqs.Load())
	}

	// 4. Newly published version 1.0.2 missing from fresh disk security packument
	//    must trigger live revalidation rather than returning 404.
	has102.Store(true)
	resp102, err := http.Get(ts2.URL + "/" + pkg + "/-/" + pkg + "-1.0.2.tgz")
	if err != nil || resp102.StatusCode != http.StatusOK {
		t.Fatalf("expected live revalidation for newly published 1.0.2, got err=%v status=%v", err, resp102)
	}
	_, _ = io.ReadAll(resp102.Body)
	_ = resp102.Body.Close()
	if fullReqs.Load() != fullBefore+1 {
		t.Fatalf("expected 1 live full packument revalidation for 1.0.2, fullReqs=%d", fullReqs.Load())
	}

	// 5. Live quarantine rewrite STILL applies on a fresh disk abbreviated packument hit.
	srv3, st3, ts3 := newWarmServer()
	if err := st3.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           pkg,
		Version:           "1.0.1",
		SHA512:            store.SHA512Hex(tgz101),
		State:             model.TrustQuarantined,
		Quarantined:       true,
		Reason:            "OSV malware advisory MAL-2026-88888",
		MalwareAdvisories: []string{"MAL-2026-88888"},
		OSVStatus:         model.OSVAnswered,
		UpdatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutDecisionAfterOSVAnswer: %v", err)
	}
	abbrBefore3 := abbrReqs.Load()
	reqAbbr3, _ := http.NewRequest(http.MethodGet, ts3.URL+"/"+pkg, nil)
	reqAbbr3.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	resp3, err := http.DefaultClient.Do(reqAbbr3)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("srv3 abbrev packument failed: err=%v resp=%v", err, resp3)
	}
	var doc3 struct {
		DistTags map[string]string `json:"dist-tags"`
	}
	if err := json.NewDecoder(resp3.Body).Decode(&doc3); err != nil {
		t.Fatalf("decode srv3 packument: %v", err)
	}
	_ = resp3.Body.Close()
	if abbrReqs.Load() != abbrBefore3 {
		t.Fatalf("expected 0 upstream abbrev fetches on srv3 disk hit, got +%d", abbrReqs.Load()-abbrBefore3)
	}
	if doc3.DistTags["latest"] != "1.0.0" {
		t.Fatalf("warm disk packument must still rewrite dist-tags.latest away from malware-marked 1.0.1, got %q", doc3.DistTags["latest"])
	}
	_ = srv3
}

// Regression test: a stale clean OSV disk cache entry written before a malware
// advisory was recorded in decisions.json MUST NEVER clear the malware mark,
// whether OSV is reachable (flagging the version) or unreachable (outage).
func TestStaleDiskOSVCacheNeverClearsMalwareMark(t *testing.T) {
	const pkg = "stale-osv-mark"
	reg, tgz := sameCodeRegistry(t, pkg)
	fake := newFakeOSV(t)
	dataDir := t.TempDir()

	// 1. Process 1 observes pkg@1.0.1 as clean and flushes the clean OSV answer to disk.
	st1, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	osv1 := osv.NewClient(osv.Options{
		BaseURL:   fake.srv.URL,
		Timeout:   time.Second,
		CacheTTL:  10 * time.Minute,
		DiskCache: st1,
	})
	srv1, _, ts1 := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, osv1, func(cfg *Config) { cfg.Store = st1 })
	if out := getTarball(t, ts1, pkg, "1.0.1"); out.status != http.StatusOK {
		t.Fatalf("precondition: clean 1.0.1 got %d", out.status)
	}
	if err := srv1.Shutdown(context.Background()); err != nil {
		t.Fatalf("srv1.Shutdown: %v", err)
	}
	ts1.Close()

	// 2. Another process records a malware advisory for pkg@1.0.1 in decisions.json.
	if err := st1.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           pkg,
		Version:           "1.0.1",
		SHA512:            store.SHA512Hex(tgz["1.0.1"]),
		State:             model.TrustQuarantined,
		Quarantined:       true,
		Reason:            "OSV malware advisory " + testMalwareID,
		MalwareAdvisories: []string{testMalwareID},
		OSVStatus:         model.OSVAnswered,
		UpdatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 3a. Process 2 starts while OSV is down: MUST bypass stale clean disk cache
	//     and keep the recorded malware quarantine instead of clearing it!
	fake.setFailing(true)
	st2, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	osv2 := osv.NewClient(osv.Options{
		BaseURL:   fake.srv.URL,
		Timeout:   time.Second,
		CacheTTL:  10 * time.Minute,
		DiskCache: st2,
	})
	_, _, ts2 := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, osv2, func(cfg *Config) { cfg.Store = st2 })
	assertMalwareKept(t, getTarball(t, ts2, pkg, "1.0.1"), model.OSVUnavailable)
	assertMalwareRecorded(t, st2, pkg, "1.0.1")
	ts2.Close()

	// 3b. Process 3 starts while OSV is live and flagging 1.0.1: MUST bypass stale
	//     clean disk cache via LookupFresh and quarantine with MAL-*.
	fake.setFailing(false)
	fake.flag(pkg, "1.0.1")
	st3, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	osv3 := osv.NewClient(osv.Options{
		BaseURL:   fake.srv.URL,
		Timeout:   time.Second,
		CacheTTL:  10 * time.Minute,
		DiskCache: st3,
	})
	_, _, ts3 := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, osv3, func(cfg *Config) { cfg.Store = st3 })
	assertMalwareBlocked(t, getTarball(t, ts3, pkg, "1.0.1"))
	assertMalwareRecorded(t, st3, pkg, "1.0.1")
}
