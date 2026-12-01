package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClient_QueryNPM_AndTTLCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/query" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req queryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Package.Ecosystem != "npm" || req.Package.Name != "lodash" || req.Version != "4.17.20" {
			t.Errorf("unexpected payload: %+v", req)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"vulns": [
				{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"]},
				{"id": "CVE-2020-28500"},
				{"id": "GHSA-dup", "aliases": ["CVE-2021-23337"]}
			]
		}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	client := NewClient(Options{
		BaseURL:  srv.URL,
		Timeout:  500 * time.Millisecond,
		CacheTTL: 5 * time.Minute,
	})
	client.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cves, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cves) != 2 || cves[0] != "CVE-2021-23337" || cves[1] != "CVE-2020-28500" {
		t.Fatalf("unexpected cves: %v", cves)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}

	// Mutating returned slice must not corrupt cached entry.
	cves[0] = "MUTATED"

	// Second call within TTL must hit cache, not server.
	cves2, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected cached error: %v", err)
	}
	if cves2[0] != "CVE-2021-23337" {
		t.Fatalf("cache was mutated: %v", cves2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (1 server hit total), got %d", hits.Load())
	}

	// Advance clock past CacheTTL; third call must re-query server.
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()

	cves3, err := client.QueryNPM(context.Background(), "lodash", "4.17.20")
	if err != nil {
		t.Fatalf("unexpected post-TTL error: %v", err)
	}
	if len(cves3) != 2 || hits.Load() != 2 {
		t.Fatalf("expected re-fetch after TTL expiration; hits=%d, cves=%v", hits.Load(), cves3)
	}
}

func TestClient_FailOpenOnTimeoutAndOffline(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
			_, _ = w.Write([]byte(`{"vulns":[]}`))
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	client := NewClient(Options{
		BaseURL: slowSrv.URL,
		Timeout: 30 * time.Millisecond,
	})

	start := time.Now()
	cves, err := client.QueryNPM(context.Background(), "express", "4.19.0")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if cves != nil {
		t.Fatalf("expected nil CVEs on timeout fail-open, got %v", cves)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected bounded timeout near 30ms, took %v", elapsed)
	}

	// Non-200 status also fails open without caching failure.
	var errHits atomic.Int32
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if errHits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2026-9999"}]}`))
	}))
	defer errSrv.Close()

	client2 := NewClient(Options{BaseURL: errSrv.URL, Timeout: time.Second})
	if cves, err := client2.QueryNPM(context.Background(), "axios", "1.7.0"); err == nil || cves != nil {
		t.Fatalf("expected fail-open on 503, got cves=%v err=%v", cves, err)
	}
	cves, err = client2.QueryNPM(context.Background(), "axios", "1.7.0")
	if err != nil || len(cves) != 1 || cves[0] != "CVE-2026-9999" {
		t.Fatalf("expected transient error not to be cached, got cves=%v err=%v", cves, err)
	}
}

func TestClient_ConcurrentQueries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pkg := "zod"
			if idx%2 == 0 {
				pkg = "chalk"
			}
			cves, err := client.QueryNPM(context.Background(), pkg, "1.0.0")
			if err != nil || len(cves) != 0 {
				t.Errorf("concurrent query failed: cves=%v err=%v", cves, err)
			}
		}(i)
	}
	wg.Wait()
}

// split decodes an OSV response body and splits it as Lookup does.
func split(t *testing.T, body string) Advisories {
	t.Helper()
	var parsed queryResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	var adv Advisories
	adv.addPage(parsed, make(map[string]struct{}))
	return adv
}

func equalAdvisories(a, b Advisories) bool {
	return equalStrings(a.Malware, b.Malware) && equalStrings(a.Vulns, b.Vulns) &&
		a.MalwareOmitted == b.MalwareOmitted && a.VulnsOmitted == b.VulnsOmitted
}

func TestSplitAdvisories_MalwareAliasWinsAnywhere(t *testing.T) {
	cases := []struct {
		name string
		body string
		want Advisories
	}{
		{
			name: "cve alias listed before mal alias",
			body: `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2025-0001","MAL-2025-99999"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-99999"}},
		},
		{
			name: "mal alias listed first",
			body: `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["MAL-2025-99999","CVE-2025-0001"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-99999"}},
		},
		{
			name: "cve record id with a mal alias",
			body: `{"vulns":[{"id":"CVE-2025-0002","aliases":["GHSA-dddd-eeee-ffff","MAL-2025-88888"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-88888"}},
		},
		{
			name: "mal record id is kept over its own aliases",
			body: `{"vulns":[{"id":"MAL-2025-77777","aliases":["MAL-2025-00001","CVE-2025-0009"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-77777"}},
		},
		{
			name: "first mal alias wins when there are several",
			body: `{"vulns":[{"id":"GHSA-pppp-qqqq-rrrr","aliases":["CVE-2025-0004","MAL-2025-66666","MAL-2025-11111"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-66666"}},
		},
		{
			name: "cve alias used when there is no mal alias",
			body: `{"vulns":[{"id":"GHSA-jjjj-kkkk-llll","aliases":["GHSA-other","CVE-2025-0003"]}]}`,
			want: Advisories{Vulns: []string{"CVE-2025-0003"}},
		},
		{
			name: "record id kept when no alias is a cve or mal id",
			body: `{"vulns":[{"id":"GHSA-mmmm-nnnn-oooo","aliases":["PYSEC-2025-1"]}]}`,
			want: Advisories{Vulns: []string{"GHSA-mmmm-nnnn-oooo"}},
		},
		{
			name: "response order kept and duplicates dropped",
			body: `{"vulns":[
				{"id":"GHSA-1","aliases":["CVE-2025-0010"]},
				{"id":"GHSA-2","aliases":["CVE-2025-0011","MAL-2025-55555"]},
				{"id":"CVE-2025-0010"},
				{"id":"MAL-2025-55555"},
				{"id":"GHSA-3"}
			]}`,
			want: Advisories{Malware: []string{"MAL-2025-55555"}, Vulns: []string{"CVE-2025-0010", "GHSA-3"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := split(t, tc.body)
			if !equalAdvisories(got, tc.want) {
				t.Fatalf("splitAdvisories = %+v, want %+v", got, tc.want)
			}
			// The same response must always produce the same lists.
			if again := split(t, tc.body); !equalAdvisories(again, got) {
				t.Fatalf("splitAdvisories not deterministic: %+v then %+v", got, again)
			}
		})
	}
}

// OSV writes ID prefixes in upper case, but nothing enforces it, and a
// malware record must not pass for a vulnerability, or for nothing, because
// its prefix is written in another case.
func TestSplitAdvisories_PrefixesIgnoreCase(t *testing.T) {
	cases := []struct {
		name string
		body string
		want Advisories
	}{
		{
			name: "lowercase mal record id",
			body: `{"vulns":[{"id":"mal-2025-12345"}]}`,
			want: Advisories{Malware: []string{"mal-2025-12345"}},
		},
		{
			name: "mixed-case mal alias behind a cve alias",
			body: `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2025-0001","Mal-2025-23456"]}]}`,
			want: Advisories{Malware: []string{"Mal-2025-23456"}},
		},
		{
			name: "lowercase cve alias",
			body: `{"vulns":[{"id":"GHSA-dddd-eeee-ffff","aliases":["cve-2025-0002"]}]}`,
			want: Advisories{Vulns: []string{"cve-2025-0002"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := split(t, tc.body); !equalAdvisories(got, tc.want) {
				t.Fatalf("splitAdvisories = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// An advisory ID ends up in quarantine reasons, 403 bodies and the audit log,
// so only IDs shaped like OSV IDs are listed. A record with no such ID is
// counted instead, and one with a MAL- ID stays a malware advisory, so a
// malformed ID never makes a malicious version look clean.
func TestSplitAdvisories_ListsOnlyValidIDs(t *testing.T) {
	longest := "GHSA-" + strings.Repeat("a", maxIDLength-len("GHSA-"))
	cases := []struct {
		name string
		body string
		want Advisories
	}{
		{
			name: "control characters in a malware ID",
			body: `{"vulns":[{"id":"MAL-2025-\u001b[2J\u001b[31mEVIL\nSecond line"}]}`,
			want: Advisories{MalwareOmitted: 1},
		},
		{
			name: "non-ASCII text",
			body: `{"vulns":[{"id":"CVE-2025-1\u00b5s"}]}`,
			want: Advisories{VulnsOmitted: 1},
		},
		{
			name: "space inside an ID",
			body: `{"vulns":[{"id":"GHSA-aaaa bbbb"}]}`,
			want: Advisories{VulnsOmitted: 1},
		},
		{
			name: "64 bytes is the longest ID listed",
			body: `{"vulns":[{"id":"` + longest + `"},{"id":"` + longest + `b"}]}`,
			want: Advisories{Vulns: []string{longest}, VulnsOmitted: 1},
		},
		{
			name: "dots, underscores and colons are allowed",
			body: `{"vulns":[{"id":"RHSA-2024:1234"},{"id":"PYSEC-2021.1_x"}]}`,
			want: Advisories{Vulns: []string{"RHSA-2024:1234", "PYSEC-2021.1_x"}},
		},
		{
			name: "valid mal alias stands in for an invalid mal record id",
			body: `{"vulns":[{"id":"MAL-2025-\u0000","aliases":["CVE-2025-0001","MAL-2025-12345"]}]}`,
			want: Advisories{Malware: []string{"MAL-2025-12345"}},
		},
		{
			name: "invalid mal alias keeps the record a malware advisory",
			body: `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2025-0001","MAL-2025-\u001b"]}]}`,
			want: Advisories{MalwareOmitted: 1},
		},
		{
			name: "valid cve alias stands in for an invalid cve record id",
			body: `{"vulns":[{"id":"CVE-2025-\u0007","aliases":["CVE-2025-0002"]}]}`,
			want: Advisories{Vulns: []string{"CVE-2025-0002"}},
		},
		{
			name: "record with nothing to count is skipped",
			body: `{"vulns":[{"id":" ","aliases":["GHSA-only"]}]}`,
			want: Advisories{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := split(t, tc.body); !equalAdvisories(got, tc.want) {
				t.Fatalf("splitAdvisories = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSplitAdvisories_CapsEachListAndCountsTheRest(t *testing.T) {
	var records []string
	var wantMalware, wantVulns []string
	for i := 0; i < MaxListedIDs+8; i++ {
		mal, vuln := fmt.Sprintf("MAL-2025-%d", i), fmt.Sprintf("GHSA-%04d", i)
		records = append(records, `{"id":"`+mal+`"}`, `{"id":"`+vuln+`"}`)
		if i < MaxListedIDs {
			wantMalware = append(wantMalware, mal)
			wantVulns = append(wantVulns, vuln)
		}
	}
	// Repeats of a listed ID and of an ID past the cap are not counted again.
	records = append(records, `{"id":"MAL-2025-0"}`, fmt.Sprintf(`{"id":"MAL-2025-%d"}`, MaxListedIDs+7))
	got := split(t, `{"vulns":[`+strings.Join(records, ",")+`]}`)
	want := Advisories{Malware: wantMalware, Vulns: wantVulns, MalwareOmitted: 8, VulnsOmitted: 8}
	if !equalAdvisories(got, want) {
		t.Fatalf("splitAdvisories = %+v, want %+v", got, want)
	}
}

func TestClient_HasMalwareAdvisory_FindsMalAliasListedAfterCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-wxyz-wxyz-wxyz","aliases":["CVE-2025-0005","MAL-2025-99999"]}]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	id, found, err := client.HasMalwareAdvisory(context.Background(), "evil-pkg", "1.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !found || id != "MAL-2025-99999" {
		t.Fatalf("HasMalwareAdvisory = (%q, %v), want (MAL-2025-99999, true)", id, found)
	}
}

func TestClient_HasMalwareAdvisory_ReportsUnlistableMalware(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2025-\u001b[31mEVIL"},{"id":"CVE-2025-0001"}]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	for i := 0; i < 2; i++ { // the second answer comes from the cache
		adv, err := client.Lookup(context.Background(), "evil-pkg", "1.0.0")
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		want := Advisories{Vulns: []string{"CVE-2025-0001"}, MalwareOmitted: 1}
		if !equalAdvisories(adv, want) {
			t.Fatalf("Lookup #%d = %+v, want %+v", i+1, adv, want)
		}
	}
	id, found, err := client.HasMalwareAdvisory(context.Background(), "evil-pkg", "1.0.0")
	if err != nil || !found || id != InvalidIDLabel {
		t.Fatalf("HasMalwareAdvisory = (%q, %v, %v), want (%q, true, nil)", id, found, err, InvalidIDLabel)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one OSV request shared through the cache, got %d", hits.Load())
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestClient_Lookup_KeepsMalwareApartFromVulns(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[
			{"id":"GHSA-1111-2222-3333","aliases":["CVE-2025-0100"]},
			{"id":"MAL-2025-99999"},
			{"id":"GHSA-4444-5555-6666","aliases":["CVE-2025-0101","MAL-2025-12345"]},
			{"id":"CVE-2025-0102"}
		]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	adv, err := client.Lookup(context.Background(), "evil-pkg", "1.0.0")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if want := []string{"MAL-2025-99999", "MAL-2025-12345"}; !equalStrings(adv.Malware, want) {
		t.Fatalf("Malware = %v, want %v", adv.Malware, want)
	}
	if want := []string{"CVE-2025-0100", "CVE-2025-0102"}; !equalStrings(adv.Vulns, want) {
		t.Fatalf("Vulns = %v, want %v", adv.Vulns, want)
	}

	// Callers get copies: changing them must not change the cached answer.
	adv.Malware[0] = "MUTATED"
	adv.Vulns[0] = "MUTATED"

	vulns, err := client.QueryNPM(context.Background(), "evil-pkg", "1.0.0")
	if err != nil {
		t.Fatalf("QueryNPM: %v", err)
	}
	if want := []string{"CVE-2025-0100", "CVE-2025-0102"}; !equalStrings(vulns, want) {
		t.Fatalf("QueryNPM = %v, want only the vulnerability IDs %v", vulns, want)
	}
	id, found, err := client.HasMalwareAdvisory(context.Background(), "evil-pkg", "1.0.0")
	if err != nil || !found || id != "MAL-2025-99999" {
		t.Fatalf("HasMalwareAdvisory = (%q, %v, %v), want (MAL-2025-99999, true, nil)", id, found, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one OSV request shared through the cache, got %d", hits.Load())
	}
}

func TestClient_Lookup_FailureIsReportedAndNotCached(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2025-99999"}]}`))
	}))
	defer srv.Close()

	client := NewClient(Options{BaseURL: srv.URL, Timeout: time.Second})
	adv, err := client.Lookup(context.Background(), "evil-pkg", "1.0.0")
	if err == nil {
		t.Fatal("expected an error for HTTP 500")
	}
	if len(adv.Malware) != 0 || len(adv.Vulns) != 0 {
		t.Fatalf("expected empty advisories on failure, got %+v", adv)
	}
	adv, err = client.Lookup(context.Background(), "evil-pkg", "1.0.0")
	if err != nil || !equalStrings(adv.Malware, []string{"MAL-2025-99999"}) {
		t.Fatalf("expected the failure not to be cached, got %+v err=%v", adv, err)
	}
}

func TestLookupCollectsAndCachesCompletePages(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req queryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.Package.Name != "demo" || req.Version != "1.0" || req.Package.Ecosystem != "npm" {
			t.Errorf("unexpected query %+v", req)
		}
		calls.Add(1)
		switch req.PageToken {
		case "":
			fmt.Fprint(w, `{"next_page_token":"A"}`)
		case "A":
			fmt.Fprint(w, `{"vulns":[{"id":"CVE-2025-1"}],"next_page_token":"B"}`)
		case "B":
			fmt.Fprint(w, `{"vulns":[{"id":"CVE-2025-1"},{"id":"MAL-2025-2"}]}`)
		default:
			t.Errorf("unexpected token %q", req.PageToken)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	client := NewClient(Options{BaseURL: srv.URL})
	for range 2 {
		got, err := client.Lookup(t.Context(), "demo", "1.0")
		if err != nil || !equalStrings(got.Vulns, []string{"CVE-2025-1"}) || !equalStrings(got.Malware, []string{"MAL-2025-2"}) {
			t.Fatalf("lookup returned %+v, %v", got, err)
		}
	}
	if calls.Load() != 3 {
		t.Errorf("expected three page requests, got %d", calls.Load())
	}
}

func TestLookupIncompleteQueryIsNeverCached(t *testing.T) {
	for _, reason := range []string{"failed page", "repeated token", "oversize", "page limit"} {
		t.Run(reason, func(t *testing.T) {
			var starts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req queryRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
					return
				}
				if req.PageToken == "" {
					starts.Add(1)
					fmt.Fprint(w, `{"vulns":[{"id":"MAL-2025-1"}],"next_page_token":"1"}`)
					return
				}
				switch reason {
				case "failed page":
					w.WriteHeader(503)
				case "repeated token":
					fmt.Fprint(w, `{"next_page_token":"1"}`)
				case "oversize":
					fmt.Fprint(w, "{}"+strings.Repeat(" ", maxResponseBytes))
				case "page limit":
					fmt.Fprintf(w, `{"next_page_token":"%s1"}`, req.PageToken)
				}
			}))
			defer srv.Close()
			client := NewClient(Options{BaseURL: srv.URL})
			for range 2 {
				id, found, err := client.HasMalwareAdvisory(t.Context(), "demo", "1.0")
				if err == nil || !found || id != "MAL-2025-1" {
					t.Fatalf("partial lookup got %q, %t, %v", id, found, err)
				}
			}
			if starts.Load() != 2 {
				t.Errorf("expected two fresh lookups, got %d", starts.Load())
			}
		})
	}
}
