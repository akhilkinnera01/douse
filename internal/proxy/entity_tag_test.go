package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/store"
)

func TestSameEntityTag(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{`"abc"`, `"abc"`, true},
		{`W/"abc"`, `"abc"`, true},
		{`"abc"`, `W/"abc"`, true},
		{`W/"abc"`, `W/"abc"`, true},
		{` W/"abc" `, `"abc"`, true},
		{`"abc"`, `"abd"`, false},
		{`W/"abc"`, `W/"abd"`, false},
		// The weak indicator is case-sensitive.
		{`w/"abc"`, `"abc"`, false},
		{`"abc"`, `abc`, false},
		{"", `"abc"`, false},
		{`"abc"`, "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		if got := sameEntityTag(tc.a, tc.b); got != tc.want {
			t.Errorf("sameEntityTag(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestRevalidationKeepsDiskEntryWhenOnlyTagWeaknessDiffers replays what the
// public registry does: a compressed 200 carries W/"x" and the 304 for it
// carries "x". The disk entries written from the 200 must survive the 304
// untouched on both packument paths, while a 304 that names another tag is
// still stored.
func TestRevalidationKeepsDiskEntryWhenOnlyTagWeaknessDiffers(t *testing.T) {
	const pkg = "etag-pack"
	tgz := buildTestTarball(t, pkg, "1.0.0", nil, map[string]string{"index.js": "exports.v=1;\n"})
	published := time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)

	// notModifiedTag returns the tag a 304 carries for the tag a 200 sent.
	var renameOn304 atomic.Bool
	notModifiedTag := func(tag string) string {
		strong := strings.TrimPrefix(tag, "W/")
		if renameOn304.Load() {
			return strings.TrimSuffix(strong, `"`) + `-moved"`
		}
		return strong
	}
	var full200s, full304s, abbr200s, abbr304s atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + pkg:
			isAbbr := strings.Contains(r.Header.Get("Accept"), "install-v1")
			tag := `W/"full-1"`
			if isAbbr {
				tag = `W/"abbr-1"`
			}
			if inm := r.Header.Get("If-None-Match"); inm != "" && sameEntityTag(inm, tag) {
				if isAbbr {
					abbr304s.Add(1)
				} else {
					full304s.Add(1)
				}
				w.Header().Set("ETag", notModifiedTag(tag))
				w.WriteHeader(http.StatusNotModified)
				return
			}
			doc := map[string]any{
				"name":      pkg,
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"versions": map[string]any{
					"1.0.0": map[string]any{
						"name":    pkg,
						"version": "1.0.0",
						"dist": map[string]string{
							"tarball":   "https://registry.npmjs.org/" + pkg + "/-/" + pkg + "-1.0.0.tgz",
							"integrity": sriSHA512(tgz),
						},
					},
				},
			}
			if isAbbr {
				abbr200s.Add(1)
				w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
			} else {
				full200s.Add(1)
				w.Header().Set("Content-Type", "application/json")
				doc["time"] = map[string]string{"1.0.0": published}
			}
			w.Header().Set("ETag", tag)
			_ = json.NewEncoder(w).Encode(doc)
		case "/" + pkg + "/-/" + pkg + "-1.0.0.tgz":
			_, _ = w.Write(tgz)
		default:
			http.NotFound(w, r)
		}
	})
	client := &http.Client{Transport: mockHostRoundTripper{hosts: map[string]http.Handler{"registry.npmjs.org": upstream}}}

	dataDir := t.TempDir()
	const origin = "https://registry.npmjs.org"
	// Each call is a new process sharing the data directory: its in-memory
	// caches start empty, so both packuments are revalidated from disk.
	install := func() {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{UpstreamURL: origin, HTTPClient: client, Store: st, FailMode: FailClosed})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		for _, req := range []struct{ path, accept string }{
			{"/" + pkg, "application/vnd.npm.install-v1+json"},
			{"/" + pkg + "/-/" + pkg + "-1.0.0.tgz", ""},
		} {
			r, _ := http.NewRequest(http.MethodGet, ts.URL+req.path, nil)
			if req.accept != "" {
				r.Header.Set("Accept", req.accept)
			}
			r.Header.Set("Npm-Auth-Type", "web")
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatalf("GET %s: %v", req.path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: HTTP %d", req.path, resp.StatusCode)
			}
		}
	}
	diskTags := func() (meta, abbr string) {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		mh, ok := st.PeekPackumentMetaHeader(origin, pkg, 0)
		if !ok {
			t.Fatal("security packument metadata missing from the disk cache")
		}
		ah, ok := st.PeekPackumentAbbrevHeader(origin, pkg, 0)
		if !ok {
			t.Fatal("abbreviated packument missing from the disk cache")
		}
		return mh.ETag, ah.ETag
	}
	cacheFiles := func() map[string][]byte {
		t.Helper()
		files := map[string][]byte{}
		root := filepath.Join(dataDir, "packuments")
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files[p] = b
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return files
	}

	install()
	if full200s.Load() != 1 || abbr200s.Load() != 1 {
		t.Fatalf("cold install: full200=%d abbr200=%d, want 1 and 1", full200s.Load(), abbr200s.Load())
	}
	if meta, abbr := diskTags(); meta != `W/"full-1"` || abbr != `W/"abbr-1"` {
		t.Fatalf("cold install stored meta=%s abbr=%s, want the weak tags of the 200s", meta, abbr)
	}
	before := cacheFiles()

	install()
	if full304s.Load() != 1 || abbr304s.Load() != 1 || full200s.Load() != 1 || abbr200s.Load() != 1 {
		t.Fatalf("warm install: full200=%d full304=%d abbr200=%d abbr304=%d, want one 304 per path",
			full200s.Load(), full304s.Load(), abbr200s.Load(), abbr304s.Load())
	}
	after := cacheFiles()
	if len(after) != len(before) {
		t.Fatalf("revalidation changed the cache file set: %d files before, %d after", len(before), len(after))
	}
	for p, b := range before {
		if !bytes.Equal(after[p], b) {
			t.Fatalf("revalidation rewrote %s although the 304 named the same tag", p)
		}
	}

	// A 304 that names another tag is still stored, so the next request
	// revalidates with the tag the registry now uses.
	renameOn304.Store(true)
	install()
	if meta, abbr := diskTags(); meta != `"full-1-moved"` || abbr != `"abbr-1-moved"` {
		t.Fatalf("after a 304 with a new tag the disk holds meta=%s abbr=%s, want the new tags", meta, abbr)
	}
}
