package lockdiff

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// TestAddedPrereleaseIsDiffedAgainstThePreviousPrerelease checks that an added
// prerelease is compared with the release that precedes it under SemVer, as
// the proxy compares it, and not with one that only a byte comparison of the
// identifiers puts before it. In each case the true predecessor lacks the
// network calls that the added version makes, so the added version must not
// ride the fast lane.
func TestAddedPrereleaseIsDiffedAgainstThePreviousPrerelease(t *testing.T) {
	withNet := `exports.get = (u) => fetch(u + "%d");`
	clean := `module.exports = (x) => x + %d;`
	type release struct {
		body string
		age  time.Duration
	}
	day := 24 * time.Hour
	tests := []struct {
		name     string
		target   string
		releases map[string]release
		wantPrev string
	}{
		{
			name:   "numeric identifiers",
			target: "2.0.0-rc.10",
			releases: map[string]release{
				"2.0.0-rc.1":  {withNet, 40 * day},
				"2.0.0-rc.2":  {clean, 30 * day},
				"2.0.0-rc.9":  {clean, 20 * day},
				"2.0.0-rc.10": {withNet, 4 * day},
			},
			wantPrev: "2.0.0-rc.9",
		},
		{
			// strconv.Atoi read "-1" as minus one, so beta.-1 looked older
			// than beta.0, but an identifier with a hyphen is alphanumeric
			// and sorts above every number.
			name:   "hyphen identifier",
			target: "1.0.0-beta.0",
			releases: map[string]release{
				"1.0.0-alpha.5": {clean, 40 * day},
				"1.0.0-beta.-1": {withNet, 10 * day},
				"1.0.0-beta.0":  {withNet, 4 * day},
			},
			wantPrev: "1.0.0-alpha.5",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := "prerelease-train"
			tarballs := map[string][]byte{}
			versions := map[string]any{}
			times := map[string]string{}
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/"+pkg {
					_ = json.NewEncoder(w).Encode(map[string]any{"name": pkg, "time": times, "versions": versions})
					return
				}
				if tgz, ok := tarballs[r.URL.Path]; ok {
					_, _ = w.Write(tgz)
					return
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()

			n := 0
			var head Entry
			for ver, rel := range tt.releases {
				n++
				tgz, sri := makeTarball(t, pkg, ver, map[string]string{"index.js": fmt.Sprintf(rel.body, n)}, nil)
				path := "/" + pkg + "/-/" + pkg + "-" + ver + ".tgz"
				tarballs[path] = tgz
				versions[ver] = map[string]any{"dist": map[string]string{"tarball": srv.URL + path, "integrity": sri}}
				times[ver] = time.Now().Add(-rel.age).UTC().Format(time.RFC3339)
				if ver == tt.target {
					head = Entry{Package: pkg, Version: ver, Resolved: srv.URL + path, Integrity: sri, SHA512: ParseIntegritySHA512(sri)}
				}
			}

			rep, err := Evaluate(context.Background(), Lockfile{LockfileVersion: 3}, Lockfile{Entries: []Entry{head}}, Options{
				RegistryURL: srv.URL,
				Profile:     policy.ProfileBalanced,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Items) != 1 {
				t.Fatalf("expected one item, got %+v", rep.Items)
			}
			item := rep.Items[0]
			if item.BaselineSource != "registry_aged_predecessor" || item.Change.PrevVersion != tt.wantPrev {
				t.Fatalf("%s was diffed against %q (%s), want %s", tt.target, item.Change.PrevVersion, item.BaselineSource, tt.wantPrev)
			}
			if item.Decision == model.DecisionAllowFastLane {
				t.Fatalf("%s fast-laned although %s makes no network calls", tt.target, tt.wantPrev)
			}
		})
	}
}
