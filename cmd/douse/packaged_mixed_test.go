package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

// Run against the extracted release executable on each native runner. The
// private name is synthetic. The token is generated separately on each runner.
func TestPackagedMixedRegistries(t *testing.T) {
	binary := os.Getenv("DOUSE_TEST_PACKAGED_BINARY")
	if binary == "" {
		t.Skip("requires packaged candidate")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("candidate path must be absolute")
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal(err)
	}
	const pkg = "@douse-fixture/private-demo"
	const privatePath = "/@douse-fixture/private-demo/-/private-demo-1.0.0.tgz"
	body, integrity := buildTestTarball(t, pkg, "1.0.0", nil, nil)
	token := rand.Text()
	var downloads atomic.Int32
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "authentication required", 401)
			return
		}
		switch r.URL.Path {
		case "/" + pkg:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":%q,"version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, pkg, pkg, "http://"+r.Host+privatePath, integrity)
		case privatePath:
			downloads.Add(1)
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()
	t.Setenv("DOUSE_FIXTURE_TOKEN", token)
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_userconfig", filepath.Join(t.TempDir(), "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_update_notifier", "false")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_ignore_scripts", "true")
	manifest := `{"name":"demo","version":"1.0.0","dependencies":{"semver":"7.7.2","@douse-fixture/private-demo":"1.0.0"}}`
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	run := func(exe string, args ...string) string {
		t.Helper()
		out, err := exec.Command(exe, args...).CombinedOutput()
		if strings.Contains(string(out), token) {
			t.Fatal("disposable credential appeared in command output")
		}
		if err != nil {
			t.Fatalf("%s: %v\n%s", filepath.Base(exe), err, out)
		}
		return string(out)
	}
	var lock string
	for _, scenario := range []string{"install", "ordinary-ci", "protected-ci"} {
		t.Chdir(t.TempDir())
		t.Setenv("npm_config_cache", t.TempDir())
		write("package.json", manifest)
		write(".npmrc", "@douse-fixture:registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken=${DOUSE_FIXTURE_TOKEN}\n")
		if scenario != "install" {
			write("package-lock.json", lock)
		}
		before := downloads.Load()
		if scenario == "ordinary-ci" {
			run(npm, "ci")
		} else {
			cmd := "ci"
			if scenario == "install" {
				cmd = "install"
			}
			store := t.TempDir()
			run(binary, "run", "--data-dir", store, "--", npm, cmd)
			var events []model.AuditEvent
			if err := json.Unmarshal([]byte(run(binary, "audit", "--data-dir", store, "--json")), &events); err != nil {
				t.Fatal(err)
			}
			publicInspected := false
			for _, e := range events {
				if e.Package == pkg {
					t.Fatal("explicit private scope unexpectedly traversed the default Douse proxy")
				}
				if e.Package == "semver" && e.NewVersion == "7.7.2" && (e.Decision == model.DecisionAllowFastLane || e.Decision == model.DecisionAllowWarn || e.Decision == model.DecisionAllowApproved) {
					publicInspected = true
				}
			}
			if !publicInspected {
				t.Fatal("missing public tarball inspection")
			}
		}
		if downloads.Load() <= before {
			t.Fatal("missing authenticated private download")
		}
		got := read("package-lock.json")
		if strings.Contains(got, token) {
			t.Fatal("credential persisted in lockfile")
		}
		var lf struct {
			Packages map[string]struct{ Version, Resolved, Integrity string }
		}
		if err := json.Unmarshal([]byte(got), &lf); err != nil {
			t.Fatal(err)
		}
		entry := lf.Packages["node_modules/"+pkg]
		if entry.Version != "1.0.0" || entry.Resolved != reg.URL+privatePath || entry.Integrity != integrity {
			t.Fatal("private registry binding changed")
		}
		if scenario == "install" {
			lock = got
			// With no scope mapping, this existing lockfile is the only
			// registry binding. An offline update must keep it byte-for-byte.
			if err := os.Remove(".npmrc"); err != nil {
				t.Fatal(err)
			}
			run(binary, "run", "--data-dir", t.TempDir(), "--", npm, "install", "--offline", "--package-lock-only")
			if read("package-lock.json") != lock {
				t.Fatal("offline update changed the mixed lockfile")
			}
		} else if lock != got {
			t.Fatal("clean reinstall modified the lockfile")
		}
	}
	// Observe the default upstream directly too. An audit alone would not
	// reveal a metadata-only disclosure of the private package name.
	var contactedDefault atomic.Bool
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/-/ping" || r.Header.Get("Authorization") != "" {
			contactedDefault.Store(true)
		}
		http.NotFound(w, r)
	}))
	defer trap.Close()
	t.Chdir(t.TempDir())
	t.Setenv("npm_config_cache", t.TempDir())
	write("package.json", `{"name":"scoped-only","version":"1.0.0","dependencies":{"@douse-fixture/private-demo":"1.0.0"}}`)
	write(".npmrc", "@douse-fixture:registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken=${DOUSE_FIXTURE_TOKEN}\n")
	before := downloads.Load()
	run(binary, "run", "--data-dir", t.TempDir(), "--allow-private-upstream", "--upstream", trap.URL, "--osv=false", "--", npm, "install")
	if contactedDefault.Load() || downloads.Load() <= before {
		t.Fatal("explicit private scope took an unexpected registry route")
	}
}
