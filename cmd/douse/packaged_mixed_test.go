package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
			http.Error(w, "authentication required", http.StatusUnauthorized)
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
	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_userconfig", filepath.Join(t.TempDir(), "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_update_notifier", "false")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_ignore_scripts", "true")
	manifest := `{"name":"demo","version":"1.0.0","dependencies":{"semver":"7.7.2","@douse-fixture/private-demo":"1.0.0"}}`
	write := func(t *testing.T, name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, name string) string {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	runCmd := func(t *testing.T, exe string, args ...string) (string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(exe, args...)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if strings.Contains(stdout.String(), token) || strings.Contains(stderr.String(), token) {
			t.Fatalf("[%s] disposable credential appeared in command output", runtime.GOOS)
		}
		if err != nil {
			t.Fatalf("[%s] %s %v failed: %v\nstdout:\n%s\nstderr:\n%s", runtime.GOOS, filepath.Base(exe), args, err, stdout.String(), stderr.String())
		}
		return stdout.String(), stderr.String()
	}

	var lock string
	for _, scenario := range []string{"install", "ordinary-ci", "protected-ci"} {
		t.Run(runtime.GOOS+"/"+scenario, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			write(t, "package.json", manifest)
			write(t, ".npmrc", "@douse-fixture:registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken=${DOUSE_FIXTURE_TOKEN}\n")
			if scenario != "install" {
				write(t, "package-lock.json", lock)
			}
			before := downloads.Load()
			if scenario == "ordinary-ci" {
				runCmd(t, npm, "ci")
			} else {
				cmdName := "ci"
				if scenario == "install" {
					cmdName = "install"
				}
				store := t.TempDir()
				runCmd(t, binary, "run", "--data-dir", store, "--", npm, cmdName)
				auditOut, _ := runCmd(t, binary, "audit", "--data-dir", store, "--json")
				var events []model.AuditEvent
				if err := json.Unmarshal([]byte(auditOut), &events); err != nil {
					t.Fatal(err)
				}
				publicInspected := false
				for _, e := range events {
					if e.Package == pkg {
						t.Fatalf("[%s] explicit private scope unexpectedly traversed the default Douse proxy", runtime.GOOS)
					}
					if e.Package == "semver" && e.NewVersion == "7.7.2" && (e.Decision == model.DecisionAllowFastLane || e.Decision == model.DecisionAllowWarn || e.Decision == model.DecisionAllowApproved) {
						publicInspected = true
					}
				}
				if !publicInspected {
					t.Fatalf("[%s] missing public tarball inspection", runtime.GOOS)
				}
			}
			if downloads.Load() <= before {
				t.Fatalf("[%s] missing authenticated private download", runtime.GOOS)
			}
			got := read(t, "package-lock.json")
			if strings.Contains(got, token) {
				t.Fatalf("[%s] credential persisted in lockfile", runtime.GOOS)
			}
			var lf struct {
				Packages map[string]struct{ Version, Resolved, Integrity string }
			}
			if err := json.Unmarshal([]byte(got), &lf); err != nil {
				t.Fatal(err)
			}
			entry := lf.Packages["node_modules/"+pkg]
			if entry.Version != "1.0.0" || entry.Resolved != reg.URL+privatePath || entry.Integrity != integrity {
				t.Fatalf("[%s] private registry binding changed: %+v", runtime.GOOS, entry)
			}
			if scenario == "install" {
				lock = got
				// With no scope mapping, this existing lockfile is the only
				// registry binding. An offline update must keep it byte-for-byte.
				if err := os.Remove(".npmrc"); err != nil {
					t.Fatal(err)
				}
				runCmd(t, binary, "run", "--data-dir", t.TempDir(), "--", npm, "install", "--offline", "--package-lock-only")
				if read(t, "package-lock.json") != lock {
					t.Fatalf("[%s] offline update changed the mixed lockfile", runtime.GOOS)
				}
			} else if lock != got {
				t.Fatalf("[%s] clean reinstall modified the lockfile", runtime.GOOS)
			}
		})
	}

	// Verify scoped-only installs emit zero requests to Douse's default proxy
	// (no metadata-only disclosure of the private package name to registry.npmjs.org),
	// and verify custom --upstream is rejected before npm runs.
	t.Run(runtime.GOOS+"/scoped_only_zero_default_proxy_traffic", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("npm_config_cache", t.TempDir())
		write(t, "package.json", `{"name":"scoped-only","version":"1.0.0","dependencies":{"@douse-fixture/private-demo":"1.0.0"}}`)
		write(t, ".npmrc", "@douse-fixture:registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken=${DOUSE_FIXTURE_TOKEN}\n")
		store := t.TempDir()
		before := downloads.Load()
		_, stderr := runCmd(t, binary, "run", "--data-dir", store, "--log-format", "json", "--", npm, "install")
		rec := parseRunSummaryJSON(t, stderr)
		if rec.Summary.Metrics.RequestsTotal != 0 {
			t.Fatalf("[%s] explicit private scope sent %d request(s) to default Douse proxy:\n%s", runtime.GOOS, rec.Summary.Metrics.RequestsTotal, stderr)
		}
		if downloads.Load() <= before {
			t.Fatalf("[%s] scoped private registry did not receive download", runtime.GOOS)
		}
		auditOut, _ := runCmd(t, binary, "audit", "--data-dir", store, "--json")
		var events []model.AuditEvent
		if err := json.Unmarshal([]byte(auditOut), &events); err != nil {
			t.Fatal(err)
		}
		if len(events) != 0 {
			t.Fatalf("[%s] expected 0 audit events on scoped-only install, got %d", runtime.GOOS, len(events))
		}
	})

	t.Run(runtime.GOOS+"/custom_upstream_rejected_before_npm", func(t *testing.T) {
		var contacted atomic.Bool
		trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			contacted.Store(true)
			http.NotFound(w, r)
		}))
		defer trap.Close()
		t.Chdir(t.TempDir())
		t.Setenv("npm_config_cache", t.TempDir())
		write(t, "package.json", `{"name":"scoped-only","version":"1.0.0","dependencies":{"@douse-fixture/private-demo":"1.0.0"}}`)
		write(t, ".npmrc", "@douse-fixture:registry="+reg.URL+"/\n"+strings.TrimPrefix(reg.URL, "http:")+"/:_authToken=${DOUSE_FIXTURE_TOKEN}\n")
		before := downloads.Load()
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(binary, "run", "--data-dir", t.TempDir(), "--allow-private-upstream", "--upstream", trap.URL, "--osv=false", "--", npm, "install")
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("[%s] expected exit 2 before npm starts for custom --upstream, got err=%v\nstderr:\n%s", runtime.GOOS, err, stderr.String())
		}
		if contacted.Load() || downloads.Load() != before {
			t.Fatalf("[%s] registry was contacted despite pre-run custom --upstream rejection", runtime.GOOS)
		}
		if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("[%s] node_modules must not exist after pre-run rejection", runtime.GOOS)
		}
	})
}
