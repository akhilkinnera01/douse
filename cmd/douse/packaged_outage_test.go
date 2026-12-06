package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// TestPackagedOutageAndRecovery exercises pre-run configuration rejection,
// OSV advisory-service outage/recovery under both documented policies (closed
// and open), and registry outage/recovery against the extracted release binary
// on Windows, macOS, and Linux.
func TestPackagedOutageAndRecovery(t *testing.T) {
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
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_userconfig", filepath.Join(t.TempDir(), "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_update_notifier", "false")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_ignore_scripts", "true")

	runExec := func(t *testing.T, secret string, env []string, exe string, args ...string) (string, string, int) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(exe, args...)
		if env != nil {
			cmd.Env = env
		}
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if secret != "" && (strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret)) {
			t.Fatalf("[%s] disposable credential appeared in command output", runtime.GOOS)
		}
		if err == nil {
			return stdout.String(), stderr.String(), 0
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.String(), stderr.String(), exitErr.ExitCode()
		}
		t.Fatalf("[%s] execute %s %v: %v", runtime.GOOS, filepath.Base(exe), args, err)
		return "", "", -1
	}

	readAudit := func(t *testing.T, store string) []model.AuditEvent {
		t.Helper()
		out, stderr, code := runExec(t, "", nil, binary, "audit", "--data-dir", store, "--json")
		if code != 0 {
			t.Fatalf("[%s] douse audit failed (exit %d):\n%s", runtime.GOOS, code, stderr)
		}
		var events []model.AuditEvent
		if err := json.Unmarshal([]byte(out), &events); err != nil {
			t.Fatalf("[%s] parse audit JSON: %v\n%s", runtime.GOOS, err, out)
		}
		return events
	}

	cleanEnvWithoutRegistry := func(extra ...string) []string {
		var env []string
		for _, e := range os.Environ() {
			k, _, _ := strings.Cut(e, "=")
			if strings.EqualFold(k, "NPM_CONFIG_REGISTRY") {
				continue
			}
			env = append(env, e)
		}
		return append(env, extra...)
	}

	// 1. Pre-run effective npm config rejection before npm starts.
	t.Run(runtime.GOOS+"/pre_run_config_rejection", func(t *testing.T) {
		secret := rand.Text()
		var trapHits atomic.Int32
		trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			trapHits.Add(1)
			http.NotFound(w, r)
		}))
		defer trap.Close()

		t.Run("project_npmrc_custom_registry", func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			if err := os.WriteFile("package.json", []byte(`{"name":"rej","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			npmrc := fmt.Sprintf("registry=https://user:%s@corp.example.invalid/\n//corp.example.invalid/:_authToken=%s\n", secret, secret)
			if err := os.WriteFile(".npmrc", []byte(npmrc), 0o600); err != nil {
				t.Fatal(err)
			}
			_, stderr, code := runExec(t, secret, cleanEnvWithoutRegistry(), binary, "run", "--data-dir", t.TempDir(), "--", npm, "install")
			if code != 2 {
				t.Fatalf("[%s] project .npmrc custom registry: got exit %d, want 2\nstderr:\n%s", runtime.GOOS, code, stderr)
			}
			if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("[%s] node_modules must not be created when pre-run validation fails", runtime.GOOS)
			}
		})

		t.Run("env_custom_registry", func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			if err := os.WriteFile("package.json", []byte(`{"name":"rej","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			env := cleanEnvWithoutRegistry("NPM_CONFIG_REGISTRY=" + trap.URL + "/")
			_, stderr, code := runExec(t, secret, env, binary, "run", "--data-dir", t.TempDir(), "--", npm, "install")
			if code != 2 || trapHits.Load() != 0 {
				t.Fatalf("[%s] env custom registry: got exit %d hits=%d, want exit 2 hits=0\nstderr:\n%s", runtime.GOOS, code, trapHits.Load(), stderr)
			}
		})

		t.Run("cli_registry_flag_bypass", func(t *testing.T) {
			for _, flagArgs := range [][]string{
				{"install", "--registry=https://registry.npmjs.org/"},
				{"install", "-reg", "https://registry.npmjs.org/"},
				{"install", "---registry=https://registry.npmjs.org/"},
			} {
				t.Chdir(t.TempDir())
				t.Setenv("npm_config_cache", t.TempDir())
				if err := os.WriteFile("package.json", []byte(`{"name":"rej","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{"run", "--data-dir", t.TempDir(), "--"}
				if runtime.GOOS == "windows" {
					// Also verify Windows cmd.exe batch-shim unwrapping against the packaged binary.
					args = append(args, "cmd.exe", "/d", "/c", "npm")
				} else {
					args = append(args, npm)
				}
				args = append(args, flagArgs...)
				_, stderr, code := runExec(t, secret, nil, binary, args...)
				if code != 2 {
					t.Fatalf("[%s] CLI registry override %v: got exit %d, want 2\nstderr:\n%s", runtime.GOOS, flagArgs, code, stderr)
				}
				if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("[%s] node_modules must not exist after CLI registry rejection %v", runtime.GOOS, flagArgs)
				}
			}
		})

		t.Run("global_env_with_local_shorthand_custom_registry", func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			if err := os.WriteFile("package.json", []byte(`{"name":"rej-local","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(".npmrc", []byte("registry="+trap.URL+"/\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := cleanEnvWithoutRegistry("NPM_CONFIG_GLOBAL=true")
			_, stderr, code := runExec(t, secret, env, binary, "run", "--data-dir", t.TempDir(), "--", npm, "install", "--local")
			if code != 2 || trapHits.Load() != 0 {
				t.Fatalf("[%s] NPM_CONFIG_GLOBAL=true with --local custom .npmrc: got exit %d hits=%d, want exit 2 hits=0\nstderr:\n%s", runtime.GOOS, code, trapHits.Load(), stderr)
			}
		})

		t.Run("replace_registry_host_rejected", func(t *testing.T) {
			// .npmrc replace-registry-host=always
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			if err := os.WriteFile("package.json", []byte(`{"name":"rej-rrh","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(".npmrc", []byte("replace-registry-host=always\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, stderr, code := runExec(t, secret, nil, binary, "run", "--data-dir", t.TempDir(), "--", npm, "install")
			if code != 2 {
				t.Fatalf("[%s] .npmrc replace-registry-host=always: got exit %d, want 2\nstderr:\n%s", runtime.GOOS, code, stderr)
			}
			if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("[%s] node_modules must not exist after replace-registry-host=always rejection", runtime.GOOS)
			}

			// CLI --replace-registry-host=never
			t.Chdir(t.TempDir())
			t.Setenv("npm_config_cache", t.TempDir())
			if err := os.WriteFile("package.json", []byte(`{"name":"rej-rrh-never","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			_, stderr, code = runExec(t, secret, nil, binary, "run", "--data-dir", t.TempDir(), "--", npm, "install", "--replace-registry-host=never")
			if code != 2 {
				t.Fatalf("[%s] CLI --replace-registry-host=never: got exit %d, want 2\nstderr:\n%s", runtime.GOOS, code, stderr)
			}
			if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("[%s] node_modules must not exist after replace-registry-host=never rejection", runtime.GOOS)
			}
		})
	})

	// Shared local OSV fixture toggled between outage (500) and healthy (200 {}).
	var osvOutage atomic.Bool
	var osvHits atomic.Int32
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/query" {
			http.NotFound(w, r)
			return
		}
		osvHits.Add(1)
		if osvOutage.Load() {
			http.Error(w, "advisory service unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer osvSrv.Close()

	// 2. OSV outage & recovery under --osv-fail-mode closed (required dependency).
	t.Run(runtime.GOOS+"/osv_outage_closed_and_recovery", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		store := t.TempDir()
		if err := os.WriteFile("package.json", []byte(`{"name":"osv-closed","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		osvOutage.Store(true)
		osvHits.Store(0)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code := runExec(t, "", nil, binary,
			"run", "--data-dir", store, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "closed", "--log-format", "json",
			"--", npm, "install")
		if code == 0 {
			t.Fatalf("[%s] expected nonzero exit during closed OSV outage\nstderr:\n%s", runtime.GOOS, stderr)
		}
		if osvHits.Load() == 0 {
			t.Fatalf("[%s] expected OSV endpoint to be queried", runtime.GOOS)
		}
		rec := parseRunSummaryJSON(t, stderr)
		if rec.ChildExitCode == 0 || rec.UnresolvedRefusals < 1 {
			t.Fatalf("[%s] expected failing child and unresolved 503 refusal, got %+v", runtime.GOOS, rec)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "semver")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("[%s] semver must be absent during closed OSV outage, statErr=%v", runtime.GOOS, statErr)
		}

		// Recovery in the SAME checkout and SAME Douse store.
		osvOutage.Store(false)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code = runExec(t, "", nil, binary,
			"run", "--data-dir", store, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "closed", "--log-format", "json",
			"--", npm, "install")
		if code != 0 {
			t.Fatalf("[%s] expected exit 0 after OSV recovery, got %d\nstderr:\n%s", runtime.GOOS, code, stderr)
		}
		rec = parseRunSummaryJSON(t, stderr)
		if rec.ChildExitCode != 0 || rec.ExitCode != 0 || rec.UnresolvedRefusals != 0 {
			t.Fatalf("[%s] unexpected OSV recovery summary: %+v", runtime.GOOS, rec)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "semver", "package.json")); statErr != nil {
			t.Fatalf("[%s] semver missing after OSV recovery: %v", runtime.GOOS, statErr)
		}
		lockRaw, err := os.ReadFile(filepath.Join(dir, "package-lock.json"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(lockRaw, []byte("http://127.0.0.1:")) {
			t.Fatalf("[%s] recovered lockfile retained ephemeral listener URL:\n%s", runtime.GOOS, lockRaw)
		}
		events := readAudit(t, store)
		foundAnswered := false
		for _, e := range events {
			if e.Package == "semver" && e.NewVersion == "7.7.2" && e.OSVStatus == model.OSVAnswered &&
				(e.Decision == model.DecisionAllowFastLane || e.Decision == model.DecisionAllowWarn || e.Decision == model.DecisionAllowApproved) {
				foundAnswered = true
			}
		}
		if !foundAnswered {
			t.Fatalf("[%s] expected audit allow decision with osv_status=answered after OSV recovery, got %+v", runtime.GOOS, events)
		}
	})

	// 3. OSV outage & recovery under --osv-fail-mode closed on an optional dependency
	// (npm exits 0 after skipping optional dep, wrapper MUST exit 2, then recover to 0).
	t.Run(runtime.GOOS+"/osv_outage_closed_optional_exits_2_and_recovery", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		store := t.TempDir()
		if err := os.WriteFile("package.json", []byte(`{"name":"osv-opt","version":"1.0.0","optionalDependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		osvOutage.Store(true)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code := runExec(t, "", nil, binary,
			"run", "--data-dir", store, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "closed", "--log-format", "json",
			"--", npm, "install")
		if code != 2 {
			t.Fatalf("[%s] expected wrapper exit 2 when npm skips optional dep on closed OSV 503, got %d\nstderr:\n%s", runtime.GOOS, code, stderr)
		}
		rec := parseRunSummaryJSON(t, stderr)
		if rec.ChildExitCode != 0 || rec.ExitCode != 2 || rec.UnresolvedRefusals < 1 {
			t.Fatalf("[%s] unexpected optional-dep OSV refusal summary: %+v", runtime.GOOS, rec)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "semver")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("[%s] optional semver must be absent during closed OSV outage", runtime.GOOS)
		}

		osvOutage.Store(false)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code = runExec(t, "", nil, binary,
			"run", "--data-dir", store, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "closed", "--log-format", "json",
			"--", npm, "install")
		if code != 0 {
			t.Fatalf("[%s] expected exit 0 after optional-dep OSV recovery, got %d\nstderr:\n%s", runtime.GOOS, code, stderr)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "semver", "package.json")); statErr != nil {
			t.Fatalf("[%s] optional semver missing after OSV recovery: %v", runtime.GOOS, statErr)
		}
	})

	// 4. OSV outage & recovery under --osv-fail-mode open (degrades gracefully and records unavailable).
	t.Run(runtime.GOOS+"/osv_outage_open_policy_and_recovery", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		storeOpen := t.TempDir()
		if err := os.WriteFile("package.json", []byte(`{"name":"osv-open","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		osvOutage.Store(true)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code := runExec(t, "", nil, binary,
			"run", "--data-dir", storeOpen, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "open", "--log-format", "json",
			"--", npm, "install")
		if code != 0 {
			t.Fatalf("[%s] expected exit 0 under --osv-fail-mode open during outage, got %d\nstderr:\n%s", runtime.GOOS, code, stderr)
		}
		rec := parseRunSummaryJSON(t, stderr)
		if rec.Summary.OSVUnavailable < 1 {
			t.Fatalf("[%s] expected osv_unavailable >= 1 under open policy outage, got %+v", runtime.GOOS, rec)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "semver", "package.json")); statErr != nil {
			t.Fatalf("[%s] semver missing under open OSV policy: %v", runtime.GOOS, statErr)
		}
		events := readAudit(t, storeOpen)
		foundUnavailable := false
		for _, e := range events {
			if e.Package == "semver" && e.NewVersion == "7.7.2" && e.OSVStatus == model.OSVUnavailable {
				foundUnavailable = true
			}
		}
		if !foundUnavailable {
			t.Fatalf("[%s] expected audit decision with osv_status=unavailable, got %+v", runtime.GOOS, events)
		}

		// Recovery under open policy in a fresh store records osv_status=answered.
		osvOutage.Store(false)
		dirRec := t.TempDir()
		t.Chdir(dirRec)
		storeRec := t.TempDir()
		t.Setenv("npm_config_cache", t.TempDir())
		if err := os.WriteFile("package.json", []byte(`{"name":"osv-open-rec","version":"1.0.0","dependencies":{"semver":"7.7.2"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code = runExec(t, "", nil, binary,
			"run", "--data-dir", storeRec, "--osv=true", "--osv-url", osvSrv.URL, "--osv-fail-mode", "open", "--log-format", "json",
			"--", npm, "install")
		if code != 0 {
			t.Fatalf("[%s] open policy recovery failed (exit %d):\n%s", runtime.GOOS, code, stderr)
		}
		rec = parseRunSummaryJSON(t, stderr)
		if rec.Summary.OSVUnavailable != 0 {
			t.Fatalf("[%s] expected osv_unavailable == 0 after recovery, got %+v", runtime.GOOS, rec)
		}
		events = readAudit(t, storeRec)
		foundAnswered := false
		for _, e := range events {
			if e.Package == "semver" && e.NewVersion == "7.7.2" && e.OSVStatus == model.OSVAnswered {
				foundAnswered = true
			}
		}
		if !foundAnswered {
			t.Fatalf("[%s] expected osv_status=answered after open-policy recovery, got %+v", runtime.GOOS, events)
		}
	})

	// 5. Authenticated scoped registry outage & recovery through packaged douse run -- npm ci.
	t.Run(runtime.GOOS+"/registry_outage_scoped_and_recovery", func(t *testing.T) {
		const pkg = "@douse-fixture/private-outage"
		const privatePath = "/@douse-fixture/private-outage/-/private-outage-1.0.0.tgz"
		body, integrity := buildTestTarball(t, pkg, "1.0.0", nil, nil)
		token := rand.Text()
		var scopedDown atomic.Bool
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
				if scopedDown.Load() {
					http.Error(w, "scoped registry outage", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write(body)
			default:
				http.NotFound(w, r)
			}
		}))
		defer reg.Close()

		t.Setenv("DOUSE_OUTAGE_SCOPE_TOKEN", token)
		npmrc := "@douse-fixture:registry=" + reg.URL + "/\n" + strings.TrimPrefix(reg.URL, "http:") + "/:_authToken=${DOUSE_OUTAGE_SCOPE_TOKEN}\n"
		manifest := `{"name":"scoped-outage","version":"1.0.0","dependencies":{"semver":"7.7.2","@douse-fixture/private-outage":"1.0.0"}}`

		// Create initial portable lockfile while healthy.
		initDir := t.TempDir()
		t.Chdir(initDir)
		t.Setenv("npm_config_cache", t.TempDir())
		if err := os.WriteFile("package.json", []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".npmrc", []byte(npmrc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runExec(t, token, nil, binary, "run", "--data-dir", t.TempDir(), "--osv=false", "--", npm, "install")
		if code != 0 {
			t.Fatalf("[%s] initial mixed install failed (exit %d):\n%s", runtime.GOOS, code, stderr)
		}
		lockBytes, err := os.ReadFile("package-lock.json")
		if err != nil {
			t.Fatal(err)
		}

		// Clean checkout with same store: fail during outage, then recover.
		ciDir := t.TempDir()
		t.Chdir(ciDir)
		store := t.TempDir()
		if err := os.WriteFile("package.json", []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("package-lock.json", lockBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".npmrc", []byte(npmrc), 0o600); err != nil {
			t.Fatal(err)
		}

		scopedDown.Store(true)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code = runExec(t, token, nil, binary, "run", "--data-dir", store, "--osv=false", "--", npm, "ci")
		if code == 0 {
			t.Fatalf("[%s] expected nonzero exit during scoped registry 503 outage\nstderr:\n%s", runtime.GOOS, stderr)
		}
		if _, statErr := os.Stat(filepath.Join(ciDir, "node_modules", "@douse-fixture", "private-outage")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("[%s] private-outage must be absent during scoped registry outage", runtime.GOOS)
		}

		scopedDown.Store(false)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code = runExec(t, token, nil, binary, "run", "--data-dir", store, "--osv=false", "--", npm, "ci")
		if code != 0 {
			t.Fatalf("[%s] expected exit 0 after scoped registry recovery, got %d\nstderr:\n%s", runtime.GOOS, code, stderr)
		}
		if _, statErr := os.Stat(filepath.Join(ciDir, "node_modules", "@douse-fixture", "private-outage", "package.json")); statErr != nil {
			t.Fatalf("[%s] private-outage missing after recovery: %v", runtime.GOOS, statErr)
		}
		if _, statErr := os.Stat(filepath.Join(ciDir, "node_modules", "semver", "package.json")); statErr != nil {
			t.Fatalf("[%s] semver missing after recovery: %v", runtime.GOOS, statErr)
		}
	})

	// 6. Upstream registry 502 outage & recovery through packaged douse run wrapper
	// (child exits 0 after observing refusal, wrapper exits 2, then recovers to 0).
	t.Run(runtime.GOOS+"/registry_outage_wrapper_upstream_and_recovery", func(t *testing.T) {
		tarball, integrity := buildTestTarball(t, "fixture-wrapper-outage", "1.0.0", nil, nil)
		var down atomic.Bool
		var reg *httptest.Server
		reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/fixture-wrapper-outage":
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"name":"fixture-wrapper-outage","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"fixture-wrapper-outage","version":"1.0.0","dist":{"tarball":"%s/fixture-wrapper-outage/-/fixture-wrapper-outage-1.0.0.tgz","integrity":%q}}}}`, reg.URL, integrity)
			case "/fixture-wrapper-outage/-/fixture-wrapper-outage-1.0.0.tgz":
				if down.Load() {
					http.Error(w, "upstream bad gateway", http.StatusBadGateway)
					return
				}
				_, _ = w.Write(tarball)
			default:
				http.NotFound(w, r)
			}
		}))
		defer reg.Close()

		store := t.TempDir()
		nodeScript := `fetch(process.env.NPM_CONFIG_REGISTRY + '/fixture-wrapper-outage/-/fixture-wrapper-outage-1.0.0.tgz').then(async r => { await r.arrayBuffer(); console.log('STATUS=' + r.status); }).catch(e => { console.error(e); process.exit(9); });`

		down.Store(true)
		stdout, stderr, code := runExec(t, "", nil, binary,
			"run", "--upstream", reg.URL, "--allow-private-upstream", "--osv=false", "--data-dir", store, "--log-format", "json",
			"--", nodeBin, "-e", nodeScript)
		if code != 2 {
			t.Fatalf("[%s] expected wrapper exit 2 on upstream 502 with child exit 0, got %d\nstdout=%s\nstderr=%s", runtime.GOOS, code, stdout, stderr)
		}
		if !strings.Contains(stdout, "STATUS=502") {
			t.Fatalf("[%s] expected child to observe HTTP 502, got stdout=%q", runtime.GOOS, stdout)
		}
		rec := parseRunSummaryJSON(t, stderr)
		if rec.ChildExitCode != 0 || rec.ExitCode != 2 || rec.UnresolvedRefusals != 1 {
			t.Fatalf("[%s] unexpected wrapper outage JSON summary: %+v", runtime.GOOS, rec)
		}

		down.Store(false)
		stdout, stderr, code = runExec(t, "", nil, binary,
			"run", "--upstream", reg.URL, "--allow-private-upstream", "--osv=false", "--data-dir", store, "--log-format", "json",
			"--", nodeBin, "-e", nodeScript)
		if code != 0 || !strings.Contains(stdout, "STATUS=200") {
			t.Fatalf("[%s] expected wrapper exit 0 and HTTP 200 after upstream recovery, got code=%d stdout=%q\nstderr=%s", runtime.GOOS, code, stdout, stderr)
		}
		rec = parseRunSummaryJSON(t, stderr)
		if rec.ChildExitCode != 0 || rec.ExitCode != 0 || rec.UnresolvedRefusals != 0 {
			t.Fatalf("[%s] unexpected wrapper recovery JSON summary: %+v", runtime.GOOS, rec)
		}
	})

	// 7. Real npm install against packaged persistent proxy (`douse start`) during
	// upstream registry 503 outage and recovery using the same store.
	t.Run(runtime.GOOS+"/registry_outage_proxy_npm_and_recovery", func(t *testing.T) {
		tarball, integrity := buildTestTarball(t, "fixture-proxy-outage", "1.0.0", nil, nil)
		var down atomic.Bool
		var reg *httptest.Server
		reg = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/fixture-proxy-outage":
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"name":"fixture-proxy-outage","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"fixture-proxy-outage","version":"1.0.0","dist":{"tarball":"%s/fixture-proxy-outage/-/fixture-proxy-outage-1.0.0.tgz","integrity":%q}}}}`, reg.URL, integrity)
			case "/fixture-proxy-outage/-/fixture-proxy-outage-1.0.0.tgz":
				if down.Load() {
					http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write(tarball)
			default:
				http.NotFound(w, r)
			}
		}))
		defer reg.Close()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyAddr := ln.Addr().String()
		_ = ln.Close()
		proxyURL := "http://" + proxyAddr

		store := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		var proxyOut bytes.Buffer
		safeProxyOut := &lockedWriter{w: &proxyOut}
		startCmd := exec.CommandContext(ctx, binary,
			"start", "--addr", proxyAddr, "--public-base-url", proxyURL,
			"--upstream", reg.URL, "--allow-private-upstream", "--osv=false", "--data-dir", store)
		startCmd.Stdout = safeProxyOut
		startCmd.Stderr = safeProxyOut
		readProxyOut := func() string {
			safeProxyOut.mu.Lock()
			defer safeProxyOut.mu.Unlock()
			return proxyOut.String()
		}
		if err := startCmd.Start(); err != nil {
			cancel()
			t.Fatalf("[%s] start packaged douse proxy: %v", runtime.GOOS, err)
		}
		t.Cleanup(func() {
			cancel()
			_ = startCmd.Wait()
		})

		// Wait for /healthz.
		healthy := false
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := http.Get(proxyURL + "/healthz")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					healthy = true
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !healthy {
			t.Fatalf("[%s] packaged douse start did not become healthy:\n%s", runtime.GOOS, readProxyOut())
		}

		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"proxy-outage","version":"1.0.0","dependencies":{"fixture-proxy-outage":"1.0.0"}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		down.Store(true)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code := runExec(t, "", cleanEnvWithoutRegistry("NPM_CONFIG_REGISTRY="+proxyURL+"/"), npm, "install")
		if code == 0 {
			t.Fatalf("[%s] expected npm install to fail during upstream 503 outage\nstderr:\n%s", runtime.GOOS, stderr)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "fixture-proxy-outage")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("[%s] fixture-proxy-outage must be absent during 503 outage", runtime.GOOS)
		}

		down.Store(false)
		t.Setenv("npm_config_cache", t.TempDir())
		_, stderr, code = runExec(t, "", cleanEnvWithoutRegistry("NPM_CONFIG_REGISTRY="+proxyURL+"/"), npm, "install")
		if code != 0 {
			t.Fatalf("[%s] expected npm install to succeed after upstream recovery, got exit %d\nstderr:\n%s\nproxy:\n%s", runtime.GOOS, code, stderr, readProxyOut())
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node_modules", "fixture-proxy-outage", "package.json")); statErr != nil {
			t.Fatalf("[%s] fixture-proxy-outage missing after recovery: %v", runtime.GOOS, statErr)
		}
		events := readAudit(t, store)
		foundAllow := false
		for _, e := range events {
			if e.Package == "fixture-proxy-outage" && e.NewVersion == "1.0.0" &&
				(e.Decision == model.DecisionAllowFastLane || e.Decision == model.DecisionAllowWarn || e.Decision == model.DecisionAllowApproved) {
				foundAllow = true
			}
		}
		if !foundAllow {
			t.Fatalf("[%s] expected audit allow decision after proxy recovery, got %+v", runtime.GOOS, events)
		}
	})
}
