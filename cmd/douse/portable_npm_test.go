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
	"strings"
	"sync/atomic"
	"testing"
)

// Exercise npm itself against a simulated public registry.npmjs.org upstream
// and an authenticated scoped registry: checking metadata alone doesn't prove
// where npm ci fetches tarballs when both the original listener and caches are
// gone, nor that unsupported custom default registries are rejected before npm
// runs.
func TestPortableNPMLockfile(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_ignore_scripts", "true")
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))

	type fixture struct {
		server      *httptest.Server
		url         string
		downloads   atomic.Int32
		unavailable atomic.Bool
		integrity   string
	}
	var unexpectedCredentials atomic.Bool
	registry := func(pkg, token string, canonicalPublic bool) *fixture {
		tarball, integrity := buildTestTarball(t, pkg, "1.0.0", nil, nil)
		f := &fixture{integrity: integrity}
		path := "/" + pkg + "/-/" + filepath.Base(pkg) + "-1.0.0.tgz"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if token == "" && auth != "" {
				unexpectedCredentials.Store(true)
				http.Error(w, "unexpected credentials", http.StatusForbidden)
				return
			}
			if token != "" && auth != "Bearer "+token {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/" + pkg:
				w.Header().Set("Content-Type", "application/json")
				tarballOrigin := "http://" + r.Host
				if canonicalPublic && r.Header.Get("X-Douse-Test-Public-Registry") == "1" {
					tarballOrigin = "https://registry.npmjs.org"
				}
				fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":%q,"version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, pkg, pkg, tarballOrigin+path, integrity)
			case path:
				f.downloads.Add(1)
				if f.unavailable.Load() {
					http.Error(w, "registry temporarily unavailable", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write(tarball)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)
		f.server = server
		f.url = server.URL
		return f
	}
	token := rand.Text()
	t.Setenv("DOUSE_TEST_SCOPE_TOKEN", token)
	redact := func(output string) string { return strings.ReplaceAll(output, token, "[redacted]") }
	primary := registry("plain-demo", "", true)
	scoped := registry("@team/private-demo", token, false)
	withMockPublicNPMUpstream(t, primary.server)

	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"plain-demo":"1.0.0","@team/private-demo":"1.0.0"}}`
	configDir := t.TempDir()
	ordinaryConfig := filepath.Join(configDir, "ordinary.npmrc")
	protectedConfig := filepath.Join(configDir, "protected.npmrc")
	customDefaultConfig := filepath.Join(configDir, "custom-default.npmrc")
	scopedRoute := "@team:registry=" + scoped.url + "/\n" +
		strings.TrimPrefix(scoped.url, "http:") + "/:_authToken=${DOUSE_TEST_SCOPE_TOKEN}\n"
	write(ordinaryConfig, "registry="+primary.url+"/\n"+scopedRoute)
	write(protectedConfig, "registry=https://registry.npmjs.org/\n"+scopedRoute)
	write(customDefaultConfig, "registry=http://127.0.0.1:1/\n"+scopedRoute)

	project := func(config string) {
		t.Chdir(t.TempDir())
		t.Setenv("npm_config_cache", t.TempDir())
		t.Setenv("npm_config_userconfig", config)
		write("package.json", manifest)
	}
	protected := func(expectInspection bool, args ...string) {
		t.Helper()
		data := t.TempDir()
		var stdout, stderr bytes.Buffer
		err := run(append([]string{"run", "--osv=false", "--data-dir", data, "--", npm}, args...), &stdout, &stderr)
		if err != nil {
			t.Fatalf("protected npm %v: %v\n%s\n%s", args, err, redact(stdout.String()), redact(stderr.String()))
		}
		if expectInspection && !strings.Contains(stderr.String(), "fast_lane=1 ") {
			t.Fatalf("missing inspection decision: %s", redact(stderr.String()))
		}
	}

	// 1. Protected public install omits ephemeral resolved URL while preserving
	// version/integrity, and adding a scoped dependency causes no churn on the
	// existing portable entry.
	project(protectedConfig)
	write("package.json", `{"name":"app","version":"1.0.0","dependencies":{"plain-demo":"1.0.0"}}`)
	protected(true, "install")
	readPackages := func() map[string]json.RawMessage {
		t.Helper()
		var lock struct{ Packages map[string]json.RawMessage }
		raw, err := os.ReadFile("package-lock.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &lock); err != nil {
			t.Fatal(err)
		}
		return lock.Packages
	}
	plainBefore := readPackages()["node_modules/plain-demo"]
	protected(false, "install", "--save-exact", "@team/private-demo@1.0.0")
	if !bytes.Equal(plainBefore, readPackages()["node_modules/plain-demo"]) {
		t.Fatal("adding a scoped dependency changed the existing portable entry")
	}
	lock, err := os.ReadFile("package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lf struct {
		Packages map[string]struct{ Version, Integrity, Resolved string }
	}
	if err := json.Unmarshal(lock, &lf); err != nil {
		t.Fatal(err)
	}
	plainEntry := lf.Packages["node_modules/plain-demo"]
	if plainEntry.Version != "1.0.0" || plainEntry.Integrity != primary.integrity || plainEntry.Resolved != "" {
		t.Fatalf("unexpected public lock entry: %+v", plainEntry)
	}
	scopedEntry := lf.Packages["node_modules/@team/private-demo"]
	if scopedEntry.Version != "1.0.0" || scopedEntry.Integrity != scoped.integrity || !strings.HasPrefix(scopedEntry.Resolved, scoped.url+"/") {
		t.Fatalf("unexpected scoped lock entry: %+v", scopedEntry)
	}

	// 2. An old dead-port listener cannot establish provenance. Even an offline
	// wrapped update must leave it alone until the owner restores a reviewed entry.
	project(protectedConfig)
	integrityField := `"integrity": "` + primary.integrity + `"`
	legacy := strings.Replace(string(lock), integrityField, `"resolved": "http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz",`+"\n      "+integrityField, 1)
	if legacy == string(lock) {
		t.Fatal("failed to create stale-port fixture")
	}
	write("package-lock.json", legacy)
	protected(false, "install", "--package-lock-only", "--ignore-scripts", "--offline")
	var stale struct {
		Packages map[string]struct{ Resolved, Integrity string }
	}
	afterOffline, err := os.ReadFile("package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(afterOffline, &stale); err != nil {
		t.Fatal(err)
	}
	if pin := stale.Packages["node_modules/plain-demo"]; pin.Resolved != "http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz" || pin.Integrity != primary.integrity {
		t.Fatal("offline update changed an unverified prior listener binding")
	}

	// 3. Independent fresh-cache ordinary npm ci and protected douse run -- npm ci
	// both download each package from its intended registry without mutating the lockfile.
	for _, wrapped := range []bool{false, true} {
		cfg := ordinaryConfig
		if wrapped {
			cfg = protectedConfig
		}
		project(cfg)
		write("package-lock.json", string(lock))
		p, s := primary.downloads.Load(), scoped.downloads.Load()
		if wrapped {
			protected(true, "ci")
		} else {
			cmd := exec.Command(npm, "ci")
			// Ordinary npm ci must use ordinaryConfig's registry, not the env default.
			var env []string
			for _, e := range os.Environ() {
				k, _, _ := strings.Cut(e, "=")
				if strings.EqualFold(k, "NPM_CONFIG_REGISTRY") {
					continue
				}
				env = append(env, e)
			}
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("npm ci: %v\n%s", err, redact(string(out)))
			}
		}
		if primary.downloads.Load() <= p || scoped.downloads.Load() <= s {
			t.Fatal("clean install did not fetch both archives from their respective registries")
		}
		after, err := os.ReadFile("package-lock.json")
		if err != nil || !bytes.Equal(after, lock) {
			t.Fatalf("ci changed lock: %v", err)
		}
	}

	// 4. Alternate --prefix project root is normalized without leaving dead ports.
	project(protectedConfig)
	sub := filepath.Join(t.TempDir(), "nested-app")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(sub, "package.json"), `{"name":"nested","version":"1.0.0","dependencies":{"plain-demo":"1.0.0"}}`)
	protected(true, "--prefix", sub, "install")
	subLock, err := os.ReadFile(filepath.Join(sub, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(subLock, []byte("http://127.0.0.1:")) {
		t.Fatalf("--prefix lockfile retained ephemeral listener URL:\n%s", subLock)
	}

	// 5. Required archive becomes unavailable, then recovers using the same
	// checkout and Douse store so a cached failure cannot mask recovery.
	project(protectedConfig)
	write("package-lock.json", string(lock))
	store := t.TempDir()
	args := []string{"run", "--osv=false", "--data-dir", store, "--", npm, "ci"}
	primary.unavailable.Store(true)
	var stdout, stderr bytes.Buffer
	before := primary.downloads.Load()
	err = run(args, &stdout, &stderr)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code == 0 || primary.downloads.Load() == before {
		t.Fatalf("expected a failing npm exit after a required archive request, got %v", err)
	}
	installed := filepath.Join("node_modules", "plain-demo", "package.json")
	if _, err := os.Stat(installed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected failed package to be absent, stat error: %v", err)
	}
	primary.unavailable.Store(false)
	stdout.Reset()
	stderr.Reset()
	if err := run(args, &stdout, &stderr); err != nil || !strings.Contains(stderr.String(), "fast_lane=1 ") {
		t.Fatalf("expected an inspected reinstall after recovery: %v\n%s", err, redact(stderr.String()))
	}
	if _, err := os.Stat(installed); err != nil {
		t.Fatal(err)
	}

	// 6. Pre-run config validation rejects unsupported custom default registries
	// and CLI --registry overrides BEFORE npm executes (no downloads, no files).
	rejectCases := []struct {
		name      string
		envReg    string
		userCfg   string
		douseArgs []string
		npmArgs   []string
	}{
		{
			name:      "custom_upstream_flag",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: []string{"--upstream", primary.url, "--allow-private-upstream"},
			npmArgs:   []string{"install"},
		},
		{
			name:      "custom_userconfig_default_registry",
			envReg:    "",
			userCfg:   customDefaultConfig,
			douseArgs: nil,
			npmArgs:   []string{"install"},
		},
		{
			name:      "custom_env_default_registry",
			envReg:    "http://127.0.0.1:1/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install"},
		},
		{
			name:      "cli_registry_override_even_when_public",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install", "--registry=https://registry.npmjs.org/"},
		},
		{
			name:      "cli_reg_abbreviation_override",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install", "--reg", primary.url},
		},
		{
			name:      "cli_single_hyphen_reg_override",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install", "-reg", "https://registry.npmjs.org/"},
		},
		{
			name:      "cli_single_hyphen_registry_override",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install", "-registry=https://registry.npmjs.org/"},
		},
		{
			name:      "cli_triple_hyphen_registry_override",
			envReg:    "https://registry.npmjs.org/",
			userCfg:   protectedConfig,
			douseArgs: nil,
			npmArgs:   []string{"install", "---registry=https://registry.npmjs.org/"},
		},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			project(tc.userCfg)
			if tc.envReg == "" {
				// Clear inherited NPM_CONFIG_REGISTRY so userCfg takes effect.
				origUpper, hadUpper := os.LookupEnv("NPM_CONFIG_REGISTRY")
				origLower, hadLower := os.LookupEnv("npm_config_registry")
				_ = os.Unsetenv("NPM_CONFIG_REGISTRY")
				_ = os.Unsetenv("npm_config_registry")
				t.Cleanup(func() {
					if hadUpper {
						_ = os.Setenv("NPM_CONFIG_REGISTRY", origUpper)
					}
					if hadLower {
						_ = os.Setenv("npm_config_registry", origLower)
					}
				})
			} else {
				t.Setenv("NPM_CONFIG_REGISTRY", tc.envReg)
				t.Setenv("npm_config_registry", tc.envReg)
			}
			beforePub, beforeScoped := primary.downloads.Load(), scoped.downloads.Load()
			stdout.Reset()
			stderr.Reset()
			runArgs := append([]string{"run", "--osv=false", "--data-dir", t.TempDir()}, tc.douseArgs...)
			runArgs = append(runArgs, "--", npm)
			runArgs = append(runArgs, tc.npmArgs...)
			err := run(runArgs, &stdout, &stderr)
			var ec exitCodeError
			if !errors.As(err, &ec) || ec.code != 2 {
				t.Fatalf("expected exitCodeError(2) before npm starts, got err=%v\nstdout=%s\nstderr=%s", err, redact(stdout.String()), redact(stderr.String()))
			}
			if primary.downloads.Load() != beforePub || scoped.downloads.Load() != beforeScoped {
				t.Fatal("npm contacted a registry despite pre-run config rejection")
			}
			if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("node_modules must not be created on pre-run rejection, statErr=%v", statErr)
			}
			if _, statErr := os.Stat("package-lock.json"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("package-lock.json must not be created on pre-run rejection, statErr=%v", statErr)
			}
		})
	}

	// 7. NPM_CONFIG_GLOBAL=true overridden by --local must still normalize the
	// project lockfile (and reject a custom default registry in project .npmrc).
	t.Run("local_flag_overrides_global_env_and_normalizes_lockfile", func(t *testing.T) {
		project(protectedConfig)
		write("package.json", `{"name":"local-override","version":"1.0.0","dependencies":{"plain-demo":"1.0.0"}}`)
		t.Setenv("NPM_CONFIG_GLOBAL", "true")
		protected(true, "install", "--local")
		gotLock, err := os.ReadFile("package-lock.json")
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(gotLock, []byte("http://127.0.0.1:")) {
			t.Fatalf("--local install retained ephemeral listener URL:\n%s", gotLock)
		}
	})

	// 8. #88 manual recovery path for an existing legacy lockfile containing a
	// dead ephemeral listener URL alongside a private scoped registry pin.
	t.Run("legacy_lockfile_manual_recovery_preserves_private_pin", func(t *testing.T) {
		// Step 1: Confirm the legacy dead-port lockfile fails BOTH ordinary and
		// protected fresh-cache `npm ci` before recovery.
		for _, wrapped := range []bool{false, true} {
			cfg := ordinaryConfig
			if wrapped {
				cfg = protectedConfig
			}
			project(cfg)
			write("package-lock.json", legacy)
			if wrapped {
				var out, errBuf bytes.Buffer
				err := run([]string{"run", "--osv=false", "--data-dir", t.TempDir(), "--", npm, "ci"}, &out, &errBuf)
				if err == nil {
					t.Fatal("expected legacy dead-port lockfile to fail protected npm ci before recovery")
				}
			} else {
				cmd := exec.Command(npm, "ci")
				var env []string
				for _, e := range os.Environ() {
					k, _, _ := strings.Cut(e, "=")
					if strings.EqualFold(k, "NPM_CONFIG_REGISTRY") {
						continue
					}
					env = append(env, e)
				}
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err == nil {
					t.Fatalf("expected legacy dead-port lockfile to fail ordinary npm ci before recovery:\n%s", redact(string(out)))
				}
			}
		}

		// Step 2: Follow the documented manual recovery procedure:
		// verify the affected public entry's version and SHA-512 SRI against
		// trusted registry metadata, then remove only that verified public
		// entry's dead loopback `resolved` field (leaving the private scoped
		// registry URL intact).
		resp, err := http.Get(primary.url + "/plain-demo")
		if err != nil {
			t.Fatal(err)
		}
		var meta struct {
			Versions map[string]struct {
				Dist struct {
					Tarball   string `json:"tarball"`
					Integrity string `json:"integrity"`
				} `json:"dist"`
			} `json:"versions"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		if meta.Versions["1.0.0"].Dist.Integrity != primary.integrity {
			t.Fatalf("trusted metadata integrity mismatch: got %q want %q", meta.Versions["1.0.0"].Dist.Integrity, primary.integrity)
		}

		// Recovery form A: remove only the verified dead loopback `resolved` line.
		recoveredOmitted := strings.Replace(legacy, `"resolved": "http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz",`+"\n      ", "", 1)
		if recoveredOmitted == legacy {
			t.Fatal("failed to apply documented omission recovery edit")
		}
		// Recovery form B: restore the reviewed canonical public registry URL.
		recoveredCanonical := strings.Replace(legacy, `"http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz"`, `"https://registry.npmjs.org/plain-demo/-/plain-demo-1.0.0.tgz"`, 1)
		if recoveredCanonical == legacy {
			t.Fatal("failed to apply documented canonical URL recovery edit")
		}

		// Verify recoveredOmitted passes both fresh-cache ordinary npm ci and
		// fresh-cache protected `douse run -- npm ci` while keeping the private pin.
		for _, wrapped := range []bool{false, true} {
			cfg := ordinaryConfig
			if wrapped {
				cfg = protectedConfig
			}
			project(cfg)
			write("package-lock.json", recoveredOmitted)
			p, s := primary.downloads.Load(), scoped.downloads.Load()
			if wrapped {
				protected(true, "ci")
			} else {
				cmd := exec.Command(npm, "ci")
				var env []string
				for _, e := range os.Environ() {
					k, _, _ := strings.Cut(e, "=")
					if strings.EqualFold(k, "NPM_CONFIG_REGISTRY") {
						continue
					}
					env = append(env, e)
				}
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("recovered ordinary npm ci: %v\n%s", err, redact(string(out)))
				}
			}
			if primary.downloads.Load() <= p || scoped.downloads.Load() <= s {
				t.Fatal("recovered clean install did not fetch both public and scoped archives")
			}
			after, err := os.ReadFile("package-lock.json")
			if err != nil || string(after) != recoveredOmitted {
				t.Fatalf("recovered clean install altered lockfile: err=%v", err)
			}
			var parsed struct {
				Packages map[string]struct{ Version, Resolved, Integrity string }
			}
			if err := json.Unmarshal(after, &parsed); err != nil {
				t.Fatal(err)
			}
			priv := parsed.Packages["node_modules/@team/private-demo"]
			if priv.Resolved != scoped.url+"/@team/private-demo/-/private-demo-1.0.0.tgz" || priv.Integrity != scoped.integrity {
				t.Fatalf("recovery lost or altered private scoped pin: %+v", priv)
			}
		}

		// Also verify recoveredCanonical (restored https://registry.npmjs.org/... URL)
		// passes protected `douse run -- npm ci` (routing via replace-registry-host=npmjs)
		// and preserves the private scoped pin.
		project(protectedConfig)
		write("package-lock.json", recoveredCanonical)
		p, s := primary.downloads.Load(), scoped.downloads.Load()
		protected(true, "ci")
		if primary.downloads.Load() <= p || scoped.downloads.Load() <= s {
			t.Fatal("canonical-URL recovered protected ci did not fetch both archives")
		}
		afterCanon, err := os.ReadFile("package-lock.json")
		if err != nil || string(afterCanon) != recoveredCanonical {
			t.Fatalf("canonical-URL recovered protected ci altered lockfile: err=%v", err)
		}
	})

	// 9. replace-registry-host validation protects BOTH private registry routing
	// (rejecting `always`, which otherwise rewrites private locked tarballs onto
	// Douse's public upstream even with @scope:registry) and canonical public
	// lockfile inspection (rejecting `never`, which otherwise bypasses Douse for
	// https://registry.npmjs.org/... locked tarballs).
	t.Run("replace_registry_host_guards_private_and_canonical_public_routing", func(t *testing.T) {
		canonicalLock := strings.Replace(legacy, `"http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz"`, `"https://registry.npmjs.org/plain-demo/-/plain-demo-1.0.0.tgz"`, 1)
		if canonicalLock == legacy {
			t.Fatal("failed to construct canonical public lockfile fixture")
		}

		// With replace-registry-host=always (via .npmrc, env, or CLI), Douse MUST
		// reject before npm runs so private locked tarballs are never redirected to
		// the public upstream.
		for _, tc := range []struct {
			name    string
			npmrc   string
			envVal  string
			npmArgs []string
		}{
			{name: "always_via_npmrc", npmrc: "replace-registry-host=always\n", npmArgs: []string{"ci"}},
			{name: "always_via_env", envVal: "always", npmArgs: []string{"ci"}},
			{name: "always_via_cli", npmArgs: []string{"ci", "-replace-registry-host=always"}},
			{name: "never_via_npmrc", npmrc: "replace-registry-host=never\n", npmArgs: []string{"ci"}},
			{name: "never_via_env", envVal: "never", npmArgs: []string{"ci"}},
			{name: "never_via_cli", npmArgs: []string{"ci", "--replace-registry-host=never"}},
			{name: "uppercase_npmjs_via_env", envVal: "NPMJS", npmArgs: []string{"ci"}},
			{name: "mixed_case_npmjs_via_cli", npmArgs: []string{"ci", "--replace-registry-host=Npmjs"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				project(protectedConfig)
				write("package-lock.json", canonicalLock)
				if tc.npmrc != "" {
					write(".npmrc", tc.npmrc)
				}
				if tc.envVal != "" {
					t.Setenv("NPM_CONFIG_REPLACE_REGISTRY_HOST", tc.envVal)
				}
				beforePub, beforeScoped := primary.downloads.Load(), scoped.downloads.Load()
				var out, errBuf bytes.Buffer
				runArgs := append([]string{"run", "--osv=false", "--data-dir", t.TempDir(), "--", npm}, tc.npmArgs...)
				err := run(runArgs, &out, &errBuf)
				var ec exitCodeError
				if !errors.As(err, &ec) || ec.code != 2 {
					t.Fatalf("expected exitCodeError(2), got err=%v\nstderr=%s", err, redact(errBuf.String()))
				}
				if primary.downloads.Load() != beforePub || scoped.downloads.Load() != beforeScoped {
					t.Fatal("npm contacted a registry despite replace-registry-host rejection")
				}
				if _, statErr := os.Stat("node_modules"); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("node_modules must not exist after rejection, statErr=%v", statErr)
				}
			})
		}

		// With default replace-registry-host=npmjs, canonical public lockfile
		// tarballs route through Douse (inspected) while private locked tarballs
		// stay strictly on the private registry.
		project(protectedConfig)
		write("package-lock.json", canonicalLock)
		beforePub, beforeScoped := primary.downloads.Load(), scoped.downloads.Load()
		protected(true, "ci")
		if primary.downloads.Load() <= beforePub || scoped.downloads.Load() <= beforeScoped {
			t.Fatal("canonical public + private scoped ci with npmjs did not route both archives to their intended registries")
		}
	})

	if unexpectedCredentials.Load() {
		t.Fatal("default registry received credentials scoped to the private registry")
	}
}

// The resolved URL can be a checkout's only binding to a private registry.
// An offline operation with no dependency changes must preserve that binding.
func TestWrappedNPMPreservesPrivateRegistryPin(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_cache", filepath.Join(dir, "cache"))
	t.Setenv("npm_config_userconfig", filepath.Join(dir, "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(dir, "global.npmrc"))
	const origin = "https://private-registry.invalid/@team/demo/-/demo-1.0.0.tgz"
	_, integrity := buildTestTarball(t, "@team/demo", "1.0.0", nil, nil)
	const manifest = `{"name":"app","version":"1.0.0","dependencies":{"@team/demo":"1.0.0"}}`
	lock := fmt.Sprintf(`{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
		"":%s,"node_modules/@team/demo":{"version":"1.0.0","resolved":%q,"integrity":%q}}}`, manifest, origin, integrity)
	for file, content := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := []string{"run", "--data-dir", filepath.Join(dir, "store"), "--osv=false", "--", npm,
		"install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "--package-lock-only"}
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("offline install: %v\n%s", err, stderr.String())
	}
	var got struct {
		Packages map[string]struct{ Resolved, Integrity string }
	}
	raw, err := os.ReadFile("package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	entry := got.Packages["node_modules/@team/demo"]
	if entry.Resolved != origin || entry.Integrity != integrity {
		t.Fatal("offline wrapped install changed existing private registry origin or integrity")
	}
}
