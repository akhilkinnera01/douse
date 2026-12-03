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

// Exercise npm itself: checking metadata alone doesn't tell us where npm ci
// will fetch a tarball when both the original listener and caches are gone.
func TestPortableNPMLockfile(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_ignore_scripts", "true")

	type fixture struct {
		url         string
		downloads   atomic.Int32
		unavailable atomic.Bool
		integrity   string
	}
	var unexpectedCredentials atomic.Bool
	registry := func(pkg, token string) *fixture {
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
				fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":%q,"version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, pkg, pkg, "http://"+r.Host+path, integrity)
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
		f.url = server.URL
		return f
	}
	token := rand.Text()
	t.Setenv("DOUSE_TEST_SCOPE_TOKEN", token)
	redact := func(output string) string { return strings.ReplaceAll(output, token, "[redacted]") }
	primary, scoped := registry("plain-demo", ""), registry("@team/private-demo", token)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"plain-demo":"1.0.0","@team/private-demo":"1.0.0"}}`
	configDir := t.TempDir()
	ordinaryConfig := filepath.Join(configDir, "ordinary.npmrc")
	protectedConfig := filepath.Join(configDir, "protected.npmrc")
	scopedRoute := "@team:registry=" + scoped.url + "/\n" +
		strings.TrimPrefix(scoped.url, "http:") + "/:_authToken=${DOUSE_TEST_SCOPE_TOKEN}\n"
	write(ordinaryConfig, "registry="+primary.url+"/\n"+scopedRoute)
	// A protected install must get its default registry from the wrapper.
	write(protectedConfig, "registry=http://127.0.0.1:1/\n"+scopedRoute)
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
		err := run(append([]string{"run", "--upstream", primary.url, "--allow-private-upstream", "--osv=false", "--data-dir", data, "--", npm}, args...), &stdout, &stderr)
		if err != nil {
			t.Fatalf("protected npm %v: %v\n%s\n%s", args, err, redact(stdout.String()), redact(stderr.String()))
		}
		if expectInspection && !strings.Contains(stderr.String(), "fast_lane=1 ") {
			t.Fatalf("missing inspection decision: %s", redact(stderr.String()))
		}
	}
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
	for name, f := range map[string]*fixture{"plain-demo": primary, "@team/private-demo": scoped} {
		entry := lf.Packages["node_modules/"+name]
		if entry.Version != "1.0.0" || entry.Integrity != f.integrity || (entry.Resolved != "" && !strings.HasPrefix(entry.Resolved, f.url+"/")) {
			t.Fatalf("unexpected lock entry %s: %+v", name, entry)
		}
	}
	// An old port cannot establish provenance. Even an offline wrapped
	// update must leave it alone until the owner restores a reviewed entry.
	project(ordinaryConfig)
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
	for _, config := range []string{ordinaryConfig, protectedConfig} {
		project(config)
		write("package-lock.json", string(lock))
		p, s := primary.downloads.Load(), scoped.downloads.Load()
		if config == protectedConfig {
			protected(true, "ci")
		} else if out, err := exec.Command(npm, "ci").CombinedOutput(); err != nil {
			t.Fatalf("npm ci: %v\n%s", err, redact(string(out)))
		}
		if primary.downloads.Load() <= p || scoped.downloads.Load() <= s {
			t.Fatal("clean install did not fetch both archives from their respective registries")
		}
		after, err := os.ReadFile("package-lock.json")
		if err != nil || !bytes.Equal(after, lock) {
			t.Fatalf("ci changed lock: %v", err)
		}
	}
	// A required archive becomes unavailable, then recovers. Use the same
	// checkout and Douse store so a cached failure cannot mask recovery.
	project(protectedConfig)
	write("package-lock.json", string(lock))
	store := t.TempDir()
	args := []string{"run", "--upstream", primary.url, "--allow-private-upstream", "--osv=false",
		"--data-dir", store, "--", npm, "ci"}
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
	t.Setenv("npm_config_cache", filepath.Join(dir, "cache"))
	t.Setenv("npm_config_userconfig", filepath.Join(dir, "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(dir, "global.npmrc"))
	const origin = "https://private-registry.invalid/@team/demo/-/demo-1.0.0.tgz"
	_, integrity := buildTestTarball(t, "@team/demo", "1.0.0", nil, nil)
	const manifest = `{"name":"app","version":"1.0.0","dependencies":{"@team/demo":"1.0.0"}}`
	lock := fmt.Sprintf(`{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
		"":%s,"node_modules/@team/demo":{"version":"1.0.0","resolved":%q,"integrity":%q}}}`, manifest, origin, integrity)
	for file, content := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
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
