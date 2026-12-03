package main

import (
	"bytes"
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
		url       string
		downloads atomic.Int32
		integrity string
	}
	registry := func(pkg string) *fixture {
		tarball, integrity := buildTestTarball(t, pkg, "1.0.0", nil, nil)
		f := &fixture{integrity: integrity}
		path := "/" + pkg + "/-/" + filepath.Base(pkg) + "-1.0.0.tgz"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + pkg:
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":%q,"version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, pkg, pkg, "http://"+r.Host+path, integrity)
			case path:
				f.downloads.Add(1)
				_, _ = w.Write(tarball)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)
		f.url = server.URL
		return f
	}
	primary, scoped := registry("plain-demo"), registry("@team/private-demo")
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
	scopedRoute := "@team:registry=" + scoped.url + "/\n"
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
			t.Fatalf("protected npm %v: %v\n%s\n%s", args, err, stdout.String(), stderr.String())
		}
		if expectInspection && !strings.Contains(stderr.String(), "fast_lane=1 ") {
			t.Fatalf("missing inspection decision: %s", stderr.String())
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
	// Recreate a stale loopback reference and exercise the offline recovery
	// command in a checkout containing only manifests and registry config.
	project(ordinaryConfig)
	token := `"integrity": "` + primary.integrity + `"`
	legacy := strings.Replace(string(lock), token, `"resolved": "http://127.0.0.1:1/plain-demo/-/plain-demo-1.0.0.tgz",`+"\n      "+token, 1)
	if legacy == string(lock) {
		t.Fatal("failed to create stale-port fixture")
	}
	write("package-lock.json", legacy)
	if out, err := exec.Command(npm, "install", "--package-lock-only", "--omit-lockfile-registry-resolved", "--ignore-scripts", "--offline").CombinedOutput(); err != nil {
		t.Fatalf("repair: %v\n%s", err, out)
	}
	repaired, err := os.ReadFile("package-lock.json")
	if err != nil || !bytes.Equal(repaired, lock) {
		t.Fatalf("repair changed unrelated lock data: %v\n%s", err, repaired)
	}
	for _, config := range []string{ordinaryConfig, protectedConfig} {
		project(config)
		write("package-lock.json", string(lock))
		p, s := primary.downloads.Load(), scoped.downloads.Load()
		if config == protectedConfig {
			protected(true, "ci")
		} else if out, err := exec.Command(npm, "ci").CombinedOutput(); err != nil {
			t.Fatalf("npm ci: %v\n%s", err, out)
		}
		if primary.downloads.Load() <= p || scoped.downloads.Load() <= s {
			t.Fatal("clean install did not fetch both archives from their respective registries")
		}
		after, err := os.ReadFile("package-lock.json")
		if err != nil || !bytes.Equal(after, lock) {
			t.Fatalf("ci changed lock: %v", err)
		}
	}
}
