package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/proxy"
)

// npx runs a package that it installed before without asking the registry,
// and npm takes the archives it cached before by digest, so a package that
// came into npm's cache without Douse could run unchecked under douse run.
// douse run therefore gives npm an empty cache of its own for each run: npx
// has to fetch the package through Douse, which refuses it here for its
// malware advisory, and the cache is gone when douse run returns.
func TestRunNPXCannotRunAPackageCachedOutsideDouse(t *testing.T) {
	npx, err := exec.LookPath("npx")
	if err != nil {
		t.Skip("requires npx")
	}
	t.Setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
	t.Setenv("npm_config_registry", "https://registry.npmjs.org/")
	t.Setenv("npm_config_update_notifier", "false")
	t.Setenv("npm_config_fetch_retries", "0")
	t.Setenv("npm_config_audit", "false")
	t.Setenv("npm_config_fund", "false")
	t.Setenv("npm_config_userconfig", filepath.Join(t.TempDir(), "user.npmrc"))
	t.Setenv("npm_config_globalconfig", filepath.Join(t.TempDir(), "global.npmrc"))

	const marker = "npx-cached-tool ran"
	tarball, sri := buildTestTarball(t, "npx-cached-tool", "1.0.0",
		map[string][]byte{"cli.js": []byte("#!/usr/bin/env node\nconsole.log('" + marker + "');\n")},
		map[string]any{"bin": map[string]string{"npx-cached-tool": "cli.js"}})
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npx-cached-tool":
			origin := "http://" + r.Host
			if r.Header.Get("X-Douse-Test-Public-Registry") == "1" {
				origin = "https://registry.npmjs.org"
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"npx-cached-tool","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"npx-cached-tool","version":"1.0.0","bin":{"npx-cached-tool":"cli.js"},"dist":{"tarball":"%s/npx-cached-tool/-/npx-cached-tool-1.0.0.tgz","integrity":%q}}}}`, origin, sri)
		case "/npx-cached-tool/-/npx-cached-tool-1.0.0.tgz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	defer registry.Close()
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"vulns":[{"id":"MAL-2026-7777"}]}`)
	}))
	defer osvSrv.Close()
	withMockPublicNPMUpstream(t, registry)

	// The package goes into the user's npm cache, and npx's install
	// directory in it, without Douse.
	userCache := t.TempDir()
	prime := exec.Command(npx, "--yes", "--cache", userCache, "--registry", registry.URL+"/", "npx-cached-tool@1.0.0")
	prime.Dir = t.TempDir()
	if out, err := prime.CombinedOutput(); err != nil || !strings.Contains(string(out), marker) {
		t.Fatalf("running the package with npx outside Douse failed: %v\n%s", err, out)
	}

	t.Chdir(t.TempDir())
	t.Setenv("npm_config_cache", userCache)
	dataDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	err = run([]string{
		"run", "--data-dir", dataDir, "--osv-url", osvSrv.URL, "--log-format", "json",
		"--", npx, "--yes", "npx-cached-tool@1.0.0",
	}, &stdout, &stderr)
	if strings.Contains(stdout.String(), marker) {
		t.Fatalf("npx ran the package from the cache it filled outside Douse\nstderr:\n%s", stderr.String())
	}
	if err == nil {
		t.Fatalf("douse run succeeded although the package has a malware advisory\nstderr:\n%s", stderr.String())
	}
	if rec := parseRunSummaryJSONLog(t, stderr.String()); rec.Summary.UnresolvedQuarantines != 1 {
		t.Fatalf("Douse did not refuse the package: summary=%+v", rec.Summary)
	}
	if entries, err := os.ReadDir(filepath.Join(dataDir, "npm-cache")); err != nil || len(entries) != 0 {
		t.Fatalf("douse run left its npm cache behind (entries %v, err %v)", entries, err)
	}
	// npm keeps its debug logs in its cache by default. They go to the data
	// directory instead, so the log that npm points to on failure outlives
	// the run's cache.
	if logs, _ := filepath.Glob(filepath.Join(dataDir, "npm-logs", "*-debug-*.log")); len(logs) == 0 {
		t.Fatalf("npm's debug logs were not kept in the data directory\nstderr:\n%s", stderr.String())
	}
	if _, logPath, ok := strings.Cut(stderr.String(), "A complete log of this run can be found in: "); ok {
		logPath, _, _ = strings.Cut(logPath, "\n")
		if _, err := os.Stat(strings.TrimSpace(logPath)); err != nil {
			t.Fatalf("the debug log that npm pointed to is gone: %v", err)
		}
	}
}

// When no archive came through Douse, the run summary names the causes that
// fit the command: npm has no cache of its own to take archives from under
// douse run, while other package managers keep theirs, and Yarn 2 and later
// do not use Douse at all.
func TestRunSummaryNoticeWhenNoArchiveCameThroughDouse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		npm      bool
		requests int64
		want     string
		notWant  string
	}{
		{"npm_no_requests", true, 0, "npm made no registry requests. Douse inspected no downloads on this run.", "Yarn"},
		{"other_no_requests", false, 0, "The command made no registry requests through Douse, so Douse checked no package on this run. Yarn 2 and later ignore NPM_CONFIG_REGISTRY", ""},
		{"npm_metadata_only", true, 3, "No package tarballs were downloaded through Douse on this run (metadata requests only).", "package-manager cache"},
		{"other_metadata_only", false, 3, "(metadata requests only; package-manager cache may have satisfied archives)", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			summary := proxy.RunSummary{Metrics: proxy.MetricsSnapshot{RequestsTotal: tc.requests}}
			printRunSummary(&buf, summary, runSummaryContext{NPMCommand: tc.npm, Profile: "balanced"}, nil)
			if !strings.Contains(buf.String(), tc.want) {
				t.Fatalf("missing %q in:\n%s", tc.want, buf.String())
			}
			if tc.notWant != "" && strings.Contains(buf.String(), tc.notWant) {
				t.Fatalf("unexpected %q in:\n%s", tc.notWant, buf.String())
			}
		})
	}
}
