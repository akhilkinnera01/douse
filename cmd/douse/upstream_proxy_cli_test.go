package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/proxy"
)

func TestEnsureChildLoopbackNoProxy(t *testing.T) {
	// Without proxy variables or .npmrc proxy settings, environment is untouched.
	base := []string{"PATH=/usr/bin", "HOME=/tmp/u"}
	got := ensureChildLoopbackNoProxy(base, npmProxyConfig{})
	if envValueCaseInsensitive(got, "NO_PROXY") != "" {
		t.Fatalf("expected NO_PROXY unchanged without proxy vars, got %q", envValueCaseInsensitive(got, "NO_PROXY"))
	}
	if envValueCaseInsensitive(got, "NPM_CONFIG_NOPROXY") != "" {
		t.Fatalf("expected NPM_CONFIG_NOPROXY unchanged without proxy vars, got %q", envValueCaseInsensitive(got, "NPM_CONFIG_NOPROXY"))
	}

	// With HTTPS_PROXY set and no NO_PROXY, adds 127.0.0.1 and localhost to both NO_PROXY and NPM_CONFIG_NOPROXY.
	withProxy := []string{"PATH=/usr/bin", "HTTPS_PROXY=http://proxy.corp:3128"}
	got = ensureChildLoopbackNoProxy(withProxy, npmProxyConfig{})
	if noProxy := envValueCaseInsensitive(got, "NO_PROXY"); noProxy != "127.0.0.1,localhost" {
		t.Fatalf("NO_PROXY = %q, want 127.0.0.1,localhost", noProxy)
	}
	if npmNoProxy := envValueCaseInsensitive(got, "NPM_CONFIG_NOPROXY"); npmNoProxy != "127.0.0.1,localhost" {
		t.Fatalf("NPM_CONFIG_NOPROXY = %q, want 127.0.0.1,localhost", npmNoProxy)
	}

	// Preserves existing corporate NO_PROXY entries without duplicating loopback entries.
	withExisting := []string{
		"HTTP_PROXY=http://proxy.corp:3128",
		"NO_PROXY=.corp.internal,localhost,10.0.0.0/8",
	}
	got = ensureChildLoopbackNoProxy(withExisting, npmProxyConfig{})
	if noProxy := envValueCaseInsensitive(got, "NO_PROXY"); noProxy != ".corp.internal,localhost,10.0.0.0/8,127.0.0.1" {
		t.Fatalf("NO_PROXY = %q, want .corp.internal,localhost,10.0.0.0/8,127.0.0.1", noProxy)
	}

	// Proxy configured only in .npmrc (no HTTP_PROXY/HTTPS_PROXY in env) must
	// still bypass loopback for Douse while preserving .npmrc noproxy entries.
	got = ensureChildLoopbackNoProxy(base, npmProxyConfig{
		httpProxy: "http://proxy.corp:3128",
		noProxy:   []string{"corp.internal", "10.0.0.0/8"},
	})
	want := "corp.internal,10.0.0.0/8,127.0.0.1,localhost"
	if noProxy := envValueCaseInsensitive(got, "NO_PROXY"); noProxy != want {
		t.Fatalf(".npmrc proxy NO_PROXY = %q, want %q", noProxy, want)
	}
	if npmNoProxy := envValueCaseInsensitive(got, "NPM_CONFIG_NOPROXY"); npmNoProxy != want {
		t.Fatalf(".npmrc proxy NPM_CONFIG_NOPROXY = %q, want %q", npmNoProxy, want)
	}

	// Authenticated .npmrc proxy redacted from npm config list --json must still
	// inject loopback bypass so npm talks directly to Douse instead of failing with E502.
	got = ensureChildLoopbackNoProxy(base, npmProxyConfig{redacted: true})
	if noProxy := envValueCaseInsensitive(got, "NO_PROXY"); noProxy != "127.0.0.1,localhost" {
		t.Fatalf("redacted .npmrc proxy NO_PROXY = %q, want 127.0.0.1,localhost", noProxy)
	}
	if npmNoProxy := envValueCaseInsensitive(got, "NPM_CONFIG_NOPROXY"); npmNoProxy != "127.0.0.1,localhost" {
		t.Fatalf("redacted .npmrc proxy NPM_CONFIG_NOPROXY = %q, want 127.0.0.1,localhost", npmNoProxy)
	}
}

func TestExtractNPMProxyConfig(t *testing.T) {
	// Unset proxy keys in standard npm config list --json stay inactive.
	unsetJSON := []byte(`{"npm-version":"11.17.0","proxy":null,"https-proxy":null,"noproxy":[""]}`)
	if cfg := extractNPMProxyConfig(unsetJSON, true); cfg.active() || len(cfg.noProxy) != 0 {
		t.Fatalf("unset JSON yielded %+v, want inactive empty config", cfg)
	}

	// Plain .npmrc proxy + array noproxy (npm 10/11 shape).
	plainJSON := []byte(`{"npm-version":"11.17.0","proxy":"http://proxy.corp:3128","https-proxy":"http://sproxy.corp:3129","noproxy":["corp.local,10.0.0.0/8"]}`)
	cfg := extractNPMProxyConfig(plainJSON, true)
	if !cfg.active() || cfg.redacted {
		t.Fatalf("plain JSON active=%v redacted=%v, want active=true redacted=false", cfg.active(), cfg.redacted)
	}
	if cfg.httpProxy != "http://proxy.corp:3128" || cfg.httpsProxy != "http://sproxy.corp:3129" {
		t.Fatalf("unexpected proxy URLs: %+v", cfg)
	}
	if strings.Join(cfg.noProxy, ",") != "corp.local,10.0.0.0/8" {
		t.Fatalf("noproxy = %v, want [corp.local 10.0.0.0/8]", cfg.noProxy)
	}

	// Authenticated proxy in .npmrc causes npm to omit the proxy key entirely.
	redactedJSON := []byte(`{"npm-version":"11.17.0","https-proxy":null,"noproxy":"corp.local"}`)
	cfg = extractNPMProxyConfig(redactedJSON, true)
	if !cfg.active() || !cfg.redacted {
		t.Fatalf("redacted JSON yielded %+v, want active=true redacted=true", cfg)
	}
	if strings.Join(cfg.noProxy, ",") != "corp.local" {
		t.Fatalf("string noproxy = %v, want [corp.local]", cfg.noProxy)
	}
}

func TestResolveRunUpstreamProxy(t *testing.T) {
	npmCfg := npmProxyConfig{
		httpProxy:  "http://http-proxy.corp:3128",
		httpsProxy: "http://https-proxy.corp:3129",
		noProxy:    []string{"api.osv.dev"},
	}

	// 1. Explicit CLI flag always wins over env and .npmrc.
	got, err := resolveRunUpstreamProxy("direct", []string{"HTTPS_PROXY=http://env.corp:8080"}, npmCfg, "https://registry.npmjs.org")
	if err != nil || got != "direct" {
		t.Fatalf("explicit direct got (%q, %v), want (direct, nil)", got, err)
	}

	// 2. Shell HTTPS_PROXY wins over .npmrc (returns "" so proxyFromEnv handles it).
	got, err = resolveRunUpstreamProxy("", []string{"HTTPS_PROXY=http://env.corp:8080"}, npmCfg, "https://registry.npmjs.org")
	if err != nil || got != "" {
		t.Fatalf("env HTTPS_PROXY precedence got (%q, %v), want (\"\", nil)", got, err)
	}

	// 3. .npmrc-only proxy supplies upstream proxy for HTTPS when env is unset.
	got, err = resolveRunUpstreamProxy("", nil, npmCfg, "https://registry.npmjs.org")
	if err != nil || got != "http://https-proxy.corp:3129" {
		t.Fatalf(".npmrc https-proxy got (%q, %v), want (http://https-proxy.corp:3129, nil)", got, err)
	}

	// 4. .npmrc proxy= falls back for HTTPS when https-proxy= is unset.
	got, err = resolveRunUpstreamProxy("", nil, npmProxyConfig{httpProxy: "http://proxy.corp:3128"}, "https://registry.npmjs.org")
	if err != nil || got != "http://proxy.corp:3128" {
		t.Fatalf(".npmrc proxy fallback got (%q, %v), want (http://proxy.corp:3128, nil)", got, err)
	}

	// 5. .npmrc noproxy bypasses .npmrc proxy for matching target.
	got, err = resolveRunUpstreamProxy("", nil, npmCfg, "https://api.osv.dev")
	if err != nil || got != "direct" {
		t.Fatalf(".npmrc noproxy got (%q, %v), want (direct, nil)", got, err)
	}

	// 6. Link-local/metadata proxy in .npmrc is rejected with ErrSSRFBlocked.
	_, err = resolveRunUpstreamProxy("", nil, npmProxyConfig{httpsProxy: "http://169.254.169.254:80"}, "https://registry.npmjs.org")
	if !errors.Is(err, proxy.ErrSSRFBlocked) {
		t.Fatalf("link-local .npmrc proxy err = %v, want ErrSSRFBlocked", err)
	}
}

func TestUpstreamProxyCLIFlagValidation(t *testing.T) {
	var out, errBuf bytes.Buffer

	if err := run([]string{"start", "--upstream-proxy", "http://169.254.169.254:80"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--upstream-proxy") {
		t.Fatalf("start expected --upstream-proxy error for link-local IP, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"run", "--upstream-proxy", "socks5://10.0.0.1:1080", "--", "echo", "ok"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--upstream-proxy") {
		t.Fatalf("run expected --upstream-proxy error for socks5 scheme, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"lockdiff", "--upstream-proxy", "http://169.254.169.254:80", "a.json", "b.json"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--upstream-proxy") {
		t.Fatalf("lockdiff expected --upstream-proxy error for link-local IP, got %v", err)
	}
}
