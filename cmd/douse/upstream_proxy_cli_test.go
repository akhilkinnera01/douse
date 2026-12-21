package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEnsureChildLoopbackNoProxy(t *testing.T) {
	// Without proxy variables, environment is untouched.
	base := []string{"PATH=/usr/bin", "HOME=/tmp/u"}
	got := ensureChildLoopbackNoProxy(base)
	if envValueCaseInsensitive(got, "NO_PROXY") != "" {
		t.Fatalf("expected NO_PROXY unchanged without proxy vars, got %q", envValueCaseInsensitive(got, "NO_PROXY"))
	}

	// With HTTP_PROXY set and no NO_PROXY, adds 127.0.0.1 and localhost.
	withProxy := []string{"PATH=/usr/bin", "HTTPS_PROXY=http://proxy.corp:3128"}
	got = ensureChildLoopbackNoProxy(withProxy)
	noProxy := envValueCaseInsensitive(got, "NO_PROXY")
	if noProxy != "127.0.0.1,localhost" {
		t.Fatalf("NO_PROXY = %q, want 127.0.0.1,localhost", noProxy)
	}

	// Preserves existing corporate NO_PROXY entries without duplicating loopback entries.
	withExisting := []string{
		"HTTP_PROXY=http://proxy.corp:3128",
		"NO_PROXY=.corp.internal,localhost,10.0.0.0/8",
	}
	got = ensureChildLoopbackNoProxy(withExisting)
	noProxy = envValueCaseInsensitive(got, "NO_PROXY")
	if noProxy != ".corp.internal,localhost,10.0.0.0/8,127.0.0.1" {
		t.Fatalf("NO_PROXY = %q, want .corp.internal,localhost,10.0.0.0/8,127.0.0.1", noProxy)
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
