package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type proxyURLCtxKey struct{}

// ValidateUpstreamProxy checks an explicit --upstream-proxy setting. Empty
// string selects standard environment variables (HTTPS_PROXY, HTTP_PROXY,
// NO_PROXY); "direct" or "none" disables proxying; otherwise raw must be an
// http:// or https:// proxy URL whose host is not a link-local/metadata IP.
func ValidateUpstreamProxy(raw string) error {
	_, err := parseUpstreamProxySetting(raw)
	return err
}

// UpstreamProxyFunc returns an http.Transport Proxy callback for raw:
//   - "" honors HTTPS_PROXY/HTTP_PROXY/NO_PROXY from the process environment
//   - "direct" or "none" disables proxying
//   - an http:// or https:// URL routes requests through that proxy
//
// Returned proxy URLs are validated against unsupported schemes and
// link-local/metadata IP addresses.
func UpstreamProxyFunc(raw string) (func(*http.Request) (*url.URL, error), error) {
	mode, explicitURL, err := resolveUpstreamProxySetting(raw)
	if err != nil {
		return nil, err
	}
	switch mode {
	case proxyModeDirect:
		return func(*http.Request) (*url.URL, error) { return nil, nil }, nil
	case proxyModeExplicit:
		uCopy := *explicitURL
		return func(*http.Request) (*url.URL, error) {
			u := uCopy
			return &u, nil
		}, nil
	default:
		return proxyFromEnv, nil
	}
}

type upstreamProxyMode int

const (
	proxyModeEnv upstreamProxyMode = iota
	proxyModeDirect
	proxyModeExplicit
)

func parseUpstreamProxySetting(raw string) (*url.URL, error) {
	_, u, err := resolveUpstreamProxySetting(raw)
	return u, err
}

func resolveUpstreamProxySetting(raw string) (upstreamProxyMode, *url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return proxyModeEnv, nil, nil
	}
	if strings.EqualFold(trimmed, "direct") || strings.EqualFold(trimmed, "none") {
		return proxyModeDirect, nil, nil
	}
	u, err := parseAndValidateProxyURL(trimmed)
	if err != nil {
		return proxyModeEnv, nil, err
	}
	return proxyModeExplicit, u, nil
}

func parseAndValidateProxyURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid upstream proxy URL", ErrSSRFBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported upstream proxy scheme %q (want http or https)", ErrSSRFBlocked, u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: empty upstream proxy host in %q", ErrSSRFBlocked, u.Redacted())
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid upstream proxy port in %q", ErrSSRFBlocked, u.Redacted())
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := checkProxyAddr(addr); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// checkProxyAddr blocks non-unicast and link-local/cloud-metadata IP ranges
// (169.254.0.0/16, fe80::/10) unconditionally for upstream proxy hops, while
// permitting public, RFC1918/private, CGNAT, and loopback corporate proxies.
func checkProxyAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid upstream proxy IP address", ErrSSRFBlocked)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%w: disallowed non-unicast upstream proxy IP %s", ErrSSRFBlocked, addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: link-local/metadata upstream proxy IP %s is always blocked", ErrSSRFBlocked, addr)
	}
	return nil
}

func getEnvAny(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// proxyFromEnv resolves HTTPS_PROXY/HTTP_PROXY/NO_PROXY dynamically from the
// current process environment without global once-caching, enforcing scheme
// and link-local/metadata validation on the resolved proxy URL.
func proxyFromEnv(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	if matchesNoProxy(req.URL, getEnvAny("NO_PROXY", "no_proxy")) {
		return nil, nil
	}
	var raw string
	switch strings.ToLower(req.URL.Scheme) {
	case "https":
		raw = getEnvAny("HTTPS_PROXY", "https_proxy")
	case "http":
		raw = getEnvAny("HTTP_PROXY", "http_proxy")
	default:
		return nil, nil
	}
	if raw == "" {
		return nil, nil
	}
	return parseAndValidateProxyURL(raw)
}

// MatchesNoProxy reports whether target should bypass an upstream HTTP proxy
// under the comma-separated noProxy list (in addition to loopback targets).
func MatchesNoProxy(target *url.URL, noProxy string) bool {
	return matchesNoProxy(target, noProxy)
}

func matchesNoProxy(target *url.URL, noProxy string) bool {
	if target == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(target.Hostname()))
	if host == "" {
		return false
	}
	// Always bypass proxy for loopback targets (matching Go's httpproxy).
	if isLoopbackHostname(host) {
		return true
	}
	noProxy = strings.TrimSpace(noProxy)
	if noProxy == "" {
		return false
	}
	port := target.Port()
	if port == "" {
		switch strings.ToLower(target.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	targetIP, isIP := parseUnmappedAddr(host)

	for _, rawRule := range strings.Split(noProxy, ",") {
		rule := strings.ToLower(strings.TrimSpace(rawRule))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		if isIP {
			if pfx, err := netip.ParsePrefix(rule); err == nil {
				if pfx.Contains(targetIP) {
					return true
				}
				continue
			}
			if ruleIP, ok := parseUnmappedAddr(strings.Trim(rule, "[]")); ok {
				if ruleIP == targetIP {
					return true
				}
				continue
			}
		}
		ruleHost := rule
		rulePort := ""
		if h, p, err := net.SplitHostPort(rule); err == nil {
			ruleHost = strings.Trim(h, "[]")
			rulePort = p
		}
		if rulePort != "" && rulePort != port {
			continue
		}
		if isIP {
			if ruleIP, ok := parseUnmappedAddr(ruleHost); ok && ruleIP == targetIP {
				return true
			}
			continue
		}
		if strings.HasPrefix(ruleHost, ".") {
			if strings.HasSuffix(host, ruleHost) && len(host) > len(ruleHost) {
				return true
			}
			continue
		}
		if host == ruleHost || strings.HasSuffix(host, "."+ruleHost) {
			return true
		}
	}
	return false
}

func parseUnmappedAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (g *egressGuard) setSelfListenAddr(listenAddr string) {
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" {
		return
	}
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return
	}
	g.selfListenPort = uint16(port)
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || host == "0.0.0.0" || host == "::" || isLoopbackHostname(host) {
		g.selfListenLoopback = true
	}
	if addr, ok := parseUnmappedAddr(host); ok {
		g.selfListenIP = addr
	}
}

func (g *egressGuard) isSelfListenEndpoint(host string, port uint16) bool {
	if g.selfListenPort == 0 || port != g.selfListenPort {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if g.selfListenLoopback && isLoopbackHostname(host) {
		return true
	}
	if addr, ok := parseUnmappedAddr(host); ok {
		if g.selfListenLoopback && addr.IsLoopback() {
			return true
		}
		if g.selfListenIP.IsValid() && !g.selfListenIP.IsUnspecified() && addr == g.selfListenIP {
			return true
		}
	}
	return false
}

func (g *egressGuard) validateProxyURL(u *url.URL) error {
	if u == nil {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported upstream proxy scheme %q", ErrSSRFBlocked, u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: empty upstream proxy host", ErrSSRFBlocked)
	}
	if addr, ok := parseUnmappedAddr(host); ok {
		if err := checkProxyAddr(addr); err != nil {
			return err
		}
	}
	portNum := uint16(80)
	if scheme == "https" {
		portNum = 443
	}
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1 || parsed > 65535 {
			return fmt.Errorf("%w: invalid upstream proxy port in %q", ErrSSRFBlocked, u.Redacted())
		}
		portNum = uint16(parsed)
	}
	if g.isSelfListenEndpoint(host, portNum) {
		return fmt.Errorf("%w: upstream proxy %q points to douse's own listener", ErrSSRFBlocked, u.Redacted())
	}
	return nil
}

// proxyDialControl validates the resolved kernel IP for an outbound proxy hop:
// it allows configured private/loopback corporate proxies while still blocking
// cloud metadata/link-local ranges, non-unicast IPs, and self-proxy loops.
func (g *egressGuard) proxyDialControl(_ string, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		host, portStr, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return fmt.Errorf("%w: invalid proxy dial address %q", ErrSSRFBlocked, address)
		}
		addr, ok := parseUnmappedAddr(host)
		if !ok {
			return fmt.Errorf("%w: invalid proxy dial IP %q", ErrSSRFBlocked, host)
		}
		if err := checkProxyAddr(addr); err != nil {
			return err
		}
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
			if g.isSelfListenEndpoint(addr.String(), uint16(p)) {
				return fmt.Errorf("%w: upstream proxy address %s points to douse's own listener", ErrSSRFBlocked, address)
			}
		}
		return nil
	}
	addr := ap.Addr().Unmap()
	if err := checkProxyAddr(addr); err != nil {
		return err
	}
	if g.isSelfListenEndpoint(addr.String(), ap.Port()) {
		return fmt.Errorf("%w: upstream proxy address %s points to douse's own listener", ErrSSRFBlocked, address)
	}
	return nil
}

// egressRoundTripper separates direct connections (strict dialControl blocking
// loopback/RFC1918 unless explicitly permitted) from configured upstream proxy
// hops (proxyDialControl permitting the corporate proxy hop while still
// enforcing target URL allowlists, redirect checks, and link-local/metadata
// blocking).
type egressRoundTripper struct {
	guard     *egressGuard
	proxyFunc func(*http.Request) (*url.URL, error)
	direct    *http.Transport
	proxied   *http.Transport
}

func (rt *egressRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := rt.guard.validateURL(req.URL, true); err != nil {
		return nil, err
	}
	proxyURL, err := rt.proxyFunc(req)
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		return rt.direct.RoundTrip(req)
	}
	if err := rt.guard.validateProxyURL(proxyURL); err != nil {
		return nil, err
	}
	reqWithProxy := req.Clone(context.WithValue(req.Context(), proxyURLCtxKey{}, proxyURL))
	return rt.proxied.RoundTrip(reqWithProxy)
}

func (rt *egressRoundTripper) CloseIdleConnections() {
	rt.direct.CloseIdleConnections()
	rt.proxied.CloseIdleConnections()
}
