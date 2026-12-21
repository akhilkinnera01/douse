package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	maxUpstreamRedirects = 5
)

var (
	// ErrSSRFBlocked indicates an outbound fetch targeted a disallowed host, scheme, or IP range.
	ErrSSRFBlocked = errors.New("proxy: outbound request blocked by SSRF guard")

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

type egressGuard struct {
	allowLoopback      bool
	allowPrivate       bool
	allowHTTP          bool
	upstreamOrigin     *url.URL
	allowedHosts       []string
	upstreamProxy      string
	selfListenIP       netip.Addr
	selfListenPort     uint16
	selfListenLoopback bool
	testTLSConfig      *tls.Config
}

// NewEgressHTTPClient builds an SSRF-hardened HTTP client pinned to upstream
// and extraAllowedHosts, blocking link-local/metadata IPs unconditionally and
// RFC1918/CGNAT ranges unless allowPrivate is true. Outbound HTTPS_PROXY,
// HTTP_PROXY, and NO_PROXY environment variables are honored safely without
// relaxing direct-dial or target-allowlist SSRF protections.
func NewEgressHTTPClient(upstream *url.URL, allowPrivate bool, extraAllowedHosts []string, timeout time.Duration) *http.Client {
	return newEgressGuard(upstream, allowPrivate, extraAllowedHosts).newHTTPClient(timeout)
}

// NewEgressHTTPClientWithProxy builds an SSRF-hardened HTTP client using an
// explicit upstreamProxy setting ("" for environment HTTPS_PROXY/HTTP_PROXY/
// NO_PROXY, "direct"/"none" to bypass proxies, or an http:// or https:// proxy
// URL).
func NewEgressHTTPClientWithProxy(upstream *url.URL, allowPrivate bool, extraAllowedHosts []string, upstreamProxy string, timeout time.Duration) (*http.Client, error) {
	if err := ValidateUpstreamProxy(upstreamProxy); err != nil {
		return nil, err
	}
	g := newEgressGuard(upstream, allowPrivate, extraAllowedHosts)
	g.upstreamProxy = strings.TrimSpace(upstreamProxy)
	return g.newHTTPClient(timeout), nil
}

func newEgressGuard(upstream *url.URL, allowPrivate bool, extraAllowedHosts []string) *egressGuard {
	uHost := strings.ToLower(upstream.Hostname())
	isLoopbackHost := isLoopbackHostname(uHost)

	g := &egressGuard{
		allowLoopback:  isLoopbackHost,
		allowPrivate:   allowPrivate,
		allowHTTP:      strings.EqualFold(upstream.Scheme, "http"),
		upstreamOrigin: upstream,
	}

	seen := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			g.allowedHosts = append(g.allowedHosts, h)
		}
	}

	addHost(uHost)
	// Default trusted CDN suffixes for the official public npm registry.
	if uHost == "registry.npmjs.org" || strings.HasSuffix(uHost, ".npmjs.org") {
		addHost("*.npmjs.org")
		addHost("*.npmjs.com")
	}
	for _, h := range extraAllowedHosts {
		addHost(h)
	}
	return g
}

func (g *egressGuard) newHTTPClient(timeout time.Duration) *http.Client {
	directDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   g.dialControl,
	}
	proxyDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   g.proxyDialControl,
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if g.testTLSConfig != nil {
		tlsCfg = g.testTLSConfig.Clone()
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	directTransport := &http.Transport{
		DialContext:           directDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       tlsCfg,
	}

	proxiedTransport := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			if u, ok := r.Context().Value(proxyURLCtxKey{}).(*url.URL); ok && u != nil {
				return u, nil
			}
			return nil, fmt.Errorf("%w: proxied transport invoked without validated proxy URL", ErrSSRFBlocked)
		},
		DialContext:           proxyDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       tlsCfg.Clone(),
	}

	proxyFn, err := UpstreamProxyFunc(g.upstreamProxy)
	if err != nil {
		proxyFn = func(*http.Request) (*url.URL, error) {
			return nil, err
		}
	}

	transport := &egressRoundTripper{
		guard:     g,
		proxyFunc: proxyFn,
		direct:    directTransport,
		proxied:   proxiedTransport,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxUpstreamRedirects {
				return fmt.Errorf("%w: exceeded max %d redirects", ErrSSRFBlocked, maxUpstreamRedirects)
			}
			prev := via[len(via)-1]
			// Never allow HTTPS -> HTTP protocol downgrade on redirect.
			if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: refused HTTPS to %s redirect downgrade", ErrSSRFBlocked, req.URL.Scheme)
			}
			// Enforce destination host allowlist on EVERY redirect hop.
			if err := g.validateURL(req.URL, true); err != nil {
				return err
			}
			// Strip sensitive headers whenever the redirect target is not the
			// configured upstream origin (prevents Go from re-attaching initial
			// credentials across multi-hop redirects).
			if !sameURLOrigin(g.upstreamOrigin, req.URL) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Npm-Auth-Type")
			}
			return nil
		},
	}
}

// validateURL validates scheme, credentials, literal IP safety, and host
// allowlist for an outbound URL.
func (g *egressGuard) validateURL(u *url.URL, enforceHostAllowlist bool) error {
	if u == nil {
		return fmt.Errorf("%w: nil URL", ErrSSRFBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always permitted.
	case "http":
		if !g.allowHTTP {
			return fmt.Errorf("%w: insecure http:// scheme disallowed for %q", ErrSSRFBlocked, u.Redacted())
		}
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrSSRFBlocked, u.Scheme)
	}

	if u.User != nil {
		return fmt.Errorf("%w: embedded URL userinfo is not permitted", ErrSSRFBlocked)
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: empty target host", ErrSSRFBlocked)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if err := g.checkAddr(addr); err != nil {
			return err
		}
	}

	if enforceHostAllowlist && !g.hostAllowed(host) {
		return fmt.Errorf("%w: target host %q is not in allowed upstream host list", ErrSSRFBlocked, host)
	}

	return nil
}

// dialControl enforces IP-level SSRF checks right before the kernel connects,
// preventing DNS rebinding TOCTOU attacks against loopback, RFC1918, and cloud
// metadata endpoints (169.254.169.254 / fe80::/10).
func (g *egressGuard) dialControl(_ string, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return fmt.Errorf("%w: invalid dial address %q", ErrSSRFBlocked, address)
		}
		addr, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			return fmt.Errorf("%w: invalid dial IP %q", ErrSSRFBlocked, host)
		}
		return g.checkAddr(addr)
	}
	return g.checkAddr(ap.Addr())
}

func (g *egressGuard) checkAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrSSRFBlocked)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%w: disallowed non-unicast IP %s", ErrSSRFBlocked, addr)
	}
	// Cloud metadata / link-local ranges (169.254.0.0/16, fe80::/10) are ALWAYS
	// blocked, even when --allow-private-upstream is enabled for internal RFC1918 registries.
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: link-local/metadata IP %s is always blocked", ErrSSRFBlocked, addr)
	}
	if addr.IsLoopback() {
		if !g.allowLoopback {
			return fmt.Errorf("%w: loopback IP %s is blocked", ErrSSRFBlocked, addr)
		}
		return nil
	}
	if addr.IsPrivate() || cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) {
		if !g.allowPrivate {
			return fmt.Errorf("%w: private/internal IP %s is blocked", ErrSSRFBlocked, addr)
		}
		return nil
	}
	return nil
}

func (g *egressGuard) hostAllowed(host string) bool {
	for _, pat := range g.allowedHosts {
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".npmjs.org"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func isLoopbackHostname(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func sameURLOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// detachContextWithTimeout creates an independent bounded context for shared
// singleflight upstream work so one cancelled client request cannot abort
// coalesced sibling requests.
func detachContextWithTimeout(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		return context.WithTimeout(context.Background(), timeout)
	}
	return context.WithTimeout(context.WithoutCancel(parent), timeout)
}
