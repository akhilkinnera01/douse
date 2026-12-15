package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// foreignRequestLogInterval is the least time between two log lines about
// refused requests, since a web page can send them as fast as it likes.
const foreignRequestLogInterval = 10 * time.Second

// hostCheck decides which Host names the proxy answers.
type hostCheck struct {
	// loopback is set when the proxy listens on a loopback address. Only
	// then are Host names checked: the names that clients use to reach a
	// proxy on other interfaces cannot be known.
	loopback bool
	// publicHost is the host name of the public base URL, which a reverse
	// proxy on the same machine may pass on as the Host.
	publicHost string
}

func newHostCheck(listenAddr, publicBaseURL string) hostCheck {
	hc := hostCheck{}
	if host, _, err := net.SplitHostPort(listenAddr); err == nil {
		hc.loopback = isLocalHostname(host)
	}
	if publicBaseURL != "" {
		if u, err := url.Parse(publicBaseURL); err == nil {
			hc.publicHost = canonicalHostname(u.Hostname())
		}
	}
	return hc
}

// allows reports whether a proxy with this check answers a request whose
// Host header names hostname.
func (hc hostCheck) allows(hostname string) bool {
	if !hc.loopback {
		return true
	}
	hostname = canonicalHostname(hostname)
	return isLocalHostname(hostname) || (hc.publicHost != "" && hostname == hc.publicHost)
}

// isLocalHostname reports whether a host name can only mean this machine:
// localhost or a loopback IP address. Unlike isLoopbackHostname, it does not
// take subdomains of localhost, which some resolvers look up in DNS.
func isLocalHostname(name string) bool {
	name = canonicalHostname(name)
	if name == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(name)
	return err == nil && addr.Unmap().IsLoopback()
}

func canonicalHostname(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// foreignRequests counts the requests that refuseForeignRequest turns away
// and limits how often they are logged.
type foreignRequests struct {
	refused atomic.Int64

	mu       sync.Mutex
	nextLog  time.Time
	unlogged int64
}

// refuseForeignRequest answers a request that no package manager would send,
// and reports whether it did.
//
// Browsers add an Origin header, Fetch metadata (Sec-Fetch-Site) or both to
// the requests that web pages make, and package managers send neither. douse
// serves no pages, so it refuses a request that carries either one, except
// Sec-Fetch-Site: none, which marks a request that a person started, such as
// by typing the address. Without this, any page open in a browser on the
// machine could make douse fetch, inspect and record packages of its choice.
//
// Browsers send Fetch metadata only to localhost and HTTPS addresses, so a
// page that rebinds its own DNS name to 127.0.0.1 is not caught that way. A
// proxy on a loopback address therefore also refuses a Host that is not
// localhost, a loopback IP address or the public base URL's host.
func (s *Server) refuseForeignRequest(w http.ResponseWriter, r *http.Request) bool {
	var reason string
	if _, ok := r.Header["Origin"]; ok {
		reason = "Origin header present"
	} else if site := r.Header.Get("Sec-Fetch-Site"); site != "" && !strings.EqualFold(site, "none") {
		reason = "Sec-Fetch-Site header present"
	}
	if reason != "" {
		s.logForeignRequest(r, reason)
		writeJSONError(w, http.StatusForbidden, "douse does not answer requests from web pages")
		return true
	}
	if !s.hosts.loopback || r.Host == "" {
		return false
	}
	if err := validateOriginHost(r.Host); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return true
	}
	u, err := url.Parse("http://" + r.Host)
	if err == nil && s.hosts.allows(u.Hostname()) {
		return false
	}
	s.logForeignRequest(r, "Host is not a loopback name")
	writeJSONError(w, http.StatusForbidden, fmt.Sprintf(
		"douse listens on a loopback address and answers only requests to localhost, a loopback IP address or the --public-base-url host, not to %q", r.Host))
	return true
}

// logForeignRequest counts a refused request and logs it, unless another was
// logged less than foreignRequestLogInterval ago. Each line says how many
// went unlogged since the line before.
func (s *Server) logForeignRequest(r *http.Request, reason string) {
	f := &s.foreign
	f.refused.Add(1)
	now := time.Now()
	f.mu.Lock()
	if now.Before(f.nextLog) {
		f.unlogged++
		f.mu.Unlock()
		return
	}
	unlogged := f.unlogged
	f.unlogged = 0
	f.nextLog = now.Add(foreignRequestLogInterval)
	f.mu.Unlock()
	s.logger.Warn("refused a request that a package manager would not send",
		"reason", reason,
		"method", r.Method,
		"path", truncateRunString(r.URL.Path, 256),
		"host", truncateRunString(r.Host, 256),
		"origin", truncateRunString(r.Header.Get("Origin"), 256),
		"sec_fetch_site", truncateRunString(r.Header.Get("Sec-Fetch-Site"), 64),
		"remote_addr", r.RemoteAddr,
		"unlogged_before", unlogged,
	)
}
