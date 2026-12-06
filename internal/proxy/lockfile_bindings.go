package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const (
	canonicalPublicNPMRegistry = "https://registry.npmjs.org"
	maxPackLockBindings        = 131072
	maxTarballLockBindings     = 65536
)

// IsCanonicalPublicNPMRegistry reports whether raw refers strictly to the
// canonical public npm registry origin (https://registry.npmjs.org, with
// optional :443 port and trailing slash, and no credentials, sub-path, query,
// or fragment).
func IsCanonicalPublicNPMRegistry(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if !strings.EqualFold(u.Hostname(), "registry.npmjs.org") {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return u.RawQuery == "" && u.Fragment == ""
}

// isAnonymousPublicRequest reports whether the request carries no credentials.
// npm sends Npm-Auth-Type even on anonymous reads (it names the auth method,
// not a secret), so only actual credential headers disqualify a public binding.
func isAnonymousPublicRequest(h http.Header) bool {
	return h.Get("Authorization") == "" &&
		h.Get("Cookie") == "" &&
		h.Get("Npm-Otp") == "" &&
		h.Get("Proxy-Authorization") == ""
}

func (s *Server) publicLockBindingKey(base, pkg, version string, vm versionMeta) ([32]byte, bool) {
	if !IsCanonicalPublicNPMRegistry(s.cfg.UpstreamURL) || base != s.cfg.PublicBaseURL {
		return [32]byte{}, false
	}
	if !strings.HasPrefix(vm.integrity, "sha512-") ||
		vm.tarballURL != buildProxyTarballURL(canonicalPublicNPMRegistry, pkg, vm.tarballFile) {
		return [32]byte{}, false
	}
	resolved := buildProxyTarballURL(base, pkg, vm.tarballFile)
	return bindingKey(pkg, version, vm.integrity, resolved), true
}

// A port identifies a listener, not a registry artifact. Retain evidence of
// the actual public metadata emitted by this listener; never persist secrets,
// guess the origin of an old loopback URL or copy a signed CDN URL to disk.
func (s *Server) rememberPublicLockfileBindings(base string, meta *packumentMeta) {
	if meta == nil || !IsCanonicalPublicNPMRegistry(s.cfg.UpstreamURL) || base != s.cfg.PublicBaseURL {
		return
	}
	s.lockBindingsMu.Lock()
	defer s.lockBindingsMu.Unlock()
	if s.packLockBindings == nil {
		s.packLockBindings = make(map[[32]byte]struct{})
	}
	for version, vm := range meta.versions {
		key, ok := s.publicLockBindingKey(base, meta.name, version, vm)
		if !ok {
			continue
		}
		if _, exists := s.packLockBindings[key]; exists {
			continue
		}
		if len(s.packLockBindings) >= maxPackLockBindings {
			return // unrecorded bindings cannot authorize a rewrite
		}
		s.packLockBindings[key] = struct{}{}
	}
}

// rememberServedPublicLockfileBinding records a verified binding for a public
// tarball actually delivered by this listener in a dedicated bounded map so
// huge packuments with thousands of historical versions cannot crowd out
// installed packages.
func (s *Server) rememberServedPublicLockfileBinding(base, pkg string, vm versionMeta) {
	key, ok := s.publicLockBindingKey(base, pkg, vm.version, vm)
	if !ok {
		return
	}
	s.lockBindingsMu.Lock()
	defer s.lockBindingsMu.Unlock()
	if s.tarballLockBindings == nil {
		s.tarballLockBindings = make(map[[32]byte]struct{})
	}
	if _, exists := s.tarballLockBindings[key]; exists {
		return
	}
	if len(s.tarballLockBindings) >= maxTarballLockBindings {
		return
	}
	s.tarballLockBindings[key] = struct{}{}
}

func bindingKey(pkg, version, integrity, resolved string) [32]byte {
	key, _ := json.Marshal([4]string{pkg, version, integrity, resolved})
	return sha256.Sum256(key)
}

func (s *Server) PublicLockfileBinding(pkg, version, integrity, resolved string) bool {
	key := bindingKey(pkg, version, integrity, resolved)
	s.lockBindingsMu.RLock()
	defer s.lockBindingsMu.RUnlock()
	if _, ok := s.tarballLockBindings[key]; ok {
		return true
	}
	_, ok := s.packLockBindings[key]
	return ok
}
