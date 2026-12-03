package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
)

// A port identifies a listener, not a registry artifact. Retain evidence of
// the actual public metadata emitted by this listener; never persist secrets,
// guess the origin of an old loopback URL or copy a signed CDN URL to disk.
func (s *Server) rememberPublicLockfileBindings(base string, meta *packumentMeta) {
	const registry = "https://registry.npmjs.org"
	if strings.TrimRight(s.cfg.UpstreamURL, "/") != registry || base != s.cfg.PublicBaseURL {
		return
	}
	for version, vm := range meta.versions {
		if !strings.HasPrefix(vm.integrity, "sha512-") ||
			vm.tarballURL != buildProxyTarballURL(registry, meta.name, vm.tarballFile) {
			continue
		}
		url := buildProxyTarballURL(base, meta.name, vm.tarballFile)
		key := bindingKey(meta.name, version, vm.integrity, url)
		if s.lockBindingCount.Load() >= 65536 {
			return // unrecorded bindings cannot authorize a rewrite
		}
		if _, loaded := s.lockBindings.LoadOrStore(key, struct{}{}); !loaded {
			s.lockBindingCount.Add(1)
		}
	}
}

func bindingKey(pkg, version, integrity, resolved string) [32]byte {
	key, _ := json.Marshal([4]string{pkg, version, integrity, resolved})
	return sha256.Sum256(key)
}

func (s *Server) PublicLockfileBinding(pkg, version, integrity, resolved string) bool {
	_, ok := s.lockBindings.Load(bindingKey(pkg, version, integrity, resolved))
	return ok
}
