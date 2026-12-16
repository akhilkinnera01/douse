package lockdiff

import (
	"net/url"
	"strings"
)

// PackageOrigin classifies where a lockfile entry was resolved from so Douse
// can avoid sending private or unknown-origin package names and versions to
// the public api.osv.dev service by default.
type PackageOrigin string

const (
	OriginPublicNPM PackageOrigin = "public_npm"
	OriginPrivate   PackageOrigin = "private"
	OriginUnknown   PackageOrigin = "unknown"
)

// IsPublicOSVEndpoint reports whether rawURL targets the public OSV service
// (api.osv.dev or any *.osv.dev host). Empty URLs default to the public
// endpoint and therefore return true. Custom or self-hosted advisory endpoints
// return false.
func IsPublicOSVEndpoint(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return host == "api.osv.dev" || host == "osv.dev" || strings.HasSuffix(host, ".osv.dev")
}

// ClassifyPackageOrigin classifies a lockfile entry's resolved URL.
// Only HTTPS URLs hosted on registry.npmjs.org, *.npmjs.org, or *.npmjs.com
// count as OriginPublicNPM. Empty values return OriginUnknown; any other URL
// or non-registry specifier returns OriginPrivate.
func ClassifyPackageOrigin(resolved string) PackageOrigin {
	r := strings.TrimSpace(resolved)
	if r == "" {
		return OriginUnknown
	}
	u, err := url.Parse(r)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return OriginPrivate
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "registry.npmjs.org" || strings.HasSuffix(host, ".npmjs.org") || strings.HasSuffix(host, ".npmjs.com") {
		return OriginPublicNPM
	}
	return OriginPrivate
}

// LockdiffChangeOrigin determines the package origin for a lockdiff change,
// falling back to the configured upstream registry URL when the lockfile
// omits a resolved field (e.g. normalized npm or default-registry pnpm entries).
func LockdiffChangeOrigin(resolved, registryURL string) PackageOrigin {
	if strings.TrimSpace(resolved) != "" {
		return ClassifyPackageOrigin(resolved)
	}
	if strings.TrimSpace(registryURL) != "" {
		return ClassifyPackageOrigin(registryURL)
	}
	return OriginUnknown
}

// ShouldQueryOSV reports whether a package from origin may be queried against
// OSV under the active endpoint and privacy settings. Custom advisory endpoints
// (publicOSV == false) and explicit opt-in (includePrivate == true) query all
// origins; the public OSV service queries only OriginPublicNPM by default.
func ShouldQueryOSV(origin PackageOrigin, publicOSV, includePrivate bool) bool {
	if !publicOSV || includePrivate {
		return true
	}
	return origin == OriginPublicNPM
}
