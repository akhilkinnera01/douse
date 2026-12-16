package lockdiff

import (
	"net/url"
	"strings"

	"github.com/akhilkinnera01/douse/internal/model"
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

// lockfileOrigins applies a single privacy rule to scan and lockdiff. An npm
// entry with no resolved URL or a pnpm version-only dependency could have
// used a configured registry at install time. Neither the current fetch
// registry nor another copy with a public URL establishes its origin. pnpm
// explicitly named npmjs entries already carry a canonical public URL.
func lockfileOrigins(lf Lockfile) map[packageVersion]PackageOrigin {
	origins := make(map[packageVersion]PackageOrigin, len(lf.Entries))
	for _, e := range lf.Entries {
		key := packageVersion{strings.TrimSpace(e.Package), strings.TrimSpace(e.Version)}
		origin := ClassifyPackageOrigin(e.Resolved)
		switch origins[key] {
		case "", OriginPublicNPM:
			origins[key] = origin
		case OriginUnknown:
			if origin == OriginPrivate {
				origins[key] = OriginPrivate
			}
		}
	}
	return origins
}

type packageVersion struct {
	pkg, version string
}

func skippedOSVStatus(origin PackageOrigin) model.OSVStatus {
	if origin == OriginPrivate {
		return model.OSVSkippedPrivate
	}
	return model.OSVSkippedUnknown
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
