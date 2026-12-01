package flowdiff

import (
	"net/netip"
	"strings"
)

// psl_private.go is generated from a local copy of the public suffix list;
// see internal/pslgen. Set PSL_DAT to the list and PSL_SOURCE to a note on
// where and when it was fetched.
//go:generate go run ./internal/pslgen -in $PSL_DAT -source $PSL_SOURCE -out psl_private.go

// pslRule flags a public suffix rule: a plain suffix, a "*." wildcard below
// it, or a "!" exception that makes the name itself registrable.
type pslRule uint8

const (
	pslSuffix pslRule = 1 << iota
	pslWildcard
	pslException
)

// extraSuffixes are shared services that the public suffix list does not
// cover but whose subdomains belong to different customers, among them
// request bins and out-of-band interaction hosts that exfiltration favours.
var extraSuffixes = map[string]bool{
	"firebaseio.com":       true,
	"pipedream.net":        true,
	"m.pipedream.net":      true,
	"glitch.me":            true,
	"loca.lt":              true,
	"requestcatcher.com":   true,
	"oastify.com":          true,
	"burpcollaborator.net": true,
	"interact.sh":          true,
	"oast.fun":             true,
	"oast.live":            true,
	"oast.me":              true,
	"oast.online":          true,
	"oast.pro":             true,
	"oast.site":            true,
}

// regDomain returns the registrable domain (eTLD+1) of a lower-case host:
// one label more than its public suffix, or the host itself when it is an IP
// or a public suffix. Private suffixes come from the checked-in subset of the
// public suffix list; ICANN suffixes are approximated as the TLD, or the last
// two labels for a two-letter TLD with a common second level (co.uk).
func regDomain(host string) string {
	if looksLikeIP(host) {
		if _, err := netip.ParseAddr(host); err == nil {
			return host
		}
	}
	n, _ := publicSuffix(host)
	labels := strings.Count(host, ".") + 1
	if n >= labels {
		return host
	}
	return lastLabels(host, n+1)
}

// publicSuffix returns the number of labels in host's public suffix and
// whether that suffix came from the private subset (shared infrastructure).
func publicSuffix(host string) (labels int, private bool) {
	total := strings.Count(host, ".") + 1
	// Walk candidate suffixes from longest to shortest.
	for i, start := total, 0; i >= 1; i-- {
		s := host[start:]
		r := pslPrivate[s]
		switch {
		case r&pslException != 0:
			return i - 1, true
		case r&pslSuffix != 0 || extraSuffixes[s]:
			return i, true
		}
		if dot := strings.IndexByte(s, '.'); dot >= 0 {
			if pslPrivate[s[dot+1:]]&pslWildcard != 0 {
				return i, true
			}
			start += dot + 1
		}
	}
	tld := lastLabels(host, 1)
	if total >= 3 && len(tld) == 2 {
		sld := lastLabels(host, 2)
		if commonSLDs[sld[:len(sld)-len(tld)-1]] {
			return 2, false
		}
	}
	return 1, false
}

// lastLabels returns the last n labels of host.
func lastLabels(host string, n int) string {
	i := len(host)
	for ; n > 0 && i > 0; n-- {
		j := strings.LastIndexByte(host[:i], '.')
		if j < 0 {
			return host
		}
		i = j
	}
	if i == len(host) {
		return ""
	}
	return host[i+1:]
}

// sharedInfra reports whether host belongs to infrastructure that many
// unrelated customers share: a host under a private public suffix or a
// service whose tenants live in the URL path. Its registrable domain says
// nothing about who controls it, so Diff never derives org knowledge from it.
func sharedInfra(host string) bool {
	if _, private := publicSuffix(host); private {
		return true
	}
	return tenantRuleFor(host) != nil
}

// identity returns the identity a literal is compared by. For URLs it is the
// host plus, on shared hosts, the path segments that name the tenant.
func identity(l literal) string {
	if l.class != classURL {
		return l.value
	}
	return hostIdentity(l.value, l.path)
}

// maxTenantSegments bounds the path segments a tenant rule may look at.
const maxTenantSegments = 6

// hostIdentity returns host, or host plus its tenant path segments when the
// host serves many tenants by path. Without this, a package that already
// loads one jsdelivr package, or posts to one Discord webhook, could load or
// post to an attacker's with no change in identity.
func hostIdentity(host, path string) string {
	rule := tenantRuleFor(host)
	if rule == nil {
		return host
	}
	tenant := rule(pathSegments(path))
	if len(tenant) == 0 {
		return host
	}
	return host + "/" + strings.Join(tenant, "/")
}

// pathSegments returns the first non-empty, lower-cased segments of p.
// Tenant names in the covered services are case-insensitive or numeric.
func pathSegments(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s == "" {
			continue
		}
		out = append(out, strings.ToLower(s))
		if len(out) == maxTenantSegments {
			break
		}
	}
	return out
}

// tenantRule maps the path segments of a URL on a shared host to the
// segments that name its tenant, or nil when the path names none.
type tenantRule func(segs []string) []string

var tenantHosts = map[string]tenantRule{
	"cdn.jsdelivr.net":               jsdelivrTenant,
	"fastly.jsdelivr.net":            jsdelivrTenant,
	"gcore.jsdelivr.net":             jsdelivrTenant,
	"testingcf.jsdelivr.net":         jsdelivrTenant,
	"unpkg.com":                      npmPackage,
	"esm.sh":                         npmPackage,
	"esm.run":                        npmPackage,
	"cdn.skypack.dev":                npmPackage,
	"registry.npmjs.org":             npmPackage,
	"registry.yarnpkg.com":           npmPackage,
	"cdnjs.cloudflare.com":           prefixTenant(1, "ajax", "libs"),
	"github.com":                     firstSegments(1),
	"gist.github.com":                firstSegments(1),
	"raw.githubusercontent.com":      firstSegments(1),
	"gist.githubusercontent.com":     firstSegments(1),
	"gitlab.com":                     firstSegments(1),
	"bitbucket.org":                  firstSegments(1),
	"api.github.com":                 githubAPITenant,
	"uploads.github.com":             githubAPITenant,
	"storage.googleapis.com":         firstSegments(1),
	"firebasestorage.googleapis.com": prefixTenant(1, "v0", "b"),
	"discord.com":                    discordTenant,
	"discordapp.com":                 discordTenant,
	"canary.discord.com":             discordTenant,
	"ptb.discord.com":                discordTenant,
	"hooks.slack.com":                slackTenant,
	"script.google.com":              appsScriptTenant,
	"ipfs.io":                        ipfsTenant,
	"dweb.link":                      ipfsTenant,
	"cloudflare-ipfs.com":            ipfsTenant,
	"gateway.pinata.cloud":           ipfsTenant,
	"w3s.link":                       ipfsTenant,
	"webhook.site":                   firstSegments(1),
	"api.telegram.org":               telegramTenant,
	"pastebin.com":                   pastebinTenant,
}

func tenantRuleFor(host string) tenantRule {
	if r := tenantHosts[host]; r != nil {
		return r
	}
	if s3PathStyle(host) {
		return firstSegments(1)
	}
	return nil
}

// s3PathStyle reports the S3 endpoints that address buckets by path:
// s3.amazonaws.com, s3.<region>.amazonaws.com, s3-<region>.amazonaws.com and
// s3.dualstack.<region>.amazonaws.com. Virtual-hosted buckets
// (bucket.s3.amazonaws.com) already carry the bucket in the host.
func s3PathStyle(host string) bool {
	rest, ok := strings.CutSuffix(host, ".amazonaws.com")
	if !ok {
		return false
	}
	labels := strings.Split(rest, ".")
	switch {
	case len(labels) == 1:
		return labels[0] == "s3" || (strings.HasPrefix(labels[0], "s3-") && awsRegion(labels[0][3:]))
	case len(labels) == 2:
		return labels[0] == "s3" && awsRegion(labels[1])
	case len(labels) == 3:
		return labels[0] == "s3" && labels[1] == "dualstack" && awsRegion(labels[2])
	}
	return false
}

// awsRegion matches region names such as us-east-1 and ap-southeast-2.
func awsRegion(s string) bool {
	return strings.Count(s, "-") >= 2 && s[len(s)-1] >= '0' && s[len(s)-1] <= '9'
}

func firstSegments(n int) tenantRule {
	return func(segs []string) []string {
		if len(segs) < n {
			return nil
		}
		return segs[:n]
	}
}

// prefixTenant matches a fixed path prefix followed by n tenant segments.
func prefixTenant(n int, prefix ...string) tenantRule {
	return func(segs []string) []string {
		if len(segs) < len(prefix)+n {
			return nil
		}
		for i, p := range prefix {
			if segs[i] != p {
				return nil
			}
		}
		return segs[:len(prefix)+n]
	}
}

// npmPackage reads an npm package name at segs[0], joining a scope with its
// name and dropping any @version, so every version of one package shares an
// identity and a different package never does.
func npmPackage(segs []string) []string {
	if len(segs) == 0 {
		return nil
	}
	name := segs[0]
	if strings.HasPrefix(name, "@") {
		if len(segs) < 2 {
			return nil
		}
		name += "/" + stripVersion(segs[1])
	} else {
		name = stripVersion(name)
	}
	if name == "" {
		return nil
	}
	return []string{name}
}

func stripVersion(s string) string {
	if at := strings.IndexByte(s, '@'); at >= 0 {
		return s[:at]
	}
	return s
}

// jsdelivrTenant covers /npm/<package> and /gh/<owner>.
func jsdelivrTenant(segs []string) []string {
	if len(segs) < 2 {
		return nil
	}
	switch segs[0] {
	case "npm":
		if p := npmPackage(segs[1:]); p != nil {
			return append([]string{"npm"}, p...)
		}
	case "gh":
		return []string{"gh", stripVersion(segs[1])}
	}
	return nil
}

// githubAPITenant covers /repos/<owner>, /users/<owner> and /orgs/<owner>;
// other API roots such as /gists are named by their first segment, since the
// tenant there is the token, not the path.
func githubAPITenant(segs []string) []string {
	if len(segs) == 0 {
		return nil
	}
	switch segs[0] {
	case "repos", "users", "orgs":
		if len(segs) >= 2 {
			return segs[:2]
		}
	}
	return segs[:1]
}

// discordTenant covers /api/webhooks/<id> and its versioned form
// /api/v10/webhooks/<id>, which address the same webhook.
func discordTenant(segs []string) []string {
	if len(segs) >= 3 && segs[0] == "api" && segs[1] == "webhooks" {
		return []string{"api", "webhooks", segs[2]}
	}
	if len(segs) >= 4 && segs[0] == "api" && strings.HasPrefix(segs[1], "v") && segs[2] == "webhooks" {
		return []string{"api", "webhooks", segs[3]}
	}
	return nil
}

// slackTenant covers /services/<team> and the newer /workflows and
// /triggers forms, which also start with the team id.
func slackTenant(segs []string) []string {
	if len(segs) >= 2 && (segs[0] == "services" || segs[0] == "workflows" || segs[0] == "triggers") {
		return segs[:2]
	}
	return nil
}

// appsScriptTenant covers /macros/s/<deployment> and the Workspace form
// /a/macros/<domain>/s/<deployment>.
func appsScriptTenant(segs []string) []string {
	if len(segs) >= 3 && segs[0] == "macros" && segs[1] == "s" {
		return segs[:3]
	}
	if len(segs) >= 5 && segs[0] == "a" && segs[1] == "macros" && segs[3] == "s" {
		return segs[:5]
	}
	return nil
}

func ipfsTenant(segs []string) []string {
	if len(segs) >= 2 && (segs[0] == "ipfs" || segs[0] == "ipns") {
		return segs[:2]
	}
	return nil
}

// telegramTenant names a bot by its numeric id and drops the secret half of
// the token, which must never be stored in a summary.
func telegramTenant(segs []string) []string {
	if len(segs) == 0 || !strings.HasPrefix(segs[0], "bot") {
		return nil
	}
	id, _, _ := strings.Cut(segs[0], ":")
	return []string{id}
}

func pastebinTenant(segs []string) []string {
	if len(segs) >= 2 && segs[0] == "raw" {
		return segs[:2]
	}
	return firstSegments(1)(segs)
}
