package flowdiff

import (
	"net/netip"
	"net/url"
	"path"
	"strings"
)

// maxScanLen bounds how much of one string is scanned for URLs and emails.
// Bundles carry multi-megabyte string blobs. A destination hidden past this
// point is a documented miss of the inventory; sink slot values are short.
const maxScanLen = 16 << 10

// maxLiteralsPerString caps the literals taken from one string, so a data
// table packed into a single literal cannot flood a summary.
const maxLiteralsPerString = 32

// class is the kind of a destination-like literal.
type class uint8

const (
	classNone  class = iota
	classURL         // http, https, ws or wss URL, or a protocol-relative one
	classHost        // bare host name, accepted only where a host is expected
	classIP          // IP address, from a URL or a host slot
	classEmail       // email address
	classETH         // Ethereum address
	classBTC         // Bitcoin address (base58check or bech32)
	classTRX         // Tron address
	classXRP         // XRP Ledger classic address
	classSOL         // Solana public key (no checksum exists)
)

var classNames = [...]string{
	classNone:  "none",
	classURL:   "url",
	classHost:  "host",
	classIP:    "ip",
	classEmail: "email",
	classETH:   "eth",
	classBTC:   "btc",
	classTRX:   "trx",
	classXRP:   "xrp",
	classSOL:   "sol",
}

func (c class) String() string {
	if int(c) < len(classNames) {
		return classNames[c]
	}
	return "unknown"
}

// literal is one destination-like value found in a string.
type literal struct {
	class class
	// value is the lower-case host or IP for network classes, the
	// lower-case address for emails, and the address for wallets
	// (lower-cased where the format is case-insensitive).
	value string
	// path is the cleaned URL path, kept so tenant identity can tell two
	// tenants of one shared host apart.
	path string
	// exact is set for wallet addresses whose checksum was verified.
	exact bool
}

// classify returns the destination-like literals in s. hostKey reports that
// s sits where a bare host is expected (a host or hostname key), which is the
// only place a bare host name or IP is taken: elsewhere "a.b" is far more
// often a file or property name than a destination.
func classify(s string, hostKey bool) []literal {
	return classifyInto(s, hostKey, nil)
}

func classifyInto(s string, hostKey bool, dst []literal) []literal {
	t := strings.TrimSpace(s)
	if t == "" {
		return nil
	}
	if len(t) > maxScanLen {
		t = t[:maxScanLen]
	}
	var hasSep, hasSlash, hasAt, hasColon bool
	for i := 0; i < len(t); i++ {
		switch t[i] {
		case ' ', '\t', '\r', '\n':
			hasSep = true
		case '/':
			hasSep = true
			hasSlash = true
		case '@':
			hasSep = true
			hasAt = true
		case ':':
			hasColon = true
		}
	}
	if !hasSep {
		if len(t) >= 14 && len(t) <= 90 {
			if l, ok := classifyAddress(t); ok {
				return append(dst[:0], l)
			}
		}
		if hostKey {
			if l, ok := bareHost(t); ok {
				return append(dst[:0], l)
			}
		}
		return nil // a URL needs a slash and an email an at sign
	}
	out := dst[:0]
	if hasSlash && (hasColon || strings.HasPrefix(t, "//")) {
		out = appendURLs(out, t)
	}
	if hasAt {
		out = appendEmails(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func looksLikeIP(s string) bool {
	if len(s) == 0 {
		return false
	}
	c := s[0]
	return (c >= '0' && c <= '9') || strings.IndexByte(s, ':') >= 0
}

// bareHost classifies a host slot value such as "api.vendor.com",
// "api.vendor.com:8443" or "203.0.113.7".
func bareHost(t string) (literal, bool) {
	if looksLikeIP(t) {
		if a, err := netip.ParseAddr(t); err == nil {
			return ipLiteral(a)
		}
	}
	h := strings.ToLower(t)
	if i := strings.LastIndexByte(h, ':'); i > 0 && allDigits(h[i+1:]) {
		h = h[:i]
		if looksLikeIP(h) {
			if a, err := netip.ParseAddr(h); err == nil {
				return ipLiteral(a)
			}
		}
	}
	h = strings.TrimSuffix(h, ".")
	if !isHostname(h) || isReservedHost(h) || fileExtTLDs[h[strings.LastIndexByte(h, '.')+1:]] {
		return literal{}, false
	}
	return literal{class: classHost, value: h}, true
}

func ipLiteral(a netip.Addr) (literal, bool) {
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() {
		return literal{}, false
	}
	return literal{class: classIP, value: a.String()}, true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// appendURLs appends the URLs in t. A string that starts with "//" is read as
// a protocol-relative URL, which browsers resolve against the page scheme.
func appendURLs(out []literal, t string) []literal {
	if strings.HasPrefix(t, "//") {
		t = "https:" + t
	}
	found := 0
	for pos := 0; pos < len(t) && found < maxLiteralsPerString; {
		idx := nextURLScheme(t, pos)
		if idx < 0 {
			break
		}
		end := idx
		for end < len(t) && !isURLStopByte(t[end]) {
			end++
		}
		pos = end
		if l, ok := parseURL(trimURL(t[idx:end])); ok {
			out = append(out, l)
			found++
		}
	}
	return out
}

// trimURL drops prose punctuation after a URL. A closing bracket is kept
// only when it closes an IPv6 literal.
func trimURL(raw string) string {
	for raw != "" {
		c := raw[len(raw)-1]
		if strings.IndexByte(".,;:!?", c) < 0 && (c != ']' || strings.Contains(raw, "[")) {
			break
		}
		raw = raw[:len(raw)-1]
	}
	return raw
}

func parseURL(raw string) (literal, bool) {
	h, rawPath, ok := fastParseFlowURL(raw)
	if !ok {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return literal{}, false
		}
		h = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		rawPath = u.Path
	}
	if h == "" {
		return literal{}, false
	}
	if looksLikeIP(h) {
		if a, err := netip.ParseAddr(h); err == nil {
			return ipLiteral(a)
		}
	}
	if !isHostname(h) || isReservedHost(h) {
		return literal{}, false
	}
	return literal{class: classURL, value: h, path: cleanPath(rawPath)}, true
}

// fastParseFlowURL parses common pure-ASCII http(s)/ws(s) URLs without
// allocating a net/url.URL, falling back to url.Parse for userinfo, IPv6,
// percent-encoded paths, control/non-ASCII bytes, or unusual characters.
func fastParseFlowURL(raw string) (host, urlPath string, ok bool) {
	sep := strings.Index(raw, "://")
	if sep < 2 {
		return "", "", false
	}
	authStart := sep + 3
	if authStart >= len(raw) {
		return "", "", false
	}
	authEnd := authStart
	colon := -1
	hasUpper := false
	for authEnd < len(raw) {
		c := raw[authEnd]
		if c == '/' || c == '?' || c == '#' {
			break
		}
		if c == ':' {
			if colon >= 0 {
				return "", "", false
			}
			colon = authEnd
		} else if colon >= 0 {
			if c < '0' || c > '9' {
				return "", "", false
			}
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			// valid lowercase hostname/IPv4 byte
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else {
			return "", "", false
		}
		authEnd++
	}
	hostEnd := authEnd
	if colon >= 0 {
		hostEnd = colon
	}
	if hostEnd == authStart {
		return "", "", false
	}
	pathStart := authEnd
	pathEnd := authEnd
	inPath := authEnd < len(raw) && raw[authEnd] == '/'
	for i := authEnd; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", "", false
		}
		if inPath {
			if c == '?' || c == '#' {
				pathEnd = i
				inPath = false
			} else if c == '%' {
				return "", "", false
			}
		}
	}
	if inPath {
		pathEnd = len(raw)
	}
	h := raw[authStart:hostEnd]
	if hasUpper {
		h = strings.ToLower(h)
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", "", false
	}
	if pathEnd > pathStart {
		urlPath = raw[pathStart:pathEnd]
	}
	return h, urlPath, true
}

// cleanPath resolves dot segments the way a client would before sending, so
// "/npm/legit/../evil" cannot borrow the identity of "/npm/legit".
func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	if p == "/" {
		return "/"
	}
	if p[0] == '/' && p[len(p)-1] != '/' && strings.Index(p, "//") < 0 && strings.Index(p, "/.") < 0 {
		return p
	}
	return path.Clean("/" + p)
}

var urlSchemes = [...]string{"https://", "http://", "wss://", "ws://"}

// Find scheme delimiters in the original bytes. Unicode case conversion can
// change byte lengths, whereas the returned offset indexes the original text.
func nextURLScheme(text string, from int) int {
	for search := from; search < len(text); {
		offset := strings.Index(text[search:], "://")
		if offset < 0 {
			return -1
		}
		colon := search + offset
		for _, scheme := range urlSchemes {
			start := colon + 3 - len(scheme)
			if start >= from && strings.EqualFold(text[start:colon+3], scheme) {
				return start
			}
		}
		search = colon + 3
	}
	return -1
}

func isURLStopByte(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', ')', '{', '}', '\\', ',':
		return true
	}
	return false
}

// isHostname reports whether h is a plausible lower-case DNS name with at
// least two labels and an alphabetic (or punycode) top-level label.
func isHostname(h string) bool {
	if len(h) < 4 || len(h) > 253 || h[0] == '.' || h[len(h)-1] == '.' || !strings.Contains(h, ".") {
		return false
	}
	labelLen := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '.':
			if labelLen == 0 || h[i-1] == '-' {
				return false
			}
			labelLen = 0
			continue
		case c == '-':
			if labelLen == 0 {
				return false
			}
		case (c < 'a' || c > 'z') && (c < '0' || c > '9'):
			return false
		}
		labelLen++
		if labelLen > 63 {
			return false
		}
	}
	if h[len(h)-1] == '-' {
		return false
	}
	tld := h[strings.LastIndexByte(h, '.')+1:]
	if strings.HasPrefix(tld, "xn--") {
		return true
	}
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

// reservedTLDs never resolve on the public internet (RFC 2606, RFC 6761,
// RFC 6762 and ICANN's .internal). Test suites shipped in tarballs use them.
var reservedTLDs = map[string]bool{
	"test": true, "example": true, "invalid": true, "localhost": true,
	"local": true, "localdomain": true, "internal": true,
}

// placeholderDomains are names that documentation and examples use as
// stand-ins and that no attacker can receive mail or traffic on. Free mail
// providers that look generic (email.com, mail.com) are deliberately absent:
// anyone can register a mailbox there.
var placeholderDomains = map[string]bool{
	"test.com": true, "foo.com": true, "bar.com": true, "baz.com": true,
	"acme.com": true, "company.com": true, "domain.com": true,
	"yourdomain.com": true, "your-domain.com": true, "yourcompany.com": true,
	"mydomain.com": true, "yoursite.com": true,
}

// commonSLDs are second-level labels that ccTLD registries delegate as public
// suffixes (co.uk, com.au, ne.jp). It is the approximation flowdiff uses for
// the ICANN part of the public suffix list.
var commonSLDs = map[string]bool{
	"co": true, "com": true, "net": true, "org": true, "gov": true,
	"edu": true, "ac": true, "or": true, "ne": true, "go": true,
	"gob": true, "mil": true,
}

// isReservedHost reports hosts that can never be a real destination: reserved
// TLDs, the example.* names and the placeholder domains.
func isReservedHost(h string) bool {
	lastDot := strings.LastIndexByte(h, '.')
	if lastDot < 0 {
		return reservedTLDs[h]
	}
	tld := h[lastDot+1:]
	if reservedTLDs[tld] || strings.HasSuffix(h, ".home.arpa") {
		return true
	}
	prevDot := strings.LastIndexByte(h[:lastDot], '.')
	sld := h[prevDot+1 : lastDot]
	if sld == "example" {
		return true
	}
	if prevDot > 0 {
		prev2Dot := strings.LastIndexByte(h[:prevDot], '.')
		if h[prev2Dot+1:prevDot] == "example" && len(tld) == 2 && commonSLDs[sld] {
			return true
		}
	}
	if tld == "com" && placeholderDomains[h[prevDot+1:]] {
		return true
	}
	return false
}

// fileExtTLDs are file extensions that would otherwise read as a TLD in
// emails such as "logo@2x.png" and in host slot values such as "index.js".
var fileExtTLDs = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true,
	"webp": true, "ico": true, "avif": true, "js": true, "mjs": true,
	"cjs": true, "ts": true, "tsx": true, "jsx": true, "css": true,
	"scss": true, "json": true, "map": true, "html": true, "htm": true,
	"txt": true, "wasm": true, "woff": true, "woff2": true, "ttf": true,
	"xml": true, "yml": true, "yaml": true, "lock": true, "node": true,
	"gz": true, "tgz": true,
}

const maxEmailLocal = 64

func isEmailLocalByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

func isDomainByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
}

// appendEmails appends the email addresses in s, skipping the shapes that
// only look like one: URL userinfo, "/@user" paths, npm specs such as
// "@scope/pkg" and "pkg@1.2.3", ssh remotes such as "git@github.com:o/r" and
// retina file names such as "logo@2x.png".
func appendEmails(out []literal, s string) []literal {
	found := 0
	for i := 0; i < len(s) && found < maxLiteralsPerString; i++ {
		if s[i] != '@' {
			continue
		}
		a := i
		for a > 0 && i-a < maxEmailLocal && isEmailLocalByte(s[a-1]) {
			a--
		}
		b := i + 1
		for b < len(s) && b-i <= 253 && isDomainByte(s[b]) {
			b++
		}
		local := s[a:i]
		dom := strings.ToLower(strings.TrimRight(s[i+1:b], ".-"))
		if local == "" || dom == "" || local[0] == '.' {
			continue
		}
		if a > 0 && s[a-1] == '/' {
			continue
		}
		if b < len(s) && s[b] == ':' {
			continue
		}
		if inURLAuthority(s, a) {
			continue
		}
		if !isHostname(dom) || isReservedHost(dom) || fileExtTLDs[dom[strings.LastIndexByte(dom, '.')+1:]] {
			continue
		}
		out = append(out, literal{class: classEmail, value: strings.ToLower(local) + "@" + dom})
		found++
		i = b - 1
	}
	return out
}

// inURLAuthority reports whether position at lies in the authority part of a
// URL, where "user:pass@host" is credentials, not an email address.
func inURLAuthority(s string, at int) bool {
	k := strings.LastIndex(s[:at], "://")
	if k < 0 {
		return false
	}
	return !strings.ContainsAny(s[k+3:at], "/ \t\r\n")
}
