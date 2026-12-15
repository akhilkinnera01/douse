package proxy

import "strings"

// sameEntityTag reports whether two ETag header values name the same
// representation under the weak comparison of RFC 9110 section 8.8.3.2: the
// opaque tags must match exactly, and a W/ prefix on either side is ignored.
// It is the comparison If-None-Match itself uses.
//
// The public npm registry marks the tag it sends with a compressed 200 as
// weak and the tag it sends with a 304 as strong, so comparing the strings
// would rewrite a disk cache entry on every revalidation of an entry stored
// from a 200 even though nothing changed. An empty value never matches.
func sameEntityTag(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.TrimPrefix(a, "W/") == strings.TrimPrefix(b, "W/")
}
