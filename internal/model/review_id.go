package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ReviewID returns a deterministic, compact identifier (`ds-<12hex>`) binding
// a package version and its exact tarball SHA-512 digest across terminal runs,
// CI logs, PR comments, `douse explain`, and `douse approve`.
func ReviewID(pkg, version, sha512Hex string) string {
	normPkg := strings.ToLower(strings.TrimSpace(pkg))
	normVer := strings.TrimSpace(version)
	normSHA := strings.ToLower(strings.TrimSpace(sha512Hex))
	if normPkg == "" || normVer == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(normPkg + "@" + normVer + ":" + normSHA))
	return "ds-" + hex.EncodeToString(sum[:6])
}

// IsReviewID reports whether s has the canonical `ds-<12 lowercase hex>` format
// (or the legacy `cg-<12 lowercase hex>` prefix for backward compatibility,
// which will be removed in v2.0.0).
func IsReviewID(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 15 || (!strings.HasPrefix(s, "ds-") && !strings.HasPrefix(s, "cg-")) {
		return false
	}
	for i := 3; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// MatchReviewID reports whether query matches the deterministic ReviewID for
// (pkg, version, sha512Hex), accepting both canonical `ds-` and legacy `cg-`
// prefixes.
func MatchReviewID(pkg, version, sha512Hex, query string) bool {
	if !IsReviewID(query) {
		return false
	}
	want := ReviewID(pkg, version, sha512Hex)
	if want == "" {
		return false
	}
	normQuery := strings.ToLower(strings.TrimSpace(query))
	return want[3:] == normQuery[3:]
}
