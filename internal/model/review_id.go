package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ReviewID returns a deterministic, compact identifier (`cg-<12hex>`) binding
// a package version and its exact tarball SHA-512 digest across terminal runs,
// CI logs, PR comments, `capgate explain`, and `capgate approve`.
func ReviewID(pkg, version, sha512Hex string) string {
	normPkg := strings.ToLower(strings.TrimSpace(pkg))
	normVer := strings.TrimSpace(version)
	normSHA := strings.ToLower(strings.TrimSpace(sha512Hex))
	if normPkg == "" || normVer == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(normPkg + "@" + normVer + ":" + normSHA))
	return "cg-" + hex.EncodeToString(sum[:6])
}

// IsReviewID reports whether s has the canonical `cg-<12 lowercase hex>` format.
func IsReviewID(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 15 || !strings.HasPrefix(s, "cg-") {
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
