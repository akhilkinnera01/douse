// Package semver orders npm version strings by Semantic Versioning 2.0.0
// precedence (https://semver.org/spec/v2.0.0.html, item 11).
//
// A version is valid when it matches the SemVer 2.0.0 grammar once
// surrounding whitespace and one optional leading "v" are removed, as
// node-semver's strict parser accepts it (that parser also caps the length
// of a version and the size of its numbers; this package does not).
// Precedence is only defined for valid versions; how invalid ones order is
// described on Compare.
package semver

import (
	"cmp"
	"slices"
	"strings"
)

// version holds the parts of a valid version string that take part in
// precedence. Build metadata is checked for validity and then dropped.
type version struct {
	major, minor, patch string // numeric identifiers without leading zeros
	pre                 string // dot-separated prerelease identifiers, "" if none
}

// parse splits v into its core numbers and prerelease identifiers. It reports
// false when v is not a valid version.
func parse(v string) (version, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if core, build, ok := strings.Cut(v, "+"); ok {
		if !validIdentifiers(build, false) {
			return version{}, false
		}
		v = core
	}
	var out version
	if core, pre, ok := strings.Cut(v, "-"); ok {
		if !validIdentifiers(pre, true) {
			return version{}, false
		}
		out.pre = pre
		v = core
	}
	var ok bool
	if out.major, v, ok = strings.Cut(v, "."); !ok {
		return version{}, false
	}
	if out.minor, out.patch, ok = strings.Cut(v, "."); !ok {
		return version{}, false
	}
	if !isNumericIdentifier(out.major) || !isNumericIdentifier(out.minor) || !isNumericIdentifier(out.patch) {
		return version{}, false
	}
	return out, true
}

// validIdentifiers reports whether s is a non-empty, dot-separated list of
// non-empty identifiers made of ASCII letters, digits and hyphens. With
// prerelease set, an identifier made only of digits must also have no leading
// zero, as the grammar requires for prerelease but not for build metadata.
func validIdentifiers(s string, prerelease bool) bool {
	for {
		id, rest, more := strings.Cut(s, ".")
		if id == "" {
			return false
		}
		digits := true
		for i := 0; i < len(id); i++ {
			switch c := id[i]; {
			case '0' <= c && c <= '9':
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', c == '-':
				digits = false
			default:
				return false
			}
		}
		if prerelease && digits && len(id) > 1 && id[0] == '0' {
			return false
		}
		if !more {
			return true
		}
		s = rest
	}
}

// isNumericIdentifier reports whether s is a numeric identifier: "0" or
// digits that do not start with 0.
func isNumericIdentifier(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsValid reports whether v is a valid version.
func IsValid(v string) bool {
	_, ok := parse(v)
	return ok
}

// IsPrerelease reports whether v is a valid version with prerelease
// identifiers, such as 1.0.0-rc.1.
func IsPrerelease(v string) bool {
	p, ok := parse(v)
	return ok && p.pre != ""
}

// IsStable reports whether v is a valid version without prerelease
// identifiers, such as 1.0.0 or 1.0.0+build.5.
func IsStable(v string) bool {
	p, ok := parse(v)
	return ok && p.pre == ""
}

// Compare returns -1, 0 or +1 as a has lower, equal or higher precedence than
// b. Core numbers are compared numerically. A version with prerelease
// identifiers has lower precedence than the same version without them.
// Prerelease identifiers are compared one at a time from the left: numeric
// identifiers numerically, others in ASCII order, and a numeric identifier
// has lower precedence than an alphanumeric one; when all of them are equal,
// the version with more identifiers has the higher precedence. Build metadata
// is ignored, so 1.0.0+a and 1.0.0+b compare equal.
//
// An invalid version has lower precedence than every valid one, and invalid
// versions compare equal to one another. Callers that sort and need a
// deterministic order should break ties with strings.Compare.
func Compare(a, b string) int {
	pa, okA := parse(a)
	pb, okB := parse(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	return pa.compare(pb)
}

// compare orders two parsed versions by precedence.
func (a version) compare(b version) int {
	if c := compareNumeric(a.major, b.major); c != 0 {
		return c
	}
	if c := compareNumeric(a.minor, b.minor); c != 0 {
		return c
	}
	if c := compareNumeric(a.patch, b.patch); c != 0 {
		return c
	}
	return comparePrerelease(a.pre, b.pre)
}

// comparePrerelease compares two valid prerelease parts, where "" means the
// version has none and therefore the higher precedence.
func comparePrerelease(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	for {
		idA, restA, moreA := strings.Cut(a, ".")
		idB, restB, moreB := strings.Cut(b, ".")
		if c := compareIdentifier(idA, idB); c != 0 {
			return c
		}
		switch {
		case !moreA && !moreB:
			return 0
		case !moreA:
			return -1
		case !moreB:
			return 1
		}
		a, b = restA, restB
	}
}

func compareIdentifier(a, b string) int {
	numA, numB := isNumericIdentifier(a), isNumericIdentifier(b)
	switch {
	case numA && numB:
		return compareNumeric(a, b)
	case numA:
		return -1
	case numB:
		return 1
	}
	return strings.Compare(a, b)
}

// compareNumeric compares two numeric identifiers of any length. Neither has a
// leading zero, so the longer one is the larger number.
func compareNumeric(a, b string) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// Predecessors returns the versions that have lower precedence than target,
// ordered from the best baseline to diff target against to the worst. When
// target is stable, stable versions come first, so that 0.35.6 is compared
// with 0.35.5 rather than with 0.35.6-rc.0; when target is a prerelease, all
// versions are in one list. Each group is in descending precedence, with ties
// broken by byte order so that the result is deterministic. Invalid versions
// come last, and nothing precedes an invalid target. versions is not
// modified.
func Predecessors(target string, versions []string) []string {
	t, ok := parse(target)
	if !ok {
		return nil
	}
	type candidate struct {
		raw  string
		v    version
		rank int // 2: preferred group, 1: other valid versions, 0: invalid
	}
	var cands []candidate
	for _, raw := range versions {
		v, ok := parse(raw)
		switch {
		case !ok:
			cands = append(cands, candidate{raw: raw})
		case v.compare(t) < 0:
			rank := 1
			if t.pre == "" && v.pre == "" {
				rank = 2
			}
			cands = append(cands, candidate{raw: raw, v: v, rank: rank})
		}
	}
	slices.SortFunc(cands, func(a, b candidate) int {
		if c := cmp.Compare(b.rank, a.rank); c != 0 {
			return c
		}
		if a.rank > 0 {
			if c := b.v.compare(a.v); c != 0 {
				return c
			}
		}
		return strings.Compare(a.raw, b.raw)
	})
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.raw
	}
	return out
}
