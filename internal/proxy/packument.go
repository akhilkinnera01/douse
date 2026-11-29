package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type packumentMeta struct {
	name       string
	distTags   map[string]string
	versions   map[string]versionMeta
	hasTimeMap bool
	rawBytes   []byte
	fetchedAt  time.Time
}

type rawSecurityPackument struct {
	Name     string                        `json:"name"`
	DistTags map[string]string             `json:"dist-tags"`
	Time     map[string]string             `json:"time"`
	Versions map[string]rawSecurityVersion `json:"versions"`
}

type rawSecurityVersion struct {
	Dist struct {
		Tarball   string `json:"tarball"`
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

// parsePackumentSecurityMeta decodes only the fields needed for proxy security
// decisions (dist-tags, time, and versions[*].dist.{tarball,integrity,shasum})
// into compact typed structs, avoiding map[string]any heap expansion.
func parsePackumentSecurityMeta(pkg string, raw []byte) (*packumentMeta, error) {
	var doc rawSecurityPackument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("proxy: decode security packument for %s: %w", pkg, err)
	}
	meta := &packumentMeta{
		name:      pkg,
		distTags:  make(map[string]string, len(doc.DistTags)),
		versions:  make(map[string]versionMeta, len(doc.Versions)),
		fetchedAt: time.Now(),
	}
	for k, v := range doc.DistTags {
		meta.distTags[k] = v
	}
	pubTimes := make(map[string]time.Time, len(doc.Time))
	for ver, tsStr := range doc.Time {
		if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
			pubTimes[ver] = t
		}
	}
	meta.hasTimeMap = len(pubTimes) > 0
	for ver, rv := range doc.Versions {
		vm := versionMeta{
			version:     ver,
			tarballURL:  rv.Dist.Tarball,
			tarballFile: tarballFilename(pkg, ver, rv.Dist.Tarball),
			integrity:   rv.Dist.Integrity,
			shasum:      rv.Dist.Shasum,
			publishedAt: pubTimes[ver],
		}
		meta.versions[ver] = vm
	}
	return meta, nil
}

type versionMeta struct {
	version     string
	tarballURL  string
	tarballFile string
	integrity   string
	shasum      string
	publishedAt time.Time
}

// parseAndRewritePackument parses an upstream npm packument JSON payload,
// extracts version/dist metadata, rewrites every versions[v].dist.tarball URL to
// point to this proxy (<baseURL>/<pkg>/-/<tarball>), and rewrites dist-tags.latest
// if it points to a quarantined version.
func parseAndRewritePackument(
	pkg string,
	raw []byte,
	baseURL string,
	isQuarantined func(pkg, version, sha512 string) bool,
) ([]byte, *packumentMeta, error) {
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("proxy: decode packument for %s: %w", pkg, err)
	}
	if doc == nil {
		return nil, nil, fmt.Errorf("proxy: empty packument for %s", pkg)
	}

	meta := &packumentMeta{
		name:      pkg,
		distTags:  make(map[string]string),
		versions:  make(map[string]versionMeta),
		fetchedAt: time.Now(),
	}

	// Parse optional publish timestamps from packument "time" map.
	pubTimes := make(map[string]time.Time)
	if timeRaw, ok := doc["time"].(map[string]any); ok {
		for ver, tsAny := range timeRaw {
			if tsStr, ok := tsAny.(string); ok {
				if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
					pubTimes[ver] = t
				}
			}
		}
	}
	meta.hasTimeMap = len(pubTimes) > 0

	// Parse and rewrite versions[v].dist.tarball.
	if versionsMap, ok := doc["versions"].(map[string]any); ok {
		for ver, verAny := range versionsMap {
			verObj, ok := verAny.(map[string]any)
			if !ok {
				continue
			}
			vm := versionMeta{
				version:     ver,
				publishedAt: pubTimes[ver],
			}
			if distObj, ok := verObj["dist"].(map[string]any); ok {
				if tb, ok := distObj["tarball"].(string); ok {
					vm.tarballURL = tb
					vm.tarballFile = tarballFilename(pkg, ver, tb)
					distObj["tarball"] = buildProxyTarballURL(baseURL, pkg, vm.tarballFile)
				} else {
					vm.tarballFile = defaultTarballFilename(pkg, ver)
					distObj["tarball"] = buildProxyTarballURL(baseURL, pkg, vm.tarballFile)
				}
				if integ, ok := distObj["integrity"].(string); ok {
					vm.integrity = integ
				}
				if shasum, ok := distObj["shasum"].(string); ok {
					vm.shasum = shasum
				}
			}
			meta.versions[ver] = vm
		}
	}

	// Parse dist-tags and rewrite latest if pointing to a known-quarantined version.
	if distTagsObj, ok := doc["dist-tags"].(map[string]any); ok {
		for tag, val := range distTagsObj {
			if s, ok := val.(string); ok {
				meta.distTags[tag] = s
			}
		}
		if latest, ok := meta.distTags["latest"]; ok && latest != "" {
			if isQuarantined != nil && isQuarantined(pkg, latest, "") {
				if fallback := newestSafeVersion(pkg, meta.versions, isQuarantined); fallback != "" {
					meta.distTags["latest"] = fallback
					distTagsObj["latest"] = fallback
				}
			}
		}
	}

	rewritten, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("proxy: encode rewritten packument for %s: %w", pkg, err)
	}
	meta.rawBytes = rewritten
	return rewritten, meta, nil
}

func newestSafeVersion(pkg string, versions map[string]versionMeta, isQuarantined func(pkg, ver, sha512 string) bool) string {
	candidates := make([]string, 0, len(versions))
	for ver := range versions {
		if isQuarantined != nil && isQuarantined(pkg, ver, "") {
			continue
		}
		candidates = append(candidates, ver)
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Slice(candidates, func(i, j int) bool {
		return compareVersionPreference(candidates[i], candidates[j]) > 0
	})
	return candidates[0]
}

// findPreviousVersion returns the immediate predecessor version in meta.versions
// strictly less than targetVer, skipping any known-quarantined versions.
func findPreviousVersion(
	pkg string,
	targetVer string,
	versions map[string]versionMeta,
	isQuarantined func(pkg, ver, sha512 string) bool,
) (versionMeta, bool) {
	cands := listPreviousVersions(pkg, targetVer, versions, isQuarantined)
	if len(cands) == 0 {
		return versionMeta{}, false
	}
	return cands[0], true
}

// listPreviousVersions returns strictly older versions from meta.versions in
// descending semver order (preferring stable releases before prereleases when
// targetVer is stable), skipping any disallowed versions.
func listPreviousVersions(
	pkg string,
	targetVer string,
	versions map[string]versionMeta,
	isDisallowed func(pkg, ver, sha512 string) bool,
) []versionMeta {
	targetPre := isPrerelease(targetVer)
	var stableCandidates []string
	var preCandidates []string

	for ver := range versions {
		if ver == targetVer {
			continue
		}
		if compareSemver(ver, targetVer) >= 0 {
			continue
		}
		if isDisallowed != nil && isDisallowed(pkg, ver, "") {
			continue
		}
		if isPrerelease(ver) {
			preCandidates = append(preCandidates, ver)
		} else {
			stableCandidates = append(stableCandidates, ver)
		}
	}

	sort.Slice(stableCandidates, func(i, j int) bool {
		return compareSemver(stableCandidates[i], stableCandidates[j]) > 0
	})
	sort.Slice(preCandidates, func(i, j int) bool {
		return compareSemver(preCandidates[i], preCandidates[j]) > 0
	})

	var ordered []string
	if !targetPre {
		ordered = append(ordered, stableCandidates...)
		ordered = append(ordered, preCandidates...)
	} else {
		ordered = append(stableCandidates, preCandidates...)
		sort.Slice(ordered, func(i, j int) bool {
			return compareSemver(ordered[i], ordered[j]) > 0
		})
	}

	out := make([]versionMeta, 0, len(ordered))
	for _, ver := range ordered {
		if vm, ok := versions[ver]; ok {
			out = append(out, vm)
		}
	}
	return out
}

func tarballFilename(pkg, ver, rawURL string) string {
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
			base := path.Base(u.Path)
			if base != "" && base != "." && base != "/" {
				return base
			}
		}
	}
	return defaultTarballFilename(pkg, ver)
}

func defaultTarballFilename(pkg, ver string) string {
	name := pkg
	if _, unscoped, ok := strings.Cut(pkg, "/"); ok {
		name = unscoped
	}
	return fmt.Sprintf("%s-%s.tgz", name, ver)
}

func buildProxyTarballURL(baseURL, pkg, filename string) string {
	base := strings.TrimRight(baseURL, "/")
	return fmt.Sprintf("%s/%s/-/%s", base, pkg, filename)
}

func compareVersionPreference(a, b string) int {
	aPre := isPrerelease(a)
	bPre := isPrerelease(b)
	if aPre != bPre {
		if !aPre {
			return 1
		}
		return -1
	}
	return compareSemver(a, b)
}

func isPrerelease(v string) bool {
	core, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), "+")
	_, pre, hasPre := strings.Cut(core, "-")
	return hasPre && pre != ""
}

// compareSemver compares two semver-like version strings, returning >0 if a > b,
// <0 if a < b, and 0 if equal.
func compareSemver(a, b string) int {
	aCore, aPre, _ := strings.Cut(strings.TrimPrefix(a, "v"), "-")
	bCore, bPre, _ := strings.Cut(strings.TrimPrefix(b, "v"), "-")

	aCore, _, _ = strings.Cut(aCore, "+")
	bCore, _, _ = strings.Cut(bCore, "+")

	aParts := strings.Split(aCore, ".")
	bParts := strings.Split(bCore, ".")
	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}

	for i := range maxLen {
		var av, bv int
		var aErr, bErr error
		if i < len(aParts) {
			av, aErr = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bv, bErr = strconv.Atoi(bParts[i])
		}
		if aErr != nil || bErr != nil {
			var as, bs string
			if i < len(aParts) {
				as = aParts[i]
			}
			if i < len(bParts) {
				bs = bParts[i]
			}
			if as != bs {
				if as > bs {
					return 1
				}
				return -1
			}
			continue
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}

	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	if aPre > bPre {
		return 1
	}
	if aPre < bPre {
		return -1
	}
	return 0
}
