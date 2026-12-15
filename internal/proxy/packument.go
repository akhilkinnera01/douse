package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrPackumentRewriteLimit indicates that rewriting tarball URLs in a packument
// would exceed the configured output byte budget.
var ErrPackumentRewriteLimit = errors.New("proxy: rewritten packument exceeds size limit")

type packumentMeta struct {
	name       string
	distTags   map[string]string
	versions   map[string]versionMeta
	hasTimeMap bool
	// fullDocument marks metadata from douse's own request for the full
	// packument (cloneFullPackumentHeaders). If it has no time map, the
	// registry keeps no publish times: it is not the abbreviated view a client
	// may ask for, which leaves them out.
	fullDocument   bool
	upstreamLatest string
	rewroteLatest  bool
	fetchedAt      time.Time
	// manifestBytes counts the bytes of the distinct manifests its versions
	// share (see versionMeta.manifest).
	manifestBytes int64
}

type versionMeta struct {
	version     string
	tarballURL  string
	tarballFile string
	integrity   string
	shasum      string
	publishedAt time.Time
	// manifest holds the install fields of the version's packument entry
	// as manifestCapture encodes them, or is empty when the entry declares
	// none. Versions whose fields encode alike share one string.
	manifest string
}

func buildPackumentMetaFromSecurityDoc(pkg string, doc *PackumentSecurityDoc) *packumentMeta {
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
	for ver, dist := range doc.Versions {
		vm := versionMeta{
			version:     ver,
			tarballURL:  dist.Tarball,
			tarballFile: tarballFilename(pkg, ver, dist.Tarball),
			integrity:   dist.Integrity,
			shasum:      dist.Shasum,
			publishedAt: pubTimes[ver],
			manifest:    dist.manifest,
		}
		meta.versions[ver] = vm
	}
	meta.manifestBytes = doc.manifestBytes
	return meta
}

type bytePatch struct {
	start int
	end   int
	repl  []byte
}

type patchCollector struct {
	patches []bytePatch
	outLen  int64
	maxOut  int64
}

func (pc *patchCollector) add(start, end int, repl []byte) error {
	next := pc.outLen + int64(len(repl)) - int64(end-start)
	if pc.maxOut > 0 && next > pc.maxOut {
		return fmt.Errorf("%w: %d bytes exceeds %d byte limit", ErrPackumentRewriteLimit, next, pc.maxOut)
	}
	pc.outLen = next
	pc.patches = append(pc.patches, bytePatch{
		start: start,
		end:   end,
		repl:  repl,
	})
	return nil
}

// parseAndRewritePackument performs a single-pass, zero-AST streaming rewrite
// of an upstream npm packument JSON payload. It validates JSON syntax without
// building a map[string]any tree, extracts only dist-tags, time,
// versions[*].dist metadata and each version's install manifest, splices
// rewritten versions[v].dist.tarball URLs directly into a byte slice copy,
// and rewrites dist-tags.latest if it points to a quarantined version.
func parseAndRewritePackument(
	pkg string,
	raw []byte,
	baseURL string,
	isQuarantined func(pkg, version, sha512 string) bool,
) ([]byte, *packumentMeta, error) {
	return parseAndRewritePackumentWithLimit(pkg, raw, baseURL, 0, isQuarantined)
}

func parseAndRewritePackumentWithLimit(
	pkg string,
	raw []byte,
	baseURL string,
	maxOutBytes int64,
	isQuarantined func(pkg, version, sha512 string) bool,
) ([]byte, *packumentMeta, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil, fmt.Errorf("proxy: empty packument for %s", pkg)
	}
	if maxOutBytes > 0 && int64(len(raw)) > maxOutBytes {
		return nil, nil, fmt.Errorf("%w: %d bytes exceeds %d byte limit", ErrPackumentRewriteLimit, len(raw), maxOutBytes)
	}
	if !json.Valid(raw) {
		return nil, nil, fmt.Errorf("proxy: decode packument for %s: invalid JSON", pkg)
	}

	sc := jsonByteScanner{data: raw}
	sc.skipWS()
	if !sc.consumeByte('{') {
		return nil, nil, fmt.Errorf("proxy: decode packument for %s: expected JSON object", pkg)
	}

	meta := &packumentMeta{
		name:      pkg,
		distTags:  make(map[string]string),
		versions:  make(map[string]versionMeta),
		fetchedAt: time.Now(),
	}
	pubTimes := make(map[string]time.Time)
	pc := patchCollector{
		outLen: int64(len(raw)),
		maxOut: maxOutBytes,
	}
	latestSpan := [2]int{-1, -1}
	var manifests manifestScan

	for {
		sc.skipWS()
		if sc.consumeByte('}') {
			break
		}
		_, _, key, ok := sc.scanString()
		if !ok {
			return nil, nil, fmt.Errorf("proxy: decode packument for %s: expected object key", pkg)
		}
		sc.skipWS()
		if !sc.consumeByte(':') {
			return nil, nil, fmt.Errorf("proxy: decode packument for %s: expected ':'", pkg)
		}
		sc.skipWS()

		switch key {
		case "time":
			valStart, valEnd, ok := sc.skipValue()
			if !ok {
				return nil, nil, fmt.Errorf("proxy: decode packument for %s: invalid time map", pkg)
			}
			var rawTime map[string]string
			if err := json.Unmarshal(raw[valStart:valEnd], &rawTime); err == nil {
				for ver, tsStr := range rawTime {
					if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
						pubTimes[ver] = t
					}
				}
			}

		case "dist-tags":
			if sc.peek() == '{' {
				if err := scanDistTagsObject(&sc, meta.distTags, &latestSpan); err != nil {
					return nil, nil, fmt.Errorf("proxy: decode dist-tags for %s: %w", pkg, err)
				}
			} else if _, _, ok := sc.skipValue(); !ok {
				return nil, nil, fmt.Errorf("proxy: decode dist-tags for %s: invalid value", pkg)
			}

		case "versions":
			if sc.peek() == '{' {
				if err := scanVersionsObject(&sc, pkg, baseURL, meta.versions, &pc, &manifests); err != nil {
					return nil, nil, fmt.Errorf("proxy: decode versions for %s: %w", pkg, err)
				}
			} else if _, _, ok := sc.skipValue(); !ok {
				return nil, nil, fmt.Errorf("proxy: decode versions for %s: invalid value", pkg)
			}

		default:
			if _, _, ok := sc.skipValue(); !ok {
				return nil, nil, fmt.Errorf("proxy: decode packument for %s: invalid value for %q", pkg, key)
			}
		}

		sc.skipWS()
		sc.consumeByte(',')
	}

	meta.manifestBytes = manifests.interner.bytes

	// Attach publish timestamps even if "time" appeared after "versions".
	meta.hasTimeMap = len(pubTimes) > 0
	if meta.hasTimeMap {
		for ver, vm := range meta.versions {
			if t, ok := pubTimes[ver]; ok {
				vm.publishedAt = t
				meta.versions[ver] = vm
			}
		}
	}

	// Rewrite dist-tags.latest if pointing to a known-quarantined version.
	if latest, ok := meta.distTags["latest"]; ok && latest != "" {
		meta.upstreamLatest = latest
		if latestSpan[0] >= 0 && isQuarantined != nil && isQuarantined(pkg, latest, "") {
			if fallback := newestSafeVersion(pkg, meta.versions, isQuarantined); fallback != "" {
				meta.distTags["latest"] = fallback
				meta.rewroteLatest = true
				quoted, err := json.Marshal(fallback)
				if err != nil {
					return nil, nil, err
				}
				if err := pc.add(latestSpan[0], latestSpan[1], quoted); err != nil {
					return nil, nil, err
				}
			}
		}
	}

	rewritten := applyBytePatches(raw, pc.patches)
	return rewritten, meta, nil
}

func scanDistTagsObject(sc *jsonByteScanner, dst map[string]string, latestSpan *[2]int) error {
	if !sc.consumeByte('{') {
		return fmt.Errorf("expected '{'")
	}
	for {
		sc.skipWS()
		if sc.consumeByte('}') {
			return nil
		}
		_, _, tag, ok := sc.scanString()
		if !ok {
			return fmt.Errorf("expected tag key")
		}
		sc.skipWS()
		if !sc.consumeByte(':') {
			return fmt.Errorf("expected ':'")
		}
		sc.skipWS()
		if sc.peek() == '"' {
			vs, ve, val, ok := sc.scanString()
			if !ok {
				return fmt.Errorf("invalid tag string")
			}
			dst[tag] = val
			if tag == "latest" {
				latestSpan[0], latestSpan[1] = vs, ve
			}
		} else if _, _, ok := sc.skipValue(); !ok {
			return fmt.Errorf("invalid tag value")
		}
		sc.skipWS()
		sc.consumeByte(',')
	}
}

// manifestScan carries what scanning the versions of one packument needs to
// keep each version's install manifest.
type manifestScan struct {
	capture  manifestCapture
	interner manifestInterner
}

func scanVersionsObject(
	sc *jsonByteScanner,
	pkg, baseURL string,
	versions map[string]versionMeta,
	pc *patchCollector,
	ms *manifestScan,
) error {
	if !sc.consumeByte('{') {
		return fmt.Errorf("expected '{'")
	}
	for {
		sc.skipWS()
		if sc.consumeByte('}') {
			return nil
		}
		_, _, ver, ok := sc.scanString()
		if !ok {
			return fmt.Errorf("expected version key")
		}
		sc.skipWS()
		if !sc.consumeByte(':') {
			return fmt.Errorf("expected ':'")
		}
		sc.skipWS()
		if sc.peek() == '{' {
			vm, err := scanSingleVersionObject(sc, pkg, ver, baseURL, pc, ms)
			if err != nil {
				return err
			}
			versions[ver] = vm
		} else if _, _, ok := sc.skipValue(); !ok {
			return fmt.Errorf("invalid version value for %s", ver)
		}
		sc.skipWS()
		sc.consumeByte(',')
	}
}

func scanSingleVersionObject(
	sc *jsonByteScanner,
	pkg, ver, baseURL string,
	pc *patchCollector,
	ms *manifestScan,
) (versionMeta, error) {
	vm := versionMeta{version: ver}
	if !sc.consumeByte('{') {
		return vm, fmt.Errorf("expected '{'")
	}
	ms.capture.reset()
	for {
		sc.skipWS()
		if sc.consumeByte('}') {
			manifest, err := ms.capture.encode()
			if err != nil {
				return vm, err
			}
			vm.manifest = ms.interner.intern(manifest)
			return vm, nil
		}
		_, _, key, ok := sc.scanString()
		if !ok {
			return vm, fmt.Errorf("expected key in version %s", ver)
		}
		sc.skipWS()
		if !sc.consumeByte(':') {
			return vm, fmt.Errorf("expected ':'")
		}
		sc.skipWS()
		if key == "dist" && sc.peek() == '{' {
			if err := scanDistObject(sc, pkg, ver, baseURL, &vm, pc); err != nil {
				return vm, err
			}
		} else if k, ok := manifestKeyIndex(key); ok {
			start, end, ok := sc.skipValue()
			if !ok {
				return vm, fmt.Errorf("invalid value in version %s", ver)
			}
			ms.capture.set(k, sc.data[start:end], end-start > maxManifestFieldBytes)
		} else if _, _, ok := sc.skipValue(); !ok {
			return vm, fmt.Errorf("invalid value in version %s", ver)
		}
		sc.skipWS()
		sc.consumeByte(',')
	}
}

func scanDistObject(
	sc *jsonByteScanner,
	pkg, ver, baseURL string,
	vm *versionMeta,
	pc *patchCollector,
) error {
	if !sc.consumeByte('{') {
		return fmt.Errorf("expected '{'")
	}
	hasTarballField := false
	hasAnyField := false
	tarballSpan := [2]int{-1, -1}
	for {
		sc.skipWS()
		if sc.peek() == '}' {
			closePos := sc.pos
			sc.pos++
			if hasTarballField {
				rewrittenURL := buildProxyTarballURL(baseURL, pkg, vm.tarballFile)
				quoted, err := json.Marshal(rewrittenURL)
				if err != nil {
					return err
				}
				if err := pc.add(tarballSpan[0], tarballSpan[1], quoted); err != nil {
					return err
				}
			} else {
				vm.tarballFile = defaultTarballFilename(pkg, ver)
				rewrittenURL := buildProxyTarballURL(baseURL, pkg, vm.tarballFile)
				quoted, err := json.Marshal(rewrittenURL)
				if err != nil {
					return err
				}
				prefix := `"tarball":`
				if hasAnyField {
					prefix = `,"tarball":`
				}
				if err := pc.add(closePos, closePos, append([]byte(prefix), quoted...)); err != nil {
					return err
				}
			}
			return nil
		}
		hasAnyField = true
		_, _, key, ok := sc.scanString()
		if !ok {
			return fmt.Errorf("expected key in dist for %s", ver)
		}
		sc.skipWS()
		if !sc.consumeByte(':') {
			return fmt.Errorf("expected ':'")
		}
		sc.skipWS()
		switch key {
		case "tarball":
			if sc.peek() == '"' {
				vs, ve, val, ok := sc.scanString()
				if !ok {
					return fmt.Errorf("invalid dist.tarball string")
				}
				hasTarballField = true
				tarballSpan[0], tarballSpan[1] = vs, ve
				vm.tarballURL = val
				vm.tarballFile = tarballFilename(pkg, ver, val)
			} else if _, _, ok := sc.skipValue(); !ok {
				return fmt.Errorf("invalid dist.tarball value")
			}
		case "integrity":
			if sc.peek() == '"' {
				_, _, val, ok := sc.scanString()
				if !ok {
					return fmt.Errorf("invalid dist.integrity string")
				}
				vm.integrity = val
			} else if _, _, ok := sc.skipValue(); !ok {
				return fmt.Errorf("invalid dist.integrity value")
			}
		case "shasum":
			if sc.peek() == '"' {
				_, _, val, ok := sc.scanString()
				if !ok {
					return fmt.Errorf("invalid dist.shasum string")
				}
				vm.shasum = val
			} else if _, _, ok := sc.skipValue(); !ok {
				return fmt.Errorf("invalid dist.shasum value")
			}
		default:
			if _, _, ok := sc.skipValue(); !ok {
				return fmt.Errorf("invalid dist field %q", key)
			}
		}
		sc.skipWS()
		sc.consumeByte(',')
	}
}

func applyBytePatches(raw []byte, patches []bytePatch) []byte {
	if len(patches) == 0 {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out
	}
	sort.Slice(patches, func(i, j int) bool {
		return patches[i].start < patches[j].start
	})
	totalLen := len(raw)
	for _, p := range patches {
		totalLen += len(p.repl) - (p.end - p.start)
	}
	if totalLen < 0 {
		totalLen = len(raw)
	}
	out := make([]byte, 0, totalLen)
	cursor := 0
	for _, p := range patches {
		if p.start < cursor || p.end < p.start || p.end > len(raw) {
			continue
		}
		out = append(out, raw[cursor:p.start]...)
		out = append(out, p.repl...)
		cursor = p.end
	}
	out = append(out, raw[cursor:]...)
	return out
}

// jsonByteScanner is a minimal, zero-allocation iterative RFC 8259 scanner over
// pre-validated JSON bytes.
type jsonByteScanner struct {
	data []byte
	pos  int
}

func (s *jsonByteScanner) skipWS() {
	for s.pos < len(s.data) {
		switch s.data[s.pos] {
		case ' ', '\t', '\r', '\n':
			s.pos++
		default:
			return
		}
	}
}

func (s *jsonByteScanner) peek() byte {
	if s.pos >= len(s.data) {
		return 0
	}
	return s.data[s.pos]
}

func (s *jsonByteScanner) consumeByte(b byte) bool {
	if s.pos < len(s.data) && s.data[s.pos] == b {
		s.pos++
		return true
	}
	return false
}

func (s *jsonByteScanner) scanString() (int, int, string, bool) {
	if s.pos >= len(s.data) || s.data[s.pos] != '"' {
		return 0, 0, "", false
	}
	start := s.pos
	s.pos++
	hasEscape := false
	for s.pos < len(s.data) {
		c := s.data[s.pos]
		if c == '\\' {
			hasEscape = true
			s.pos += 2
			continue
		}
		if c == '"' {
			s.pos++
			end := s.pos
			if !hasEscape {
				return start, end, string(s.data[start+1 : end-1]), true
			}
			var decoded string
			if err := json.Unmarshal(s.data[start:end], &decoded); err != nil {
				return 0, 0, "", false
			}
			return start, end, decoded, true
		}
		s.pos++
	}
	return 0, 0, "", false
}

func (s *jsonByteScanner) skipString() (int, int, bool) {
	if s.pos >= len(s.data) || s.data[s.pos] != '"' {
		return 0, 0, false
	}
	start := s.pos
	s.pos++
	for s.pos < len(s.data) {
		c := s.data[s.pos]
		if c == '\\' {
			s.pos += 2
			continue
		}
		if c == '"' {
			s.pos++
			return start, s.pos, true
		}
		s.pos++
	}
	return 0, 0, false
}

func (s *jsonByteScanner) skipValue() (int, int, bool) {
	s.skipWS()
	if s.pos >= len(s.data) {
		return 0, 0, false
	}
	start := s.pos
	switch s.data[s.pos] {
	case '"':
		return s.skipString()
	case '{', '[':
		depth := 0
		inStr := false
		for s.pos < len(s.data) {
			c := s.data[s.pos]
			if inStr {
				if c == '\\' {
					s.pos += 2
					continue
				}
				if c == '"' {
					inStr = false
				}
				s.pos++
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					s.pos++
					return start, s.pos, true
				}
			}
			s.pos++
		}
		return 0, 0, false
	default:
		// Number, true, false, null.
		for s.pos < len(s.data) {
			switch s.data[s.pos] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return start, s.pos, s.pos > start
			default:
				s.pos++
			}
		}
		return start, s.pos, s.pos > start
	}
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
