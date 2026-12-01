// Package lockdiff diffs two npm package-lock.json files (v1, v2, or v3) across
// the full transitive dependency graph, flagging integrity mutations,
// non-registry resolved URLs, newly added install scripts, and (in online mode)
// full capability-delta and flow-diff policy escalations.
package lockdiff

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akhilkinnera01/capgate/internal/capability"
	"github.com/akhilkinnera01/capgate/internal/flowdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/proxy"
	"github.com/akhilkinnera01/capgate/internal/sarif"
	"github.com/akhilkinnera01/capgate/internal/store"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

const (
	defaultRegistryURL   = "https://registry.npmjs.org"
	defaultConcurrency   = 8
	defaultFetchTimeout  = 45 * time.Second
	maxRedirectHops      = 5
	maxLockfileEntries   = 100_000
	defaultMaxTarballCap = tarball.DefaultMaxCompressedBytes
)

// ChangeKind classifies how a package changed between base and head lockfiles.
type ChangeKind string

const (
	ChangeAdded             ChangeKind = "ADDED"
	ChangeUpgrade           ChangeKind = "UPGRADE"
	ChangeDowngrade         ChangeKind = "DOWNGRADE"
	ChangeIntegrityMutation ChangeKind = "INTEGRITY_MUTATION"
)

// Entry represents one resolved dependency record in a lockfile.
type Entry struct {
	Path             string `json:"path,omitempty"`
	Package          string `json:"package"`
	Version          string `json:"version"`
	Resolved         string `json:"resolved,omitempty"`
	Integrity        string `json:"integrity,omitempty"`
	SHA512           string `json:"sha512,omitempty"`
	HasInstallScript bool   `json:"has_install_script,omitempty"`
	Dev              bool   `json:"dev,omitempty"`
	Optional         bool   `json:"optional,omitempty"`
}

// Lockfile holds the normalized entries parsed from a package-lock.json file.
type Lockfile struct {
	LockfileVersion int
	Entries         []Entry
}

// Change describes a single transitive package delta between base and head.
type Change struct {
	Kind               ChangeKind `json:"kind"`
	Package            string     `json:"package"`
	PrevVersion        string     `json:"prev_version,omitempty"`
	NextVersion        string     `json:"next_version"`
	PrevSHA512         string     `json:"prev_sha512,omitempty"`
	NextSHA512         string     `json:"next_sha512,omitempty"`
	PrevResolved       string     `json:"prev_resolved,omitempty"`
	NextResolved       string     `json:"next_resolved,omitempty"`
	NonRegistry        bool       `json:"non_registry,omitempty"`
	InstallScriptAdded bool       `json:"install_script_added,omitempty"`
	MissingIntegrity   bool       `json:"missing_integrity,omitempty"`
	Dev                bool       `json:"dev,omitempty"`
	Optional           bool       `json:"optional,omitempty"`
}

// Options configures lockfile diff evaluation.
type Options struct {
	Offline       bool
	RegistryURL   string
	AllowPrivate  bool
	AllowedHosts  []string
	Concurrency   int
	FetchTimeout  time.Duration
	TarballLimits tarball.Limits
	Engine        *policy.Engine
	Profile       policy.Profile
	FlowDiff      flowdiff.Mode
	HTTPClient    *http.Client
	BasePath      string
	HeadPath      string
}

// ItemResult records the security verdict for one changed transitive package.
type ItemResult struct {
	Change       Change                `json:"change"`
	Decision     model.DecisionKind    `json:"decision"`
	Reason       string                `json:"reason,omitempty"`
	PolicyResult *model.PolicyDecision `json:"policy_decision,omitempty"`
	Error        string                `json:"error,omitempty"`
}

// Report aggregates all findings across a transitive lockfile PR diff.
type Report struct {
	BaseLockfile       string         `json:"base_lockfile,omitempty"`
	HeadLockfile       string         `json:"head_lockfile,omitempty"`
	Mode               string         `json:"mode"`
	Profile            policy.Profile `json:"profile"`
	FlowDiff           flowdiff.Mode  `json:"flow_diff,omitempty"`
	TotalChanged       int            `json:"total_changed"`
	Added              int            `json:"added"`
	Upgraded           int            `json:"upgraded"`
	Downgraded         int            `json:"downgraded"`
	Removed            int            `json:"removed"`
	IntegrityMutations int            `json:"integrity_mutations"`
	NonRegistryAdded   int            `json:"non_registry_added"`
	Quarantined        int            `json:"quarantined"`
	Warned             int            `json:"warned"`
	Allowed            int            `json:"allowed"`
	Errors             int            `json:"errors"`
	Passed             bool           `json:"passed"`
	Items              []ItemResult   `json:"items"`
}

type rawLockfile struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]rawLockPkg      `json:"packages"`
	Dependencies    map[string]rawLockV1Dep    `json:"dependencies"`
}

type rawLockPkg struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	Resolved         string `json:"resolved"`
	Integrity        string `json:"integrity"`
	HasInstallScript bool   `json:"hasInstallScript"`
	Dev              bool   `json:"dev"`
	Optional         bool   `json:"optional"`
	Link             bool   `json:"link"`
}

type rawLockV1Dep struct {
	Version      string                  `json:"version"`
	Resolved     string                  `json:"resolved"`
	Integrity    string                  `json:"integrity"`
	Dev          bool                    `json:"dev"`
	Optional     bool                    `json:"optional"`
	Dependencies map[string]rawLockV1Dep `json:"dependencies"`
}

// ParseLockfile parses an npm package-lock.json (v1, v2, or v3).
func ParseLockfile(data []byte) (Lockfile, error) {
	var raw rawLockfile
	if err := json.Unmarshal(data, &raw); err != nil {
		return Lockfile{}, fmt.Errorf("parse package-lock.json: %w", err)
	}
	lf := Lockfile{LockfileVersion: raw.LockfileVersion}

	if len(raw.Packages) > 0 {
		if len(raw.Packages) > maxLockfileEntries {
			return Lockfile{}, fmt.Errorf("lockfile exceeds max %d entries", maxLockfileEntries)
		}
		paths := make([]string, 0, len(raw.Packages))
		for p := range raw.Packages {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		for _, p := range paths {
			entry := raw.Packages[p]
			if p == "" || entry.Link {
				continue
			}
			pkg := strings.TrimSpace(entry.Name)
			if pkg == "" {
				pkg = packageNameFromLockPath(p)
			}
			ver := strings.TrimSpace(entry.Version)
			if pkg == "" || (ver == "" && strings.TrimSpace(entry.Resolved) == "") {
				continue
			}
			lf.Entries = append(lf.Entries, Entry{
				Path:             p,
				Package:          pkg,
				Version:          ver,
				Resolved:         strings.TrimSpace(entry.Resolved),
				Integrity:        strings.TrimSpace(entry.Integrity),
				SHA512:           ParseIntegritySHA512(entry.Integrity),
				HasInstallScript: entry.HasInstallScript,
				Dev:              entry.Dev,
				Optional:         entry.Optional,
			})
		}
		return lf, nil
	}

	if len(raw.Dependencies) > 0 {
		var walk func(prefix string, deps map[string]rawLockV1Dep) error
		walk = func(prefix string, deps map[string]rawLockV1Dep) error {
			names := make([]string, 0, len(deps))
			for n := range deps {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, name := range names {
				if len(lf.Entries) >= maxLockfileEntries {
					return fmt.Errorf("lockfile exceeds max %d entries", maxLockfileEntries)
				}
				dep := deps[name]
				p := prefix + "node_modules/" + name
				ver := strings.TrimSpace(dep.Version)
				resolved := strings.TrimSpace(dep.Resolved)
				if resolved == "" && isURLSpec(ver) {
					resolved = ver
				}
				lf.Entries = append(lf.Entries, Entry{
					Path:      p,
					Package:   strings.TrimSpace(name),
					Version:   ver,
					Resolved:  resolved,
					Integrity: strings.TrimSpace(dep.Integrity),
					SHA512:    ParseIntegritySHA512(dep.Integrity),
					Dev:       dep.Dev,
					Optional:  dep.Optional,
				})
				if len(dep.Dependencies) > 0 {
					if err := walk(p+"/", dep.Dependencies); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := walk("", raw.Dependencies); err != nil {
			return Lockfile{}, err
		}
	}
	return lf, nil
}

// ParseIntegritySHA512 extracts a 128-character lowercase hex SHA-512 digest
// from an SRI string like "sha512-<base64>".
func ParseIntegritySHA512(integrity string) string {
	for _, token := range strings.Fields(integrity) {
		if !strings.HasPrefix(token, "sha512-") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, "sha512-"))
		if err != nil || len(raw) != sha512.Size {
			continue
		}
		return hex.EncodeToString(raw)
	}
	return ""
}

func packageNameFromLockPath(pathKey string) string {
	const marker = "node_modules/"
	idx := strings.LastIndex(pathKey, marker)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimPrefix(pathKey[idx+len(marker):], "/")
	if rest == "" {
		return ""
	}
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") && len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// ComputeChanges computes transitive package deltas from base to head, along
// with the number of packages removed in head.
func ComputeChanges(base, head Lockfile, registryURL string, extraAllowedHosts []string) ([]Change, int) {
	allowedHosts := buildAllowedHosts(registryURL, extraAllowedHosts)

	baseByPkg := make(map[string][]Entry)
	for _, e := range base.Entries {
		baseByPkg[e.Package] = append(baseByPkg[e.Package], e)
	}

	headPkgs := make(map[string]bool)
	seenHead := make(map[string]bool)
	var changes []Change

	for _, he := range head.Entries {
		headPkgs[he.Package] = true
		dedupKey := he.Package + "\x00" + he.Version + "\x00" + he.SHA512 + "\x00" + he.Resolved
		if seenHead[dedupKey] {
			continue
		}
		seenHead[dedupKey] = true

		baseList := baseByPkg[he.Package]
		nonReg := isNonRegistryResolved(he.Resolved, allowedHosts)
		missingInt := he.SHA512 == "" && !nonReg

		// Exact (version, sha512, resolved) match in base means unchanged.
		exactMatch := false
		var sameVerMismatch *Entry
		for i := range baseList {
			be := &baseList[i]
			if be.Version == he.Version {
				if be.SHA512 == he.SHA512 && be.Integrity == he.Integrity && be.Resolved == he.Resolved {
					exactMatch = true
					break
				}
				sameVerMismatch = be
			}
		}
		if exactMatch {
			continue
		}

		if sameVerMismatch != nil {
			// Same version with different integrity or resolved tarball URL.
			changes = append(changes, Change{
				Kind:               ChangeIntegrityMutation,
				Package:            he.Package,
				PrevVersion:        sameVerMismatch.Version,
				NextVersion:        he.Version,
				PrevSHA512:         sameVerMismatch.SHA512,
				NextSHA512:         he.SHA512,
				PrevResolved:       sameVerMismatch.Resolved,
				NextResolved:       he.Resolved,
				NonRegistry:        nonReg,
				InstallScriptAdded: he.HasInstallScript && !sameVerMismatch.HasInstallScript,
				MissingIntegrity:   missingInt,
				Dev:                he.Dev,
				Optional:           he.Optional,
			})
			continue
		}

		if len(baseList) == 0 {
			changes = append(changes, Change{
				Kind:               ChangeAdded,
				Package:            he.Package,
				NextVersion:        he.Version,
				NextSHA512:         he.SHA512,
				NextResolved:       he.Resolved,
				NonRegistry:        nonReg,
				InstallScriptAdded: he.HasInstallScript,
				MissingIntegrity:   missingInt,
				Dev:                he.Dev,
				Optional:           he.Optional,
			})
			continue
		}

		prev := pickClosestBaseline(baseList, he.Version)
		kind := ChangeUpgrade
		if cmpSemver(he.Version, prev.Version) < 0 {
			kind = ChangeDowngrade
		}
		changes = append(changes, Change{
			Kind:               kind,
			Package:            he.Package,
			PrevVersion:        prev.Version,
			NextVersion:        he.Version,
			PrevSHA512:         prev.SHA512,
			NextSHA512:         he.SHA512,
			PrevResolved:       prev.Resolved,
			NextResolved:       he.Resolved,
			NonRegistry:        nonReg,
			InstallScriptAdded: he.HasInstallScript && !prev.HasInstallScript,
			MissingIntegrity:   missingInt,
			Dev:                he.Dev,
			Optional:           he.Optional,
		})
	}

	removed := 0
	for pkg := range baseByPkg {
		if !headPkgs[pkg] {
			removed++
		}
	}

	slices.SortFunc(changes, func(a, b Change) int {
		if a.Package != b.Package {
			return strings.Compare(a.Package, b.Package)
		}
		if a.NextVersion != b.NextVersion {
			return strings.Compare(a.NextVersion, b.NextVersion)
		}
		return strings.Compare(string(a.Kind), string(b.Kind))
	})
	return changes, removed
}

func pickClosestBaseline(baseList []Entry, targetVer string) Entry {
	// Prefer the highest base version strictly older than targetVer; otherwise
	// fall back to the highest base version overall.
	var bestOlder *Entry
	bestAny := baseList[0]
	for i := range baseList {
		cand := baseList[i]
		if cmpSemver(cand.Version, bestAny.Version) > 0 {
			bestAny = cand
		}
		if cmpSemver(cand.Version, targetVer) < 0 {
			if bestOlder == nil || cmpSemver(cand.Version, bestOlder.Version) > 0 {
				c := cand
				bestOlder = &c
			}
		}
	}
	if bestOlder != nil {
		return *bestOlder
	}
	return bestAny
}

// Evaluate checks all transitive lockfile changes in offline or online mode.
func Evaluate(ctx context.Context, base, head Lockfile, opts Options) (*Report, error) {
	if opts.RegistryURL == "" {
		opts.RegistryURL = defaultRegistryURL
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.FetchTimeout <= 0 {
		opts.FetchTimeout = defaultFetchTimeout
	}
	if opts.TarballLimits.MaxCompressedBytes == 0 {
		opts.TarballLimits = tarball.DefaultLimits()
	}
	if opts.Profile == "" {
		opts.Profile = policy.ProfileBalanced
	}
	if opts.FlowDiff == "" {
		opts.FlowDiff = flowdiff.ModeShadow
	}
	if opts.Engine == nil {
		polOpts, err := policy.OptionsForProfile(opts.Profile)
		if err != nil {
			return nil, err
		}
		polOpts.FlowDiff = opts.FlowDiff
		opts.Engine = policy.NewEngine(polOpts)
	}

	changes, removed := ComputeChanges(base, head, opts.RegistryURL, opts.AllowedHosts)

	mode := "online"
	if opts.Offline {
		mode = "offline"
	}
	rep := &Report{
		BaseLockfile: opts.BasePath,
		HeadLockfile: opts.HeadPath,
		Mode:         mode,
		Profile:      opts.Profile,
		FlowDiff:     opts.FlowDiff,
		TotalChanged: len(changes),
		Removed:      removed,
		Items:        make([]ItemResult, len(changes)),
	}

	var client *http.Client
	var regURL *url.URL
	if !opts.Offline && len(changes) > 0 {
		var err error
		regURL, err = url.Parse(opts.RegistryURL)
		if err != nil || regURL.Host == "" {
			return nil, fmt.Errorf("invalid registry URL %q", opts.RegistryURL)
		}
		if opts.HTTPClient != nil {
			client = opts.HTTPClient
		} else {
			client = newSafeHTTPClient(regURL, opts.AllowPrivate, opts.AllowedHosts, opts.FetchTimeout)
		}
	}

	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	for i, ch := range changes {
		wg.Add(1)
		go func(idx int, c Change) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				rep.Items[idx] = ItemResult{
					Change:   c,
					Decision: model.DecisionQuarantine,
					Error:    ctx.Err().Error(),
				}
				return
			}
			rep.Items[idx] = evaluateOne(ctx, c, opts, client, regURL)
		}(i, ch)
	}
	wg.Wait()

	for _, it := range rep.Items {
		switch it.Change.Kind {
		case ChangeAdded:
			rep.Added++
		case ChangeUpgrade:
			rep.Upgraded++
		case ChangeDowngrade:
			rep.Downgraded++
		case ChangeIntegrityMutation:
			rep.IntegrityMutations++
		}
		if it.Change.NonRegistry {
			rep.NonRegistryAdded++
		}
		if it.Error != "" {
			rep.Errors++
		}
		switch it.Decision {
		case model.DecisionQuarantine:
			rep.Quarantined++
		case model.DecisionAllowWarn:
			rep.Warned++
		default:
			rep.Allowed++
		}
	}
	rep.Passed = rep.Quarantined == 0 && rep.Errors == 0

	slices.SortFunc(rep.Items, func(a, b ItemResult) int {
		if sa, sb := decisionRank(a.Decision), decisionRank(b.Decision); sa != sb {
			return sb - sa
		}
		if a.Change.Package != b.Change.Package {
			return strings.Compare(a.Change.Package, b.Change.Package)
		}
		return strings.Compare(a.Change.NextVersion, b.Change.NextVersion)
	})
	return rep, nil
}

func decisionRank(d model.DecisionKind) int {
	switch d {
	case model.DecisionQuarantine:
		return 3
	case model.DecisionAllowWarn:
		return 2
	default:
		return 1
	}
}

func evaluateOne(ctx context.Context, c Change, opts Options, client *http.Client, regURL *url.URL) ItemResult {
	// Immediate structural lockfile violations apply in both offline and online modes.
	var lockReasons []string
	lockQuarantine := false
	lockWarn := false

	if c.Kind == ChangeIntegrityMutation {
		lockQuarantine = true
		lockReasons = append(lockReasons, fmt.Sprintf("integrity digest or resolved URL changed for existing version %s@%s", c.Package, c.NextVersion))
	}
	if c.NonRegistry {
		lockQuarantine = true
		lockReasons = append(lockReasons, fmt.Sprintf("non-registry resolved URL introduced: %s", c.NextResolved))
	}
	if c.InstallScriptAdded {
		if opts.Profile == policy.ProfileStrict || c.Kind == ChangeAdded {
			lockQuarantine = true
		} else {
			lockWarn = true
		}
		lockReasons = append(lockReasons, "lockfile metadata indicates newly introduced install script (hasInstallScript=true)")
	}
	if c.MissingIntegrity {
		if opts.Profile == policy.ProfileStrict {
			lockQuarantine = true
		} else {
			lockWarn = true
		}
		lockReasons = append(lockReasons, "missing sha512 integrity hash in head lockfile")
	}

	if opts.Offline || c.NonRegistry {
		dec := model.DecisionAllowFastLane
		reason := "offline metadata check: no lockfile-level violations"
		if lockQuarantine {
			dec = model.DecisionQuarantine
			reason = strings.Join(lockReasons, "; ")
		} else if lockWarn {
			dec = model.DecisionAllowWarn
			reason = strings.Join(lockReasons, "; ")
		}
		return ItemResult{
			Change:   c,
			Decision: dec,
			Reason:   reason,
		}
	}

	// Online mode: fetch and verify head (and base when upgrading/downgrading).
	nextTarURL := resolveTarballURL(c.NextResolved, regURL, c.Package, c.NextVersion)
	nextFP, err := fetchAndFingerprint(ctx, client, nextTarURL, c.Package, c.NextVersion, c.NextSHA512, opts.TarballLimits)
	if err != nil {
		return ItemResult{
			Change:   c,
			Decision: model.DecisionQuarantine,
			Reason:   "failed to fetch or verify head tarball",
			Error:    err.Error(),
		}
	}

	var prevFP *model.Fingerprint
	if c.PrevVersion != "" && (c.Kind == ChangeUpgrade || c.Kind == ChangeDowngrade) {
		prevTarURL := resolveTarballURL(c.PrevResolved, regURL, c.Package, c.PrevVersion)
		fp, err := fetchAndFingerprint(ctx, client, prevTarURL, c.Package, c.PrevVersion, c.PrevSHA512, opts.TarballLimits)
		if err != nil {
			return ItemResult{
				Change:   c,
				Decision: model.DecisionQuarantine,
				Reason:   "failed to fetch or verify base tarball",
				Error:    err.Error(),
			}
		}
		prevFP = &fp
	}

	delta := proxy.ComputeFullDelta(prevFP, &nextFP)
	polDec := opts.Engine.EvaluateWithContext(ctx, delta, nextFP, prevFP, nil, nil)

	finalDec := polDec.Decision
	reason := polDec.Reason
	if lockQuarantine && finalDec != model.DecisionQuarantine {
		finalDec = model.DecisionQuarantine
		reason = strings.Join(append(lockReasons, polDec.Reason), "; ")
	} else if lockWarn && finalDec == model.DecisionAllowFastLane {
		finalDec = model.DecisionAllowWarn
		reason = strings.Join(append(lockReasons, polDec.Reason), "; ")
	}

	return ItemResult{
		Change:       c,
		Decision:     finalDec,
		Reason:       reason,
		PolicyResult: &polDec,
	}
}

func fetchAndFingerprint(ctx context.Context, client *http.Client, tarURL, pkg, ver, expectedSHA512 string, limits tarball.Limits) (model.Fingerprint, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tarURL, nil)
	if err != nil {
		return model.Fingerprint{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return model.Fingerprint{}, fmt.Errorf("fetch %s@%s: %w", pkg, ver, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.Fingerprint{}, fmt.Errorf("fetch %s@%s: HTTP %d", pkg, ver, resp.StatusCode)
	}

	maxBytes := limits.MaxCompressedBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTarballCap
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return model.Fingerprint{}, fmt.Errorf("read %s@%s: %w", pkg, ver, err)
	}
	if int64(len(data)) > maxBytes {
		return model.Fingerprint{}, fmt.Errorf("%s@%s exceeds max tarball size (%d bytes)", pkg, ver, maxBytes)
	}

	gotSHA := store.SHA512Hex(data)
	if expectedSHA512 != "" && !strings.EqualFold(gotSHA, expectedSHA512) {
		return model.Fingerprint{}, fmt.Errorf("SRI mismatch for %s@%s: lockfile=%s got=%s", pkg, ver, expectedSHA512[:16], gotSHA[:16])
	}

	res, err := tarball.InspectBytes(data, limits)
	if err != nil {
		return model.Fingerprint{}, fmt.Errorf("inspect %s@%s: %w", pkg, ver, err)
	}

	return capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               gotSHA,
		Scripts:              res.PackageJSON.Scripts,
		HasBindingGyp:        res.HasBindingGyp || res.PackageJSON.Gypfile,
		Files:                res.SourceFiles,
		BinaryDigests:        res.BinaryDigests,
		ReachableFiles:       res.ReachableFiles,
		ExtraArtifacts:       res.MCPArtifacts,
		NativeBinaries:       res.NativeBinaries,
		WasmModules:          res.WasmModules,
		Dependencies:         res.PackageJSON.Dependencies,
		OptionalDependencies: res.PackageJSON.OptionalDependencies,
	})
}

func resolveTarballURL(resolved string, regURL *url.URL, pkg, ver string) string {
	if resolved != "" && (strings.HasPrefix(resolved, "https://") || strings.HasPrefix(resolved, "http://")) {
		return resolved
	}
	base := strings.TrimRight(regURL.String(), "/")
	shortName := pkg
	if idx := strings.LastIndex(pkg, "/"); idx >= 0 {
		shortName = pkg[idx+1:]
	}
	return fmt.Sprintf("%s/%s/-/%s-%s.tgz", base, pkg, shortName, ver)
}

func buildAllowedHosts(registryURL string, extra []string) []string {
	var hosts []string
	seen := make(map[string]bool)
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if u, err := url.Parse(registryURL); err == nil && u.Hostname() != "" {
		h := strings.ToLower(u.Hostname())
		add(h)
		if h == "registry.npmjs.org" || strings.HasSuffix(h, ".npmjs.org") {
			add("*.npmjs.org")
			add("*.npmjs.com")
		}
	} else {
		add("registry.npmjs.org")
		add("*.npmjs.org")
		add("*.npmjs.com")
	}
	for _, h := range extra {
		add(h)
	}
	return hosts
}

func isURLSpec(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	for _, pfx := range []string{"http://", "https://", "git+", "git://", "ssh://", "github:", "file:"} {
		if strings.HasPrefix(ls, pfx) {
			return true
		}
	}
	return false
}

func isNonRegistryResolved(resolved string, allowedHosts []string) bool {
	r := strings.TrimSpace(resolved)
	if r == "" {
		return false
	}
	lr := strings.ToLower(r)
	for _, pfx := range []string{"git+", "git://", "ssh://", "github:", "file:"} {
		if strings.HasPrefix(lr, pfx) {
			return true
		}
	}
	u, err := url.Parse(r)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	for _, pattern := range allowedHosts {
		if hostMatchesPattern(host, pattern) {
			return false
		}
	}
	return true
}

func hostMatchesPattern(host, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".npmjs.org"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == pattern
}

// ToSARIF converts a lockdiff Report into a single OASIS SARIF 2.1.0 Log.
func ToSARIF(toolVersion string, rep *Report) sarif.Log {
	rulesMap := make(map[string]sarif.Rule)
	var results []sarif.Result

	addRule := func(id, name, desc string) {
		if _, ok := rulesMap[id]; !ok {
			rulesMap[id] = sarif.Rule{
				ID:               id,
				Name:             name,
				ShortDescription: sarif.Message{Text: desc},
				Properties:       sarif.RuleProp{Tags: []string{"security", "supply-chain", "npm", "lockfile"}},
			}
		}
	}

	lockURI := rep.HeadLockfile
	if lockURI == "" {
		lockURI = "package-lock.json"
	}

	for _, it := range rep.Items {
		if it.PolicyResult != nil && (it.Decision == model.DecisionQuarantine || it.Decision == model.DecisionAllowWarn) {
			sub := sarif.FromDecision(toolVersion, *it.PolicyResult)
			for _, run := range sub.Runs {
				for _, r := range run.Tool.Driver.Rules {
					if _, ok := rulesMap[r.ID]; !ok {
						rulesMap[r.ID] = r
					}
				}
				results = append(results, run.Results...)
			}
		}

		if it.Change.Kind == ChangeIntegrityMutation {
			addRule("CAPGATE017", "LockfileIntegrityMutation", "Resolved SHA-512 integrity digest changed for an existing package version")
			results = append(results, sarif.Result{
				RuleID:  "CAPGATE017",
				Level:   "error",
				Message: sarif.Message{Text: fmt.Sprintf("Lockfile integrity mutation for %s@%s: %s", it.Change.Package, it.Change.NextVersion, it.Reason)},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
			})
		}
		if it.Change.NonRegistry {
			addRule("CAPGATE018", "LockfileNonRegistryDependency", "Non-registry URL or git dependency introduced in lockfile")
			results = append(results, sarif.Result{
				RuleID:  "CAPGATE018",
				Level:   "error",
				Message: sarif.Message{Text: fmt.Sprintf("Non-registry resolved URL for %s@%s: %s", it.Change.Package, it.Change.NextVersion, it.Change.NextResolved)},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
			})
		}
		if it.Error != "" {
			addRule("CAPGATE019", "LockfileInspectionError", "Failed to fetch, verify, or inspect package referenced by lockfile")
			results = append(results, sarif.Result{
				RuleID:  "CAPGATE019",
				Level:   "error",
				Message: sarif.Message{Text: fmt.Sprintf("Lockfile inspection error for %s@%s: %s", it.Change.Package, it.Change.NextVersion, it.Error)},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
			})
		}
	}

	rules := make([]sarif.Rule, 0, len(rulesMap))
	for _, r := range rulesMap {
		rules = append(rules, r)
	}
	slices.SortFunc(rules, func(a, b sarif.Rule) int { return strings.Compare(a.ID, b.ID) })

	return sarif.Log{
		Schema:  sarif.SchemaURI,
		Version: sarif.Version,
		Runs: []sarif.Run{{
			Tool: sarif.Tool{
				Driver: sarif.Driver{
					Name:           "capgate",
					Version:        toolVersion,
					InformationURI: "https://github.com/akhilkinnera01/capgate",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}

// cmpSemver compares two dot-separated numeric semver strings (major.minor.patch).
func cmpSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a, b)
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			out[i] = n
		}
	}
	return out
}

// newSafeHTTPClient builds an SSRF-hardened HTTP client for lockfile tarball fetches.
func newSafeHTTPClient(regURL *url.URL, allowPrivate bool, extraHosts []string, timeout time.Duration) *http.Client {
	host := strings.ToLower(regURL.Hostname())
	allowLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	allowedHosts := buildAllowedHosts(regURL.String(), extraHosts)
	cgnat := netip.MustParsePrefix("100.64.0.0/10")

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(h)
			if err != nil {
				return err
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return fmt.Errorf("lockdiff: blocked link-local/metadata IP %s", ip)
			}
			if ip.IsLoopback() {
				if allowLoopback {
					return nil
				}
				return fmt.Errorf("lockdiff: blocked loopback IP %s", ip)
			}
			if !allowPrivate && (ip.IsPrivate() || cgnat.Contains(ip)) {
				return fmt.Errorf("lockdiff: blocked private IP %s", ip)
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirectHops {
				return errors.New("lockdiff: too many redirects")
			}
			prev := via[len(via)-1]
			if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("lockdiff: refused HTTPS to HTTP redirect downgrade")
			}
			h := strings.ToLower(req.URL.Hostname())
			for _, pat := range allowedHosts {
				if hostMatchesPattern(h, pat) {
					return nil
				}
			}
			return fmt.Errorf("lockdiff: redirect host %q not in allowlist", h)
		},
	}
}
