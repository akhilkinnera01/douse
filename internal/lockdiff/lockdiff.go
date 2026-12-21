// Package lockdiff diffs two lockfiles (npm package-lock.json v1, v2 or v3, or
// pnpm pnpm-lock.yaml with lockfileVersion '9.0') across the full transitive
// dependency graph, flagging integrity mutations,
// non-registry resolved URLs, newly added install scripts, and (in online mode)
// full capability-delta, MCP, and flow-diff policy escalations with shared
// proxy manifest-identity verification, SSRF egress protection, and global
// in-flight memory budgeting.
package lockdiff

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/sarif"
	"github.com/akhilkinnera01/douse/internal/semver"
	"github.com/akhilkinnera01/douse/internal/singleflight"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

const (
	defaultRegistryURL       = "https://registry.npmjs.org"
	defaultConcurrency       = 8
	defaultFetchTimeout      = 60 * time.Second
	defaultMaxInFlightBytes  = 256 << 20 // 256 MiB archive inspection budget (matches proxy archive share)
	defaultMaxPackumentBytes = 64 << 20  // 64 MiB cap on upstream packument JSON
	maxLockfileEntries       = 100_000
	defaultMaxTarballCap     = tarball.DefaultMaxCompressedBytes
	maxRunPackCacheEntries   = 256
	maxRunFPCacheEntries     = 512
	maxRunCacheBytes         = 16 << 20 // 16 MiB aggregate cap for in-run packument + fingerprint memoization
)

// evalState coordinates bounded network concurrency, in-run singleflight
// deduplication, and byte-bounded memoization across one lockdiff.Evaluate run.
type evalState struct {
	client   *http.Client
	regURL   *url.URL
	budget   *proxy.ByteBudget
	fetchSem chan struct{}

	packSF singleflight.Group
	fpSF   singleflight.Group

	cacheMu    sync.RWMutex
	cacheBytes int64
	packCache  map[string]*packumentDoc
	fpCache    map[string]model.Fingerprint
}

func estimatePackumentDocBytes(doc *packumentDoc) int64 {
	if doc == nil {
		return 0
	}
	total := int64(128 + len(doc.Name))
	for k, v := range doc.DistTags {
		total += int64(len(k) + len(v) + 48)
	}
	for k, v := range doc.Time {
		total += int64(len(k) + len(v) + 48)
	}
	for k, d := range doc.Versions {
		total += int64(len(k) + len(d.Tarball) + len(d.Integrity) + len(d.Shasum) + 96)
	}
	return total
}

func estimateFingerprintBytes(fp model.Fingerprint) int64 {
	total := int64(512 + len(fp.Package) + len(fp.Version) + len(fp.SHA512) + len(fp.ManifestName) + len(fp.ManifestVersion))
	for k, v := range fp.Scripts {
		total += int64(len(k) + len(v) + 48)
	}
	for k := range fp.FileCaps {
		total += int64(len(k) + 48)
	}
	for k, v := range fp.BinaryDigests {
		total += int64(len(k) + len(v) + 48)
	}
	for _, ev := range fp.Evidence {
		total += int64(len(ev.CapName) + len(ev.File) + len(ev.Snippet) + len(ev.Reason) + 64)
	}
	for _, h := range fp.EgressHosts {
		total += int64(len(h) + 24)
	}
	for _, a := range fp.MCPArtifacts {
		total += int64(len(a.Source) + len(a.Path) + len(a.Content) + 64)
	}
	for k, v := range fp.RegistryDependencies {
		total += int64(len(k) + len(v) + 48)
	}
	return total
}

func newEvalState(client *http.Client, regURL *url.URL, budget *proxy.ByteBudget, concurrency int) *evalState {
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	return &evalState{
		client:    client,
		regURL:    regURL,
		budget:    budget,
		fetchSem:  make(chan struct{}, concurrency),
		packCache: make(map[string]*packumentDoc),
		fpCache:   make(map[string]model.Fingerprint),
	}
}

func (st *evalState) acquireFetchSlot(ctx context.Context) (func(), error) {
	if st == nil || st.fetchSem == nil {
		return func() {}, nil
	}
	select {
	case st.fetchSem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-st.fetchSem }) }, nil
	case <-ctx.Done():
		return nil, operationalError{err: ctx.Err()}
	}
}

func (st *evalState) getPackument(ctx context.Context, pkg string) (*packumentDoc, error) {
	if st == nil {
		return nil, nil
	}
	st.cacheMu.RLock()
	if doc, ok := st.packCache[pkg]; ok {
		st.cacheMu.RUnlock()
		return doc, nil
	}
	st.cacheMu.RUnlock()

	for attempt := 0; attempt < 2; attempt++ {
		val, err, _ := st.packSF.Do(pkg, func() (any, error) {
			st.cacheMu.RLock()
			if doc, ok := st.packCache[pkg]; ok {
				st.cacheMu.RUnlock()
				return doc, nil
			}
			st.cacheMu.RUnlock()

			releaseSlot, err := st.acquireFetchSlot(ctx)
			if err != nil {
				return nil, err
			}
			defer releaseSlot()
			doc, err := fetchPackument(ctx, st.client, st.regURL, pkg)
			if err != nil {
				return nil, err
			}
			if doc != nil {
				est := estimatePackumentDocBytes(doc)
				st.cacheMu.Lock()
				if len(st.packCache) < maxRunPackCacheEntries && st.cacheBytes+est <= maxRunCacheBytes {
					if _, exists := st.packCache[pkg]; !exists {
						st.packCache[pkg] = doc
						st.cacheBytes += est
					}
				}
				st.cacheMu.Unlock()
			}
			return doc, nil
		})
		if err != nil {
			// If another coalesced waiter cancelled a shared flight while our
			// own context is still live, retry once on our own context.
			if errors.Is(err, context.Canceled) && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return nil, err
		}
		if val == nil {
			return nil, nil
		}
		return val.(*packumentDoc), nil
	}
	return nil, nil
}

func (st *evalState) getFingerprint(
	ctx context.Context,
	tarURL, pkg, ver, expectedSHA512 string,
	limits tarball.Limits,
	skipFlow bool,
) (model.Fingerprint, error) {
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%t", tarURL, strings.ToLower(expectedSHA512), pkg, ver, skipFlow)
	if st != nil {
		st.cacheMu.RLock()
		if fp, ok := st.fpCache[key]; ok {
			st.cacheMu.RUnlock()
			return fp, nil
		}
		st.cacheMu.RUnlock()
	}

	for attempt := 0; attempt < 2; attempt++ {
		val, err, _ := st.fpSF.Do(key, func() (any, error) {
			st.cacheMu.RLock()
			if fp, ok := st.fpCache[key]; ok {
				st.cacheMu.RUnlock()
				return fp, nil
			}
			st.cacheMu.RUnlock()

			fp, err := fetchAndFingerprint(ctx, st, tarURL, pkg, ver, expectedSHA512, limits, skipFlow)
			if err != nil {
				return nil, err
			}
			est := estimateFingerprintBytes(fp)
			st.cacheMu.Lock()
			if len(st.fpCache) < maxRunFPCacheEntries && st.cacheBytes+est <= maxRunCacheBytes {
				if _, exists := st.fpCache[key]; !exists {
					st.fpCache[key] = fp
					st.cacheBytes += est
				}
			}
			st.cacheMu.Unlock()
			return fp, nil
		})
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return model.Fingerprint{}, err
		}
		return val.(model.Fingerprint), nil
	}
	return model.Fingerprint{}, operationalError{err: ctx.Err()}
}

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

// Lockfile holds the normalized entries and dependency graph parsed from a
// package-lock.json or pnpm-lock.yaml file.
type Lockfile struct {
	Name            string
	LockfileVersion int
	// Format is the package manager that wrote the lockfile. An empty value
	// means npm, for lockfiles parsed directly with ParseLockfile.
	Format  LockfileFormat
	Entries []Entry
	Graph   *Graph
}

// Change describes a single transitive package delta between base and head.
type Change struct {
	Kind               ChangeKind    `json:"kind"`
	Package            string        `json:"package"`
	PrevVersion        string        `json:"prev_version,omitempty"`
	NextVersion        string        `json:"next_version"`
	PrevSHA512         string        `json:"prev_sha512,omitempty"`
	NextSHA512         string        `json:"next_sha512,omitempty"`
	PrevResolved       string        `json:"prev_resolved,omitempty"`
	NextResolved       string        `json:"next_resolved,omitempty"`
	PrevOrigin         PackageOrigin `json:"prev_origin,omitempty"`
	NextOrigin         PackageOrigin `json:"next_origin"`
	NonRegistry        bool          `json:"non_registry,omitempty"`
	InstallScriptAdded bool          `json:"install_script_added,omitempty"`
	MissingIntegrity   bool          `json:"missing_integrity,omitempty"`
	Dev                bool          `json:"dev,omitempty"`
	Optional           bool          `json:"optional,omitempty"`

	// installScriptsUnrecorded marks a change whose head lockfile does not
	// record install scripts (pnpm 9 and later dropped requiresBuild), so
	// online evaluation derives InstallScriptAdded from the tarballs.
	installScriptsUnrecorded bool
}

// Options configures lockfile diff evaluation.
type Options struct {
	Offline           bool
	RegistryURL       string
	AllowPrivate      bool
	AllowedHosts      []string
	UpstreamProxy     string
	Concurrency       int
	MaxInFlightBytes  int64
	FetchTimeout      time.Duration
	TarballLimits     tarball.Limits
	Engine            *policy.Engine
	CompareProfile    policy.Profile
	CompareEngine     *policy.Engine
	OSVClient         *osv.Client
	OSVFailClosed     bool
	OSVPublicService  bool // true when querying public api.osv.dev (excludes private/unknown origins by default)
	OSVIncludePrivate bool // opt-in: allow sending private/unknown-origin package names/versions to public OSV
	Profile           policy.Profile
	FlowDiff          flowdiff.Mode
	HTTPClient        *http.Client
	Now               func() time.Time
	BasePath          string
	HeadPath          string
	// Approvals are the project approvals to honor, read from a trusted
	// source such as the base revision of the change under review. Nil
	// means that no release is approved.
	Approvals *approvals.Project
}

// ItemResult records the security verdict for one changed transitive package.
type ItemResult struct {
	ReviewID          string                `json:"review_id,omitempty"`
	Change            Change                `json:"change"`
	DependencyPaths   []string              `json:"dependency_paths,omitempty"`
	Workspaces        []string              `json:"workspaces,omitempty"`
	BaselineSource    string                `json:"baseline_source,omitempty"`
	OSVStatus         model.OSVStatus       `json:"osv_status,omitempty"`
	BaselineOSVStatus model.OSVStatus       `json:"baseline_osv_status,omitempty"`
	Decision          model.DecisionKind    `json:"decision"`
	Reason            string                `json:"reason,omitempty"`
	ApprovalSource    string                `json:"approval_source,omitempty"`
	CompareDecision   model.DecisionKind    `json:"compare_decision,omitempty"`
	CompareReason     string                `json:"compare_reason,omitempty"`
	PolicyResult      *model.PolicyDecision `json:"policy_decision,omitempty"`
	Error             string                `json:"error,omitempty"`
	OperationalError  bool                  `json:"operational_error,omitempty"`
	osvCoverage       osvCoverage
}

// PolicyDelta describes one package whose verdict changes between BaseProfile
// and CompareProfile during a policy dry-run assessment.
type PolicyDelta struct {
	ReviewID        string             `json:"review_id,omitempty"`
	Package         string             `json:"package"`
	Version         string             `json:"version"`
	BaseDecision    model.DecisionKind `json:"base_decision"`
	CompareDecision model.DecisionKind `json:"compare_decision"`
	CompareReason   string             `json:"compare_reason,omitempty"`
	DependencyPaths []string           `json:"dependency_paths,omitempty"`
	Workspaces      []string           `json:"workspaces,omitempty"`
}

// PolicyComparison summarizes how switching from BaseProfile to CompareProfile
// would impact the packages in this lockfile diff without extra downloads.
type PolicyComparison struct {
	BaseProfile        policy.Profile `json:"base_profile"`
	BaseAuditOnly      bool           `json:"base_audit_only,omitempty"`
	CompareProfile     policy.Profile `json:"compare_profile"`
	CompareAuditOnly   bool           `json:"compare_audit_only,omitempty"`
	NewlyQuarantined   []PolicyDelta  `json:"newly_quarantined,omitempty"`
	NewlyWarned        []PolicyDelta  `json:"newly_warned,omitempty"`
	NewlyAllowed       []PolicyDelta  `json:"newly_allowed,omitempty"`
	AffectedWorkspaces []string       `json:"affected_workspaces,omitempty"`
}

// Report aggregates all findings across a transitive lockfile PR diff.
type Report struct {
	BaseLockfile        string            `json:"base_lockfile,omitempty"`
	HeadLockfile        string            `json:"head_lockfile,omitempty"`
	Mode                string            `json:"mode"`
	Profile             policy.Profile    `json:"profile"`
	AuditOnly           bool              `json:"audit_only,omitempty"`
	FlowDiff            flowdiff.Mode     `json:"flow_diff,omitempty"`
	TotalChanged        int               `json:"total_changed"`
	Added               int               `json:"added"`
	Upgraded            int               `json:"upgraded"`
	Downgraded          int               `json:"downgraded"`
	Removed             int               `json:"removed"`
	IntegrityMutations  int               `json:"integrity_mutations"`
	NonRegistryAdded    int               `json:"non_registry_added"`
	Quarantined         int               `json:"quarantined"`
	Warned              int               `json:"warned"`
	Allowed             int               `json:"allowed"`
	Errors              int               `json:"errors"`
	OperationalErrors   int               `json:"operational_errors,omitempty"`
	OSVEnabled          bool              `json:"osv_enabled"`
	OSVStatus           string            `json:"osv_status,omitempty"`
	OSVFailClosed       bool              `json:"osv_fail_closed,omitempty"`
	OSVUnavailableCount int               `json:"osv_unavailable_count,omitempty"`
	OSVSkippedPrivate   int               `json:"osv_skipped_private,omitempty"`
	OSVSkippedUnknown   int               `json:"osv_skipped_unknown,omitempty"`
	Passed              bool              `json:"passed"`
	PolicyComparison    *PolicyComparison `json:"policy_comparison,omitempty"`
	// Policy names the policy file the check enforced: where it was read,
	// and its SHA-256. It is nil when the check enforced a profile alone.
	Policy *policy.Source `json:"policy,omitempty"`
	// ProjectApprovals describes the project approvals the check honored,
	// and those that only the change under review holds. It is nil when no
	// project approvals were read.
	ProjectApprovals *approvals.Summary `json:"project_approvals,omitempty"`
	Items            []ItemResult       `json:"items"`
}

// HasSecurityBlockingFindings reports whether any item was quarantined due to
// a confirmed security finding (policy quarantine, lockfile violation, SRI
// mismatch, or manifest-identity failure) rather than an operational error
// (such as a registry outage, network timeout, or memory-budget refusal).
func (r Report) HasSecurityBlockingFindings() bool {
	for _, it := range r.Items {
		if it.Decision == model.DecisionQuarantine && !it.OperationalError {
			return true
		}
	}
	return false
}

type operationalError struct {
	err error
}

func (e operationalError) Error() string { return e.err.Error() }
func (e operationalError) Unwrap() error { return e.err }

func isOperationalError(err error) bool {
	var op operationalError
	return errors.As(err, &op)
}

type rawLockfile struct {
	Name            string                  `json:"name"`
	LockfileVersion int                     `json:"lockfileVersion"`
	Packages        map[string]rawLockPkg   `json:"packages"`
	Dependencies    map[string]rawLockV1Dep `json:"dependencies"`
}

type rawLockPkg struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Integrity            string            `json:"integrity"`
	HasInstallScript     bool              `json:"hasInstallScript"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type rawLockV1Dep struct {
	Version      string                  `json:"version"`
	Resolved     string                  `json:"resolved"`
	Integrity    string                  `json:"integrity"`
	Dev          bool                    `json:"dev"`
	Optional     bool                    `json:"optional"`
	Requires     map[string]string       `json:"requires"`
	Dependencies map[string]rawLockV1Dep `json:"dependencies"`
}

// decodeLockfile reads a lockfile with exact keys, as npm reads it with
// JSON.parse. Struct decoding with encoding/json matches keys
// case-insensitively, so a "Resolved" or "Link" key overrode the "resolved"
// or "link" member npm installs from, and a trailing "Packages": null hid
// every entry. npm never writes a key twice, and readers disagree on which
// copy of a repeated key wins, so a repeated key fails the parse.
//
// The lockfile is read in one pass, so a v1 lockfile's nested dependencies
// cost no more to read than a flat one.
func decodeLockfile(data []byte) (rawLockfile, error) {
	var lf rawLockfile
	d := jsonobj.NewDecoder(data)
	if _, err := d.Object(func(key string) error {
		switch key {
		case "name":
			return d.String(&lf.Name)
		case "lockfileVersion":
			return d.Int(&lf.LockfileVersion)
		case "packages":
			return readLockMap(d, &lf.Packages, readLockPkg)
		case "dependencies":
			return readLockMap(d, &lf.Dependencies, readLockV1Dep)
		}
		return d.Skip()
	}); err != nil {
		return rawLockfile{}, err
	}
	return lf, d.End()
}

func readLockPkg(d *jsonobj.Decoder, p *rawLockPkg) error {
	_, err := d.Object(func(key string) error {
		switch key {
		case "name":
			return d.String(&p.Name)
		case "version":
			return d.String(&p.Version)
		case "resolved":
			return d.String(&p.Resolved)
		case "integrity":
			return d.String(&p.Integrity)
		case "hasInstallScript":
			return d.Bool(&p.HasInstallScript)
		case "dev":
			return d.Bool(&p.Dev)
		case "optional":
			return d.Bool(&p.Optional)
		case "link":
			return d.Bool(&p.Link)
		case "dependencies":
			return readLockMap(d, &p.Dependencies, readLockString)
		case "optionalDependencies":
			return readLockMap(d, &p.OptionalDependencies, readLockString)
		case "devDependencies":
			return readLockMap(d, &p.DevDependencies, readLockString)
		case "peerDependencies":
			return readLockMap(d, &p.PeerDependencies, readLockString)
		}
		return d.Skip()
	})
	return err
}

func readLockV1Dep(d *jsonobj.Decoder, dep *rawLockV1Dep) error {
	_, err := d.Object(func(key string) error {
		switch key {
		case "version":
			return d.String(&dep.Version)
		case "resolved":
			return d.String(&dep.Resolved)
		case "integrity":
			return d.String(&dep.Integrity)
		case "dev":
			return d.Bool(&dep.Dev)
		case "optional":
			return d.Bool(&dep.Optional)
		case "requires":
			return readLockMap(d, &dep.Requires, readLockString)
		case "dependencies":
			return readLockMap(d, &dep.Dependencies, readLockV1Dep)
		}
		return d.Skip()
	})
	return err
}

func readLockString(d *jsonobj.Decoder, s *string) error {
	return d.String(s)
}

// readLockMap reads a lockfile object whose keys are package paths or
// names. A null leaves the map nil, as encoding/json does.
func readLockMap[V any](d *jsonobj.Decoder, dst *map[string]V, read func(*jsonobj.Decoder, *V) error) error {
	m := make(map[string]V)
	null, err := d.Object(func(key string) error {
		var v V
		if err := read(d, &v); err != nil {
			return err
		}
		m[key] = v
		return nil
	})
	if err != nil {
		return err
	}
	if null {
		m = nil
	}
	*dst = m
	return nil
}

// ParseLockfile parses and validates an npm package-lock.json (v1, v2, or v3).
// Non-lockfile JSON documents and unsupported lockfile versions fail closed.
func ParseLockfile(data []byte) (Lockfile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return Lockfile{}, errors.New("parse package-lock.json: empty input")
	}
	raw, err := decodeLockfile(data)
	if err != nil {
		return Lockfile{}, fmt.Errorf("parse package-lock.json: %w", err)
	}
	if raw.Packages == nil && raw.Dependencies == nil {
		return Lockfile{}, errors.New("parse package-lock.json: unsupported or unrecognized lockfile schema (missing packages and dependencies)")
	}
	if raw.LockfileVersion != 0 && (raw.LockfileVersion < 1 || raw.LockfileVersion > 3) {
		return Lockfile{}, fmt.Errorf("parse package-lock.json: unsupported lockfileVersion %d (supported: 1, 2, 3)", raw.LockfileVersion)
	}
	if raw.LockfileVersion == 0 && len(raw.Packages) == 0 && len(raw.Dependencies) == 0 {
		return Lockfile{}, errors.New("parse package-lock.json: missing lockfileVersion and entries")
	}

	lf := Lockfile{
		Name:            strings.TrimSpace(raw.Name),
		LockfileVersion: raw.LockfileVersion,
	}

	if len(raw.Packages) > 0 {
		if len(raw.Packages) > maxLockfileEntries {
			return Lockfile{}, fmt.Errorf("lockfile exceeds max %d entries", maxLockfileEntries)
		}
		lf.Graph = buildGraphV2(raw.Packages, lf.Name)
		paths := make([]string, 0, len(raw.Packages))
		for p := range raw.Packages {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		for _, p := range paths {
			entry := raw.Packages[p]
			if p == "" || entry.Link || !isNodeModulesPath(p) {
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
		lf.Graph = buildGraphV1(raw.Dependencies, lf.Name)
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
	baseResolved := comparableResolver(registryURL)
	headResolved := comparableResolver(registryURL)
	baseOrigins, headOrigins := lockfileOrigins(base), lockfileOrigins(head)

	baseByPkg := make(map[string][]Entry)
	for _, e := range base.Entries {
		baseByPkg[e.Package] = append(baseByPkg[e.Package], e)
	}

	headPkgs := make(map[string]bool)
	seenHead := make(map[string]bool)
	var changes []Change

	for _, he := range head.Entries {
		headPkgs[he.Package] = true
		dedupKey := he.Package + "\x00" + he.Version + "\x00" + he.SHA512 + "\x00" + headResolved(he)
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
				if be.SHA512 == he.SHA512 && be.Integrity == he.Integrity && baseResolved(*be) == headResolved(he) {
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
			changes = append(changes, Change{
				Kind:               ChangeIntegrityMutation,
				Package:            he.Package,
				PrevVersion:        sameVerMismatch.Version,
				NextVersion:        he.Version,
				PrevSHA512:         sameVerMismatch.SHA512,
				NextSHA512:         he.SHA512,
				PrevResolved:       sameVerMismatch.Resolved,
				NextResolved:       he.Resolved,
				PrevOrigin:         baseOrigins[packageVersion{he.Package, sameVerMismatch.Version}],
				NextOrigin:         headOrigins[packageVersion{he.Package, he.Version}],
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
				NextOrigin:         headOrigins[packageVersion{he.Package, he.Version}],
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
		if semver.Compare(he.Version, prev.Version) < 0 {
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
			PrevOrigin:         baseOrigins[packageVersion{he.Package, prev.Version}],
			NextOrigin:         headOrigins[packageVersion{he.Package, he.Version}],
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
	if head.Format == FormatPNPM {
		for i := range changes {
			changes[i].installScriptsUnrecorded = true
		}
	}
	return changes, removed
}

// comparableResolver returns the function that gives an entry's download
// location for deciding whether a base and a head entry are the same
// artifact. Both pnpm lockfiles and npm lockfiles normalized by `douse run`
// omit `resolved` for packages fetched from the default registry, so an
// omitted `resolved` stands for the standard tarball URL on the configured
// registry. An entry that moves to a non-default registry or another package's
// tarball URL still differs and triggers ChangeIntegrityMutation.
func comparableResolver(registryURL string) func(Entry) string {
	if strings.TrimSpace(registryURL) == "" {
		registryURL = defaultRegistryURL
	}
	regURL, err := url.Parse(registryURL)
	return func(e Entry) string {
		if e.Resolved != "" || err != nil || e.Package == "" || e.Version == "" {
			return e.Resolved
		}
		return resolveTarballURL("", regURL, e.Package, e.Version)
	}
}

func pickClosestBaseline(baseList []Entry, targetVer string) Entry {
	var bestOlder *Entry
	bestAny := baseList[0]
	for i := range baseList {
		cand := baseList[i]
		if semver.Compare(cand.Version, bestAny.Version) > 0 {
			bestAny = cand
		}
		if semver.Compare(cand.Version, targetVer) < 0 {
			if bestOlder == nil || semver.Compare(cand.Version, bestOlder.Version) > 0 {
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
// In online mode, archive inspection shares proxy's byte-weighted memory
// budget, SSRF egress client, and package.json manifest-identity verification.
func Evaluate(ctx context.Context, base, head Lockfile, opts Options) (*Report, error) {
	if opts.RegistryURL == "" {
		opts.RegistryURL = defaultRegistryURL
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.MaxInFlightBytes == 0 {
		opts.MaxInFlightBytes = defaultMaxInFlightBytes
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
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Engine == nil {
		polOpts, err := policy.OptionsForProfile(opts.Profile)
		if err != nil {
			return nil, err
		}
		polOpts.FlowDiff = opts.FlowDiff
		polOpts.OSVClient = opts.OSVClient
		polOpts.Now = opts.Now
		opts.Engine = policy.NewEngine(polOpts)
	}
	if opts.CompareProfile != "" && opts.CompareEngine == nil {
		cmpOpts, err := policy.OptionsForProfile(opts.CompareProfile)
		if err != nil {
			return nil, err
		}
		cmpOpts.FlowDiff = opts.FlowDiff
		cmpOpts.OSVClient = opts.OSVClient
		cmpOpts.Now = opts.Now
		opts.CompareEngine = policy.NewEngine(cmpOpts)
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
		AuditOnly:    opts.Engine.AuditOnly(),
		FlowDiff:     opts.FlowDiff,
		Policy:       opts.Engine.Source(),
		TotalChanged: len(changes),
		Removed:      removed,
		Items:        make([]ItemResult, len(changes)),
	}
	if opts.Approvals != nil {
		sum := opts.Approvals.Summary(opts.Now())
		rep.ProjectApprovals = &sum
	}

	var state *evalState
	if !opts.Offline && len(changes) > 0 {
		regURL, err := url.Parse(opts.RegistryURL)
		if err != nil || regURL.Host == "" {
			return nil, fmt.Errorf("invalid registry URL %q", opts.RegistryURL)
		}
		var client *http.Client
		if opts.HTTPClient != nil {
			client = opts.HTTPClient
		} else {
			client, err = proxy.NewEgressHTTPClientWithProxy(regURL, opts.AllowPrivate, opts.AllowedHosts, opts.UpstreamProxy, opts.FetchTimeout)
			if err != nil {
				return nil, fmt.Errorf("invalid upstream proxy: %w", err)
			}
		}
		budget := proxy.NewByteBudget(opts.MaxInFlightBytes)
		state = newEvalState(client, regURL, budget, opts.Concurrency)
	}

	var osvPrewarmDone chan struct{}
	if !opts.Offline && opts.OSVClient != nil && len(changes) > 0 {
		osvQueries := make([]osv.PackageVersion, 0, len(changes))
		for _, c := range changes {
			if c.NonRegistry || c.Package == "" || c.NextVersion == "" {
				continue
			}
			if !ShouldQueryOSV(c.NextOrigin, opts.OSVPublicService, opts.OSVIncludePrivate) {
				continue
			}
			osvQueries = append(osvQueries, osv.PackageVersion{Package: c.Package, Version: c.NextVersion})
		}
		if len(osvQueries) > 0 {
			// Pre-warm OSV advisories in one /v1/querybatch round-trip while
			// worker goroutines start downloading and fingerprinting tarballs.
			osvPrewarmDone = make(chan struct{})
			go func() {
				defer close(osvPrewarmDone)
				_, _ = opts.OSVClient.LookupBatch(ctx, osvQueries)
			}()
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
					Change:           c,
					Decision:         model.DecisionQuarantine,
					Error:            ctx.Err().Error(),
					OperationalError: true,
				}
				return
			}
			item := evaluateOne(ctx, c, opts, state, osvPrewarmDone)
			if head.Graph != nil {
				item.DependencyPaths, item.Workspaces = head.Graph.TracePaths(c.Package, c.NextVersion, 3)
			}
			sha := c.NextSHA512
			if item.PolicyResult != nil && item.PolicyResult.Delta.NewSHA512 != "" {
				sha = item.PolicyResult.Delta.NewSHA512
			}
			item.ReviewID = model.ReviewID(c.Package, c.NextVersion, sha)
			rep.Items[idx] = item
		}(i, ch)
	}
	wg.Wait()
	if osvPrewarmDone != nil {
		<-osvPrewarmDone
	}

	var policyCmp *PolicyComparison
	var cmpWS map[string]bool
	if opts.CompareProfile != "" {
		policyCmp = &PolicyComparison{
			BaseProfile:      opts.Profile,
			BaseAuditOnly:    opts.Engine.AuditOnly(),
			CompareProfile:   opts.CompareProfile,
			CompareAuditOnly: opts.CompareEngine != nil && opts.CompareEngine.AuditOnly(),
		}
		cmpWS = make(map[string]bool)
	}

	var osvAnswered, osvUnavailable, osvSkippedPrivate, osvSkippedUnknown int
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
		if it.OperationalError {
			rep.OperationalErrors++
		}
		coverage := it.osvCoverage
		coverage.record(it.OSVStatus)
		if coverage.unavailable {
			osvUnavailable++
		}
		if coverage.answered {
			osvAnswered++
		}
		if coverage.skippedPrivate {
			osvSkippedPrivate++
		}
		if coverage.skippedUnknown {
			osvSkippedUnknown++
		}
		switch it.Decision {
		case model.DecisionQuarantine:
			rep.Quarantined++
		case model.DecisionAllowWarn:
			rep.Warned++
		default:
			rep.Allowed++
		}
		if policyCmp != nil && it.CompareDecision != "" && it.CompareDecision != it.Decision {
			pd := PolicyDelta{
				ReviewID:        it.ReviewID,
				Package:         it.Change.Package,
				Version:         it.Change.NextVersion,
				BaseDecision:    it.Decision,
				CompareDecision: it.CompareDecision,
				CompareReason:   it.CompareReason,
				DependencyPaths: it.DependencyPaths,
				Workspaces:      it.Workspaces,
			}
			switch {
			case it.CompareDecision == model.DecisionQuarantine && it.Decision != model.DecisionQuarantine:
				policyCmp.NewlyQuarantined = append(policyCmp.NewlyQuarantined, pd)
				for _, ws := range it.Workspaces {
					cmpWS[ws] = true
				}
			case it.CompareDecision == model.DecisionAllowWarn && it.Decision != model.DecisionAllowWarn && it.Decision != model.DecisionQuarantine:
				policyCmp.NewlyWarned = append(policyCmp.NewlyWarned, pd)
			case it.CompareDecision != model.DecisionQuarantine && it.Decision == model.DecisionQuarantine:
				policyCmp.NewlyAllowed = append(policyCmp.NewlyAllowed, pd)
			}
		}
	}
	if policyCmp != nil {
		for ws := range cmpWS {
			policyCmp.AffectedWorkspaces = append(policyCmp.AffectedWorkspaces, ws)
		}
		slices.Sort(policyCmp.AffectedWorkspaces)
		rep.PolicyComparison = policyCmp
	}
	rep.OSVEnabled = !opts.Offline && opts.OSVClient != nil
	rep.OSVFailClosed = opts.OSVFailClosed
	rep.OSVUnavailableCount = osvUnavailable
	rep.OSVSkippedPrivate = osvSkippedPrivate
	rep.OSVSkippedUnknown = osvSkippedUnknown
	switch {
	case !rep.OSVEnabled:
		rep.OSVStatus = "disabled"
	case osvUnavailable > 0 && osvAnswered == 0:
		rep.OSVStatus = "unavailable"
	case osvUnavailable > 0 || (osvAnswered > 0 && osvSkippedPrivate+osvSkippedUnknown > 0):
		rep.OSVStatus = "partial"
	case osvAnswered == 0 && osvSkippedPrivate+osvSkippedUnknown > 0:
		rep.OSVStatus = "skipped"
	default:
		rep.OSVStatus = "checked"
	}
	rep.Passed = rep.Quarantined == 0 && rep.Errors == 0 && !(rep.OSVEnabled && rep.OSVFailClosed && rep.OSVUnavailableCount > 0)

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

// withBlocklist adds the policy blocklist to the lockfile-level findings on
// c. An entry names releases by name and version and quarantines them in
// every profile, so like those findings it needs no tarball: it decides a
// change that is not inspected (every change offline, and a release from
// outside the registry), and one whose tarball cannot be fetched is still a
// blocked release rather than an operational error.
func withBlocklist(c Change, engine *policy.Engine, quarantine bool, reasons []string) (bool, []string) {
	pattern, blocked := engine.BlockedBy(c.Package, c.NextVersion)
	if !blocked {
		return quarantine, reasons
	}
	return true, append([]string{policy.BlocklistReason(pattern)}, reasons...)
}

// uninspectedVerdict decides a change whose tarball is not inspected from its
// lockfile-level findings and the blocklist alone.
func uninspectedVerdict(quarantine, warn, auditOnly, blocked bool, reasons []string) (model.DecisionKind, string) {
	switch {
	case quarantine && (!auditOnly || blocked):
		return model.DecisionQuarantine, strings.Join(reasons, "; ")
	case quarantine:
		return model.DecisionAllowWarn, "[audit-only] would quarantine: " + strings.Join(reasons, "; ")
	case warn:
		return model.DecisionAllowWarn, strings.Join(reasons, "; ")
	}
	return model.DecisionAllowFastLane, "offline metadata check: no lockfile-level violations"
}

func isStrictLockPolicy(prof policy.Profile, engine *policy.Engine) bool {
	return prof == policy.ProfileStrict || (engine != nil && engine.HasStrictDetection())
}

// isHardLockRefusal reports whether a lockfile entry triggers an unconditional
// quarantine that audit-only never downgrades (integrity mutation, non-registry
// URL, or policy blocklist match).
func isHardLockRefusal(c Change, engine *policy.Engine) bool {
	return c.Kind == ChangeIntegrityMutation || c.NonRegistry || (engine != nil && engine.IsBlocked(c.Package, c.NextVersion))
}

func formatAuditOnlyLockReason(lockReasons []string, policyReason string) string {
	const prefix = "[audit-only] would quarantine: "
	parts := append([]string(nil), lockReasons...)
	if trimmed := strings.TrimPrefix(policyReason, prefix); trimmed != "" {
		parts = append(parts, trimmed)
	}
	return prefix + strings.Join(parts, "; ")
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

func evaluateOne(ctx context.Context, c Change, opts Options, state *evalState, osvPrewarmDone <-chan struct{}) ItemResult {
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
	strictLock := isStrictLockPolicy(opts.Profile, opts.Engine)
	auditOnly := opts.Engine != nil && opts.Engine.AuditOnly()
	if c.InstallScriptAdded {
		if strictLock || c.Kind == ChangeAdded {
			lockQuarantine = true
		} else {
			lockWarn = true
		}
		lockReasons = append(lockReasons, "lockfile metadata indicates newly introduced install script (hasInstallScript=true)")
	}
	if c.MissingIntegrity {
		if strictLock {
			lockQuarantine = true
		} else {
			lockWarn = true
		}
		lockReasons = append(lockReasons, "missing sha512 integrity hash in head lockfile")
	}
	approval := headApproval(c, opts)

	lockQuarantine, lockReasons = withBlocklist(c, opts.Engine, lockQuarantine, lockReasons)

	if opts.Offline || c.NonRegistry {
		// Offline, nothing is inspected, and a project approval of the
		// digest the lockfile pins is what allows the release, unless the
		// blocklist names it. A release from outside the registry is never
		// approved.
		approvedBy := func(e *policy.Engine) bool {
			return approval.Approval != nil && !c.NonRegistry && !e.IsBlocked(c.Package, c.NextVersion)
		}
		approved := approvedBy(opts.Engine)
		if approved {
			lockQuarantine, lockWarn, lockReasons = recomputeLockFlagsForPolicy(withoutApprovedScript(c), strictLock)
			lockQuarantine, lockReasons = withBlocklist(c, opts.Engine, lockQuarantine, lockReasons)
		}
		hardRefusal := isHardLockRefusal(c, opts.Engine)
		dec, reason := uninspectedVerdict(lockQuarantine, lockWarn, auditOnly, hardRefusal, lockReasons)
		if dec == model.DecisionAllowFastLane && approved {
			dec = model.DecisionAllowApproved
			reason = policy.ApprovedReason(approval.Approval, c.NextSHA512)
		}
		item := ItemResult{
			Change:   c,
			Decision: dec,
			Reason:   approvals.WithNotes(reason, approval.NotesFor(dec)),
		}
		if !opts.Offline && opts.OSVClient != nil && !ShouldQueryOSV(c.NextOrigin, opts.OSVPublicService, opts.OSVIncludePrivate) {
			item.OSVStatus = skippedOSVStatus(c.NextOrigin)
		}
		if dec == model.DecisionAllowApproved {
			item.ApprovalSource = approval.Approval.Source
		}
		if opts.CompareProfile != "" {
			cmpApproved := approvedBy(opts.CompareEngine)
			cmpChange := c
			if cmpApproved {
				cmpChange = withoutApprovedScript(c)
			}
			cmpStrict := isStrictLockPolicy(opts.CompareProfile, opts.CompareEngine)
			cmpAuditOnly := opts.CompareEngine != nil && opts.CompareEngine.AuditOnly()
			cmpHardRefusal := isHardLockRefusal(c, opts.CompareEngine)
			cmpQ, cmpW, cmpReasons := recomputeLockFlagsForPolicy(cmpChange, cmpStrict)
			cmpQ, cmpReasons = withBlocklist(c, opts.CompareEngine, cmpQ, cmpReasons)
			item.CompareDecision, item.CompareReason = uninspectedVerdict(cmpQ, cmpW, cmpAuditOnly, cmpHardRefusal, cmpReasons)
			if item.CompareDecision == model.DecisionAllowFastLane && cmpApproved {
				item.CompareDecision = model.DecisionAllowApproved
				item.CompareReason = policy.ApprovedReason(approval.Approval, c.NextSHA512)
			}
			item.CompareReason = approvals.WithNotes(item.CompareReason, approval.NotesFor(item.CompareDecision))
		}
		return item
	}

	// Online mode: overlap base tarball / packument network I/O with head
	// tarball download and fingerprinting while capping simultaneous HTTP
	// transfers via state.fetchSem and cancelling the sibling immediately if
	// the head fetch fails early.
	skipFlow := opts.Engine.FlowDiffMode() == flowdiff.ModeOff
	nextTarURL := resolveTarballURL(c.NextResolved, state.regURL, c.Package, c.NextVersion)

	type prevFetchRes struct {
		fp  model.Fingerprint
		err error
	}
	type packFetchRes struct {
		doc *packumentDoc
		err error
	}
	var prevCh chan prevFetchRes
	var packCh chan packFetchRes

	sibCtx, cancelSib := context.WithCancel(ctx)
	defer cancelSib()

	if c.PrevVersion != "" && (c.Kind == ChangeUpgrade || c.Kind == ChangeDowngrade) {
		prevTarURL := resolveTarballURL(c.PrevResolved, state.regURL, c.Package, c.PrevVersion)
		prevCh = make(chan prevFetchRes, 1)
		go func() {
			fp, err := state.getFingerprint(sibCtx, prevTarURL, c.Package, c.PrevVersion, c.PrevSHA512, opts.TarballLimits, skipFlow)
			prevCh <- prevFetchRes{fp: fp, err: err}
		}()
	} else if c.Kind == ChangeAdded {
		packCh = make(chan packFetchRes, 1)
		go func() {
			doc, err := state.getPackument(sibCtx, c.Package)
			packCh <- packFetchRes{doc: doc, err: err}
		}()
	}

	nextFP, err := state.getFingerprint(ctx, nextTarURL, c.Package, c.NextVersion, c.NextSHA512, opts.TarballLimits, skipFlow)
	if err != nil {
		cancelSib()
		if prevCh != nil {
			<-prevCh
		}
		if packCh != nil {
			<-packCh
		}
		reason := "failed to fetch or verify head tarball"
		if lockQuarantine {
			reason = strings.Join(append(lockReasons, reason), "; ")
		}
		return ItemResult{
			Change:           c,
			Decision:         model.DecisionQuarantine,
			Reason:           reason,
			Error:            err.Error(),
			OperationalError: !lockQuarantine && isOperationalError(err),
		}
	}

	var prevFP *model.Fingerprint
	var packDoc *packumentDoc
	baselineSource := "none"
	baselineOSV := baselineOSVLookups{opts: opts, targetOrigin: c.NextOrigin}

	if prevCh != nil {
		pr := <-prevCh
		if pr.err != nil {
			reason := "failed to fetch or verify base tarball"
			if lockQuarantine {
				reason = strings.Join(append(lockReasons, reason), "; ")
			}
			return ItemResult{
				Change:           c,
				Decision:         model.DecisionQuarantine,
				Reason:           reason,
				Error:            pr.err.Error(),
				OperationalError: !lockQuarantine && isOperationalError(pr.err),
			}
		}
		prevFP = &pr.fp
		baselineSource = "lockfile_base"
	} else if packCh != nil {
		// For newly added packages, run the same cold-cache predecessor
		// verification walk as the registry proxy so lockdiff and install
		// choose identical baselines.
		pr := <-packCh
		if pr.err == nil && pr.doc != nil {
			packDoc = pr.doc
			if ts, ok := parsePackumentTime(packDoc, c.NextVersion); ok {
				nextFP.PublishedAt = ts
			}
			if agedFP, ok := selectPredecessorBaseline(ctx, packDoc, state, c.Package, c.NextVersion, &baselineOSV); ok {
				prevFP = &agedFP
				c.PrevVersion = agedFP.Version
				c.PrevOrigin = ClassifyPackageOrigin(packDoc.Versions[agedFP.Version].Tarball)
				baselineSource = "registry_aged_predecessor"
				// If the verified predecessor already had install scripts, clear
				// the lockfile-level "newly added install script" flag so delta
				// policy governs consistently.
				if hasInstallScript(&agedFP) && c.InstallScriptAdded {
					c.InstallScriptAdded = false
					lockQuarantine, lockWarn, lockReasons = recomputeLockFlagsForPolicy(c, strictLock)
				}
			}
		}
	}

	if c.installScriptsUnrecorded {
		deriveInstallScriptAdded(&c, prevFP, &nextFP, baselineSource)
		lockQuarantine, lockWarn, lockReasons = recomputeLockFlagsForPolicy(c, strictLock)
	}

	delta := proxy.ComputeFullDelta(prevFP, &nextFP)
	if prevFP == nil && c.Kind == ChangeAdded && packDoc != nil {
		if hasAgedRelease(ctx, packDoc, c.Package, c.NextVersion, &baselineOSV) {
			delta.Established = true
			baselineSource = proxy.BaselineUnverified
		}
	}
	// Populate release publication timestamps from the registry packument when
	// evaluating a platform-binary recompile so online lockdiff enforces the
	// same 72h native-binary cooldown as the registry proxy instead of leaving
	// PublishedAt zero (which conservatively quarantines even aged binaries).
	if delta.PlatformBinaryRecompile && nextFP.PublishedAt.IsZero() {
		if packDoc == nil {
			doc, err := state.getPackument(ctx, c.Package)
			if err != nil {
				reason := "failed to fetch packument metadata for platform-binary publish timestamp"
				if lockQuarantine {
					reason = strings.Join(append(lockReasons, reason), "; ")
				}
				return ItemResult{
					Change:           c,
					BaselineSource:   baselineSource,
					Decision:         model.DecisionQuarantine,
					Reason:           reason,
					Error:            err.Error(),
					OperationalError: !lockQuarantine && isOperationalError(err),
				}
			}
			packDoc = doc
		}
		if ts, ok := parsePackumentTime(packDoc, c.NextVersion); ok {
			nextFP.PublishedAt = ts
		}
		if prevFP != nil && prevFP.PublishedAt.IsZero() {
			if ts, ok := parsePackumentTime(packDoc, c.PrevVersion); ok {
				prevFP.PublishedAt = ts
			}
		}
	}

	if opts.OSVClient != nil {
		if !ShouldQueryOSV(c.NextOrigin, opts.OSVPublicService, opts.OSVIncludePrivate) {
			delta.OSVStatus = skippedOSVStatus(c.NextOrigin)
		} else if prevFP != nil && delta.Added == 0 && !ShouldQueryOSV(c.PrevOrigin, opts.OSVPublicService, opts.OSVIncludePrivate) {
			delta.PrevOSVStatus = skippedOSVStatus(c.PrevOrigin)
		}
	}
	if osvPrewarmDone != nil && delta.OSVStatus == "" {
		select {
		case <-osvPrewarmDone:
		case <-ctx.Done():
		}
	}
	polDec := opts.Engine.EvaluateWithContext(ctx, delta, nextFP, prevFP, approval.Approval, nil)
	if polDec.Decision == model.DecisionAllowApproved {
		lockQuarantine, lockWarn, lockReasons = recomputeLockFlagsForPolicy(withoutApprovedScript(c), strictLock)
	}

	finalDec := polDec.Decision
	reason := polDec.Reason
	if lockQuarantine && finalDec != model.DecisionQuarantine {
		if auditOnly && !isHardLockRefusal(c, opts.Engine) {
			finalDec = model.DecisionAllowWarn
			reason = formatAuditOnlyLockReason(lockReasons, polDec.Reason)
		} else {
			finalDec = model.DecisionQuarantine
			reason = strings.Join(append(lockReasons, polDec.Reason), "; ")
		}
	} else if lockWarn && finalDec == model.DecisionAllowFastLane {
		finalDec = model.DecisionAllowWarn
		reason = strings.Join(append(lockReasons, polDec.Reason), "; ")
	}

	baselineOSV.record(polDec.Delta.PrevOSVStatus)
	item := ItemResult{
		Change:            c,
		BaselineSource:    baselineSource,
		OSVStatus:         polDec.Delta.OSVStatus,
		BaselineOSVStatus: baselineOSV.status(),
		osvCoverage:       baselineOSV.osvCoverage,
		Decision:          finalDec,
		Reason:            approvals.WithNotes(reason, approval.NotesFor(finalDec)),
		PolicyResult:      &polDec,
	}
	if finalDec == model.DecisionAllowApproved {
		item.ApprovalSource = polDec.ApprovalSource
	}
	if opts.CompareEngine != nil && opts.CompareProfile != "" {
		// Reuse polDec.Delta (already carrying OSVStatus & advisories) so
		// policy dry-run comparison performs zero extra tarball or OSV fetches.
		cmpPol := opts.CompareEngine.EvaluateWithContext(ctx, polDec.Delta, nextFP, prevFP, approval.Approval, nil)
		item.osvCoverage.record(cmpPol.Delta.PrevOSVStatus)
		item.BaselineOSVStatus = item.osvCoverage.status()
		cmpChange := c
		if cmpPol.Decision == model.DecisionAllowApproved {
			cmpChange = withoutApprovedScript(c)
		}
		cmpStrict := isStrictLockPolicy(opts.CompareProfile, opts.CompareEngine)
		cmpAuditOnly := opts.CompareEngine.AuditOnly()
		cmpQ, cmpW, cmpLockReasons := recomputeLockFlagsForPolicy(cmpChange, cmpStrict)
		cmpDec := cmpPol.Decision
		cmpReason := cmpPol.Reason
		if cmpQ && cmpDec != model.DecisionQuarantine {
			if cmpAuditOnly && !isHardLockRefusal(c, opts.CompareEngine) {
				cmpDec = model.DecisionAllowWarn
				cmpReason = formatAuditOnlyLockReason(cmpLockReasons, cmpPol.Reason)
			} else {
				cmpDec = model.DecisionQuarantine
				cmpReason = strings.Join(append(cmpLockReasons, cmpPol.Reason), "; ")
			}
		} else if cmpW && cmpDec == model.DecisionAllowFastLane {
			cmpDec = model.DecisionAllowWarn
			cmpReason = strings.Join(append(cmpLockReasons, cmpPol.Reason), "; ")
		}
		item.CompareDecision = cmpDec
		item.CompareReason = approvals.WithNotes(cmpReason, approval.NotesFor(cmpDec))
	}
	return item
}

// deriveInstallScriptAdded sets InstallScriptAdded for a lockfile that does
// not record install scripts, using the same rules npm's hasInstallScript
// flag gets: an upgrade or downgrade adds one when the base tarball had none;
// an added package adds one unless its aged registry predecessor already had
// scripts. A same-version integrity mutation is quarantined on its own.
func deriveInstallScriptAdded(c *Change, prevFP, nextFP *model.Fingerprint, baselineSource string) {
	if c.Kind == ChangeIntegrityMutation || !hasInstallScript(nextFP) {
		c.InstallScriptAdded = false
		return
	}
	switch {
	case c.Kind == ChangeAdded && baselineSource == "registry_aged_predecessor" && prevFP != nil:
		c.InstallScriptAdded = !hasInstallScript(prevFP)
	case c.Kind == ChangeAdded:
		c.InstallScriptAdded = true
	default:
		c.InstallScriptAdded = prevFP == nil || !hasInstallScript(prevFP)
	}
}

// hasInstallScript mirrors npm's hasInstallScript lockfile flag.
func hasInstallScript(fp *model.Fingerprint) bool {
	if fp == nil {
		return false
	}
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		if strings.TrimSpace(fp.Scripts[name]) != "" {
			return true
		}
	}
	return fp.HasBindingGyp
}

func recomputeLockFlags(c Change, prof policy.Profile) (quarantine bool, warn bool, reasons []string) {
	return recomputeLockFlagsForPolicy(c, prof == policy.ProfileStrict)
}

func recomputeLockFlagsForPolicy(c Change, strictLock bool) (quarantine bool, warn bool, reasons []string) {
	if c.Kind == ChangeIntegrityMutation {
		quarantine = true
		reasons = append(reasons, fmt.Sprintf("integrity digest or resolved URL changed for existing version %s@%s", c.Package, c.NextVersion))
	}
	if c.NonRegistry {
		quarantine = true
		reasons = append(reasons, fmt.Sprintf("non-registry resolved URL introduced: %s", c.NextResolved))
	}
	if c.InstallScriptAdded {
		if strictLock || c.Kind == ChangeAdded {
			quarantine = true
		} else {
			warn = true
		}
		if c.installScriptsUnrecorded {
			reasons = append(reasons, "package tarball introduces an install script (preinstall, install, postinstall or binding.gyp); the lockfile does not record install scripts")
		} else {
			reasons = append(reasons, "lockfile metadata indicates newly introduced install script (hasInstallScript=true)")
		}
	}
	if c.MissingIntegrity {
		if strictLock {
			quarantine = true
		} else {
			warn = true
		}
		reasons = append(reasons, "missing sha512 integrity hash in head lockfile")
	}
	return quarantine, warn, reasons
}

type packumentDoc = proxy.PackumentSecurityDoc

// fetchPackument streams the full npm registry packument (including the time
// map) for pkg through a constant 32 KiB buffer without buffering READMEs or
// dependency trees in memory. Transport errors and transient upstream status
// codes (429/5xx) are returned as operationalError; 404 or missing/unparseable
// metadata return (nil, nil) so callers can degrade conservatively.
func fetchPackument(
	ctx context.Context,
	client *http.Client,
	regURL *url.URL,
	pkg string,
) (*packumentDoc, error) {
	packURL := strings.TrimRight(regURL.String(), "/") + "/" + escapePackageName(pkg)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, packURL, nil)
	if err != nil {
		return nil, operationalError{err: err}
	}
	// Force full packument so registry includes the time map.
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, operationalError{err: fmt.Errorf("fetch packument %s: %w", pkg, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusTooManyRequests {
		return nil, operationalError{err: fmt.Errorf("fetch packument %s: HTTP %d", pkg, resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	doc, err := proxy.DecodePackumentSecurityMeta(resp.Body, defaultMaxPackumentBytes)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, operationalError{err: fmt.Errorf("read packument %s: %w", pkg, err)}
		}
		if errors.Is(err, proxy.ErrPackumentTooLarge) {
			return nil, nil
		}
		// Distinguish network read failures from malformed JSON payloads.
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && ctx.Err() != nil {
			return nil, operationalError{err: fmt.Errorf("read packument %s: %w", pkg, err)}
		}
		return nil, nil
	}
	return doc, nil
}

func parsePackumentTime(doc *packumentDoc, ver string) (time.Time, bool) {
	if doc == nil || len(doc.Time) == 0 || ver == "" {
		return time.Time{}, false
	}
	tsRaw, ok := doc.Time[ver]
	if !ok || strings.TrimSpace(tsRaw) == "" {
		return time.Time{}, false
	}
	pubAt, err := time.Parse(time.RFC3339, strings.TrimSpace(tsRaw))
	if err != nil {
		return time.Time{}, false
	}
	return pubAt.UTC(), true
}

type lockdiffWalkStep int

const (
	lockdiffStepNext lockdiffWalkStep = iota
	lockdiffStepFound
	lockdiffStepEnd
)

type lockdiffCandidateCheck struct {
	step lockdiffWalkStep
	fp   model.Fingerprint
}

type lockdiffPredecessorWalk struct {
	pkg         string
	doc         *packumentDoc
	state       *evalState
	opts        Options
	now         time.Time
	skipFlow    bool
	allVersions []string
	candidates  []proxy.PredecessorMeta
	unavailable map[string]bool
	hops        int
	checked     map[int]lockdiffCandidateCheck
	osv         *baselineOSVLookups
}

// selectPredecessorBaseline runs the same cold-cache predecessor trust walk as
// proxy.ensurePrevFingerprint so lockdiff and douse run select identical
// baselines for packages new to a project.
func selectPredecessorBaseline(
	ctx context.Context,
	doc *packumentDoc,
	state *evalState,
	pkg, targetVer string,
	osv *baselineOSVLookups,
) (model.Fingerprint, bool) {
	if doc == nil || len(doc.Versions) == 0 {
		return model.Fingerprint{}, false
	}

	opts := osv.opts
	now := opts.Now().UTC()
	allVersions := make([]string, 0, len(doc.Versions))
	for ver := range doc.Versions {
		allVersions = append(allVersions, ver)
	}
	ordered := semver.Predecessors(targetVer, allVersions)
	candidates := make([]proxy.PredecessorMeta, 0, len(ordered))
	for _, ver := range ordered {
		if opts.Engine.IsBlocked(pkg, ver) {
			continue
		}
		meta := doc.Versions[ver]
		if strings.TrimSpace(meta.Tarball) == "" {
			continue
		}
		pubAt, _ := parsePackumentTime(doc, ver)
		candidates = append(candidates, proxy.PredecessorMeta{
			Version:     ver,
			PublishedAt: pubAt,
		})
	}
	if len(candidates) == 0 {
		return model.Fingerprint{}, false
	}

	w := &lockdiffPredecessorWalk{
		pkg:         pkg,
		doc:         doc,
		state:       state,
		opts:        opts,
		now:         now,
		skipFlow:    opts.Engine.FlowDiffMode() == flowdiff.ModeOff,
		allVersions: allVersions,
		candidates:  candidates,
		unavailable: map[string]bool{},
		checked:     map[int]lockdiffCandidateCheck{},
		osv:         osv,
	}
	for i, prevMeta := range w.candidates {
		if w.unavailable[prevMeta.Version] {
			continue
		}
		switch c := w.check(ctx, i); c.step {
		case lockdiffStepFound:
			return c.fp, true
		case lockdiffStepEnd:
			return model.Fingerprint{}, false
		}
	}
	return model.Fingerprint{}, false
}

func (w *lockdiffPredecessorWalk) check(ctx context.Context, i int) lockdiffCandidateCheck {
	if c, ok := w.checked[i]; ok {
		return c
	}
	if w.hops >= proxy.MaxPredecessorBootstrapHops {
		return lockdiffCandidateCheck{step: lockdiffStepEnd}
	}
	w.hops++
	c := w.checkCandidate(ctx, i)
	w.checked[i] = c
	return c
}

func (w *lockdiffPredecessorWalk) fetchFingerprint(ctx context.Context, ver string, pubAt time.Time) (model.Fingerprint, error) {
	meta, ok := w.doc.Versions[ver]
	if !ok {
		return model.Fingerprint{}, fmt.Errorf("missing packument version %s@%s", w.pkg, ver)
	}
	tarURL := strings.TrimSpace(meta.Tarball)
	if tarURL == "" {
		return model.Fingerprint{}, fmt.Errorf("missing tarball URL for %s@%s", w.pkg, ver)
	}
	fp, err := w.state.getFingerprint(ctx, tarURL, w.pkg, ver, ParseIntegritySHA512(meta.Integrity), w.opts.TarballLimits, w.skipFlow)
	if err != nil {
		return model.Fingerprint{}, err
	}
	fp.PublishedAt = pubAt
	return fp, nil
}

func (w *lockdiffPredecessorWalk) checkCandidate(ctx context.Context, i int) lockdiffCandidateCheck {
	prevMeta := w.candidates[i]
	fp, err := w.fetchFingerprint(ctx, prevMeta.Version, prevMeta.PublishedAt)
	if err != nil {
		if len(w.unavailable) > 0 {
			return lockdiffCandidateCheck{step: lockdiffStepEnd}
		}
		return lockdiffCandidateCheck{step: lockdiffStepNext}
	}

	malID, osvStatus := w.osv.lookup(ctx, w.doc, w.pkg, prevMeta.Version)
	if malID != "" {
		return lockdiffCandidateCheck{step: lockdiffStepNext}
	}

	if w.verifyPredecessorTrust(ctx, i, fp, osvStatus) {
		return lockdiffCandidateCheck{step: lockdiffStepFound, fp: fp}
	}
	return lockdiffCandidateCheck{step: lockdiffStepNext}
}

func (w *lockdiffPredecessorWalk) verifyPredecessorTrust(
	ctx context.Context,
	i int,
	fp model.Fingerprint,
	osvStatus model.OSVStatus,
) bool {
	if w.opts.Engine.IsBlocked(w.pkg, fp.Version) {
		return false
	}
	if w.opts.Approvals != nil {
		if app, _ := w.opts.Approvals.Lookup(w.pkg, fp.Version, fp.SHA512, w.now); app != nil {
			return true
		}
	}
	if _, bad := proxy.PredecessorHasHardDisqualifier(&fp); bad {
		return false
	}

	prevMeta := w.candidates[i]
	older := make([]proxy.PredecessorMeta, 0, len(w.candidates)-i-1)
	for _, m := range w.candidates[i+1:] {
		if w.unavailable[m.Version] || semver.Compare(m.Version, prevMeta.Version) >= 0 {
			continue
		}
		older = append(older, m)
	}
	anchorMeta, hasAnchor := proxy.SelectContinuityAnchor(prevMeta, older)

	if !proxy.PredecessorNeedsContinuity(&fp) {
		if proxy.PublishedOutsideWindowAt(fp.PublishedAt, w.now) && !fp.Capabilities.Has(model.CapDownloadExec) {
			return true
		}
		if !hasAnchor {
			return false
		}
		if ok, _ := proxy.AnchorAcceptableAge(fp.PublishedAt, anchorMeta.PublishedAt, w.now, false); !ok {
			return false
		}
		anchorFP, err := w.fetchFingerprint(ctx, anchorMeta.Version, anchorMeta.PublishedAt)
		if err != nil {
			w.unavailable[anchorMeta.Version] = true
			return false
		}
		if malID, _ := w.osv.lookup(ctx, w.doc, w.pkg, anchorFP.Version); malID != "" {
			return false
		}
		nextCopy := fp
		delta := proxy.ComputeFullDelta(&anchorFP, &nextCopy)
		checkLockdiffDependencyHistory(ctx, w.state, &delta, &nextCopy, w.now)
		delta.OSVStatus = osvStatus
		verdict := w.opts.Engine.EvaluateWithContext(ctx, delta, nextCopy, &anchorFP, nil, []string{})
		if verdict.Decision != model.DecisionAllowFastLane {
			return false
		}
		return w.anchorVouches(ctx, anchorMeta, &anchorFP)
	}

	if !hasAnchor {
		return fp.PlatformBinaryPackage &&
			proxy.PublishedOutsideWindowAt(fp.PublishedAt, w.now) &&
			osvStatus == model.OSVAnswered &&
			!proxy.HasStrictlyOlderVersion(w.allVersions, fp.Version) &&
			!w.opts.Engine.QuarantinesPlatformBinaryRecompile()
	}
	if ok, _ := proxy.AnchorAcceptableAge(fp.PublishedAt, anchorMeta.PublishedAt, w.now, false); !ok {
		return false
	}
	anchorFP, err := w.fetchFingerprint(ctx, anchorMeta.Version, anchorMeta.PublishedAt)
	if err != nil {
		w.unavailable[anchorMeta.Version] = true
		return false
	}
	if malID, _ := w.osv.lookup(ctx, w.doc, w.pkg, anchorFP.Version); malID != "" {
		return false
	}
	nextCopy := fp
	anchorDelta := proxy.ComputeFullDelta(&anchorFP, &nextCopy)
	checkLockdiffDependencyHistory(ctx, w.state, &anchorDelta, &nextCopy, w.now)
	if proxy.AnchorDeltaEscalates(anchorDelta) {
		return false
	}
	anchorDelta.OSVStatus = osvStatus
	verdict := w.opts.Engine.EvaluateWithContext(ctx, anchorDelta, nextCopy, &anchorFP, nil, []string{})
	if verdict.Decision != model.DecisionAllowFastLane {
		return false
	}
	return w.anchorVouches(ctx, anchorMeta, &anchorFP)
}

func (w *lockdiffPredecessorWalk) anchorVouches(ctx context.Context, anchorMeta proxy.PredecessorMeta, anchor *model.Fingerprint) bool {
	if anchor.Capabilities.Has(model.CapDownloadExec) {
		if proxy.PublishedOutsideWindowAt(anchorMeta.PublishedAt, w.now) && !proxy.HasStrictlyOlderVersion(w.allVersions, anchorMeta.Version) {
			return true
		}
		j := slices.IndexFunc(w.candidates, func(m proxy.PredecessorMeta) bool { return m.Version == anchorMeta.Version })
		if j < 0 {
			return false
		}
		if _, ok := w.checked[j]; !ok && w.hops >= proxy.MaxPredecessorBootstrapHops {
			return false
		}
		return w.check(ctx, j).step == lockdiffStepFound
	}
	if anchor.Capabilities.Has(model.CapNativeBinary) {
		if w.opts.Approvals != nil {
			if app, _ := w.opts.Approvals.Lookup(w.pkg, anchorMeta.Version, anchor.SHA512, w.now); app != nil {
				return true
			}
		}
		var older []proxy.PredecessorMeta
		for ver := range w.doc.Versions {
			if semver.Compare(ver, anchorMeta.Version) < 0 {
				pubAt, _ := parsePackumentTime(w.doc, ver)
				older = append(older, proxy.PredecessorMeta{Version: ver, PublishedAt: pubAt})
			}
		}
		if len(older) == 0 {
			return true
		}
		for _, prior := range proxy.NativeBinaryHistoryTargets(anchor, older, w.now) {
			priorFP, err := w.fetchFingerprint(ctx, prior.Version, prior.PublishedAt)
			if err != nil || !priorFP.Capabilities.Has(model.CapNativeBinary) {
				return false
			}
		}
		return true
	}
	return true
}

func lockdiffBaselineMalware(ctx context.Context, client *osv.Client, pkg, version string) (string, model.OSVStatus) {
	if client == nil {
		return "", model.OSVDisabled
	}
	malID, _, err := client.HasMalwareAdvisory(ctx, pkg, version)
	if err != nil {
		if malID != "" {
			return malID, model.OSVUnavailable
		}
		return "", model.OSVUnavailable
	}
	return malID, model.OSVAnswered
}

func checkLockdiffDependencyHistory(ctx context.Context, state *evalState, d *model.DeltaReport, next *model.Fingerprint, now time.Time) {
	const maxLookups = 128
	if state == nil || len(d.AddedRegistryDependencies) == 0 || len(d.AddedRegistryDependencies) > maxLookups {
		return
	}
	for _, name := range d.AddedRegistryDependencies {
		if ctx.Err() != nil {
			return
		}
		target := next.RegistryDependencies[name]
		if target == "" {
			continue
		}
		doc, err := state.getPackument(ctx, target)
		if err != nil {
			d.UnverifiedDependencies = append(d.UnverifiedDependencies, name)
			continue
		}
		if doc == nil {
			d.YoungDependencies = append(d.YoungDependencies, name)
			continue
		}
		established := false
		for ver := range doc.Versions {
			if pubAt, ok := parsePackumentTime(doc, ver); ok && proxy.PublishedOutsideWindowAt(pubAt, now) {
				established = true
				break
			}
		}
		if !established {
			d.YoungDependencies = append(d.YoungDependencies, name)
		}
	}
}

func hasAgedRelease(ctx context.Context, doc *packumentDoc, pkg, targetVer string, osv *baselineOSVLookups) bool {
	opts := osv.opts
	if doc == nil || len(doc.Versions) == 0 {
		return false
	}
	now := opts.Now().UTC()
	var aged []string
	for ver := range doc.Versions {
		if ver == targetVer || semver.Compare(ver, targetVer) >= 0 {
			continue
		}
		if pubAt, ok := parsePackumentTime(doc, ver); ok && proxy.PublishedOutsideWindowAt(pubAt, now) {
			aged = append(aged, ver)
		}
	}
	slices.SortFunc(aged, func(a, b string) int {
		return cmp.Or(semver.Compare(b, a), strings.Compare(a, b))
	})
	looked := 0
	for _, ver := range aged {
		if opts.Engine.IsBlocked(pkg, ver) {
			continue
		}
		if looked == proxy.MaxAgedReleaseLookups {
			break
		}
		looked++
		malID, _ := osv.lookup(ctx, doc, pkg, ver)
		if malID == "" {
			return true
		}
	}
	return false
}

func escapePackageName(pkg string) string {
	return strings.ReplaceAll(pkg, "/", "%2f")
}

func fetchAndFingerprint(
	ctx context.Context,
	state *evalState,
	tarURL, pkg, ver, expectedSHA512 string,
	limits tarball.Limits,
	skipFlow bool,
) (model.Fingerprint, error) {
	releaseSlot, err := state.acquireFetchSlot(ctx)
	if err != nil {
		return model.Fingerprint{}, err
	}
	defer releaseSlot()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tarURL, nil)
	if err != nil {
		return model.Fingerprint{}, operationalError{err: err}
	}
	resp, err := state.client.Do(req)
	if err != nil {
		return model.Fingerprint{}, operationalError{err: fmt.Errorf("fetch %s@%s: %w", pkg, ver, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.Fingerprint{}, operationalError{err: fmt.Errorf("fetch %s@%s: HTTP %d", pkg, ver, resp.StatusCode)}
	}

	maxBytes := limits.MaxCompressedBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTarballCap
	}
	budget := state.budget
	staged, err := proxy.StageTarballFromReader(ctx, resp.Body, proxy.StageTarballOptions{
		Dir:               limits.ScratchDir,
		MaxBytes:          maxBytes,
		ContentLengthHint: resp.ContentLength,
		Budget:            budget,
		ExpectedSHA512:    expectedSHA512,
	})
	// Release the network concurrency slot immediately once the download and
	// staging finish so CPU scan/inspection overlaps with the next download
	// without ever holding a fetch slot while waiting on sibling goroutines.
	releaseSlot()
	if err != nil {
		if errors.Is(err, store.ErrIntegrityMismatch) {
			return model.Fingerprint{}, fmt.Errorf("SRI mismatch for %s@%s: %w", pkg, ver, err)
		}
		if errors.Is(err, proxy.ErrTarballTooLarge) {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("%s@%s exceeds max tarball size (%d bytes)", pkg, ver, maxBytes)}
		}
		if errors.Is(err, proxy.ErrTarballBudgetWait) {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("memory budget wait for %s@%s: %w", pkg, ver, err)}
		}
		return model.Fingerprint{}, operationalError{err: fmt.Errorf("read %s@%s: %w", pkg, ver, err)}
	}
	defer staged.Close()
	gotSHA := staged.SHA512Hex()

	// Charge global in-flight memory budget using the proxy's two-phase scan +
	// inspection estimator so concurrent lockdiff workers cannot exhaust RAM.
	if budget != nil && budget.Limit() > 0 {
		inMem := staged.InMemoryBytes()
		scanWeight := proxy.ScanReservation(inMem, limits)
		if scanWeight > budget.Limit() {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("%w: %s@%s scan requires %d estimated bytes, archive budget %d (raise --max-inflight-mb)", tarball.ErrLimitExceeded, pkg, ver, scanWeight, budget.Limit())}
		}
		releaseScan, err := budget.Acquire(ctx, scanWeight)
		if err != nil {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("memory budget wait for %s@%s: %w", pkg, ver, err)}
		}
		stats, err := func() (tarball.Stats, error) {
			defer releaseScan()
			return tarball.Scan(staged.Reader(), limits)
		}()
		if err != nil {
			if errors.Is(err, tarball.ErrLimitExceeded) {
				return model.Fingerprint{}, operationalError{err: fmt.Errorf("scan %s@%s: %w", pkg, ver, err)}
			}
			return model.Fingerprint{}, fmt.Errorf("scan %s@%s: %w", pkg, ver, err)
		}
		inspectWeight := proxy.InspectionReservation(inMem, stats)
		if inspectWeight > budget.Limit() {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("%w: %s@%s inspection requires %d estimated bytes, archive budget %d (raise --max-inflight-mb)", tarball.ErrLimitExceeded, pkg, ver, inspectWeight, budget.Limit())}
		}
		releaseInspect, err := budget.Acquire(ctx, inspectWeight)
		if err != nil {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("memory budget wait for %s@%s: %w", pkg, ver, err)}
		}
		defer releaseInspect()
	}

	res, err := tarball.Inspect(staged.Reader(), limits)
	if err != nil {
		if errors.Is(err, tarball.ErrLimitExceeded) {
			return model.Fingerprint{}, operationalError{err: fmt.Errorf("inspect %s@%s: %w", pkg, ver, err)}
		}
		return model.Fingerprint{}, fmt.Errorf("inspect %s@%s: %w", pkg, ver, err)
	}
	// Fail-closed package.json manifest identity verification: prevents a
	// lockfile entry from labeling a different package or version's tarball
	// with a clean name/version.
	if err := proxy.ValidateTarballManifestIdentity(pkg, ver, res); err != nil {
		return model.Fingerprint{}, fmt.Errorf("manifest identity check failed for %s@%s: %w", pkg, ver, err)
	}

	return capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               gotSHA,
		HasManifest:          res.HasPackage,
		ManifestName:         res.PackageJSON.Name,
		ManifestVersion:      res.PackageJSON.Version,
		HasPlatformTarget:    res.PackageJSON.HasPlatformTarget(),
		Scripts:              res.PackageJSON.Scripts,
		HasBindingGyp:        res.HasBindingGyp || res.PackageJSON.Gypfile,
		Files:                res.SourceFiles,
		FileTokenCounts:      res.FileTokenCounts,
		BinaryDigests:        res.BinaryDigests,
		ReachableFiles:       res.ReachableFiles,
		ExtraArtifacts:       res.MCPArtifacts,
		NativeBinaries:       res.NativeBinaries,
		WasmModules:          res.WasmModules,
		Dependencies:         res.PackageJSON.Dependencies,
		OptionalDependencies: res.PackageJSON.OptionalDependencies,
		PeerDependencies:     res.PackageJSON.PeerDependencies,
		SkipFlow:             skipFlow,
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
		suffix := pattern[1:]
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
		level := "note"
		if it.Decision == model.DecisionQuarantine {
			level = "error"
		} else if it.Decision == model.DecisionAllowWarn {
			level = "warning"
		}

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
			addRule("DOUSE017", "LockfileIntegrityMutation", "Resolved SHA-512 integrity digest changed for an existing package version")
			results = append(results, sarif.Result{
				RuleID:  "DOUSE017",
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
			addRule("DOUSE018", "LockfileNonRegistryDependency", "Non-registry URL or git dependency introduced in lockfile")
			results = append(results, sarif.Result{
				RuleID:  "DOUSE018",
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
			addRule("DOUSE019", "LockfileInspectionError", "Failed to fetch, verify, or inspect package referenced by lockfile")
			results = append(results, sarif.Result{
				RuleID:  "DOUSE019",
				Level:   "error",
				Message: sarif.Message{Text: fmt.Sprintf("Lockfile inspection error for %s@%s: %s", it.Change.Package, it.Change.NextVersion, it.Error)},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
			})
		}
		if it.Change.InstallScriptAdded && (it.Decision == model.DecisionQuarantine || it.Decision == model.DecisionAllowWarn) {
			addRule("DOUSE020", "LockfileInstallScriptAdded", "Lockfile metadata indicates a newly introduced install script (hasInstallScript=true)")
			results = append(results, sarif.Result{
				RuleID:  "DOUSE020",
				Level:   level,
				Message: sarif.Message{Text: fmt.Sprintf("Install script added in lockfile metadata for %s@%s", it.Change.Package, it.Change.NextVersion)},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
			})
		}
		if it.Change.MissingIntegrity && (it.Decision == model.DecisionQuarantine || it.Decision == model.DecisionAllowWarn) {
			addRule("DOUSE021", "LockfileMissingIntegrity", "Head lockfile entry is missing a sha512 integrity digest")
			results = append(results, sarif.Result{
				RuleID:  "DOUSE021",
				Level:   level,
				Message: sarif.Message{Text: fmt.Sprintf("Missing sha512 integrity digest in head lockfile for %s@%s", it.Change.Package, it.Change.NextVersion)},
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
					Name:           "douse",
					Version:        toolVersion,
					InformationURI: "https://github.com/akhilkinnera01/douse",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}
