package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
)

const (
	defaultSlowCheckAfter              = 3 * time.Second
	maxRunSummaryItems                 = 256
	maxTrackedRunHashes                = 4096
	maxTrackedCoverageArtifacts        = 16384
	maxTrackedCoverageAuthScopes       = maxTrackedCoverageArtifacts * 2
	maxTrackedQuarantinedScopesPerItem = 16
	maxRunRefusalMsgBytes              = 512
	maxRunShortFieldBytes              = 256
	maxRunForensicLines                = 16
	maxRunFlowFindings                 = 16
	maxRunChangedBinaries              = 32
)

// ArtifactCoverageKind classifies how Douse observed a distinct package
// artifact during a wrapped run. Douse never infers inspection from an npm
// cache hit alone.
type ArtifactCoverageKind string

const (
	CoverageUnobserved         ArtifactCoverageKind = "unobserved"
	CoverageEvaluatedFresh     ArtifactCoverageKind = "evaluated_fresh"
	CoverageEvaluatedWarmCAS   ArtifactCoverageKind = "evaluated_warm_cas"
	CoveragePriorVerdictReused ArtifactCoverageKind = "prior_verdict_reused"
)

// RunEvent captures the outcome of a single evaluated tarball request for
// end-of-run developer summaries (such as `douse run`).
type RunEvent struct {
	Registry          string              `json:"registry,omitempty"`
	Package           string              `json:"package"`
	Version           string              `json:"version"`
	Integrity         string              `json:"integrity,omitempty"`
	SHA512            string              `json:"sha512,omitempty"`
	Decision          model.DecisionKind  `json:"decision"`
	Reason            string              `json:"reason,omitempty"`
	PrevVersion       string              `json:"prev_version,omitempty"`
	BaselineSource    string              `json:"baseline_source,omitempty"`
	OSVStatus         model.OSVStatus     `json:"osv_status,omitempty"`
	BaselineOSVStatus model.OSVStatus     `json:"baseline_osv_status,omitempty"`
	MalwareAdvisories []string            `json:"malware_advisories,omitempty"`
	MalwareOmitted    int                 `json:"malware_advisories_omitted,omitempty"`
	MalwareOnRecord   []string            `json:"malware_advisories_on_record,omitempty"`
	OnRecordOmitted   int                 `json:"malware_advisories_on_record_omitted,omitempty"`
	AddedCaps         []string            `json:"added_caps,omitempty"`
	ChangedBinaries   []string            `json:"changed_binaries,omitempty"`
	FlowFindings      []model.FlowFinding `json:"flow_findings,omitempty"`
	ForensicLines     []string            `json:"forensic_lines,omitempty"`
	CacheHit          bool                `json:"cache_hit"`
	LatencyMs         float64             `json:"latency_ms"`
}

// RunRefusal records an unresolved non-policy inspection refusal (such as HTTP
// 422 deterministic archive/limit refusals or HTTP 502/503 budget, integrity,
// delivery, or upstream failures) observed during a wrapped run.
type RunRefusal struct {
	Registry    string `json:"registry,omitempty"`
	Package     string `json:"package"`
	Version     string `json:"version,omitempty"`
	TarballFile string `json:"tarball_file,omitempty"`
	Integrity   string `json:"integrity,omitempty"`
	SHA512      string `json:"sha512,omitempty"`
	StatusCode  int    `json:"status_code"`
	Message     string `json:"message"`
}

// RunSummary aggregates per-run metrics and final per-artifact outcomes
// observed by a Server configured with TrackRunSummary=true.
//
// UnresolvedRefusals and UnresolvedQuarantines report exact counts of tracked
// unique unresolved artifacts (detailed slice + compact overflow hash set).
// RefusalOverflowEvents and QuarantineOverflowEvents report conservative event
// counts observed after the hash-tracking ceiling was saturated; these may
// include repeated attempts for the same artifact and still fail closed.
type RunSummary struct {
	Metrics                    MetricsSnapshot `json:"metrics"`
	Telemetry                  RunTelemetry    `json:"telemetry"`
	TarballDecisions           int             `json:"tarball_decisions"`
	ObservedEvaluatedFresh     int             `json:"observed_evaluated_fresh"`
	ObservedEvaluatedWarmCAS   int             `json:"observed_evaluated_warm_cas"`
	ObservedPriorVerdictReused int             `json:"observed_prior_verdict_reused"`
	ObservedQuarantined        int             `json:"observed_quarantined,omitempty"`
	CoverageTrackingTruncated  bool            `json:"coverage_tracking_truncated,omitempty"`
	OSVAnswered                int             `json:"osv_answered"`
	OSVUnavailable             int             `json:"osv_unavailable"`
	OSVDisabled                int             `json:"osv_disabled"`
	Quarantined                []RunEvent      `json:"quarantined,omitempty"`
	QuarantinedOmitted         int             `json:"quarantined_omitted,omitempty"`
	QuarantineOverflowEvents   int             `json:"quarantine_overflow_events,omitempty"`
	Warned                     []RunEvent      `json:"warned,omitempty"`
	WarnedOmitted              int             `json:"warned_omitted,omitempty"`
	WarnedOverflowEvents       int             `json:"warned_overflow_events,omitempty"`
	Refusals                   []RunRefusal    `json:"refusals,omitempty"`
	RefusalsOmitted            int             `json:"refusals_omitted,omitempty"`
	RefusalOverflowEvents      int             `json:"refusal_overflow_events,omitempty"`
	UnresolvedQuarantines      int             `json:"unresolved_quarantines,omitempty"`
	UnresolvedRefusals         int             `json:"unresolved_refusals,omitempty"`
	RecoveredRefusals          int             `json:"recovered_refusals,omitempty"`
}

// HasUnresolvedRefusals reports whether any artifact refusal remains unresolved
// or conservative refusal overflow occurred.
func (s RunSummary) HasUnresolvedRefusals() bool {
	return s.UnresolvedRefusals > 0 || s.RefusalOverflowEvents > 0 || len(s.Refusals) > 0
}

// HasUnresolvedQuarantines reports whether any policy quarantine remains
// unresolved or conservative quarantine overflow occurred.
func (s RunSummary) HasUnresolvedQuarantines() bool {
	return s.UnresolvedQuarantines > 0 || s.QuarantineOverflowEvents > 0 || len(s.Quarantined) > 0
}

type artifactIdentity struct {
	registry    string
	authScope   string
	pkg         string
	version     string
	tarballFile string
	integrity   string
	shasum      string
	sha512      string
}

func (id artifactIdentity) normalizedAuthScope() string {
	if s := strings.TrimSpace(id.authScope); s != "" {
		return s
	}
	return "anon"
}

func (id artifactIdentity) canonicalSHA512() string {
	if s := strings.ToLower(strings.TrimSpace(id.sha512)); s != "" {
		return s
	}
	return parseSHA512FromSRI(id.integrity)
}

func (id artifactIdentity) digestToken() string {
	if s := id.canonicalSHA512(); s != "" {
		return "sha512:" + s
	}
	if sriTok := store.CanonicalSRIToken(id.integrity); sriTok != "" {
		return sriTok
	}
	if sri := strings.TrimSpace(id.integrity); sri != "" {
		return "sri:" + sri
	}
	if sh := strings.ToLower(strings.TrimSpace(id.shasum)); sh != "" {
		return "shasum:" + sh
	}
	return ""
}

// NormalizeRegistryOrigin returns a canonical lowercase "scheme://host[:port]"
// origin for an HTTP/HTTPS registry or tarball URL (stripping default ports
// :80/:443, path, query, and fragment), or "" if raw is not a valid
// credential-free HTTP/HTTPS URL.
func NormalizeRegistryOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return ""
	}
	port := strings.TrimSpace(u.Port())
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]"
	}
	return scheme + "://" + host
}

// UpstreamOrigin returns the canonical normalized origin of this server's
// configured upstream registry (e.g. "https://registry.npmjs.org").
func (s *Server) UpstreamOrigin() string {
	if s == nil {
		return ""
	}
	return NormalizeRegistryOrigin(s.upstreamOrigin)
}

func hashArtifactTuple(registry, authScope, kind, pkg, version, file, digest string) [32]byte {
	raw, _ := json.Marshal([7]string{registry, authScope, kind, pkg, version, file, digest})
	return sha256.Sum256(raw)
}

func coverageArtifactKey(registry, authScope, pkg, version, digestTok string) [32]byte {
	raw, _ := json.Marshal([5]string{registry, authScope, pkg, version, digestTok})
	return sha256.Sum256(raw)
}

func coverageRegistryDigestKey(registry, pkg, version, digestTok string) [32]byte {
	raw, _ := json.Marshal([4]string{registry, pkg, version, digestTok})
	return sha256.Sum256(raw)
}

// tarballRequestKey keys a tarball request by registry, package and either
// the archive file name (kind "file") or the version (kind "version").
func tarballRequestKey(registry, pkg, kind, value string) [32]byte {
	raw, _ := json.Marshal([5]string{"tarball_request", registry, pkg, kind, value})
	return sha256.Sum256(raw)
}

// npmTarballFileName is the archive file name the npm registry gives
// pkg@version: the name without its scope, a dash and the version.
func npmTarballFileName(pkg, version string) string {
	base := pkg
	if i := strings.LastIndexByte(pkg, '/'); i >= 0 {
		base = pkg[i+1:]
	}
	return base + "-" + version + ".tgz"
}

func (id artifactIdentity) primaryKey() [32]byte {
	scope := id.normalizedAuthScope()
	if id.version != "" {
		return hashArtifactTuple(id.registry, scope, "tarball", id.pkg, id.version, "", id.digestToken())
	}
	if id.tarballFile != "" {
		return hashArtifactTuple(id.registry, scope, "tarball_unresolved", id.pkg, "", id.tarballFile, "")
	}
	return hashArtifactTuple(id.registry, scope, "packument", id.pkg, "", "", "")
}

// clearableKeys returns the exact registry+authScope+digest-bound artifact key
// plus any verified alternate digest key (non-SHA-512 SRI or legacy shasum that
// was cryptographically verified against the delivered tarball) and pre-metadata
// fallback key for the exact same (registry, authScope, pkg, tarballFile). It
// never matches a different registry, authentication scope, or digest.
func (id artifactIdentity) clearableKeys() [][32]byte {
	scope := id.normalizedAuthScope()
	keys := make([][32]byte, 0, 4)
	primary := id.primaryKey()
	keys = append(keys, primary)
	if id.version != "" && id.tarballFile != "" {
		keys = append(keys, hashArtifactTuple(id.registry, scope, "tarball_unresolved", id.pkg, "", id.tarballFile, ""))
	}
	if id.version != "" {
		if sriTok := store.CanonicalSRIToken(id.integrity); sriTok != "" {
			// Non-SHA-512 SRI (sha384/sha256/sha1): refusal before download was
			// keyed by sriTok, while verified delivery also computed sha512:<hex>.
			sriKey := hashArtifactTuple(id.registry, scope, "tarball", id.pkg, id.version, "", sriTok)
			if sriKey != primary {
				keys = append(keys, sriKey)
			}
		} else if strings.TrimSpace(id.integrity) == "" {
			if sh := strings.ToLower(strings.TrimSpace(id.shasum)); sh != "" {
				// Legacy shasum-only packument: refusal knew shasum:<sha1>, while
				// verified delivery also computed sha512:<hex>.
				shKey := hashArtifactTuple(id.registry, scope, "tarball", id.pkg, id.version, "", "shasum:"+sh)
				if shKey != primary {
					keys = append(keys, shKey)
				}
			} else {
				// Fail-open packument with neither integrity nor shasum: refusal had
				// empty digestToken before bytes were fetched.
				emptyKey := hashArtifactTuple(id.registry, scope, "tarball", id.pkg, id.version, "", "")
				if emptyKey != primary {
					keys = append(keys, emptyKey)
				}
			}
		}
	}
	return keys
}

type trackedRunEvent struct {
	ev  RunEvent
	seq uint64
}

type trackedRunRefusal struct {
	ref RunRefusal
	seq uint64
}

type observedRegistryEntry struct {
	kind      ArtifactCoverageKind
	authScope string
	ambiguous bool // true if >1 distinct authScope delivered the same (registry, pkg, version, digest)
}

type quarantinedAuthScopes struct {
	scopes    map[string]struct{}
	saturated bool // true once per-artifact or global auth-scope cap is hit; conservatively retained in O(1) memory
}

type runSummaryTracker struct {
	nextSeq atomic.Uint64

	mu                            sync.Mutex
	tarballDecisions              int
	osvAnswered                   int
	osvUnavailable                int
	osvDisabled                   int
	quarantined                   map[[32]byte]trackedRunEvent
	quarantinedOrder              [][32]byte
	overflowQuarantined           map[[32]byte]uint64
	quarantinedOverflow           int
	warned                        map[[32]byte]trackedRunEvent
	warnedOrder                   [][32]byte
	overflowWarned                map[[32]byte]struct{}
	warnedOverflow                int
	refusals                      map[[32]byte]trackedRunRefusal
	refusalOrder                  [][32]byte
	overflowRefusals              map[[32]byte]uint64
	refusalOverflow               int
	recoveredRefusals             int
	seqByKey                      map[[32]byte]uint64
	seqRing                       [][32]byte
	seqRingCursor                 int
	evictedSeqWatermark           uint64
	observedPrimary               map[[32]byte]ArtifactCoverageKind
	observedByAuth                map[[32]byte]ArtifactCoverageKind
	observedLookup                map[[32]byte]observedRegistryEntry
	observedQuarantined           map[[32]byte]struct{}
	observedQuarantinedAuth       map[[32]byte]quarantinedAuthScopes
	observedQuarantinedAuthScopes int
	// requestedTarballs holds every tarball request that reached Douse,
	// whatever came of it, by archive file name and, once resolved, by
	// version (tarballRequestKey). TarballRequestSeen reads it to tell an
	// artifact that npm supplied itself from one that Douse saw.
	requestedTarballs map[[32]byte]struct{}
	coverageTruncated bool
}

func newRunSummaryTracker() *runSummaryTracker {
	return &runSummaryTracker{
		quarantined:             make(map[[32]byte]trackedRunEvent),
		overflowQuarantined:     make(map[[32]byte]uint64),
		warned:                  make(map[[32]byte]trackedRunEvent),
		overflowWarned:          make(map[[32]byte]struct{}),
		refusals:                make(map[[32]byte]trackedRunRefusal),
		overflowRefusals:        make(map[[32]byte]uint64),
		seqByKey:                make(map[[32]byte]uint64),
		observedPrimary:         make(map[[32]byte]ArtifactCoverageKind),
		observedByAuth:          make(map[[32]byte]ArtifactCoverageKind),
		observedLookup:          make(map[[32]byte]observedRegistryEntry),
		observedQuarantined:     make(map[[32]byte]struct{}),
		observedQuarantinedAuth: make(map[[32]byte]quarantinedAuthScopes),
		requestedTarballs:       make(map[[32]byte]struct{}),
	}
}

func mergeCoverageKind(prev, next ArtifactCoverageKind) ArtifactCoverageKind {
	if prev == CoverageEvaluatedFresh || next == CoverageEvaluatedFresh {
		return CoverageEvaluatedFresh
	}
	if prev == CoverageEvaluatedWarmCAS || next == CoverageEvaluatedWarmCAS {
		return CoverageEvaluatedWarmCAS
	}
	if next != "" {
		return next
	}
	return prev
}

func (t *runSummaryTracker) recordObservedCoverageLocked(id artifactIdentity, decision model.DecisionKind, cacheHit, delivered bool) {
	if id.pkg == "" || id.version == "" {
		return
	}
	reg := NormalizeRegistryOrigin(id.registry)
	if reg == "" {
		return
	}
	primaryTok := id.digestToken()
	if primaryTok == "" {
		return
	}
	scope := id.normalizedAuthScope()
	primaryKey := coverageArtifactKey(reg, scope, id.pkg, id.version, primaryTok)
	regPrimaryKey := coverageRegistryDigestKey(reg, id.pkg, id.version, primaryTok)
	altTok := ""
	if sriTok := store.CanonicalSRIToken(id.integrity); sriTok != "" && sriTok != primaryTok {
		altTok = sriTok
	}

	markRegQuarantine := func(rk [32]byte) {
		st, exists := t.observedQuarantinedAuth[rk]
		if exists {
			if st.saturated {
				return
			}
			if _, seen := st.scopes[scope]; seen {
				return
			}
			if len(st.scopes) >= maxTrackedQuarantinedScopesPerItem || t.observedQuarantinedAuthScopes >= maxTrackedCoverageAuthScopes {
				t.observedQuarantinedAuthScopes -= len(st.scopes)
				st.scopes = nil
				st.saturated = true
				t.observedQuarantinedAuth[rk] = st
				t.coverageTruncated = true
				return
			}
			if st.scopes == nil {
				st.scopes = make(map[string]struct{}, 1)
			}
			st.scopes[scope] = struct{}{}
			t.observedQuarantinedAuth[rk] = st
			t.observedQuarantinedAuthScopes++
			return
		}
		if len(t.observedQuarantinedAuth) >= maxTrackedCoverageArtifacts*2 {
			if prev, ok := t.observedLookup[rk]; ok {
				prev.ambiguous = true
				t.observedLookup[rk] = prev
			}
			t.coverageTruncated = true
			return
		}
		if t.observedQuarantinedAuthScopes >= maxTrackedCoverageAuthScopes {
			t.observedQuarantinedAuth[rk] = quarantinedAuthScopes{saturated: true}
			t.coverageTruncated = true
			return
		}
		t.observedQuarantinedAuth[rk] = quarantinedAuthScopes{
			scopes: map[string]struct{}{scope: {}},
		}
		t.observedQuarantinedAuthScopes++
	}
	clearRegQuarantine := func(rk [32]byte) {
		st, exists := t.observedQuarantinedAuth[rk]
		if !exists || st.saturated {
			return
		}
		if _, seen := st.scopes[scope]; seen {
			delete(st.scopes, scope)
			t.observedQuarantinedAuthScopes--
			if len(st.scopes) == 0 {
				delete(t.observedQuarantinedAuth, rk)
			} else {
				t.observedQuarantinedAuth[rk] = st
			}
		}
	}

	if decision == model.DecisionQuarantine {
		delete(t.observedPrimary, primaryKey)
		delete(t.observedByAuth, primaryKey)
		if _, exists := t.observedQuarantined[primaryKey]; !exists {
			if len(t.observedQuarantined) >= maxTrackedCoverageArtifacts*2 {
				t.coverageTruncated = true
			} else {
				t.observedQuarantined[primaryKey] = struct{}{}
			}
		}
		markRegQuarantine(regPrimaryKey)
		if altTok != "" {
			altAuthKey := coverageArtifactKey(reg, scope, id.pkg, id.version, altTok)
			delete(t.observedByAuth, altAuthKey)
			if _, exists := t.observedQuarantined[altAuthKey]; !exists {
				if len(t.observedQuarantined) >= maxTrackedCoverageArtifacts*2 {
					t.coverageTruncated = true
				} else {
					t.observedQuarantined[altAuthKey] = struct{}{}
				}
			}
			markRegQuarantine(coverageRegistryDigestKey(reg, id.pkg, id.version, altTok))
		}
		return
	}
	if !delivered {
		return
	}
	delete(t.observedQuarantined, primaryKey)
	clearRegQuarantine(regPrimaryKey)
	if altTok != "" {
		delete(t.observedQuarantined, coverageArtifactKey(reg, scope, id.pkg, id.version, altTok))
		clearRegQuarantine(coverageRegistryDigestKey(reg, id.pkg, id.version, altTok))
	}

	kind := CoverageEvaluatedFresh
	if cacheHit {
		kind = CoverageEvaluatedWarmCAS
	}

	// Always update registry-level lookup entries before enforcing per-auth
	// map insertion limits so capacity exhaustion can never hide a conflicting
	// auth context for an already-tracked artifact.
	updateRegLookup := func(rk [32]byte) {
		if prev, exists := t.observedLookup[rk]; exists {
			if prev.authScope != scope {
				prev.ambiguous = true
			} else {
				prev.kind = mergeCoverageKind(prev.kind, kind)
			}
			t.observedLookup[rk] = prev
		} else if len(t.observedLookup) < maxTrackedCoverageArtifacts*2 {
			t.observedLookup[rk] = observedRegistryEntry{
				kind:      kind,
				authScope: scope,
			}
		} else {
			t.coverageTruncated = true
		}
	}
	updateRegLookup(regPrimaryKey)
	if altTok != "" {
		updateRegLookup(coverageRegistryDigestKey(reg, id.pkg, id.version, altTok))
	}

	if prev, exists := t.observedPrimary[primaryKey]; exists {
		merged := mergeCoverageKind(prev, kind)
		t.observedPrimary[primaryKey] = merged
		t.observedByAuth[primaryKey] = merged
	} else if len(t.observedPrimary) >= maxTrackedCoverageArtifacts {
		t.coverageTruncated = true
	} else {
		t.observedPrimary[primaryKey] = kind
		if len(t.observedByAuth) < maxTrackedCoverageArtifacts*2 {
			t.observedByAuth[primaryKey] = kind
		} else {
			t.coverageTruncated = true
		}
	}

	if altTok != "" {
		altAuthKey := coverageArtifactKey(reg, scope, id.pkg, id.version, altTok)
		if prev, exists := t.observedByAuth[altAuthKey]; exists {
			t.observedByAuth[altAuthKey] = mergeCoverageKind(prev, kind)
		} else if len(t.observedByAuth) < maxTrackedCoverageArtifacts*2 {
			t.observedByAuth[altAuthKey] = kind
		} else {
			t.coverageTruncated = true
		}
	}
}

func (s *Server) nextRunAttemptSeq() uint64 {
	if s.runTracker == nil {
		return 0
	}
	return s.runTracker.nextSeq.Add(1)
}

func inferVersionFromTarballFile(pkg, file string) string {
	if pkg == "" || !strings.HasSuffix(file, ".tgz") {
		return ""
	}
	name := pkg
	if _, unscoped, ok := strings.Cut(pkg, "/"); ok {
		name = unscoped
	}
	prefix := name + "-"
	if !strings.HasPrefix(file, prefix) {
		return ""
	}
	ver := strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tgz")
	if ver == "" || strings.ContainsAny(ver, "/\\") {
		return ""
	}
	return ver
}

func removeOrderHash(order [][32]byte, key [32]byte) [][32]byte {
	for i, k := range order {
		if k == key {
			return append(order[:i], order[i+1:]...)
		}
	}
	return order
}

// truncateRunString bounds s to maxBytes and clones the result so short slices
// never pin oversized backing allocations in memory.
func truncateRunString(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) > maxBytes {
		return strings.Clone(s[:maxBytes]) + "..."
	}
	return strings.Clone(s)
}

func boundStringSlice(in []string, maxItems, maxItemBytes int) []string {
	if len(in) == 0 {
		return nil
	}
	n := min(len(in), maxItems)
	out := make([]string, n)
	for i := range n {
		out[i] = truncateRunString(in[i], maxItemBytes)
	}
	return out
}

func boundFlowFindings(in []model.FlowFinding, maxItems int) []model.FlowFinding {
	if len(in) == 0 {
		return nil
	}
	n := min(len(in), maxItems)
	out := make([]model.FlowFinding, n)
	for i := range n {
		f := in[i]
		out[i] = model.FlowFinding{
			Tier:    f.Tier,
			Rule:    truncateRunString(f.Rule, maxRunShortFieldBytes),
			Key:     truncateRunString(f.Key, maxRunShortFieldBytes),
			File:    truncateRunString(f.File, maxRunShortFieldBytes),
			Line:    f.Line,
			Files:   f.Files,
			Snippet: truncateRunString(f.Snippet, maxRunRefusalMsgBytes),
			Reason:  truncateRunString(f.Reason, maxRunRefusalMsgBytes),
		}
	}
	return out
}

// authoritativeSeqLocked returns the highest sequence number known for key
// across both the bounded seqByKey ring and all active unresolved maps so that
// ring eviction can never cause an unresolved refusal or quarantine to lose its
// ordering authority.
func (t *runSummaryTracker) authoritativeSeqLocked(key [32]byte) (uint64, bool) {
	var best uint64
	found := false
	if s, ok := t.seqByKey[key]; ok {
		best = s
		found = true
	}
	if cur, ok := t.refusals[key]; ok {
		if !found || cur.seq > best {
			best = cur.seq
		}
		found = true
	}
	if s, ok := t.overflowRefusals[key]; ok {
		if !found || s > best {
			best = s
		}
		found = true
	}
	if cur, ok := t.quarantined[key]; ok {
		if !found || cur.seq > best {
			best = cur.seq
		}
		found = true
	}
	if s, ok := t.overflowQuarantined[key]; ok {
		if !found || s > best {
			best = s
		}
		found = true
	}
	return best, found
}

func (t *runSummaryTracker) storeSeqRingLocked(key [32]byte, seq uint64) {
	if seq == 0 {
		return
	}
	if prev, ok := t.seqByKey[key]; ok {
		if seq > prev {
			t.seqByKey[key] = seq
		}
		return
	}
	if len(t.seqByKey) >= maxTrackedRunHashes && len(t.seqRing) > 0 {
		evict := t.seqRing[t.seqRingCursor]
		if evictSeq, ok := t.seqByKey[evict]; ok {
			if evictSeq > t.evictedSeqWatermark {
				t.evictedSeqWatermark = evictSeq
			}
			delete(t.seqByKey, evict)
		}
		t.seqRing[t.seqRingCursor] = key
		t.seqRingCursor = (t.seqRingCursor + 1) % len(t.seqRing)
	} else {
		t.seqRing = append(t.seqRing, key)
	}
	t.seqByKey[key] = seq
}

// acceptDeliverySeqLocked validates and advances ordering for a non-refusal
// outcome (delivery or quarantine). If an authoritative sequence exists and
// seq < prev, the stale attempt is rejected.
func (t *runSummaryTracker) acceptDeliverySeqLocked(key [32]byte, seq uint64) bool {
	if seq == 0 {
		return true
	}
	if prev, known := t.authoritativeSeqLocked(key); known && seq < prev {
		return false
	}
	t.storeSeqRingLocked(key, seq)
	return true
}

// acceptRefusalSeqLocked validates ordering for a refusal and returns the
// authoritative sequence to store. If key has a newer authoritative sequence
// (including in active unresolved maps even after ring eviction), the stale
// refusal is ignored. If ordering cannot be established because seq falls at or
// below evictedSeqWatermark, it fails closed with effectiveSeq = watermark so
// no pre-eviction stale delivery can clear it.
func (t *runSummaryTracker) acceptRefusalSeqLocked(key [32]byte, seq uint64) (effectiveSeq uint64, accept bool) {
	if seq == 0 {
		return 0, true
	}
	if prev, known := t.authoritativeSeqLocked(key); known {
		if seq < prev {
			return prev, false
		}
		t.storeSeqRingLocked(key, seq)
		return seq, true
	}
	effective := seq
	if effective < t.evictedSeqWatermark {
		effective = t.evictedSeqWatermark
	}
	t.storeSeqRingLocked(key, effective)
	return effective, true
}

func (t *runSummaryTracker) clearRefusalKeysLocked(seq uint64, countRecovery bool, keys ...[32]byte) {
	for _, key := range keys {
		if cur, ok := t.refusals[key]; ok {
			if seq != 0 && seq < cur.seq {
				continue
			}
			delete(t.refusals, key)
			t.refusalOrder = removeOrderHash(t.refusalOrder, key)
			t.storeSeqRingLocked(key, seq)
			if countRecovery {
				t.recoveredRefusals++
			}
		} else if curSeq, ok := t.overflowRefusals[key]; ok {
			if seq != 0 && seq < curSeq {
				continue
			}
			delete(t.overflowRefusals, key)
			t.storeSeqRingLocked(key, seq)
			if countRecovery {
				t.recoveredRefusals++
			}
		} else if seq != 0 {
			// Advance sequence tracking for verified alternate keys (e.g. non-SHA-512
			// SRI or shasum) so a late-unwinding stale refusal for that key cannot
			// clobber this newer verified delivery.
			t.storeSeqRingLocked(key, seq)
		}
	}
}

func (t *runSummaryTracker) clearQuarantineKeyLocked(key [32]byte, seq uint64) {
	if cur, ok := t.quarantined[key]; ok {
		if seq != 0 && seq < cur.seq {
			return
		}
		delete(t.quarantined, key)
		t.quarantinedOrder = removeOrderHash(t.quarantinedOrder, key)
		return
	}
	if curSeq, ok := t.overflowQuarantined[key]; ok {
		if seq != 0 && seq < curSeq {
			return
		}
		delete(t.overflowQuarantined, key)
	}
}

func (t *runSummaryTracker) clearWarnedKeyLocked(key [32]byte, seq uint64) {
	if cur, ok := t.warned[key]; ok {
		if seq != 0 && seq < cur.seq {
			return
		}
		delete(t.warned, key)
		t.warnedOrder = removeOrderHash(t.warnedOrder, key)
		return
	}
	delete(t.overflowWarned, key)
}

func (s *Server) recordRunEvent(res tarballEvalResult, vm versionMeta, authScope, tarballFile string, delivered bool, seq uint64) {
	if s.runTracker == nil {
		return
	}
	d := res.decision
	id := artifactIdentity{
		registry:    s.upstreamOrigin,
		authScope:   authScope,
		pkg:         d.Delta.Package,
		version:     d.Delta.NewVersion,
		tarballFile: tarballFile,
		integrity:   vm.integrity,
		shasum:      vm.shasum,
		sha512:      d.Delta.NewSHA512,
	}
	if id.sha512 == "" {
		id.sha512 = res.tarballSHA512
	}
	ev := RunEvent{
		Registry:          truncateRunString(id.registry, maxRunShortFieldBytes),
		Package:           truncateRunString(id.pkg, maxRunShortFieldBytes),
		Version:           truncateRunString(id.version, maxRunShortFieldBytes),
		Integrity:         truncateRunString(id.integrity, maxRunShortFieldBytes),
		SHA512:            truncateRunString(id.canonicalSHA512(), maxRunShortFieldBytes),
		Decision:          d.Decision,
		Reason:            truncateRunString(d.Reason, maxRunRefusalMsgBytes),
		PrevVersion:       truncateRunString(d.Delta.PrevVersion, maxRunShortFieldBytes),
		BaselineSource:    truncateRunString(res.baselineSource, maxRunShortFieldBytes),
		OSVStatus:         d.Delta.OSVStatus,
		BaselineOSVStatus: res.baselineOSV,
		MalwareAdvisories: boundStringSlice(d.Delta.MalwareAdvisories, maxRunChangedBinaries, maxRunShortFieldBytes),
		MalwareOmitted:    d.Delta.MalwareOmitted,
		MalwareOnRecord:   boundStringSlice(d.Delta.MalwareOnRecord, maxRunChangedBinaries, maxRunShortFieldBytes),
		OnRecordOmitted:   d.Delta.OnRecordOmitted,
		AddedCaps:         boundStringSlice(d.Delta.Added.List(), maxRunChangedBinaries, maxRunShortFieldBytes),
		ChangedBinaries:   boundStringSlice(d.Delta.ChangedBinaries, maxRunChangedBinaries, maxRunShortFieldBytes),
		FlowFindings:      boundFlowFindings(d.Delta.FlowFindings, maxRunFlowFindings),
		ForensicLines:     boundStringSlice(s.forensicLines(d, maxRunRefusalMsgBytes), maxRunForensicLines, maxRunRefusalMsgBytes),
		CacheHit:          res.cacheHit,
		LatencyMs:         d.Delta.LatencyMs,
	}
	key := id.primaryKey()
	clearKeys := id.clearableKeys()

	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tarballDecisions++
	switch ev.OSVStatus {
	case model.OSVAnswered:
		t.osvAnswered++
	case model.OSVUnavailable:
		t.osvUnavailable++
	case model.OSVDisabled:
		t.osvDisabled++
	}
	// HEAD requests that did not quarantine do not deliver tarball bytes, so
	// they must not advance the delivery sequence to suppress a concurrent GET
	// refusal.
	finalizesDelivery := delivered || ev.Decision == model.DecisionQuarantine
	if finalizesDelivery && !t.acceptDeliverySeqLocked(key, seq) {
		return
	}

	switch ev.Decision {
	case model.DecisionQuarantine:
		t.recordObservedCoverageLocked(id, ev.Decision, ev.CacheHit, delivered)
		// Inspection completed with a definitive policy quarantine, so any
		// earlier transient transport/outage refusal for this artifact is superseded.
		t.clearRefusalKeysLocked(seq, false, clearKeys...)
		if cur, exists := t.quarantined[key]; exists {
			if seq == 0 || seq >= cur.seq {
				t.quarantined[key] = trackedRunEvent{ev: ev, seq: seq}
			}
		} else if len(t.quarantined) < maxRunSummaryItems {
			delete(t.overflowQuarantined, key)
			t.quarantined[key] = trackedRunEvent{ev: ev, seq: seq}
			t.quarantinedOrder = append(t.quarantinedOrder, key)
		} else if curSeq, exists := t.overflowQuarantined[key]; exists {
			if seq == 0 || seq >= curSeq {
				t.overflowQuarantined[key] = seq
			}
		} else if len(t.overflowQuarantined) < maxTrackedRunHashes {
			t.overflowQuarantined[key] = seq
		} else {
			t.quarantinedOverflow++
		}
		t.clearWarnedKeyLocked(key, seq)
	case model.DecisionAllowWarn:
		if delivered {
			t.recordObservedCoverageLocked(id, ev.Decision, ev.CacheHit, delivered)
			t.clearRefusalKeysLocked(seq, true, clearKeys...)
			t.clearQuarantineKeyLocked(key, seq)
		}
		if cur, exists := t.warned[key]; exists {
			if seq == 0 || seq >= cur.seq {
				t.warned[key] = trackedRunEvent{ev: ev, seq: seq}
			}
		} else if len(t.warned) < maxRunSummaryItems {
			delete(t.overflowWarned, key)
			t.warned[key] = trackedRunEvent{ev: ev, seq: seq}
			t.warnedOrder = append(t.warnedOrder, key)
		} else if len(t.overflowWarned) < maxTrackedRunHashes {
			t.overflowWarned[key] = struct{}{}
		} else {
			t.warnedOverflow++
		}
	default:
		if delivered {
			t.recordObservedCoverageLocked(id, ev.Decision, ev.CacheHit, delivered)
			t.clearRefusalKeysLocked(seq, true, clearKeys...)
			t.clearQuarantineKeyLocked(key, seq)
			t.clearWarnedKeyLocked(key, seq)
		}
	}
}

func (s *Server) recordRunRefusal(id artifactIdentity, err error, seq uint64) {
	if s.runTracker == nil || err == nil {
		return
	}
	if id.registry == "" {
		id.registry = s.upstreamOrigin
	}
	code := http.StatusBadGateway
	msg := err.Error()
	var se *httpStatusError
	if errors.As(err, &se) {
		code = se.code
		msg = se.msg
	}
	displayVersion := id.version
	if displayVersion == "" && id.tarballFile != "" {
		displayVersion = inferVersionFromTarballFile(id.pkg, id.tarballFile)
	}
	ref := RunRefusal{
		Registry:    truncateRunString(id.registry, maxRunShortFieldBytes),
		Package:     truncateRunString(id.pkg, maxRunShortFieldBytes),
		Version:     truncateRunString(displayVersion, maxRunShortFieldBytes),
		TarballFile: truncateRunString(id.tarballFile, maxRunShortFieldBytes),
		Integrity:   truncateRunString(id.integrity, maxRunShortFieldBytes),
		SHA512:      truncateRunString(id.canonicalSHA512(), maxRunShortFieldBytes),
		StatusCode:  code,
		Message:     truncateRunString(msg, maxRunRefusalMsgBytes),
	}
	key := id.primaryKey()

	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	effectiveSeq, accept := t.acceptRefusalSeqLocked(key, seq)
	if !accept {
		return
	}
	if cur, exists := t.refusals[key]; exists {
		if effectiveSeq == 0 || effectiveSeq >= cur.seq {
			t.refusals[key] = trackedRunRefusal{ref: ref, seq: effectiveSeq}
		}
		return
	}
	if len(t.refusals) < maxRunSummaryItems {
		delete(t.overflowRefusals, key)
		t.refusals[key] = trackedRunRefusal{ref: ref, seq: effectiveSeq}
		t.refusalOrder = append(t.refusalOrder, key)
		return
	}
	if curSeq, exists := t.overflowRefusals[key]; exists {
		if effectiveSeq == 0 || effectiveSeq >= curSeq {
			t.overflowRefusals[key] = effectiveSeq
		}
		return
	}
	if len(t.overflowRefusals) < maxTrackedRunHashes {
		t.overflowRefusals[key] = effectiveSeq
		return
	}
	t.refusalOverflow++
}

func (s *Server) recordPackumentRefusal(pkg, authScope string, err error, seq uint64) {
	if s.runTracker == nil || err == nil || pkg == "" {
		return
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.code < http.StatusInternalServerError {
		// Ignore 4xx packument probes (e.g. 404 for nonexistent packages); npm
		// handles missing packages itself, while 5xx/transport failures indicate
		// that Douse could not inspect metadata.
		return
	}
	s.recordRunRefusal(artifactIdentity{
		registry:  s.upstreamOrigin,
		authScope: authScope,
		pkg:       pkg,
	}, err, seq)
}

func (s *Server) clearPackumentRefusal(pkg, authScope string, seq uint64) {
	if s.runTracker == nil || pkg == "" {
		return
	}
	key := artifactIdentity{
		registry:  s.upstreamOrigin,
		authScope: authScope,
		pkg:       pkg,
	}.primaryKey()
	t := s.runTracker
	t.mu.Lock()
	if t.acceptDeliverySeqLocked(key, seq) {
		t.clearRefusalKeysLocked(seq, true, key)
	}
	t.mu.Unlock()
}

// recordTarballRequest notes that a tarball request for pkg reached Douse:
// by the archive file name it asked for (file) or, once the packument
// resolved that name, by version. Either may be empty. Past the tracking
// limit it marks coverage truncated, so TarballRequestSeen answers true and
// nothing is credited to npm on missing evidence.
func (s *Server) recordTarballRequest(pkg, file, version string) {
	if s.runTracker == nil || pkg == "" || (file == "" && version == "") {
		return
	}
	reg := NormalizeRegistryOrigin(s.upstreamOrigin)
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, kv := range [2][2]string{{"file", file}, {"version", version}} {
		if kv[1] == "" {
			continue
		}
		k := tarballRequestKey(reg, pkg, kv[0], kv[1])
		if _, ok := t.requestedTarballs[k]; ok {
			continue
		}
		if len(t.requestedTarballs) >= maxTrackedCoverageArtifacts*2 {
			t.coverageTruncated = true
			return
		}
		t.requestedTarballs[k] = struct{}{}
	}
}

// TarballRequestSeen reports whether a tarball request for pkg@version from
// registryOrigin reached Douse during this run, whatever came of it. It
// reports true whenever it cannot tell (no run tracking, an incomplete
// identity, or tracking past its limit), so a caller never concludes from
// missing evidence that npm supplied an artifact without asking Douse.
func (s *Server) TarballRequestSeen(registryOrigin, pkg, version string) bool {
	if s == nil || s.runTracker == nil {
		return true
	}
	reg := NormalizeRegistryOrigin(registryOrigin)
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if reg == "" || pkg == "" || version == "" {
		return true
	}
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.coverageTruncated {
		return true
	}
	if _, ok := t.requestedTarballs[tarballRequestKey(reg, pkg, "version", version)]; ok {
		return true
	}
	_, ok := t.requestedTarballs[tarballRequestKey(reg, pkg, "file", npmTarballFileName(pkg, version))]
	return ok
}

// LookupObservedArtifact reports whether Douse evaluated and delivered the
// exact registry-bound and digest-bound (registryOrigin, pkg, version,
// sha512/integrity) artifact during this run with unambiguous authentication
// provenance. Matching requires both a canonical registry origin and a
// cryptographic digest; artifacts observed across conflicting authentication
// contexts or with an unresolved quarantine under any auth context are
// conservatively reported as unobserved.
func (s *Server) LookupObservedArtifact(registryOrigin, pkg, version, sha512Hex, integrity string) (ArtifactCoverageKind, bool) {
	if s == nil || s.runTracker == nil {
		return CoverageUnobserved, false
	}
	reg := NormalizeRegistryOrigin(registryOrigin)
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if reg == "" || pkg == "" || version == "" {
		return CoverageUnobserved, false
	}
	normSHA := strings.ToLower(strings.TrimSpace(sha512Hex))
	if normSHA == "" {
		normSHA = parseSHA512FromSRI(integrity)
	}
	tokens := make([]string, 0, 2)
	if normSHA != "" {
		tokens = append(tokens, "sha512:"+normSHA)
	}
	if sriTok := store.CanonicalSRIToken(integrity); sriTok != "" && (len(tokens) == 0 || tokens[0] != sriTok) {
		tokens = append(tokens, sriTok)
	}
	if len(tokens) == 0 {
		return CoverageUnobserved, false
	}
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.coverageTruncated {
		return CoverageUnobserved, false
	}
	var matched bool
	var matchedAuth string
	var matchedKind ArtifactCoverageKind
	for _, tok := range tokens {
		rk := coverageRegistryDigestKey(reg, pkg, version, tok)
		if qst, qok := t.observedQuarantinedAuth[rk]; qok && (qst.saturated || len(qst.scopes) > 0) {
			return CoverageUnobserved, false
		}
		entry, ok := t.observedLookup[rk]
		if !ok {
			continue
		}
		if entry.ambiguous {
			return CoverageUnobserved, false
		}
		if matched {
			if entry.authScope != matchedAuth {
				return CoverageUnobserved, false
			}
			matchedKind = mergeCoverageKind(matchedKind, entry.kind)
		} else {
			matched = true
			matchedAuth = entry.authScope
			matchedKind = entry.kind
		}
	}
	if !matched {
		return CoverageUnobserved, false
	}
	return matchedKind, true
}

// LookupObservedArtifactInAuthScope reports whether Douse evaluated and
// delivered the exact (registryOrigin, authScope, pkg, version,
// sha512/integrity) artifact within a specific authentication context without
// conflating distinct registries or authentication scopes.
func (s *Server) LookupObservedArtifactInAuthScope(registryOrigin, authScope, pkg, version, sha512Hex, integrity string) (ArtifactCoverageKind, bool) {
	if s == nil || s.runTracker == nil {
		return CoverageUnobserved, false
	}
	reg := NormalizeRegistryOrigin(registryOrigin)
	scope := strings.TrimSpace(authScope)
	if scope == "" {
		scope = "anon"
	}
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if reg == "" || pkg == "" || version == "" {
		return CoverageUnobserved, false
	}
	normSHA := strings.ToLower(strings.TrimSpace(sha512Hex))
	if normSHA == "" {
		normSHA = parseSHA512FromSRI(integrity)
	}
	tokens := make([]string, 0, 2)
	if normSHA != "" {
		tokens = append(tokens, "sha512:"+normSHA)
	}
	if sriTok := store.CanonicalSRIToken(integrity); sriTok != "" && (len(tokens) == 0 || tokens[0] != sriTok) {
		tokens = append(tokens, sriTok)
	}
	if len(tokens) == 0 {
		return CoverageUnobserved, false
	}
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.coverageTruncated {
		return CoverageUnobserved, false
	}
	var matched bool
	var matchedKind ArtifactCoverageKind
	for _, tok := range tokens {
		k := coverageArtifactKey(reg, scope, pkg, version, tok)
		if _, quar := t.observedQuarantined[k]; quar {
			return CoverageUnobserved, false
		}
		if kind, ok := t.observedByAuth[k]; ok {
			if matched {
				matchedKind = mergeCoverageKind(matchedKind, kind)
			} else {
				matched = true
				matchedKind = kind
			}
		}
	}
	if !matched {
		return CoverageUnobserved, false
	}
	return matchedKind, true
}

// RunSummary returns a snapshot of server metrics and tracked final per-artifact
// outcomes. When Config.TrackRunSummary is false, only Metrics and Telemetry
// are populated.
func (s *Server) RunSummary() RunSummary {
	out := RunSummary{
		Metrics:   s.Metrics(),
		Telemetry: s.Telemetry(),
	}
	if s.runTracker == nil {
		return out
	}
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	out.TarballDecisions = t.tarballDecisions
	for _, kind := range t.observedPrimary {
		switch kind {
		case CoverageEvaluatedFresh:
			out.ObservedEvaluatedFresh++
		case CoverageEvaluatedWarmCAS:
			out.ObservedEvaluatedWarmCAS++
		case CoveragePriorVerdictReused:
			out.ObservedPriorVerdictReused++
		}
	}
	out.ObservedQuarantined = len(t.observedQuarantined)
	out.CoverageTrackingTruncated = t.coverageTruncated
	out.OSVAnswered = t.osvAnswered
	out.OSVUnavailable = t.osvUnavailable
	out.OSVDisabled = t.osvDisabled
	out.RecoveredRefusals = t.recoveredRefusals

	trackedQuar := len(t.quarantined) + len(t.overflowQuarantined)
	out.UnresolvedQuarantines = trackedQuar
	out.QuarantineOverflowEvents = t.quarantinedOverflow
	if len(t.quarantinedOrder) > 0 {
		limit := min(len(t.quarantinedOrder), maxRunSummaryItems)
		out.Quarantined = make([]RunEvent, 0, limit)
		for _, k := range t.quarantinedOrder[:limit] {
			if entry, ok := t.quarantined[k]; ok {
				out.Quarantined = append(out.Quarantined, entry.ev)
			}
		}
	}
	if trackedQuar > len(out.Quarantined) {
		out.QuarantinedOmitted = trackedQuar - len(out.Quarantined)
	}

	trackedWarn := len(t.warned) + len(t.overflowWarned)
	out.WarnedOverflowEvents = t.warnedOverflow
	if len(t.warnedOrder) > 0 {
		limit := min(len(t.warnedOrder), maxRunSummaryItems)
		out.Warned = make([]RunEvent, 0, limit)
		for _, k := range t.warnedOrder[:limit] {
			if entry, ok := t.warned[k]; ok {
				out.Warned = append(out.Warned, entry.ev)
			}
		}
	}
	if trackedWarn > len(out.Warned) {
		out.WarnedOmitted = trackedWarn - len(out.Warned)
	}

	trackedRef := len(t.refusals) + len(t.overflowRefusals)
	out.UnresolvedRefusals = trackedRef
	out.RefusalOverflowEvents = t.refusalOverflow
	if len(t.refusalOrder) > 0 {
		limit := min(len(t.refusalOrder), maxRunSummaryItems)
		out.Refusals = make([]RunRefusal, 0, limit)
		for _, k := range t.refusalOrder[:limit] {
			if entry, ok := t.refusals[k]; ok {
				out.Refusals = append(out.Refusals, entry.ref)
			}
		}
	}
	if trackedRef > len(out.Refusals) {
		out.RefusalsOmitted = trackedRef - len(out.Refusals)
	}
	return out
}

// startSlowCheckTimer schedules a single OnSlowCheck callback if the active
// package inspection takes longer than SlowCheckAfter. Callers update the
// stage label as work transitions (e.g. "checking release history") and always
// defer stop().
func (s *Server) startSlowCheckTimer(pkg, ver, initialStage string) (setStage func(string), stop func()) {
	if s.cfg.OnSlowCheck == nil {
		return func(string) {}, func() {}
	}
	delay := s.cfg.SlowCheckAfter
	if delay <= 0 {
		delay = defaultSlowCheckAfter
	}
	var stage atomic.Value
	stage.Store(initialStage)
	cb := s.cfg.OnSlowCheck
	timer := time.AfterFunc(delay, func() {
		cur, _ := stage.Load().(string)
		if cur == "" {
			cur = initialStage
		}
		cb(pkg, ver, cur)
	})
	return func(next string) {
			if next != "" {
				stage.Store(next)
			}
		}, func() {
			timer.Stop()
		}
}
