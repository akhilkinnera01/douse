package model

import (
	"fmt"
	"strings"
	"time"
)

// Capability is a bitmask representing security-relevant primitives discovered
// statically in an npm package version.
type Capability uint32

const (
	CapEnvAccess Capability = 1 << iota
	CapSecretPaths
	CapNetEgress
	CapCodeExec
	CapInstallHook
	CapPhantomGyp
	CapObfuscation
	CapMCPRugPull
	CapNativeBinary
	CapDynamicReflection
	CapDownloadExec
)

var capabilityMeta = []struct {
	bit  Capability
	name string
}{
	{CapEnvAccess, "ENV_ACCESS"},
	{CapSecretPaths, "SECRET_PATHS"},
	{CapNetEgress, "NET_EGRESS"},
	{CapCodeExec, "CODE_EXEC"},
	{CapInstallHook, "INSTALL_HOOK"},
	{CapPhantomGyp, "PHANTOM_GYP"},
	{CapObfuscation, "OBFUSCATION"},
	{CapMCPRugPull, "MCP_RUG_PULL"},
	{CapNativeBinary, "NATIVE_BINARY"},
	{CapDynamicReflection, "DYNAMIC_REFLECTION"},
	{CapDownloadExec, "DOWNLOAD_EXEC"},
}

// Has reports whether all bits in flag are set in c.
func (c Capability) Has(flag Capability) bool {
	return c&flag == flag
}

// HasAny reports whether any bit in flag is set in c.
func (c Capability) HasAny(flag Capability) bool {
	return c&flag != 0
}

// Diff returns the capabilities present in c that are not present in prev.
func (c Capability) Diff(prev Capability) Capability {
	return c &^ prev
}

// List returns the ordered human-readable names of all set capabilities.
func (c Capability) List() []string {
	var out []string
	for _, m := range capabilityMeta {
		if c&m.bit != 0 {
			out = append(out, m.name)
		}
	}
	return out
}

// String formats the bitmask as a comma-separated list or "NONE".
func (c Capability) String() string {
	list := c.List()
	if len(list) == 0 {
		return "NONE"
	}
	return strings.Join(list, ",")
}

// ParseCapability parses a capability name (e.g. "ENV_ACCESS") into its bit.
func ParseCapability(name string) (Capability, error) {
	norm := strings.ToUpper(strings.TrimSpace(name))
	for _, m := range capabilityMeta {
		if m.name == norm {
			return m.bit, nil
		}
	}
	return 0, fmt.Errorf("unknown capability %q", name)
}

// Evidence pins a detected capability to a concrete file, line, and snippet.
type Evidence struct {
	Capability Capability `json:"capability"`
	CapName    string     `json:"cap_name"`
	File       string     `json:"file"`
	Line       int        `json:"line"`
	Snippet    string     `json:"snippet"`
	Reason     string     `json:"reason"`
}

// MCPArtifact captures agent-facing instructions or MCP tool schemas bundled
// in a package tarball so consecutive versions can be diffed for rug-pulls.
type MCPArtifact struct {
	Source       string            `json:"source"`
	Path         string            `json:"path"`
	Content      string            `json:"content"`
	URLs         []string          `json:"urls,omitempty"`
	InputFields  []string          `json:"input_fields,omitempty"`
	Required     []string          `json:"required,omitempty"`
	OutputFields []string          `json:"output_fields,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// InstallManifest is what a package.json declares that npm acts on when it
// installs the package from a registry, apart from its lifecycle scripts
// (Fingerprint.Scripts): the dependencies it resolves and the executables it
// links. OptionalPeers lists the peers peerDependenciesMeta marks optional,
// which npm does not install on their own. Bin maps each command to the
// package-relative path npm links it to; BinDir is the directories.bin that
// npm publish expands into bin entries when the package declares none.
type InstallManifest struct {
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optional_dependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peer_dependencies,omitempty"`
	OptionalPeers        []string          `json:"optional_peers,omitempty"`
	Bin                  map[string]string `json:"bin,omitempty"`
	BinDir               string            `json:"bin_dir,omitempty"`
}

// Fingerprint summarizes the static security footprint of a single package version.
type Fingerprint struct {
	RegistryDependencies  map[string]string     `json:"registry_dependencies,omitempty"`
	ImportedDependencies  []string              `json:"imported_dependencies,omitempty"`
	BinaryDigests         map[string]string     `json:"binary_digests,omitempty"`
	AnalyzerVersion       int                   `json:"analyzer_version,omitempty"`
	Package               string                `json:"package"`
	Version               string                `json:"version"`
	HasManifest           bool                  `json:"has_manifest,omitempty"`
	ManifestName          string                `json:"manifest_name,omitempty"`
	ManifestVersion       string                `json:"manifest_version,omitempty"`
	PlatformBinaryPackage bool                  `json:"platform_binary_package,omitempty"`
	AuthGated             bool                  `json:"auth_gated,omitempty"`
	SHA512                string                `json:"sha512"`
	PublishedAt           time.Time             `json:"published_at,omitempty"`
	Capabilities          Capability            `json:"capabilities"`
	FileCaps              map[string]Capability `json:"file_caps,omitempty"`
	EgressHosts           []string              `json:"egress_hosts,omitempty"`
	SuspiciousEgress      []string              `json:"suspicious_egress,omitempty"`
	NonstandardModules    []string              `json:"nonstandard_modules,omitempty"`
	NonRegistryDeps       map[string]string     `json:"non_registry_deps,omitempty"`
	Evidence              []Evidence            `json:"evidence,omitempty"`
	Scripts               map[string]string     `json:"scripts,omitempty"`
	HasBindingGyp         bool                  `json:"has_binding_gyp"`
	MCPArtifacts          []MCPArtifact         `json:"mcp_artifacts,omitempty"`
	FileCount             int                   `json:"file_count"`
	TotalBytes            int64                 `json:"total_bytes"`
	AnalyzedAt            time.Time             `json:"analyzed_at"`
	Flow                  *FlowSummary          `json:"flow,omitempty"`
	FlowSkipped           bool                  `json:"flow_skipped,omitempty"`
	// InstallManifest is what the tarball's package.json declares for
	// install, kept so that every decision on the version, cached or not,
	// can compare it with the registry's manifest for that version. Nil in
	// a fingerprint built outside the proxy.
	InstallManifest *InstallManifest `json:"install_manifest,omitempty"`
}

// ManifestDiff is one field where a registry's manifest for a version and
// the package.json in its tarball disagree. Field names the field the way
// package.json nests it (dependencies.left-pad, scripts.postinstall, bin.cli,
// hasInstallScript); Registry and Tarball hold each side's value, empty where
// that side declares none.
type ManifestDiff struct {
	Field    string `json:"field"`
	Registry string `json:"registry,omitempty"`
	Tarball  string `json:"tarball,omitempty"`
}

// MCPDiffEntry describes a suspicious change in an MCP tool definition or
// bundled agent skill/rules markdown file between two versions.
type MCPDiffEntry struct {
	Source     string   `json:"source"`
	Kind       string   `json:"kind"`
	Detail     string   `json:"detail"`
	AddedLines []string `json:"added_lines,omitempty"`
}

// DeltaReport describes the capability and metadata delta between PrevVersion and NewVersion.
// MalwareOmitted and NewCVEsOmitted count the OSV advisories for NewVersion that
// MalwareAdvisories and NewVersionCVEs leave out (see osv.Advisories).
// MalwareOnRecord and OnRecordOmitted are the malware advisories on record for
// NewVersion, from an earlier answer from OSV, when they keep it quarantined
// because OSV gave no answer this time; they are empty otherwise.
// ManifestConflicts are the fields where the registry's manifest for
// NewVersion has npm install, run or link something the tarball's
// package.json does not declare, or reads in a way douse cannot compare; the
// version is quarantined for them. ManifestDrift are the fields where the
// two differ otherwise, such as a dependency only the tarball declares or a
// command linked under another name; they only warn. Each omitted count
// gives the differences of its kind the list leaves out.
type DeltaReport struct {
	AddedRegistryDependencies []string `json:"added_registry_dependencies,omitempty"`
	YoungDependencies         []string `json:"young_dependencies,omitempty"`
	UnimportedDependencies    []string `json:"unimported_dependencies,omitempty"`
	UnverifiedDependencies    []string `json:"unverified_dependencies,omitempty"`

	ChangedBinaries         []string          `json:"changed_binaries,omitempty"`
	PlatformBinaryRecompile bool              `json:"platform_binary_recompile,omitempty"`
	Package                 string            `json:"package"`
	PrevVersion             string            `json:"prev_version,omitempty"`
	NewVersion              string            `json:"new_version"`
	NewSHA512               string            `json:"new_sha512"`
	Added                   Capability        `json:"added"`
	Removed                 Capability        `json:"removed"`
	AddedEvidence           []Evidence        `json:"added_evidence,omitempty"`
	ScriptsChanged          []string          `json:"scripts_changed,omitempty"`
	BehavioralCoupling      bool              `json:"behavioral_coupling"`
	FileCouplingAdded       bool              `json:"file_coupling_added,omitempty"`
	PrevCoupledCount        int               `json:"prev_coupled_count,omitempty"`
	CoupledFilesAdded       []string          `json:"coupled_files_added,omitempty"`
	NewEgressHosts          []string          `json:"new_egress_hosts,omitempty"`
	NewSuspiciousEgress     []string          `json:"new_suspicious_egress,omitempty"`
	AddedNonstandardModules []string          `json:"added_nonstandard_modules,omitempty"`
	AddedNonRegistryDeps    map[string]string `json:"added_non_registry_deps,omitempty"`
	MCPDiffs                []MCPDiffEntry    `json:"mcp_diffs,omitempty"`
	CVEList                 []string          `json:"cve_list,omitempty"`
	NewVersionCVEs          []string          `json:"new_version_cves,omitempty"`
	NewCVEsOmitted          int               `json:"new_version_cves_omitted,omitempty"`
	CVEStatus               CVEStatus         `json:"cve_status,omitempty"`
	MalwareAdvisories       []string          `json:"malware_advisories,omitempty"`
	MalwareOmitted          int               `json:"malware_advisories_omitted,omitempty"`
	MalwareOnRecord         []string          `json:"malware_advisories_on_record,omitempty"`
	OnRecordOmitted         int               `json:"malware_advisories_on_record_omitted,omitempty"`
	OSVStatus               OSVStatus         `json:"osv_status,omitempty"`
	PrevOSVStatus           OSVStatus         `json:"previous_version_osv_status,omitempty"`
	SlopsquatMatch          string            `json:"slopsquat_match,omitempty"`
	SlopsquatDist           int               `json:"slopsquat_dist,omitempty"`
	// Established marks a delta with no baseline (PrevVersion empty) for a
	// package that has an older release public for at least 72h. Such a
	// package is not brand-new, so the slopsquatting and brand-new rules do
	// not apply to it; every capability it declares still counts as added.
	Established  bool          `json:"established,omitempty"`
	LatencyMs    float64       `json:"latency_ms"`
	FlowBaseline string        `json:"flow_baseline,omitempty"`
	FlowFindings []FlowFinding `json:"flow_findings,omitempty"`

	ManifestConflicts        []ManifestDiff `json:"manifest_conflicts,omitempty"`
	ManifestConflictsOmitted int            `json:"manifest_conflicts_omitted,omitempty"`
	ManifestDrift            []ManifestDiff `json:"manifest_drift,omitempty"`
	ManifestDriftOmitted     int            `json:"manifest_drift_omitted,omitempty"`
}

// CVEStatus classifies the two-sided OSV vulnerability relationship between v_prev and v_new.
type CVEStatus string

const (
	CVERemediated CVEStatus = "CVE_REMEDIATED"
	CVEPersists   CVEStatus = "CVE_PERSISTS"
	CVEIntroduced CVEStatus = "CVE_INTRODUCED"
)

// OSVStatus records whether OSV answered the advisory lookup for NewVersion,
// so a clean answer can be told apart from a lookup that never happened.
type OSVStatus string

const (
	// OSVAnswered means OSV replied; MalwareAdvisories and NewVersionCVEs,
	// with the counts of advisories they leave out, hold its answer (all may
	// be empty).
	OSVAnswered OSVStatus = "answered"
	// OSVUnavailable means the lookup failed (timeout, network error, non-200
	// status or unreadable body), so nothing is known about NewVersion.
	OSVUnavailable OSVStatus = "unavailable"
	// OSVDisabled means no OSV client is configured (--osv=false).
	OSVDisabled OSVStatus = "disabled"
	// Public OSV is only queried by default for known public npm artifacts.
	OSVSkippedPrivate OSVStatus = "skipped_private"
	OSVSkippedUnknown OSVStatus = "skipped_unknown"
)

func (s OSVStatus) Skipped() bool {
	return s == OSVSkippedPrivate || s == OSVSkippedUnknown
}

// DecisionKind represents the policy verdict for a package version request.
type DecisionKind string

const (
	DecisionAllowFastLane DecisionKind = "ALLOW_FAST_LANE"
	DecisionAllowApproved DecisionKind = "ALLOW_APPROVED"
	DecisionAllowWarn     DecisionKind = "ALLOW_WARN"
	DecisionQuarantine    DecisionKind = "QUARANTINE"
	// DecisionMalwareMarkCleared is not a verdict: an audit event with it
	// records that an operator cleared the OSV malware advisories on record
	// for the version (douse clear-malware-mark).
	DecisionMalwareMarkCleared DecisionKind = "MALWARE_MARK_CLEARED"
	// DecisionAuditHistoryDropped is not a verdict either: the store writes
	// an audit event with it first in a new audit log when rotation deletes
	// the oldest retained file, so the deletion is on record (see
	// AuditDrop).
	DecisionAuditHistoryDropped DecisionKind = "AUDIT_HISTORY_DROPPED"
	// DecisionAuditTailRepaired is not a verdict either: an audit event
	// with it records that an incomplete last line, as a crash or a full
	// disk during a write leaves it, was moved out of the log (douse audit
	// repair, or a proxy starting on the data directory).
	DecisionAuditTailRepaired DecisionKind = "AUDIT_TAIL_REPAIRED"
)

// PolicyDecision is the final verdict and forensic explanation produced by the policy engine.
type PolicyDecision struct {
	Decision      DecisionKind `json:"decision"`
	Reason        string       `json:"reason"`
	ForensicLines []string     `json:"forensic_lines,omitempty"`
	Delta         DeltaReport  `json:"delta"`
	// ApprovalSource names the project approvals file that allowed the
	// release (see ApprovalRecord.Source). It is empty for a release that a
	// local approval or no approval allowed.
	ApprovalSource string `json:"approval_source,omitempty"`
}

// ApprovalRecord persists an explicit human approval bound to an exact tarball SHA-512.
// An optional ExpiresAt enforces time-bounded exceptions that automatically re-lock.
type ApprovalRecord struct {
	Package    string     `json:"package"`
	Version    string     `json:"version"`
	SHA512     string     `json:"sha512"`
	ApprovedBy string     `json:"approved_by"`
	Reason     string     `json:"reason"`
	ApprovedAt time.Time  `json:"approved_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// Source names the project approvals file, and the git revision it was
	// read at, that this approval comes from, as in "douse-approvals.json at
	// origin/main (1a2b3c4d5e6f)". It is empty for an approval in the local
	// ledger, and it is never stored there.
	Source string `json:"-"`
}

// TrustState represents the explicit security lifecycle state of a package version.
// Observing or fingerprinting an artifact (OBSERVED) never grants it authority to
// serve as a trusted baseline for future ΔCap decisions.
type TrustState string

const (
	TrustObserved    TrustState = "OBSERVED"
	TrustWarned      TrustState = "WARNED"
	TrustAdmitted    TrustState = "ADMITTED"
	TrustApproved    TrustState = "APPROVED"
	TrustQuarantined TrustState = "QUARANTINED"
	TrustRevoked     TrustState = "REVOKED"
)

// IsTrustedBaseline reports whether this trust state may act as a v_prev security baseline.
// OBSERVED and WARNED versions are intentionally excluded so unapproved warnings
// cannot silently raise the capability baseline across releases.
func (s TrustState) IsTrustedBaseline() bool {
	return s == TrustAdmitted || s == TrustApproved
}

// IsDisallowedBaseline reports whether this trust state is explicitly blocked from acting as a baseline.
func (s TrustState) IsDisallowedBaseline() bool {
	return s == TrustQuarantined || s == TrustRevoked
}

// DecisionRecord is durable security policy state stored independently of
// audit.jsonl retention and rotation.
type DecisionRecord struct {
	Package        string     `json:"package"`
	Version        string     `json:"version"`
	SHA512         string     `json:"sha512"`
	State          TrustState `json:"state"`
	BaselineSource string     `json:"baseline_source,omitempty"`
	Quarantined    bool       `json:"quarantined,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
	// TrustRules is the revision of the admission rules that the douse
	// version writing an ADMITTED record applied. Zero means the record was
	// written before revisions existed or by a version that does not set it.
	TrustRules int `json:"trust_rules,omitempty"`
	// MalwareAdvisories and MalwareOmitted are the OSV malware advisories on
	// record for this exact version: the IDs OSV listed, then how many more
	// it gave that the list leaves out (see osv.Advisories). They are kept
	// apart from State and Reason because they outlive both: only a decision
	// reached with OSV's answer for the version sets or clears them, and
	// every other write keeps them (see store.PutDecision), so a revocation,
	// a blocklist verdict or the predecessor walk cannot drop them. While
	// they are set, the version is refused whenever OSV gives no answer for
	// it, also after a restart, and it never serves as a baseline.
	MalwareAdvisories []string `json:"malware_advisories,omitempty"`
	MalwareOmitted    int      `json:"malware_advisories_omitted,omitempty"`
	// PolicyDigest, AnalyzerVersion and OSVStatus record what a verdict on
	// the requested version was reached under: the digest of the settings
	// that shape verdicts (the policy without its blocklist, which is read
	// live, the fail mode, and whether missing publish times are allowed;
	// see proxy.Server.PolicyDigest), the analyzer revision of the fingerprint
	// it judged, and whether OSV answered for the version. When npm installs
	// these bytes without asking Douse, douse run compares them with its own
	// to tell whether the verdict still speaks for the current settings.
	// They are empty on records that are not such a verdict (predecessor
	// checks, lockfile seeds, revocations) and on records written before
	// Douse kept them.
	PolicyDigest    string    `json:"policy_digest,omitempty"`
	AnalyzerVersion int       `json:"analyzer_version,omitempty"`
	OSVStatus       OSVStatus `json:"osv_status,omitempty"`
	// ApprovalSource names where the project approval that allowed the
	// release was read from, for a release that one allowed.
	ApprovalSource string `json:"approval_source,omitempty"`
}

// HasMalwareAdvisory reports whether an OSV malware advisory is on record for
// the version.
func (r DecisionRecord) HasMalwareAdvisory() bool {
	return len(r.MalwareAdvisories) > 0 || r.MalwareOmitted > 0
}

// IsExpired reports whether the approval record has passed its ExpiresAt deadline.
func (a *ApprovalRecord) IsExpired(now time.Time) bool {
	if a == nil || a.ExpiresAt == nil || a.ExpiresAt.IsZero() {
		return false
	}
	return now.After(*a.ExpiresAt)
}

// AuditEvent is an append-only structured log record written for every policy decision.
// PrevHash and EntryHash form a tamper-evident SHA-256 hash chain across entries.
// OSVStatus is the status of the requested version's own OSV lookup, and
// BaselineOSVStatus that of the baseline's malware lookup, which is empty when
// there is no baseline. MalwareOmitted and NewCVEsOmitted count the advisories
// OSV gave that the lists before them leave out (see osv.Advisories).
// MalwareOnRecord and OnRecordOmitted name the malware advisories on record
// that kept the version quarantined while OSV gave no answer for it (see
// DeltaReport); OnRecordOmitted is 1 with no ID listed for a mark that has no
// advisory on record, such as one rebuilt from this log. On a
// MALWARE_MARK_CLEARED event they name the advisories cleared. The OSV
// fields are omitempty so entries written before they existed still hash to
// the same value and the chain keeps verifying.
type AuditEvent struct {
	AddedRegistryDependencies []string `json:"added_registry_dependencies,omitempty"`
	YoungDependencies         []string `json:"young_dependencies,omitempty"`
	UnimportedDependencies    []string `json:"unimported_dependencies,omitempty"`
	UnverifiedDependencies    []string `json:"unverified_dependencies,omitempty"`

	Timestamp         time.Time    `json:"timestamp"`
	Package           string       `json:"package"`
	PrevVersion       string       `json:"prev_version,omitempty"`
	BaselineSHA512    string       `json:"baseline_sha512,omitempty"`
	BaselineSource    string       `json:"baseline_source,omitempty"`
	NewVersion        string       `json:"new_version"`
	SHA512            string       `json:"sha512"`
	Decision          DecisionKind `json:"decision"`
	AddedCaps         []string     `json:"added_caps,omitempty"`
	Reason            string       `json:"reason"`
	ApprovalSource    string       `json:"approval_source,omitempty"`
	MalwareAdvisories []string     `json:"malware_advisories,omitempty"`
	MalwareOmitted    int          `json:"malware_advisories_omitted,omitempty"`
	MalwareOnRecord   []string     `json:"malware_advisories_on_record,omitempty"`
	OnRecordOmitted   int          `json:"malware_advisories_on_record_omitted,omitempty"`
	NewVersionCVEs    []string     `json:"new_version_cves,omitempty"`
	NewCVEsOmitted    int          `json:"new_version_cves_omitted,omitempty"`
	OSVStatus         OSVStatus    `json:"osv_status,omitempty"`
	BaselineOSVStatus OSVStatus    `json:"baseline_osv_status,omitempty"`
	LatencyMs         float64      `json:"latency_ms"`
	CacheHit          bool         `json:"cache_hit"`
	FlowBaseline      string       `json:"flow_baseline,omitempty"`
	FlowFindings      []string     `json:"flow_findings,omitempty"`
	// Evidence holds bounded file:line forensic lines for quarantined and
	// warned decisions so `douse explain` can display source locations even
	// when quarantined artifacts are not persisted in the CAS fingerprint store.
	// It is omitempty so older audit entries keep their exact chain hashes.
	Evidence []string `json:"evidence,omitempty"`
	// Dropped describes the audit file rotation deleted, on an
	// AUDIT_HISTORY_DROPPED event.
	Dropped *AuditDrop `json:"dropped,omitempty"`
	// Repeated is set on the record that logs refusals not logged one by
	// one: the proxy logs a quarantine verdict once per window for the
	// same artifact, then this record with the number of times it reached
	// the same verdict again in that window.
	Repeated int `json:"repeated,omitempty"`
	// Truncated is set on an event whose text or lists the store cut to
	// keep its line within store.MaxAuditLineBytes. A cut text ends in a
	// marker that gives the length and SHA-256 of the full text, and a cut
	// list ends in a "+N more" entry. It is omitempty, like every field
	// added after the chain existed, so older entries keep their hashes.
	Truncated bool   `json:"truncated,omitempty"`
	PrevHash  string `json:"prev_hash,omitempty"`
	EntryHash string `json:"entry_hash,omitempty"`
}

// AuditDrop describes an audit file that rotation deleted to keep the
// retained log within its limit.
type AuditDrop struct {
	// Events is the number of events the deleted file held.
	Events int `json:"events"`
	// Total adds the events that earlier rotations deleted and recorded.
	Total int `json:"total"`
	// LastHash is the entry hash of the deleted file's last event. The
	// oldest retained event chains to it, which ties the record to the
	// history it replaces. It is empty when that event could not be read.
	LastHash string `json:"last_hash,omitempty"`
	// Through is the timestamp of the deleted file's last event.
	Through time.Time `json:"through,omitzero"`
}
