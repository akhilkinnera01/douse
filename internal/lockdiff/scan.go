package lockdiff

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/sarif"
	"github.com/akhilkinnera01/douse/internal/semver"
	"github.com/akhilkinnera01/douse/internal/store"
)

// ScanCommentMarker is embedded at the top of ScanToMarkdown output so
// scheduled GitHub Actions jobs can open, update, or close one issue in place.
const ScanCommentMarker = "<!-- douse-lockfile-scan -->"

// ScanCompleteOSVMarker lets the monitor recipe distinguish a complete
// advisory scan from exit 0 with intentionally excluded package-versions.
const ScanCompleteOSVMarker = "<!-- douse-lockfile-scan-osv: checked -->"

// ScanSeverity classifies a finding in a lockfile advisory/quarantine scan.
type ScanSeverity string

const (
	ScanSeverityMalware           ScanSeverity = "MALWARE"
	ScanSeverityIntegrityConflict ScanSeverity = "INTEGRITY_CONFLICT"
	ScanSeverityQuarantined       ScanSeverity = "QUARANTINED"
	ScanSeverityCVE               ScanSeverity = "CVE"
)

// ScanOptions configures a fast scheduled/on-demand lockfile monitor scan.
type ScanOptions struct {
	LockfilePath      string
	OSVClient         *osv.Client
	OSVFailClosed     bool
	OSVPublicService  bool // true when querying public api.osv.dev (excludes private/unknown origins by default)
	OSVIncludePrivate bool // opt-in: allow sending private/unknown-origin package names and versions to public OSV
	Store             *store.Store
	LocalStoreStatus  string // optional explicit source state: "checked", "not_found", or "disabled"
	FailOnCVE         bool
	Now               func() time.Time
}

// ScanFinding captures one affected package version in the scanned lockfile.
type ScanFinding struct {
	ReviewID             string           `json:"review_id,omitempty"`
	Package              string           `json:"package"`
	Version              string           `json:"version"`
	Origin               PackageOrigin    `json:"origin,omitempty"`
	SHA512               string           `json:"sha512,omitempty"`
	IntegrityStatus      string           `json:"integrity_status,omitempty"`
	LockfileSHA512s      []string         `json:"lockfile_sha512s,omitempty"`
	LocalDecisionSHA512  string           `json:"local_decision_sha512,omitempty"`
	LocalDecisionScope   string           `json:"local_decision_scope,omitempty"`
	Severity             ScanSeverity     `json:"severity"`
	Blocking             bool             `json:"blocking"`
	MalwareAdvisories    []string         `json:"malware_advisories,omitempty"`
	MalwareOmitted       int              `json:"malware_advisories_omitted,omitempty"`
	LocalMalwareOnRecord []string         `json:"local_malware_on_record,omitempty"`
	LocalMalwareOmitted  int              `json:"local_malware_on_record_omitted,omitempty"`
	LocalState           model.TrustState `json:"local_state,omitempty"`
	LocalReason          string           `json:"local_reason,omitempty"`
	CVEs                 []string         `json:"cves,omitempty"`
	CVEsOmitted          int              `json:"cves_omitted,omitempty"`
	Dev                  bool             `json:"dev,omitempty"`
	Optional             bool             `json:"optional,omitempty"`
	DependencyPaths      []string         `json:"dependency_paths,omitempty"`
	Workspaces           []string         `json:"workspaces,omitempty"`
	Summary              string           `json:"summary"`
}

// ScanReport summarizes a lockfile advisory & local-quarantine monitor run.
type ScanReport struct {
	Lockfile               string        `json:"lockfile"`
	ScannedAt              time.Time     `json:"scanned_at"`
	TotalPackages          int           `json:"total_packages"`
	OSVEnabled             bool          `json:"osv_enabled"`
	OSVPublicService       bool          `json:"osv_public_service,omitempty"`
	OSVStatus              string        `json:"osv_status,omitempty"`
	OSVCheckedPackages     int           `json:"osv_checked_packages"`
	OSVSkippedPrivate      int           `json:"osv_skipped_private,omitempty"`
	OSVSkippedUnknown      int           `json:"osv_skipped_unknown,omitempty"`
	LocalStoreStatus       string        `json:"local_store_status,omitempty"`
	OSVUnavailable         bool          `json:"osv_unavailable,omitempty"`
	OSVError               string        `json:"osv_error,omitempty"`
	FailOnCVE              bool          `json:"fail_on_cve"`
	MalwareCount           int           `json:"malware_count"`
	IntegrityConflictCount int           `json:"integrity_conflict_count,omitempty"`
	LocalQuarantineCount   int           `json:"local_quarantine_count"`
	CVECount               int           `json:"cve_count"`
	BlockingCount          int           `json:"blocking_count"`
	AffectedWorkspaces     []string      `json:"affected_workspaces,omitempty"`
	Passed                 bool          `json:"passed"`
	Findings               []ScanFinding `json:"findings"`
}

type uniqueLockPkg struct {
	Package             string
	Version             string
	SHA512Set           map[string]struct{}
	SHA512s             []string
	HasMissingIntegrity bool
	IntegrityStatus     string
	Origin              PackageOrigin
	Dev                 bool
	Optional            bool
}

// ScanLockfile inspects every unique pkg@ver in lf against OSV /v1/querybatch
// (when opts.OSVClient != nil) and local durable malware/quarantine records
// (when opts.Store != nil), tracing each finding back to owning monorepo
// workspaces and dependency paths.
func ScanLockfile(ctx context.Context, lf *Lockfile, opts ScanOptions) (*ScanReport, error) {
	if lf == nil {
		return nil, fmt.Errorf("lockdiff: nil lockfile")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	// Collapse multiple nested node_modules copies of the same pkg@ver while
	// preserving every distinct integrity digest and package origin so
	// conflicting digests and private/unknown routes are never silently lost.
	origins := lockfileOrigins(*lf)
	byKey := make(map[string]*uniqueLockPkg, len(lf.Entries))
	orderedKeys := make([]string, 0, len(lf.Entries))
	for _, e := range lf.Entries {
		pkg := strings.TrimSpace(e.Package)
		ver := strings.TrimSpace(e.Version)
		if pkg == "" || ver == "" {
			continue
		}
		key := pkg + "@" + ver
		sha := strings.ToLower(strings.TrimSpace(e.SHA512))
		u, ok := byKey[key]
		if !ok {
			u = &uniqueLockPkg{
				Package:   pkg,
				Version:   ver,
				SHA512Set: make(map[string]struct{}, 1),
				Origin:    origins[packageVersion{pkg, ver}],
				Dev:       e.Dev,
				Optional:  e.Optional,
			}
			byKey[key] = u
			orderedKeys = append(orderedKeys, key)
		} else {
			// If any occurrence is non-dev or non-optional, clear the flag.
			if !e.Dev {
				u.Dev = false
			}
			if !e.Optional {
				u.Optional = false
			}
		}
		if sha == "" {
			u.HasMissingIntegrity = true
		} else {
			u.SHA512Set[sha] = struct{}{}
		}
	}
	slices.Sort(orderedKeys)
	for _, key := range orderedKeys {
		u := byKey[key]
		if len(u.SHA512Set) > 0 {
			u.SHA512s = make([]string, 0, len(u.SHA512Set))
			for d := range u.SHA512Set {
				u.SHA512s = append(u.SHA512s, d)
			}
			slices.Sort(u.SHA512s)
		}
		switch {
		case len(u.SHA512s) > 1:
			u.IntegrityStatus = "conflicting"
		case len(u.SHA512s) == 1 && u.HasMissingIntegrity:
			u.IntegrityStatus = "partial"
		case len(u.SHA512s) == 1:
			u.IntegrityStatus = "present"
		default:
			u.IntegrityStatus = "absent"
		}
	}

	localStoreStatus := strings.TrimSpace(opts.LocalStoreStatus)
	if localStoreStatus == "" {
		if opts.Store != nil {
			localStoreStatus = "checked"
		} else {
			localStoreStatus = "not_found"
		}
	}
	osvStatus := "disabled"
	if opts.OSVClient != nil {
		osvStatus = "checked"
	}

	rep := &ScanReport{
		Lockfile:         opts.LockfilePath,
		ScannedAt:        nowFn().UTC(),
		TotalPackages:    len(orderedKeys),
		OSVEnabled:       opts.OSVClient != nil,
		OSVPublicService: opts.OSVClient != nil && opts.OSVPublicService,
		OSVStatus:        osvStatus,
		LocalStoreStatus: localStoreStatus,
		FailOnCVE:        opts.FailOnCVE,
		Findings:         []ScanFinding{},
	}

	// 1. Batch-query OSV for eligible pkg@ver entries in the lockfile.
	//    When targeting the public api.osv.dev service, private and unknown
	//    package origins are excluded by default unless OSVIncludePrivate is set.
	var osvRes map[string]osv.Advisories
	if opts.OSVClient != nil && len(orderedKeys) > 0 {
		queries := make([]osv.PackageVersion, 0, len(orderedKeys))
		for _, key := range orderedKeys {
			u := byKey[key]
			if !ShouldQueryOSV(u.Origin, opts.OSVPublicService, opts.OSVIncludePrivate) {
				if u.Origin == OriginPrivate {
					rep.OSVSkippedPrivate++
				} else {
					rep.OSVSkippedUnknown++
				}
				continue
			}
			queries = append(queries, osv.PackageVersion{Package: u.Package, Version: u.Version})
		}
		rep.OSVCheckedPackages = len(queries)
		if len(queries) > 0 {
			res, err := opts.OSVClient.LookupBatch(ctx, queries)
			osvRes = res
			if err != nil {
				rep.OSVUnavailable = true
				rep.OSVStatus = "unavailable"
				rep.OSVError = err.Error()
				if len(res) > 0 {
					rep.OSVStatus = "partial"
				}
			} else if rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0 {
				rep.OSVStatus = "partial"
			}
		} else if rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0 {
			rep.OSVStatus = "skipped"
		}
	}

	// 2. Load local durable decisions (malware marks and quarantines) in one pass.
	localDecisions := make(map[string]model.DecisionRecord)
	if opts.Store != nil {
		records, err := opts.Store.ListDecisions()
		if err != nil {
			return nil, fmt.Errorf("lockdiff: read local decisions: %w", err)
		}
		for _, rec := range records {
			localDecisions[rec.Package+"@"+rec.Version] = rec
		}
	}

	wsSeen := make(map[string]struct{})
	for _, key := range orderedKeys {
		u := byKey[key]
		adv := osvRes[key]
		rec, hasRec := localDecisions[key]

		hasLiveMalware := len(adv.Malware) > 0 || adv.MalwareOmitted > 0
		hasLocalMalware := hasRec && rec.HasMalwareAdvisory()
		hasLocalRevoked := hasRec && rec.State == model.TrustRevoked
		hasLocalQuarantine := hasRec && !hasLocalRevoked && (rec.Quarantined || rec.State == model.TrustQuarantined)
		hasIntegrityConflict := u.IntegrityStatus == "conflicting"
		hasCVEs := len(adv.Vulns) > 0 || adv.VulnsOmitted > 0

		if !hasLiveMalware && !hasLocalMalware && !hasLocalRevoked && !hasLocalQuarantine && !hasIntegrityConflict && !hasCVEs {
			continue
		}

		// Preserve artifact identity honestly: only attach a single SHA-512 when
		// the lockfile itself pins one unambiguous digest, never silently
		// substituting a local decision's digest as the lockfile's bytes.
		lockSHA := ""
		if len(u.SHA512s) == 1 {
			lockSHA = u.SHA512s[0]
		}
		recSHA := ""
		if hasRec {
			recSHA = strings.ToLower(strings.TrimSpace(rec.SHA512))
		}
		localScope := ""
		switch {
		case hasLocalMalware || hasLocalRevoked:
			localScope = "version_wide"
		case hasLocalQuarantine:
			switch {
			case recSHA == "" || len(u.SHA512s) == 0:
				localScope = "digest_unverified"
			case slices.Contains(u.SHA512s, recSHA):
				localScope = "digest_match"
			default:
				localScope = "digest_mismatch"
			}
		}

		paths, workspaces := lf.TracePackagePaths(u.Package, u.Version, 3)

		finding := ScanFinding{
			ReviewID:        model.ReviewID(u.Package, u.Version, lockSHA),
			Package:         u.Package,
			Version:         u.Version,
			Origin:          u.Origin,
			SHA512:          lockSHA,
			IntegrityStatus: u.IntegrityStatus,
			Dev:             u.Dev,
			Optional:        u.Optional,
			DependencyPaths: paths,
			Workspaces:      workspaces,
		}
		if hasIntegrityConflict || u.IntegrityStatus == "partial" {
			finding.LockfileSHA512s = slices.Clone(u.SHA512s)
		}
		if hasLiveMalware {
			finding.MalwareAdvisories = slices.Clone(adv.Malware)
			finding.MalwareOmitted = adv.MalwareOmitted
		}
		if hasLocalMalware {
			finding.LocalMalwareOnRecord = slices.Clone(rec.MalwareAdvisories)
			finding.LocalMalwareOmitted = rec.MalwareOmitted
		}
		if hasLocalMalware || hasLocalRevoked || hasLocalQuarantine {
			finding.LocalState = rec.State
			finding.LocalReason = rec.Reason
			finding.LocalDecisionSHA512 = recSHA
			finding.LocalDecisionScope = localScope
		}
		if hasCVEs {
			finding.CVEs = slices.Clone(adv.Vulns)
			finding.CVEsOmitted = adv.VulnsOmitted
		}

		// Count and gate each source independently. In particular, recording
		// a quarantine for different bytes does not negate a live CVE.
		hasMalware := hasLiveMalware || hasLocalMalware
		hasLocalDecision := hasLocalRevoked || hasLocalQuarantine
		localBlocks := hasLocalDecision && localScope != "digest_mismatch"
		if hasMalware {
			rep.MalwareCount++
		}
		if hasIntegrityConflict {
			rep.IntegrityConflictCount++
		}
		if hasLocalDecision {
			rep.LocalQuarantineCount++
		}
		if hasCVEs {
			rep.CVECount++
		}
		finding.Blocking = hasMalware || hasIntegrityConflict || localBlocks || (hasCVEs && opts.FailOnCVE)
		switch {
		case hasMalware:
			finding.Severity = ScanSeverityMalware
		case hasIntegrityConflict:
			finding.Severity = ScanSeverityIntegrityConflict
		case localBlocks:
			finding.Severity = ScanSeverityQuarantined
		case hasCVEs:
			finding.Severity = ScanSeverityCVE
		default:
			finding.Severity = ScanSeverityQuarantined
		}
		if finding.Blocking {
			rep.BlockingCount++
		}
		finding.Summary = buildScanSummary(finding)

		for _, ws := range workspaces {
			if ws == "" {
				continue
			}
			if _, ok := wsSeen[ws]; !ok {
				wsSeen[ws] = struct{}{}
				rep.AffectedWorkspaces = append(rep.AffectedWorkspaces, ws)
			}
		}
		rep.Findings = append(rep.Findings, finding)
	}

	slices.Sort(rep.AffectedWorkspaces)
	slices.SortFunc(rep.Findings, func(a, b ScanFinding) int {
		if ra, rb := scanSeverityRank(a.Severity), scanSeverityRank(b.Severity); ra != rb {
			return ra - rb
		}
		if a.Package != b.Package {
			return strings.Compare(a.Package, b.Package)
		}
		return cmp.Or(semver.Compare(a.Version, b.Version), strings.Compare(a.Version, b.Version))
	})

	rep.Passed = rep.BlockingCount == 0 && !rep.NoAdvisoryCoverage() &&
		!(rep.OSVEnabled && rep.OSVUnavailable && opts.OSVFailClosed)
	return rep, nil
}

func scanSeverityRank(s ScanSeverity) int {
	switch s {
	case ScanSeverityMalware:
		return 0
	case ScanSeverityIntegrityConflict:
		return 1
	case ScanSeverityQuarantined:
		return 2
	default:
		return 3
	}
}

func shortScanDigest(d string) string {
	if len(d) <= 12 {
		return d
	}
	return d[:12]
}

func buildScanSummary(f ScanFinding) string {
	var parts []string
	if len(f.MalwareAdvisories) > 0 || f.MalwareOmitted > 0 {
		ids := formatAdvisoryList(f.MalwareAdvisories, f.MalwareOmitted, osv.InvalidIDLabel)
		parts = append(parts, "OSV malware advisory (version-wide): "+ids)
	} else if len(f.LocalMalwareOnRecord) > 0 || f.LocalMalwareOmitted > 0 {
		ids := formatAdvisoryList(f.LocalMalwareOnRecord, f.LocalMalwareOmitted, osv.InvalidIDLabel)
		parts = append(parts, "recorded OSV malware advisory (version-wide): "+ids)
	}
	if f.IntegrityStatus == "conflicting" && len(f.LockfileSHA512s) > 1 {
		shortDigests := make([]string, 0, len(f.LockfileSHA512s))
		for _, d := range f.LockfileSHA512s {
			shortDigests = append(shortDigests, shortScanDigest(d))
		}
		parts = append(parts, fmt.Sprintf("conflicting lockfile SHA-512 digests (%s)", strings.Join(shortDigests, ", ")))
	}
	if f.LocalState == model.TrustRevoked {
		if f.LocalReason != "" {
			parts = append(parts, fmt.Sprintf("local REVOKED (version-wide): %s", f.LocalReason))
		} else {
			parts = append(parts, "local REVOKED (version-wide)")
		}
	} else if f.LocalState == model.TrustQuarantined {
		label := "local QUARANTINED"
		switch f.LocalDecisionScope {
		case "digest_match":
			label = "local QUARANTINED (digest match)"
		case "digest_mismatch":
			label = fmt.Sprintf("local QUARANTINED for different digest (local %s != lockfile %s)", shortScanDigest(f.LocalDecisionSHA512), shortScanDigest(f.SHA512))
		case "digest_unverified":
			if f.IntegrityStatus == "absent" || f.IntegrityStatus == "partial" {
				label = fmt.Sprintf("local QUARANTINED (lockfile integrity %s; digest unverified)", f.IntegrityStatus)
			} else {
				label = "local QUARANTINED (digest unverified)"
			}
		}
		if f.LocalReason != "" {
			parts = append(parts, fmt.Sprintf("%s: %s", label, f.LocalReason))
		} else {
			parts = append(parts, label)
		}
	}
	if len(f.CVEs) > 0 || f.CVEsOmitted > 0 {
		ids := formatAdvisoryList(f.CVEs, f.CVEsOmitted, "(unlisted advisory)")
		parts = append(parts, "CVE/advisory: "+ids)
	}
	return strings.Join(parts, "; ")
}

func formatAdvisoryList(ids []string, omitted int, fallback string) string {
	if len(ids) == 0 && omitted > 0 {
		if omitted == 1 {
			return fallback
		}
		return fmt.Sprintf("%d advisory records (%s)", omitted, fallback)
	}
	shown := ids
	extra := omitted
	if len(shown) > 4 {
		extra += len(shown) - 4
		shown = shown[:4]
	}
	out := strings.Join(shown, ", ")
	if extra > 0 {
		out += fmt.Sprintf(" (+%d more)", extra)
	}
	return out
}

// NoAdvisoryCoverage reports a scan with a nonempty inventory, no OSV
// queries due to privacy exclusions, and no local store to inspect.
func (r ScanReport) NoAdvisoryCoverage() bool {
	return r.OSVStatus == "skipped" && r.LocalStoreStatus != "checked"
}

// ReportOSVStatus returns the normalized OSV source state ("checked",
// "unavailable", or "disabled") for display in CLI and Markdown reports.
func ReportOSVStatus(rep *ScanReport) string {
	if rep == nil {
		return "disabled"
	}
	if rep.OSVStatus != "" {
		return rep.OSVStatus
	}
	if !rep.OSVEnabled {
		return "disabled"
	}
	if rep.OSVUnavailable {
		return "unavailable"
	}
	return "checked"
}

// ReportLocalStoreStatus returns the normalized local-store source state
// ("checked", "not_found", or "disabled") for display in CLI and Markdown reports.
func ReportLocalStoreStatus(rep *ScanReport) string {
	if rep == nil {
		return "not_found"
	}
	if rep.LocalStoreStatus != "" {
		return rep.LocalStoreStatus
	}
	return "not_found"
}

// ScanToMarkdown renders a scheduled-monitor Markdown report suitable for
// opening, updating, or closing a GitHub issue in place via ScanCommentMarker.
func ScanToMarkdown(douseVersion string, rep *ScanReport) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(ScanCommentMarker + "\n")
	osvStatus := ReportOSVStatus(rep)
	if osvStatus == "checked" && !rep.OSVUnavailable && rep.OSVSkippedPrivate+rep.OSVSkippedUnknown == 0 {
		b.WriteString(ScanCompleteOSVMarker + "\n")
	}

	statusBadge := "Clean"
	switch {
	case rep.BlockingCount > 0:
		statusBadge = fmt.Sprintf("Action Required (%d blocking)", rep.BlockingCount)
	case rep.OSVUnavailable:
		statusBadge = "Incomplete (OSV unavailable)"
	case osvStatus == "skipped" || osvStatus == "partial":
		statusBadge = "Incomplete (OSV exclusions)"
	case osvStatus == "disabled":
		statusBadge = "Local-only (OSV disabled)"
	case rep.CVECount > 0:
		statusBadge = fmt.Sprintf("%d CVE advisory finding(s) (non-blocking)", rep.CVECount)
	}

	fmt.Fprintf(&b, "## Douse Lockfile Monitor: %s\n\n", statusBadge)
	lockName := rep.Lockfile
	if lockName == "" {
		lockName = "package-lock.json"
	}
	fmt.Fprintf(&b, "`douse %s` · lockfile: `%s` · sources: `osv=%s`, `local_store=%s` · locked package-versions: **%d** · malware: **%d** · local quarantines: **%d** · CVEs: **%d**\n\n",
		douseVersion, escapeMDInline(lockName), ReportOSVStatus(rep), ReportLocalStoreStatus(rep), rep.TotalPackages, rep.MalwareCount, rep.LocalQuarantineCount, rep.CVECount)

	if rep.OSVUnavailable {
		fmt.Fprintf(&b, "> **Warning:** OSV lookup was incomplete (`%s`). Results below reflect local decisions and any completed OSV batches only.\n\n",
			escapeMDInline(rep.OSVError))
	}
	if skipped := rep.OSVSkippedPrivate + rep.OSVSkippedUnknown; skipped > 0 {
		fmt.Fprintf(&b, "> **Note:** Excluded **%d** package(s) from public OSV queries (private=%d, unknown_origin=%d) to keep non-public inventory off `api.osv.dev`. Pass `--osv-include-private` or point `--osv-url` at an approved advisory endpoint to query them.\n\n",
			skipped, rep.OSVSkippedPrivate, rep.OSVSkippedUnknown)
	}

	if len(rep.AffectedWorkspaces) > 0 {
		fmt.Fprintf(&b, "**Affected workspace(s):** `%s`\n\n", strings.Join(rep.AffectedWorkspaces, "`, `"))
	}

	var blocking, advisory []ScanFinding
	for _, f := range rep.Findings {
		if f.Blocking {
			blocking = append(blocking, f)
		} else {
			advisory = append(advisory, f)
		}
	}

	if len(blocking) == 0 && len(advisory) == 0 {
		switch {
		case rep.OSVUnavailable:
			b.WriteString("No findings recorded before OSV became unavailable; re-run once OSV is reachable.\n")
		case rep.NoAdvisoryCoverage():
			b.WriteString("No advisory sources covered this lockfile. Configure an approved advisory endpoint or a local store.\n")
		case osvStatus == "skipped" || osvStatus == "partial":
			b.WriteString("No findings in checked sources. Live advisory coverage is incomplete.\n")
		case !rep.OSVEnabled:
			b.WriteString("No locally quarantined packages or recorded malware marks found in this lockfile (live OSV lookup was disabled).\n")
		case ReportLocalStoreStatus(rep) != "checked":
			b.WriteString("No newly disclosed OSV malware advisories or CVEs found in this lockfile (no local douse store checked).\n")
		default:
			b.WriteString("No newly disclosed OSV malware advisories, CVEs, or locally quarantined packages found in this lockfile.\n")
		}
		return b.String()
	}

	if len(blocking) > 0 {
		fmt.Fprintf(&b, "### Blocking Findings (%d)\n\n", len(blocking))
		writeScanMarkdownTable(&b, blocking)
		b.WriteString("\n**Recommended response:**\n")
		for _, f := range blocking {
			pkgVer := f.Package + "@" + f.Version
			switch f.Severity {
			case ScanSeverityMalware:
				fmt.Fprintf(&b, "- `%s` (`%s`): **OSV malware advisory**. Remove or upgrade immediately and rotate credentials exposed in CI/developer environments; do not approve.\n",
					escapeMDInline(pkgVer), f.ReviewID)
			case ScanSeverityIntegrityConflict:
				fmt.Fprintf(&b, "- `%s`: **conflicting lockfile SHA-512 digests** for the same version. Regenerate the lockfile from a clean install and inspect why two different tarballs share one version.\n",
					escapeMDInline(pkgVer))
			case ScanSeverityQuarantined:
				fmt.Fprintf(&b, "- `%s` (`%s`): locally quarantined. Inspect with `douse explain %s` and upgrade or remove.\n",
					escapeMDInline(pkgVer), f.ReviewID, f.ReviewID)
			default:
				fmt.Fprintf(&b, "- `%s` (`%s`): upgrade past affected CVE version(s).\n",
					escapeMDInline(pkgVer), f.ReviewID)
			}
		}
		b.WriteString("\n")
	}

	if len(advisory) > 0 {
		label := "Non-blocking CVE advisories"
		if slices.ContainsFunc(advisory, func(f ScanFinding) bool { return f.Severity != ScanSeverityCVE }) {
			label = "Non-blocking findings"
		}
		fmt.Fprintf(&b, "<details>\n<summary>%s (%d)</summary>\n\n", label, len(advisory))
		writeScanMarkdownTable(&b, advisory)
		b.WriteString("\n</details>\n")
	}

	return b.String()
}

func writeScanMarkdownTable(b *strings.Builder, findings []ScanFinding) {
	b.WriteString("| Package | Severity | Workspace / Dependency Path | Details | Review ID |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, f := range findings {
		pathCell := "n/a"
		if len(f.DependencyPaths) > 0 {
			pathCell = "`" + escapeMDCell(f.DependencyPaths[0]) + "`"
			if len(f.DependencyPaths) > 1 {
				pathCell += fmt.Sprintf(" (+%d more)", len(f.DependencyPaths)-1)
			}
		} else if len(f.Workspaces) > 0 {
			pathCell = "`" + escapeMDCell(strings.Join(f.Workspaces, ", ")) + "`"
		}
		reviewCell := "n/a"
		if f.ReviewID != "" {
			reviewCell = "`" + f.ReviewID + "`"
		}
		fmt.Fprintf(b, "| `%s@%s` | **%s** | %s | %s | %s |\n",
			escapeMDCell(f.Package),
			escapeMDCell(f.Version),
			f.Severity,
			pathCell,
			escapeMDCell(f.Summary),
			reviewCell,
		)
	}
}

// ScanToSARIF converts a ScanReport into an OASIS SARIF 2.1.0 document for
// GitHub Code Scanning uploads.
func ScanToSARIF(toolVersion string, rep *ScanReport) sarif.Log {
	rulesMap := make(map[string]sarif.Rule)
	results := make([]sarif.Result, 0)
	addRule := func(id, name, desc string) {
		if _, ok := rulesMap[id]; !ok {
			rulesMap[id] = sarif.Rule{
				ID:               id,
				Name:             name,
				ShortDescription: sarif.Message{Text: desc},
				Properties:       sarif.RuleProp{Tags: []string{"security", "supply-chain", "npm", "lockfile-monitor"}},
			}
		}
	}

	lockURI := "package-lock.json"
	if rep != nil && rep.Lockfile != "" {
		lockURI = rep.Lockfile
	}

	if rep != nil {
		for _, f := range rep.Findings {
			fp := map[string]string{
				"package": f.Package + "@" + f.Version,
			}
			if f.SHA512 != "" {
				fp["sha512"] = f.SHA512
			}
			if f.ReviewID != "" {
				fp["reviewId"] = f.ReviewID
			}

			pathSuffix := ""
			if len(f.DependencyPaths) > 0 {
				pathSuffix = " (via " + f.DependencyPaths[0] + ")"
			}

			var ruleID, ruleName, ruleDesc, level string
			switch f.Severity {
			case ScanSeverityMalware:
				ruleID = "DOUSE018"
				ruleName = "MalwareAdvisory"
				ruleDesc = "Locked package matches a known OpenSSF Malicious Packages (MAL-*) advisory"
				level = "error"
			case ScanSeverityIntegrityConflict:
				ruleID = "DOUSE017"
				ruleName = "LockfileIntegrityConflict"
				ruleDesc = "Locked package version appears with conflicting SHA-512 integrity digests in the same lockfile"
				level = "error"
			case ScanSeverityQuarantined:
				ruleID = "DOUSE022"
				ruleName = "LocalQuarantinedPackage"
				ruleDesc = "Locked package is marked quarantined or revoked in local douse decisions"
				level = "error"
				if !f.Blocking {
					level = "warning"
				}
			default:
				ruleID = "DOUSE019"
				ruleName = "VulnerabilityAdvisory"
				ruleDesc = "Locked package matches a known OSV vulnerability advisory (CVE/GHSA)"
				level = "warning"
				if f.Blocking {
					level = "error"
				}
			}

			addRule(ruleID, ruleName, ruleDesc)
			results = append(results, sarif.Result{
				RuleID: ruleID,
				Level:  level,
				Message: sarif.Message{
					Text: fmt.Sprintf("%s@%s: %s%s", f.Package, f.Version, f.Summary, pathSuffix),
				},
				Locations: []sarif.Location{{
					PhysicalLocation: sarif.PhysicalLocation{
						ArtifactLocation: sarif.ArtifactLocation{URI: lockURI},
					},
				}},
				PartialFingerprints: fp,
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
