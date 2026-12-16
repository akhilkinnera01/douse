package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

const (
	explainBurstWindow = 60 * time.Second
	maxExplainEntries  = 5
	maxExplainEvidence = 6
)

type explainReport struct {
	DouseVersion string         `json:"douse_version"`
	DataDir      string         `json:"data_dir"`
	Entries      []explainEntry `json:"entries"`
}

type explainEntry struct {
	ReviewID                  string             `json:"review_id,omitempty"`
	Package                   string             `json:"package"`
	Version                   string             `json:"version"`
	Decision                  model.DecisionKind `json:"decision"`
	RecordedAt                time.Time          `json:"recorded_at,omitempty"`
	CacheHit                  bool               `json:"cache_hit"`
	LatencyMs                 float64            `json:"latency_ms,omitempty"`
	PrevVersion               string             `json:"prev_version,omitempty"`
	BaselineSource            string             `json:"baseline_source,omitempty"`
	BaselineSHA512            string             `json:"baseline_sha512,omitempty"`
	BaselineOSVStatus         model.OSVStatus    `json:"baseline_osv_status,omitempty"`
	LastAdmittedVersion       string             `json:"last_admitted_version,omitempty"`
	DependencyPaths           []string           `json:"dependency_paths,omitempty"`
	Workspaces                []string           `json:"workspaces,omitempty"`
	OSVStatus                 model.OSVStatus    `json:"osv_status,omitempty"`
	MalwareAdvisories         []string           `json:"malware_advisories,omitempty"`
	MalwareOmitted            int                `json:"malware_advisories_omitted,omitempty"`
	MalwareOnRecord           []string           `json:"malware_advisories_on_record,omitempty"`
	OnRecordOmitted           int                `json:"malware_advisories_on_record_omitted,omitempty"`
	NewVersionCVEs            []string           `json:"new_version_cves,omitempty"`
	NewCVEsOmitted            int                `json:"new_version_cves_omitted,omitempty"`
	SHA512                    string             `json:"sha512,omitempty"`
	Reason                    string             `json:"reason"`
	AddedCaps                 []string           `json:"added_caps,omitempty"`
	FlowBaseline              string             `json:"flow_baseline,omitempty"`
	FlowFindings              []string           `json:"flow_findings,omitempty"`
	AddedRegistryDependencies []string           `json:"added_registry_dependencies,omitempty"`
	YoungDependencies         []string           `json:"young_dependencies,omitempty"`
	UnimportedDependencies    []string           `json:"unimported_dependencies,omitempty"`
	UnverifiedDependencies    []string           `json:"unverified_dependencies,omitempty"`
	Evidence                  []string           `json:"evidence,omitempty"`
	ApprovalStatus            string             `json:"approval_status"`
	ApprovalSource            string             `json:"approval_source,omitempty"`
	RootCause                 string             `json:"root_cause"`
	NextStep                  string             `json:"next_step"`
	ApproveCommand            string             `json:"approve_command,omitempty"`
}

func runExplain(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	last := fs.Bool("last", false, "explain the most recent quarantined or warned decision(s)")
	lockfilePath := fs.String("lockfile", "", "optional npm-shrinkwrap.json, package-lock.json, or pnpm-lock.yaml path for dependency-path and workspace attribution (default npm-shrinkwrap.json, else package-lock.json, else pnpm-lock.yaml)")
	jsonOut := fs.Bool("json", false, "output JSON")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (*last && len(pos) > 0) {
		return errors.New("usage: douse explain [--last | <pkg>@<ver> | <review-id>] [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml] [--json] [--data-dir ~/.douse]")
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	events, err := st.QueryAudit(0)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*lockfilePath) == "" {
		*lockfilePath = defaultProjectLockfile(".")
	}
	lfGraph := loadOptionalLockfileGraph(*lockfilePath)

	var entries []explainEntry
	if len(pos) == 1 {
		spec := strings.TrimSpace(pos[0])
		if model.IsReviewID(spec) {
			pkg, ver, found, err := lookupPackageByReviewID(st, events, spec)
			if err != nil {
				return err
			}
			if !found {
				return fmt.Errorf("no audit event or durable decision matching review ID %s in %s", spec, *dataDir)
			}
			entry, ok, err := buildExplainForPackage(st, events, lfGraph, pkg, ver)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no audit event or durable decision matching review ID %s in %s", spec, *dataDir)
			}
			entries = append(entries, entry)
		} else {
			pkg, ver, err := parsePkgVersion(spec)
			if err != nil {
				return err
			}
			entry, found, err := buildExplainForPackage(st, events, lfGraph, pkg, ver)
			if err != nil {
				return err
			}
			if !found {
				return fmt.Errorf("no audit event or durable decision recorded for %s@%s in %s", pkg, ver, *dataDir)
			}
			entries = append(entries, entry)
		}
	} else {
		selected := selectLastExplainEvents(events)
		if len(selected) == 0 {
			return fmt.Errorf("no audit decisions recorded in %s", *dataDir)
		}
		for _, ev := range selected {
			entries = append(entries, buildExplainFromEvent(st, lfGraph, ev))
		}
	}

	rep := explainReport{
		DouseVersion: version,
		DataDir:      *dataDir,
		Entries:      entries,
	}
	if *jsonOut {
		return writePrettyJSON(stdout, rep)
	}
	printExplainReport(stdout, rep)
	return nil
}

func loadOptionalLockfileGraph(lockfilePath string) *lockdiff.Graph {
	if strings.TrimSpace(lockfilePath) == "" {
		return nil
	}
	raw, err := os.ReadFile(lockfilePath)
	if err != nil {
		return nil
	}
	lf, err := lockdiff.ParseNamedLockfile(lockfilePath, raw)
	if err != nil {
		return nil
	}
	return lf.Graph
}

func lookupPackageByReviewID(st *store.Store, events []model.AuditEvent, reviewID string) (pkg, ver string, found bool, err error) {
	want := strings.ToLower(strings.TrimSpace(reviewID))
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Package == "" || ev.NewVersion == "" || ev.Decision == model.DecisionMalwareMarkCleared {
			continue
		}
		if model.MatchReviewID(ev.Package, ev.NewVersion, ev.SHA512, want) {
			return ev.Package, ev.NewVersion, true, nil
		}
	}
	decisions, err := st.ListDecisions()
	if err != nil {
		return "", "", false, err
	}
	for _, rec := range decisions {
		if model.MatchReviewID(rec.Package, rec.Version, rec.SHA512, want) {
			return rec.Package, rec.Version, true, nil
		}
	}
	return "", "", false, nil
}

func findLastAdmittedVersion(st *store.Store, pkg, excludeVer string) string {
	decisions, err := st.ListDecisions()
	if err != nil {
		return ""
	}
	var best model.DecisionRecord
	found := false
	for _, rec := range decisions {
		if rec.Package != pkg || rec.Version == excludeVer || !rec.State.IsTrustedBaseline() || rec.HasMalwareAdvisory() {
			continue
		}
		if !found || rec.UpdatedAt.After(best.UpdatedAt) {
			best = rec
			found = true
		}
	}
	if !found {
		return ""
	}
	return best.Version
}

func buildExplainForPackage(st *store.Store, events []model.AuditEvent, graph *lockdiff.Graph, pkg, ver string) (explainEntry, bool, error) {
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Package == pkg && ev.NewVersion == ver && ev.Decision != model.DecisionMalwareMarkCleared {
			return buildExplainFromEvent(st, graph, ev), true, nil
		}
	}
	rec, err := st.GetDecision(pkg, ver)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return explainEntry{}, false, nil
		}
		return explainEntry{}, false, err
	}
	if rec == nil {
		return explainEntry{}, false, nil
	}
	dec := decisionKindFromTrustState(rec.State, rec.Quarantined)
	ev := model.AuditEvent{
		Timestamp:         rec.UpdatedAt,
		Package:           rec.Package,
		NewVersion:        rec.Version,
		SHA512:            rec.SHA512,
		BaselineSource:    rec.BaselineSource,
		Decision:          dec,
		Reason:            rec.Reason,
		MalwareAdvisories: rec.MalwareAdvisories,
		MalwareOmitted:    rec.MalwareOmitted,
		ApprovalSource:    rec.ApprovalSource,
	}
	return buildExplainFromEvent(st, graph, ev), true, nil
}

func decisionKindFromTrustState(state model.TrustState, quarantined bool) model.DecisionKind {
	if quarantined || state == model.TrustQuarantined || state == model.TrustRevoked {
		return model.DecisionQuarantine
	}
	switch state {
	case model.TrustApproved:
		return model.DecisionAllowApproved
	case model.TrustWarned:
		return model.DecisionAllowWarn
	default:
		return model.DecisionAllowFastLane
	}
}

// selectLastExplainEvents returns the latest notable decision burst:
//  1. If any QUARANTINE exists, return distinct quarantined pkg@ver events
//     within explainBurstWindow of the latest QUARANTINE (up to maxExplainEntries).
//  2. Else if any ALLOW_WARN exists, return distinct warned pkg@ver events
//     within explainBurstWindow of the latest ALLOW_WARN (up to maxExplainEntries).
//  3. Else return the single most recent non-meta audit event.
func selectLastExplainEvents(events []model.AuditEvent) []model.AuditEvent {
	var filtered []model.AuditEvent
	for _, ev := range events {
		if ev.Package == "" || ev.NewVersion == "" || ev.Decision == model.DecisionMalwareMarkCleared {
			continue
		}
		filtered = append(filtered, ev)
	}
	if len(filtered) == 0 {
		return nil
	}

	for _, target := range []model.DecisionKind{model.DecisionQuarantine, model.DecisionAllowWarn} {
		lastIdx := -1
		for i := len(filtered) - 1; i >= 0; i-- {
			if filtered[i].Decision == target {
				lastIdx = i
				break
			}
		}
		if lastIdx < 0 {
			continue
		}
		anchorTime := filtered[lastIdx].Timestamp
		seen := make(map[string]bool)
		var out []model.AuditEvent
		for i := lastIdx; i >= 0 && len(out) < maxExplainEntries; i-- {
			ev := filtered[i]
			if ev.Decision != target {
				continue
			}
			if !anchorTime.IsZero() && !ev.Timestamp.IsZero() && anchorTime.Sub(ev.Timestamp) > explainBurstWindow {
				break
			}
			key := ev.Package + "@" + ev.NewVersion
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ev)
		}
		slices.Reverse(out)
		return out
	}

	return []model.AuditEvent{filtered[len(filtered)-1]}
}

func buildExplainFromEvent(st *store.Store, graph *lockdiff.Graph, ev model.AuditEvent) explainEntry {
	entry := explainEntry{
		Package:                   ev.Package,
		Version:                   ev.NewVersion,
		Decision:                  ev.Decision,
		RecordedAt:                ev.Timestamp,
		CacheHit:                  ev.CacheHit,
		LatencyMs:                 ev.LatencyMs,
		PrevVersion:               ev.PrevVersion,
		BaselineSource:            ev.BaselineSource,
		BaselineSHA512:            ev.BaselineSHA512,
		BaselineOSVStatus:         ev.BaselineOSVStatus,
		OSVStatus:                 ev.OSVStatus,
		MalwareAdvisories:         append([]string(nil), ev.MalwareAdvisories...),
		MalwareOmitted:            ev.MalwareOmitted,
		MalwareOnRecord:           append([]string(nil), ev.MalwareOnRecord...),
		OnRecordOmitted:           ev.OnRecordOmitted,
		NewVersionCVEs:            append([]string(nil), ev.NewVersionCVEs...),
		NewCVEsOmitted:            ev.NewCVEsOmitted,
		SHA512:                    ev.SHA512,
		Reason:                    ev.Reason,
		AddedCaps:                 append([]string(nil), ev.AddedCaps...),
		FlowBaseline:              ev.FlowBaseline,
		FlowFindings:              append([]string(nil), ev.FlowFindings...),
		AddedRegistryDependencies: append([]string(nil), ev.AddedRegistryDependencies...),
		YoungDependencies:         append([]string(nil), ev.YoungDependencies...),
		UnimportedDependencies:    append([]string(nil), ev.UnimportedDependencies...),
		UnverifiedDependencies:    append([]string(nil), ev.UnverifiedDependencies...),
		ApprovalStatus:            "none",
		ApprovalSource:            ev.ApprovalSource,
	}

	if rec, err := st.GetDecision(ev.Package, ev.NewVersion); err == nil && rec != nil {
		if entry.SHA512 == "" && rec.SHA512 != "" {
			entry.SHA512 = rec.SHA512
		}
		if len(entry.MalwareAdvisories) == 0 && entry.MalwareOmitted == 0 &&
			len(entry.MalwareOnRecord) == 0 && entry.OnRecordOmitted == 0 && rec.HasMalwareAdvisory() {
			entry.MalwareOnRecord = append([]string(nil), rec.MalwareAdvisories...)
			entry.OnRecordOmitted = rec.MalwareOmitted
		}
	}
	entry.ReviewID = model.ReviewID(entry.Package, entry.Version, entry.SHA512)
	entry.LastAdmittedVersion = findLastAdmittedVersion(st, entry.Package, entry.Version)
	if graph != nil {
		entry.DependencyPaths, entry.Workspaces = graph.TracePaths(entry.Package, entry.Version, 3)
	}

	if entry.ApprovalSource != "" {
		entry.ApprovalStatus = "project approval in " + entry.ApprovalSource
	}
	if app, err := st.GetApproval(ev.Package, ev.NewVersion); err == nil && app != nil {
		now := time.Now().UTC()
		var local string
		if app.IsExpired(now) {
			local = fmt.Sprintf("expired (approved by %s, expired %s)", app.ApprovedBy, app.ExpiresAt.Format(time.RFC3339))
		} else if entry.SHA512 != "" && app.SHA512 != entry.SHA512 {
			local = fmt.Sprintf("digest mismatch (approved %s, recorded %s)", shortExplainHash(app.SHA512), shortExplainHash(entry.SHA512))
		} else {
			local = fmt.Sprintf("active (approved by %s)", app.ApprovedBy)
		}
		if entry.ApprovalSource != "" {
			entry.ApprovalStatus += "; local approval " + local
		} else {
			entry.ApprovalStatus = local
		}
	}

	if len(ev.Evidence) > 0 {
		limit := min(len(ev.Evidence), maxExplainEvidence)
		for _, line := range ev.Evidence[:limit] {
			entry.Evidence = append(entry.Evidence, normalizeExplainEvidenceLine(line))
		}
	}
	if len(entry.Evidence) == 0 && entry.SHA512 != "" {
		if fp, err := st.GetFingerprint(entry.SHA512); err == nil && fp != nil && len(fp.Evidence) > 0 {
			wantedCaps := make(map[string]bool, len(entry.AddedCaps))
			for _, c := range entry.AddedCaps {
				wantedCaps[c] = true
			}
			for _, fe := range fp.Evidence {
				if len(wantedCaps) > 0 && !wantedCaps[fe.CapName] {
					continue
				}
				entry.Evidence = append(entry.Evidence, formatExplainEvidence(fe))
				if len(entry.Evidence) >= maxExplainEvidence {
					break
				}
			}
		}
	}

	entry.RootCause, entry.NextStep, entry.ApproveCommand = classifyExplainGuidance(entry)
	return entry
}

// normalizeExplainEvidenceLine strips the redundant npm tarball root wrapper
// ("package/") from leading file:line paths so manifest entries
// ("package.json:1", "binding.gyp:1") and archive source/binary paths
// ("index.js:2", "bin/tool:1") share one consistent package-relative style.
func normalizeExplainEvidenceLine(line string) string {
	const prefix = "package/"
	if !strings.HasPrefix(line, prefix) {
		return line
	}
	rest := line[len(prefix):]
	colon := strings.IndexByte(rest, ':')
	if colon <= 0 || colon+1 >= len(rest) {
		return line
	}
	if rest[colon+1] < '0' || rest[colon+1] > '9' {
		return line
	}
	return rest
}

func formatExplainEvidence(fe model.Evidence) string {
	file := strings.TrimPrefix(fe.File, "package/")
	snip := strings.TrimSpace(fe.Snippet)
	if len(snip) > 90 {
		snip = snip[:90] + "..."
	}
	if snip != "" {
		return fmt.Sprintf("%s:%d [%s] %s: %s", file, fe.Line, fe.CapName, fe.Reason, snip)
	}
	return fmt.Sprintf("%s:%d [%s] %s", file, fe.Line, fe.CapName, fe.Reason)
}

func classifyExplainGuidance(e explainEntry) (rootCause, nextStep, approveCmd string) {
	hasLiveMalware := len(e.MalwareAdvisories) > 0 || e.MalwareOmitted > 0
	hasRecordMalware := len(e.MalwareOnRecord) > 0 || e.OnRecordOmitted > 0
	pkgVer := e.Package + "@" + e.Version

	if hasLiveMalware || hasRecordMalware {
		var ids string
		if hasLiveMalware {
			ids = policy.FormatAdvisoryIDs(e.MalwareAdvisories, e.MalwareOmitted)
		} else {
			ids = policy.FormatAdvisoryIDs(e.MalwareOnRecord, e.OnRecordOmitted)
		}
		if hasLiveMalware {
			return "osv_malware",
				fmt.Sprintf("Do not install %s: OSV lists malware advisory %s. SHA-512 approvals do not override malware advisories; switch to a clean version.", pkgVer, ids),
				""
		}
		return "osv_malware_on_record",
			fmt.Sprintf("Do not install %s: OSV malware advisory %s is on record and OSV did not answer this check. Switch to a clean version, or if OSV has withdrawn the advisory while offline, clear it with `douse clear-malware-mark %s --reason \"...\"`.", pkgVer, ids, pkgVer),
			""
	}

	lowerReason := strings.ToLower(e.Reason)
	if strings.Contains(lowerReason, "matches policy blocklist") {
		return "policy_blocklist",
			fmt.Sprintf("%s is blocked by your local policy blocklist. Update your policy file if this package should be permitted.", pkgVer),
			""
	}

	switch e.Decision {
	case model.DecisionQuarantine:
		cmd := fmt.Sprintf("douse approve %s", pkgVer)
		if e.SHA512 != "" {
			cmd = fmt.Sprintf("douse approve %s --sha512 %s", pkgVer, e.SHA512)
		}
		switch {
		case strings.Contains(lowerReason, "native or webassembly binary") || strings.Contains(lowerReason, "precompiled native binary"):
			return "native_binary",
				fmt.Sprintf("Verify that the native/WASM binary change in %s is an expected upstream release, then run `douse approve %s` (or pass `--sha512` explicitly) and retry.", pkgVer, pkgVer),
				cmd
		case strings.Contains(lowerReason, "flowdiff:"):
			return "flow_diff",
				fmt.Sprintf("Review the newly introduced destination(s) in %s. If expected, allowlist the host in policy.json or run `douse approve %s` and retry.", pkgVer, pkgVer),
				cmd
		case strings.Contains(lowerReason, "install lifecycle") || strings.Contains(lowerReason, "phantom gyp"):
			return "install_hook",
				fmt.Sprintf("Inspect the install script or binding.gyp change in %s before approving. If expected, run `douse approve %s` and retry.", pkgVer, pkgVer),
				cmd
		case strings.Contains(lowerReason, "slopsquatting"):
			return "slopsquatting",
				fmt.Sprintf("Double-check the spelling of %q (possible typosquat/slopsquat). If you genuinely intended this package, run `douse approve %s`.", e.Package, pkgVer),
				cmd
		default:
			return "policy_capability_delta",
				fmt.Sprintf("Inspect the capability change in %s. If the change is expected, run `douse approve %s` (or pin the exact digest with `--sha512`) and retry.", pkgVer, pkgVer),
				cmd
		}

	case model.DecisionAllowWarn:
		if e.OSVStatus == model.OSVUnavailable {
			return "warn_osv_unavailable",
				fmt.Sprintf("%s installed with a warning while OSV was unavailable. Verify network access to api.osv.dev and review the capability delta; warned versions do not become trusted baselines automatically.", pkgVer),
				""
		}
		return "policy_warning",
			fmt.Sprintf("%s was allowed with a warning. Review the added capability or dependency signal; warned versions do not promote to trusted baselines unless explicitly approved (`douse approve %s`).", pkgVer, pkgVer),
			""

	case model.DecisionAllowApproved:
		if e.ApprovalSource != "" {
			return "project_approved",
				fmt.Sprintf("%s was allowed by the project approval in %s. To withdraw it, run `douse approvals revoke %s` in a change of its own: checks stop honoring the approval once that change is on the revision they trust.", pkgVer, e.ApprovalSource, pkgVer),
				""
		}
		return "approved",
			fmt.Sprintf("%s was allowed via an explicit SHA-512 approval. Use `douse revoke %s` to remove the approval.", pkgVer, pkgVer),
			""

	default:
		if e.OSVStatus == model.OSVUnavailable {
			return "fast_lane_osv_unavailable",
				fmt.Sprintf("%s passed static capability checks, but OSV was unavailable during this check. Verify connectivity to api.osv.dev (or use `--osv-fail-mode closed` in CI).", pkgVer),
				""
		}
		return "fast_lane",
			fmt.Sprintf("%s passed Douse checks with no action required.", pkgVer),
			""
	}
}

func printExplainReport(w io.Writer, rep explainReport) {
	fmt.Fprintf(w, "douse explain (%s | data-dir=%s)\n", rep.DouseVersion, rep.DataDir)
	for i, e := range rep.Entries {
		if i > 0 {
			fmt.Fprintln(w, strings.Repeat("-", 64))
		}
		fmt.Fprintf(w, "Package:    %s@%s\n", e.Package, e.Version)
		if e.ReviewID != "" {
			fmt.Fprintf(w, "Review ID:  %s\n", e.ReviewID)
		}
		fmt.Fprintf(w, "Decision:   %s\n", e.Decision)
		if !e.RecordedAt.IsZero() {
			fmt.Fprintf(w, "Recorded:   %s (cache_hit=%v, latency=%.2fms)\n", e.RecordedAt.UTC().Format(time.RFC3339), e.CacheHit, e.LatencyMs)
		}
		if len(e.DependencyPaths) > 0 {
			for i, p := range e.DependencyPaths {
				if i == 0 {
					fmt.Fprintf(w, "Dep Path:   %s\n", p)
				} else {
					fmt.Fprintf(w, "            %s\n", p)
				}
			}
		}
		if len(e.Workspaces) > 0 {
			fmt.Fprintf(w, "Workspaces: %s\n", strings.Join(e.Workspaces, ", "))
		}
		baseline := "none"
		if e.PrevVersion != "" {
			baseline = e.PrevVersion
		}
		source := e.BaselineSource
		if source == "" {
			source = "none"
		}
		if e.BaselineOSVStatus != "" {
			fmt.Fprintf(w, "Baseline:   %s (source=%s, baseline_osv=%s)\n", baseline, source, e.BaselineOSVStatus)
		} else {
			fmt.Fprintf(w, "Baseline:   %s (source=%s)\n", baseline, source)
		}
		if e.LastAdmittedVersion != "" {
			fmt.Fprintf(w, "Prior Local:%s (previously admitted locally; historical baseline only, not proof of current safety)\n", " "+e.LastAdmittedVersion)
		}
		osvSummary := string(e.OSVStatus)
		if osvSummary == "" {
			osvSummary = "not recorded"
		}
		if len(e.MalwareAdvisories) > 0 || e.MalwareOmitted > 0 {
			osvSummary += "; MALWARE: " + policy.FormatAdvisoryIDs(e.MalwareAdvisories, e.MalwareOmitted)
		} else if len(e.MalwareOnRecord) > 0 || e.OnRecordOmitted > 0 {
			osvSummary += "; MALWARE ON RECORD: " + policy.FormatAdvisoryIDs(e.MalwareOnRecord, e.OnRecordOmitted)
		}
		if len(e.NewVersionCVEs) > 0 || e.NewCVEsOmitted > 0 {
			osvSummary += "; CVEs: " + policy.FormatAdvisoryIDs(e.NewVersionCVEs, e.NewCVEsOmitted)
		}
		fmt.Fprintf(w, "OSV Check:  %s\n", osvSummary)
		if e.SHA512 != "" {
			fmt.Fprintf(w, "SHA-512:    %s\n", e.SHA512)
		}
		fmt.Fprintf(w, "Reason:     %s\n", e.Reason)
		if len(e.AddedCaps) > 0 {
			fmt.Fprintf(w, "Added Caps: %s\n", strings.Join(e.AddedCaps, ", "))
		}
		if e.FlowBaseline != "" || len(e.FlowFindings) > 0 {
			fmt.Fprintf(w, "Flow Diff:  baseline=%s findings=%d\n", e.FlowBaseline, len(e.FlowFindings))
			for _, ff := range e.FlowFindings {
				fmt.Fprintf(w, "  - %s\n", ff)
			}
		}
		if len(e.YoungDependencies) > 0 {
			fmt.Fprintf(w, "Young Deps: %s\n", strings.Join(e.YoungDependencies, ", "))
		}
		if len(e.UnimportedDependencies) > 0 {
			fmt.Fprintf(w, "Unimported: %s\n", strings.Join(e.UnimportedDependencies, ", "))
		}
		if len(e.Evidence) > 0 {
			fmt.Fprintln(w, "Evidence:")
			for _, line := range e.Evidence {
				fmt.Fprintf(w, "  - %s\n", sanitizeExplainTerminalLine(line))
			}
		}
		fmt.Fprintf(w, "Approval:   %s\n", e.ApprovalStatus)
		fmt.Fprintf(w, "Next Step:  %s\n", e.NextStep)
		if e.ApproveCommand != "" {
			fmt.Fprintf(w, "Pin Digest: %s\n", e.ApproveCommand)
		}
	}
}

func isUnsafeTerminalRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

func sanitizeExplainTerminalLine(s string) string {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || isUnsafeTerminalRune(r) {
			var b strings.Builder
			b.Grow(len(s) + 8)
			b.WriteString(s[:i])
			for j := i; j < len(s); {
				cr, csize := utf8.DecodeRuneInString(s[j:])
				if cr == utf8.RuneError && csize == 1 {
					fmt.Fprintf(&b, `\x%02x`, s[j])
					j++
				} else if isUnsafeTerminalRune(cr) {
					if cr <= 0xff {
						fmt.Fprintf(&b, `\x%02x`, cr)
					} else {
						fmt.Fprintf(&b, `\u%04x`, cr)
					}
					j += csize
				} else {
					b.WriteRune(cr)
					j += csize
				}
			}
			return b.String()
		}
		i += size
	}
	return s
}

func shortExplainHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:16] + "..."
}
