package lockdiff

import (
	"fmt"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/model"
)

// MarkdownCommentMarker is embedded at the top of ToMarkdown output so GitHub
// Actions workflows can update one PR comment in place instead of posting
// duplicate comments on every push.
const MarkdownCommentMarker = "<!-- douse-lockdiff-comment -->"

// ToMarkdown renders a reviewer-first PR comment summary: leads with blocking
// changes and affected workspaces, surfaces warnings and optional policy dry-run
// impact, and collapses clean allowed changes into a <details> block.
func ToMarkdown(douseVersion string, rep *Report) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(MarkdownCommentMarker + "\n")

	statusBadge := "Passed"
	switch {
	case rep.HasSecurityBlockingFindings():
		statusBadge = fmt.Sprintf("Blocked (%d quarantined", rep.Quarantined)
		if rep.Errors > 0 {
			statusBadge += fmt.Sprintf(", %d error(s)", rep.Errors)
		}
		statusBadge += ")"
	case rep.OperationalErrors > 0:
		statusBadge = fmt.Sprintf("Incomplete (%d operational error(s))", rep.OperationalErrors)
	case !rep.Passed && rep.OSVFailClosed && rep.OSVUnavailableCount > 0:
		statusBadge = fmt.Sprintf("Incomplete (OSV unavailable for %d change(s))", rep.OSVUnavailableCount)
	case rep.Quarantined > 0 || rep.Errors > 0:
		statusBadge = fmt.Sprintf("Blocked (%d quarantined", rep.Quarantined)
		if rep.Errors > 0 {
			statusBadge += fmt.Sprintf(", %d error(s)", rep.Errors)
		}
		statusBadge += ")"
	case rep.Warned > 0:
		statusBadge = fmt.Sprintf("Passed with %d warning(s)", rep.Warned)
		if rep.OSVUnavailableCount > 0 || rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0 {
			statusBadge += " (OSV incomplete)"
		}
	case rep.OSVUnavailableCount > 0 || rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0:
		statusBadge = "Passed (OSV incomplete)"
	}

	osvLabel := rep.OSVStatus
	if osvLabel == "" {
		if rep.OSVEnabled {
			osvLabel = "checked"
		} else {
			osvLabel = "disabled"
		}
	}

	fmt.Fprintf(&b, "## Douse Lockfile Review: %s\n\n", statusBadge)
	fmt.Fprintf(&b, "`douse %s` · mode: `%s` · profile: `%s` · flow-diff: `%s` · osv: `%s`  \n",
		douseVersion, rep.Mode, rep.Profile, rep.FlowDiff, osvLabel)
	if rep.Policy != nil {
		fmt.Fprintf(&b, "Policy: `%s` · sha256: `%s`  \n", escapeMDInline(rep.Policy.String()), rep.Policy.SHA256)
	}
	fmt.Fprintf(&b, "Diff: `%s` → `%s` · **%d changed** (%d added, %d upgraded, %d downgraded, %d integrity mutations, %d removed)\n\n",
		escapeMDInline(rep.BaseLockfile), escapeMDInline(rep.HeadLockfile),
		rep.TotalChanged, rep.Added, rep.Upgraded, rep.Downgraded, rep.IntegrityMutations, rep.Removed)

	if rep.OSVUnavailableCount > 0 {
		fmt.Fprintf(&b, "> **Warning:** OSV advisory lookup was unavailable for **%d** change(s). Pass `--osv-fail-mode closed` to require live OSV completion at the PR gate.\n\n",
			rep.OSVUnavailableCount)
	}
	if rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0 {
		fmt.Fprintf(&b, "> **Note:** Public OSV exclusions by change (private=%d, unknown_origin=%d). Pass `--osv-include-private` or point `--osv-url` at an approved advisory endpoint to query them.\n\n",
			rep.OSVSkippedPrivate, rep.OSVSkippedUnknown)
	}

	writeMarkdownProjectApprovals(&b, rep.ProjectApprovals)

	if len(rep.Items) == 0 {
		b.WriteString("No transitive dependency changes detected.\n")
		return b.String()
	}

	var blocked, warned, allowed []ItemResult
	for _, it := range rep.Items {
		switch {
		case it.Decision == model.DecisionQuarantine || it.Error != "":
			blocked = append(blocked, it)
		case it.Decision == model.DecisionAllowWarn:
			warned = append(warned, it)
		default:
			allowed = append(allowed, it)
		}
	}

	if len(blocked) > 0 {
		fmt.Fprintf(&b, "### Blocking Changes (%d)\n\n", len(blocked))
		writeMarkdownItemTable(&b, blocked)
		b.WriteString("\n**Next steps:**\n")
		for _, it := range blocked {
			pkgVer := it.Change.Package + "@" + it.Change.NextVersion
			if hasMalwarePolicyResult(it.PolicyResult) {
				fmt.Fprintf(&b, "- `%s` (`%s`): **OSV malware advisory**. Do not install or approve; switch to a clean version.\n",
					escapeMDInline(pkgVer), it.ReviewID)
			} else if it.Error != "" {
				fmt.Fprintf(&b, "- `%s`: resolve fetch/verification error (`%s`) and re-run.\n",
					escapeMDInline(pkgVer), escapeMDInline(it.Error))
			} else if step := projectApprovalStep(rep.ProjectApprovals, it); step != "" {
				fmt.Fprintf(&b, "- `%s`: %s\n", escapeMDInline(pkgVer), step)
			} else if it.ReviewID != "" {
				fmt.Fprintf(&b, "- `%s` (`%s`): inspect with `douse explain %s`; if expected, approve with `douse approve %s`.\n",
					escapeMDInline(pkgVer), it.ReviewID, it.ReviewID, it.ReviewID)
			} else {
				fmt.Fprintf(&b, "- `%s`: inspect the capability delta before approving (`douse approve %s`).\n",
					escapeMDInline(pkgVer), escapeMDInline(pkgVer))
			}
		}
		b.WriteString("\n")
	}

	if len(warned) > 0 {
		fmt.Fprintf(&b, "### Warnings (%d)\n\n", len(warned))
		writeMarkdownItemTable(&b, warned)
		b.WriteString("\n")
	}

	if cmp := rep.PolicyComparison; cmp != nil {
		fmt.Fprintf(&b, "### Policy Dry-Run Impact (`%s` → `%s`)\n\n", cmp.BaseProfile, cmp.CompareProfile)
		if len(cmp.NewlyQuarantined) == 0 && len(cmp.NewlyWarned) == 0 && len(cmp.NewlyAllowed) == 0 {
			fmt.Fprintf(&b, "No verdict changes between `%s` and `%s` on this diff.\n\n", cmp.BaseProfile, cmp.CompareProfile)
		} else {
			if len(cmp.NewlyQuarantined) > 0 {
				wsNote := ""
				if len(cmp.AffectedWorkspaces) > 0 {
					wsNote = fmt.Sprintf(" affecting workspace(s): `%s`", strings.Join(cmp.AffectedWorkspaces, "`, `"))
				}
				fmt.Fprintf(&b, "- **%d package(s) would acquire a new block**%s:\n", len(cmp.NewlyQuarantined), wsNote)
				for _, d := range cmp.NewlyQuarantined {
					pathNote := ""
					if len(d.DependencyPaths) > 0 {
						pathNote = " (`" + escapeMDInline(d.DependencyPaths[0]) + "`)"
					}
					fmt.Fprintf(&b, "  - `%s@%s` (`%s` → `%s`)%s: %s\n",
						escapeMDInline(d.Package), escapeMDInline(d.Version), d.BaseDecision, d.CompareDecision, pathNote, escapeMDCell(d.CompareReason))
				}
			}
			if len(cmp.NewlyWarned) > 0 {
				fmt.Fprintf(&b, "- **%d package(s) would acquire a new warning** under `%s`.\n", len(cmp.NewlyWarned), cmp.CompareProfile)
			}
			if len(cmp.NewlyAllowed) > 0 {
				fmt.Fprintf(&b, "- **%d package(s) would become allowed** under `%s`.\n", len(cmp.NewlyAllowed), cmp.CompareProfile)
			}
			b.WriteString("\n")
		}
	}

	if len(allowed) > 0 {
		fmt.Fprintf(&b, "<details>\n<summary>Allowed changes (%d)</summary>\n\n", len(allowed))
		writeMarkdownItemTable(&b, allowed)
		b.WriteString("\n</details>\n")
	}

	return b.String()
}

// writeMarkdownProjectApprovals says where the approvals the check honored
// come from, and lists the approvals that only the change under review
// holds, which a reviewer approves by merging the change.
func writeMarkdownProjectApprovals(b *strings.Builder, sum *approvals.Summary) {
	if sum == nil || (!sum.Found && len(sum.Pending) == 0) {
		return
	}
	b.WriteString("### Project Approvals\n\n")
	if sum.Found {
		fmt.Fprintf(b, "Honored from `%s`: %d approval(s), %d expired.\n\n", escapeMDInline(sum.Source), sum.Entries, sum.Expired)
	} else {
		fmt.Fprintf(b, "No approvals file at `%s`.\n\n", escapeMDInline(sum.Source))
	}
	if len(sum.Pending) == 0 {
		return
	}
	fmt.Fprintf(b, "This change adds or changes %d approval(s) in `%s`. Review them: they apply only once they are on `%s`.\n\n",
		len(sum.Pending), escapeMDInline(sum.PendingSource), escapeMDInline(sum.Source))
	b.WriteString("| Package | SHA-512 | Approved by | Expires | Reason |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, e := range sum.Pending {
		reason := markdownCode(e.Reason)
		if e.Reference != "" {
			reason += " (" + markdownCode(e.Reference) + ")"
		}
		fmt.Fprintf(b, "| `%s@%s` | `%s` | %s | %s | %s |\n",
			escapeMDCell(e.Package), escapeMDCell(e.Version), shortDigest(e.SHA512), markdownCode(e.ApprovedBy),
			e.ExpiresAt.UTC().Format(time.RFC3339), reason)
	}
	b.WriteString("\n")
}

// markdownCode renders text that the change under review wrote, such as the
// reason of an approval it adds, as code in a table cell, so that no
// markdown or HTML in it is rendered in the report.
func markdownCode(s string) string {
	return "`" + escapeMDCell(escapeMDInline(s)) + "`"
}

// projectApprovalStep is the next step for a blocked release when project
// approvals are read: a release that this change approves waits for that
// approval to be merged, and one that an approval could allow is approved
// in a reviewed change. It is empty for a release that no approval can
// allow: one that the blocklist names, one with a finding about the
// lockfile itself, or one whose digest the lockfile does not pin.
func projectApprovalStep(sum *approvals.Summary, it ItemResult) string {
	c := it.Change
	if sum == nil || c.NextSHA512 == "" || c.Kind == ChangeIntegrityMutation || c.NonRegistry ||
		(it.PolicyResult != nil && strings.Contains(it.PolicyResult.Reason, "matches policy blocklist")) {
		return ""
	}
	for _, e := range sum.Pending {
		if e.Package == c.Package && e.Version == c.NextVersion && e.SHA512 == c.NextSHA512 {
			return fmt.Sprintf("this change approves it in `%s`, which applies once that approval is on `%s`: merge the approval on its own, then re-run this check.",
				escapeMDInline(sum.PendingSource), escapeMDInline(sum.Source))
		}
	}
	cmd := fmt.Sprintf("douse approvals add %s@%s --sha512 %s --reason \"...\"", c.Package, c.NextVersion, c.NextSHA512)
	if sum.Path != approvals.DefaultPath {
		cmd += " --file " + sum.Path
	}
	return fmt.Sprintf("review the change; if expected, approve it for the project in its own reviewed change: `%s`.", escapeMDInline(cmd))
}

func shortDigest(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func writeMarkdownItemTable(b *strings.Builder, items []ItemResult) {
	b.WriteString("| Package | Change | Workspace / Dependency Path | Verdict & Behavior | Review ID |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, it := range items {
		trans := it.Change.NextVersion
		if it.Change.PrevVersion != "" {
			trans = it.Change.PrevVersion + " → " + it.Change.NextVersion
		}
		pathCell := "n/a"
		if len(it.DependencyPaths) > 0 {
			pathCell = "`" + escapeMDCell(it.DependencyPaths[0]) + "`"
			if len(it.DependencyPaths) > 1 {
				pathCell += fmt.Sprintf(" (+%d more)", len(it.DependencyPaths)-1)
			}
		} else if len(it.Workspaces) > 0 {
			pathCell = "`" + escapeMDCell(strings.Join(it.Workspaces, ", ")) + "`"
		}
		detail := it.Reason
		if it.Error != "" {
			detail = "ERROR: " + it.Error
		}
		reviewCell := "n/a"
		if it.ReviewID != "" {
			reviewCell = "`" + it.ReviewID + "`"
		}
		fmt.Fprintf(b, "| `%s` | %s (`%s`) | %s | **%s**: %s | %s |\n",
			escapeMDCell(it.Change.Package),
			it.Change.Kind,
			escapeMDCell(trans),
			pathCell,
			it.Decision,
			escapeMDCell(detail),
			reviewCell,
		)
	}
}

func hasMalwarePolicyResult(dec *model.PolicyDecision) bool {
	if dec == nil {
		return false
	}
	return len(dec.Delta.MalwareAdvisories) > 0 || dec.Delta.MalwareOmitted > 0 ||
		len(dec.Delta.MalwareOnRecord) > 0 || dec.Delta.OnRecordOmitted > 0
}

func escapeMDInline(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "`", "'")
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}
