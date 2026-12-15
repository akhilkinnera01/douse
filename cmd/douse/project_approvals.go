package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
)

// loadProjectApprovals returns the project approvals in the git repository
// that holds dir, as the revision trusted holds them. file is the file's
// path, as locateApprovals takes it. The copy that may not approve anything
// is read from the revision untrusted, or from the working tree when
// untrusted is empty; its entries that the trusted revision does not hold
// are only reported.
func loadProjectApprovals(dir, file, trusted, untrusted string) (*approvals.Project, error) {
	loc, err := locateApprovals(dir, file)
	if err != nil {
		return nil, err
	}
	trustedFile, trustedSrc, err := readApprovalsAt(loc, trusted)
	if err != nil {
		return nil, err
	}
	var (
		headFile *approvals.File
		headSrc  approvals.Source
	)
	if untrusted != "" {
		if headFile, headSrc, err = readApprovalsAt(loc, untrusted); err != nil {
			return nil, err
		}
	} else {
		if headFile, err = readApprovalsFile(loc.diskPath); err != nil {
			return nil, err
		}
		headSrc = approvals.Source{Path: loc.relPath}
	}
	return approvals.NewProject(trustedFile, trustedSrc, headFile, headSrc), nil
}

// lockdiffApprovals returns the project approvals that douse lockdiff
// honors. With --base they are read from --approvals-ref, which defaults to
// the base ref, and the copy of the change under review, at --head or in
// the working tree, is only reported. Without --base they are read only
// when --approvals-ref names a revision. dir is in the repository to read
// them from.
func lockdiffApprovals(flags *flag.FlagSet, dir, file, ref, baseRef, headRef string) (*approvals.Project, error) {
	set := setFlags(flags)
	trusted := ref
	if baseRef != "" && !set["approvals-ref"] {
		trusted = baseRef
	}
	if trusted == "" {
		if file != "" {
			return nil, errors.New("--approvals needs a git revision to read the file from: pass --approvals-ref or --base")
		}
		return nil, nil
	}
	return loadProjectApprovals(dir, file, trusted, headRef)
}

// proxyApprovals returns the project approvals that douse start and douse
// run honor: none unless --approvals-ref names the trusted revision.
func proxyApprovals(file, ref string) (*approvals.Project, error) {
	if ref == "" {
		if file != "" {
			return nil, errors.New("--approvals needs --approvals-ref: douse reads project approvals only from a git revision, so that a change cannot approve its own dependencies")
		}
		return nil, nil
	}
	return loadProjectApprovals(".", file, ref, "")
}

// describeProjectApprovals describes sum in lines for a terminal: the
// approvals honored and where they come from, then the approvals that only
// the untrusted copy holds.
func describeProjectApprovals(sum approvals.Summary) []string {
	var lines []string
	if sum.Found {
		lines = append(lines, fmt.Sprintf("Project approvals: %d in %s, %d expired", sum.Entries, sum.Source, sum.Expired))
	} else {
		lines = append(lines, fmt.Sprintf("Project approvals: none, there is no %s", sum.Source))
	}
	if len(sum.Pending) > 0 {
		lines = append(lines, fmt.Sprintf("  %d approval(s) in %s, not honored until they are in %s:", len(sum.Pending), sum.PendingSource, sum.Source))
		for _, e := range sum.Pending {
			line := fmt.Sprintf("    %s@%s sha512=%s by %s, expires %s: %s", e.Package, e.Version, approvalDigest(e.SHA512), e.ApprovedBy,
				e.ExpiresAt.UTC().Format(time.RFC3339), e.Reason)
			if e.Reference != "" {
				line += " (" + e.Reference + ")"
			}
			lines = append(lines, line)
		}
	}
	return lines
}

// printProjectApprovals prints the project approvals of a lockdiff report,
// when the check read any or the change under review adds some.
func printProjectApprovals(w io.Writer, sum *approvals.Summary) {
	if sum == nil || (!sum.Found && len(sum.Pending) == 0) {
		return
	}
	for _, line := range describeProjectApprovals(*sum) {
		fmt.Fprintln(w, line)
	}
}
