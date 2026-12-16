package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/store"
)

func runScan(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockfilePath := fs.String("lockfile", "", "lockfile to monitor: npm-shrinkwrap.json, package-lock.json, or pnpm-lock.yaml (default npm-shrinkwrap.json, else package-lock.json, else pnpm-lock.yaml)")
	enableOSV := fs.Bool("osv", true, "query OSV /v1/querybatch for newly disclosed malware (MAL-*) and CVE advisories")
	osvURL := fs.String("osv-url", osv.DefaultBaseURL, "OSV API base URL")
	osvTimeout := fs.Duration("osv-timeout", 15*time.Second, "per-request timeout for OSV batch and hydration queries")
	osvFailMode := fs.String("osv-fail-mode", string(proxy.FailClosed), "OSV failure policy for scan (closed|open): closed exits non-zero when OSV cannot be reached so scheduled jobs do not falsely report clean")
	osvIncludePrivate := fs.Bool("osv-include-private", false, "allow sending private or unknown-origin package names and versions to the public api.osv.dev service (custom --osv-url endpoints always query all packages)")
	failOnCVE := fs.Bool("fail-on-cve", false, "exit non-zero on CVE/GHSA vulnerability advisories in addition to malware and local quarantines")
	dataDir := fs.String("data-dir", defaultDataDir, "optional douse data directory to also check durable malware marks and quarantines")
	jsonOut := fs.Bool("json", false, "output structured JSON scan report")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 report")
	markdownOut := fs.Bool("markdown", false, "output GitHub issue-ready Markdown report with stable update marker")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return operationalExitError(err)
	}
	if len(pos) > 1 {
		return operationalExitError(errors.New("usage: douse scan [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode closed|open] [--osv-include-private=false] [--fail-on-cve=false] [--data-dir ~/.douse] [--json|--sarif|--markdown]"))
	}
	explicitLockfile := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "lockfile" {
			explicitLockfile = true
		}
	})
	if len(pos) == 1 && strings.TrimSpace(pos[0]) != "" {
		*lockfilePath = strings.TrimSpace(pos[0])
		explicitLockfile = true
	}
	if strings.TrimSpace(*lockfilePath) == "" {
		*lockfilePath = defaultProjectLockfile(".")
	} else if explicitLockfile {
		if err := checkShrinkwrapShadowingOnDisk(*lockfilePath); err != nil {
			return operationalExitError(err)
		}
	}

	explicitDataDir := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "data-dir" {
			explicitDataDir = true
		}
	})

	outFormats := 0
	if *jsonOut {
		outFormats++
	}
	if *sarifOut {
		outFormats++
	}
	if *markdownOut {
		outFormats++
	}
	if outFormats > 1 {
		return operationalExitError(errors.New("--json, --sarif, and --markdown are mutually exclusive"))
	}

	var mode proxy.FailMode
	switch strings.ToLower(strings.TrimSpace(*osvFailMode)) {
	case "", string(proxy.FailClosed):
		mode = proxy.FailClosed
	case string(proxy.FailOpen):
		mode = proxy.FailOpen
	default:
		return operationalExitError(fmt.Errorf("--osv-fail-mode must be closed or open (got %q)", *osvFailMode))
	}

	raw, err := os.ReadFile(*lockfilePath)
	if err != nil {
		return operationalExitError(fmt.Errorf("read lockfile %s: %w", *lockfilePath, err))
	}
	lf, err := lockdiff.ParseNamedLockfile(*lockfilePath, raw)
	if err != nil {
		return operationalExitError(fmt.Errorf("parse lockfile %s: %w", *lockfilePath, err))
	}

	var osvClient *osv.Client
	if *enableOSV {
		osvClient = osv.NewClient(osv.Options{
			BaseURL: *osvURL,
			Timeout: *osvTimeout,
		})
	}

	var st *store.Store
	localStoreStatus := "not_found"
	trimmedDataDir := strings.TrimSpace(*dataDir)
	if trimmedDataDir == "" {
		localStoreStatus = "disabled"
	} else {
		info, statErr := os.Stat(trimmedDataDir)
		switch {
		case statErr == nil && !info.IsDir():
			return operationalExitError(fmt.Errorf("data dir %s is not a directory", trimmedDataDir))
		case statErr == nil:
			opened, openErr := store.New(trimmedDataDir)
			if openErr != nil {
				return operationalExitError(fmt.Errorf("open data dir %s: %w", trimmedDataDir, openErr))
			}
			st = opened
			localStoreStatus = "checked"
		case explicitDataDir:
			return operationalExitError(fmt.Errorf("data dir %s: %w", trimmedDataDir, statErr))
		case !errors.Is(statErr, os.ErrNotExist):
			return operationalExitError(fmt.Errorf("stat default data dir %s: %w", trimmedDataDir, statErr))
		default:
			localStoreStatus = "not_found"
		}
	}

	if osvClient == nil && st == nil {
		return operationalExitError(errors.New("no advisory sources active (--osv=false and no local douse store available); enable --osv=true or pass an existing --data-dir"))
	}

	rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath:      *lockfilePath,
		OSVClient:         osvClient,
		OSVFailClosed:     mode == proxy.FailClosed,
		OSVPublicService:  lockdiff.IsPublicOSVEndpoint(*osvURL),
		OSVIncludePrivate: *osvIncludePrivate,
		Store:             st,
		LocalStoreStatus:  localStoreStatus,
		FailOnCVE:         *failOnCVE,
	})
	if err != nil {
		return operationalExitError(err)
	}

	switch {
	case *sarifOut:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(lockdiff.ScanToSARIF(version, rep)); err != nil {
			return operationalExitError(err)
		}
	case *jsonOut:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return operationalExitError(err)
		}
	case *markdownOut:
		fmt.Fprint(stdout, lockdiff.ScanToMarkdown(version, rep))
	default:
		printScanReport(stdout, rep)
	}

	if rep.BlockingCount > 0 {
		return exitCodeError{code: 1}
	}
	if rep.NoAdvisoryCoverage() || (rep.OSVEnabled && rep.OSVUnavailable && mode == proxy.FailClosed) {
		return exitCodeError{code: 2}
	}
	return nil
}

func printScanReport(w io.Writer, rep *lockdiff.ScanReport) {
	fmt.Fprintf(w, "douse scan (%s): %s\n", version, rep.Lockfile)
	fmt.Fprintf(w, "Sources: osv=%s | local_store=%s\n", lockdiff.ReportOSVStatus(rep), lockdiff.ReportLocalStoreStatus(rep))
	fmt.Fprintf(w, "Found %d unique locked package-version(s) | malware=%d local_quarantined=%d cves=%d blocking=%d",
		rep.TotalPackages, rep.MalwareCount, rep.LocalQuarantineCount, rep.CVECount, rep.BlockingCount)
	if rep.IntegrityConflictCount > 0 {
		fmt.Fprintf(w, " integrity_conflicts=%d", rep.IntegrityConflictCount)
	}
	fmt.Fprintln(w)
	if skipped := rep.OSVSkippedPrivate + rep.OSVSkippedUnknown; skipped > 0 {
		fmt.Fprintf(w, "Note: Excluded %d package(s) from public OSV (private=%d, unknown_origin=%d); pass --osv-include-private or configure --osv-url to query them.\n",
			skipped, rep.OSVSkippedPrivate, rep.OSVSkippedUnknown)
	}
	if rep.OSVUnavailable {
		fmt.Fprintf(w, "WARNING: OSV lookup incomplete (%s)\n", rep.OSVError)
	}
	if len(rep.AffectedWorkspaces) > 0 {
		fmt.Fprintf(w, "Affected workspaces: %s\n", strings.Join(rep.AffectedWorkspaces, ", "))
	}
	if len(rep.Findings) == 0 {
		switch {
		case rep.OSVUnavailable:
			fmt.Fprintln(w, "No local findings recorded; re-run once OSV is reachable.")
		case rep.NoAdvisoryCoverage():
			fmt.Fprintln(w, "No advisory sources covered this lockfile. Configure an approved advisory endpoint or a local store.")
		case rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0:
			fmt.Fprintln(w, "No findings in checked sources. Live advisory coverage is incomplete.")
		case !rep.OSVEnabled:
			fmt.Fprintln(w, "No local quarantines or recorded malware marks found (live OSV lookup disabled).")
		case lockdiff.ReportLocalStoreStatus(rep) != "checked":
			fmt.Fprintln(w, "All clear: no OSV malware advisories or CVEs found (no local douse store checked).")
		default:
			fmt.Fprintln(w, "All clear: no OSV malware advisories, CVEs, or local quarantines found.")
		}
		return
	}

	fmt.Fprintln(w)
	for _, f := range rep.Findings {
		ridTag := ""
		if f.ReviewID != "" {
			ridTag = " [" + f.ReviewID + "]"
		}
		status := "INFO"
		if f.Blocking {
			status = "BLOCK"
		}
		fmt.Fprintf(w, "  %-5s %-11s %s@%s%s\n", status, f.Severity, f.Package, f.Version, ridTag)
		fmt.Fprintf(w, "        %s\n", f.Summary)
		if len(f.DependencyPaths) > 0 {
			fmt.Fprintf(w, "        via: %s\n", f.DependencyPaths[0])
			if len(f.DependencyPaths) > 1 {
				fmt.Fprintf(w, "        (+%d more dependency path(s))\n", len(f.DependencyPaths)-1)
			}
		}
	}
}
