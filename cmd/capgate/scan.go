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

	"github.com/akhilkinnera01/capgate/internal/lockdiff"
	"github.com/akhilkinnera01/capgate/internal/osv"
	"github.com/akhilkinnera01/capgate/internal/proxy"
	"github.com/akhilkinnera01/capgate/internal/store"
)

func runScan(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".capgate"
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockfilePath := fs.String("lockfile", "package-lock.json", "path to package-lock.json to monitor")
	enableOSV := fs.Bool("osv", true, "query OSV /v1/querybatch for newly disclosed malware (MAL-*) and CVE advisories")
	osvURL := fs.String("osv-url", osv.DefaultBaseURL, "OSV API base URL")
	osvTimeout := fs.Duration("osv-timeout", 15*time.Second, "per-request timeout for OSV batch and hydration queries")
	osvFailMode := fs.String("osv-fail-mode", string(proxy.FailClosed), "OSV failure policy for scan (closed|open): closed exits non-zero when OSV cannot be reached so scheduled jobs do not falsely report clean")
	failOnCVE := fs.Bool("fail-on-cve", false, "exit non-zero on CVE/GHSA vulnerability advisories in addition to malware and local quarantines")
	dataDir := fs.String("data-dir", defaultDataDir, "optional capgate data directory to also check durable malware marks and quarantines")
	jsonOut := fs.Bool("json", false, "output structured JSON scan report")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 report")
	markdownOut := fs.Bool("markdown", false, "output GitHub issue-ready Markdown report with stable update marker")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: capgate scan [--lockfile package-lock.json] [--osv=true] [--osv-fail-mode closed|open] [--fail-on-cve=false] [--data-dir ~/.capgate] [--json|--sarif|--markdown]")
	}
	if len(pos) == 1 && strings.TrimSpace(pos[0]) != "" {
		*lockfilePath = strings.TrimSpace(pos[0])
	}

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
		return errors.New("--json, --sarif, and --markdown are mutually exclusive")
	}

	var mode proxy.FailMode
	switch strings.ToLower(strings.TrimSpace(*osvFailMode)) {
	case "", string(proxy.FailClosed):
		mode = proxy.FailClosed
	case string(proxy.FailOpen):
		mode = proxy.FailOpen
	default:
		return fmt.Errorf("--osv-fail-mode must be closed or open (got %q)", *osvFailMode)
	}

	raw, err := os.ReadFile(*lockfilePath)
	if err != nil {
		return fmt.Errorf("read lockfile %s: %w", *lockfilePath, err)
	}
	lf, err := lockdiff.ParseLockfile(raw)
	if err != nil {
		return fmt.Errorf("parse lockfile %s: %w", *lockfilePath, err)
	}

	var osvClient *osv.Client
	if *enableOSV {
		osvClient = osv.NewClient(osv.Options{
			BaseURL: *osvURL,
			Timeout: *osvTimeout,
		})
	}

	var st *store.Store
	if strings.TrimSpace(*dataDir) != "" {
		if info, statErr := os.Stat(*dataDir); statErr == nil && info.IsDir() {
			opened, openErr := store.New(*dataDir)
			if openErr != nil {
				return fmt.Errorf("open data dir %s: %w", *dataDir, openErr)
			}
			st = opened
		}
	}

	rep, err := lockdiff.ScanLockfile(context.Background(), &lf, lockdiff.ScanOptions{
		LockfilePath:  *lockfilePath,
		OSVClient:     osvClient,
		OSVFailClosed: mode == proxy.FailClosed,
		Store:         st,
		FailOnCVE:     *failOnCVE,
	})
	if err != nil {
		return err
	}

	switch {
	case *sarifOut:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(lockdiff.ScanToSARIF(version, rep)); err != nil {
			return err
		}
	case *jsonOut:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	case *markdownOut:
		fmt.Fprint(stdout, lockdiff.ScanToMarkdown(version, rep))
	default:
		printScanReport(stdout, rep)
	}

	if rep.BlockingCount > 0 {
		return exitCodeError{code: 1}
	}
	if rep.OSVEnabled && rep.OSVUnavailable && mode == proxy.FailClosed {
		return exitCodeError{code: 2}
	}
	return nil
}

func printScanReport(w io.Writer, rep *lockdiff.ScanReport) {
	fmt.Fprintf(w, "capgate scan (%s): %s\n", version, rep.Lockfile)
	fmt.Fprintf(w, "Checked %d unique locked package(s) | malware=%d local_quarantined=%d cves=%d blocking=%d\n",
		rep.TotalPackages, rep.MalwareCount, rep.LocalQuarantineCount, rep.CVECount, rep.BlockingCount)
	if rep.OSVUnavailable {
		fmt.Fprintf(w, "WARNING: OSV lookup incomplete (%s)\n", rep.OSVError)
	}
	if len(rep.AffectedWorkspaces) > 0 {
		fmt.Fprintf(w, "Affected workspaces: %s\n", strings.Join(rep.AffectedWorkspaces, ", "))
	}
	if len(rep.Findings) == 0 {
		if rep.OSVUnavailable {
			fmt.Fprintln(w, "No local findings recorded; re-run once OSV is reachable.")
		} else {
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
