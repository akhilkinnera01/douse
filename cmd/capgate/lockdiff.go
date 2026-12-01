package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/flowdiff"
	"github.com/akhilkinnera01/capgate/internal/lockdiff"
	"github.com/akhilkinnera01/capgate/internal/osv"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/tarball"
)

func runLockdiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lockdiff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	offline := fs.Bool("offline", false, "check lockfile metadata only without fetching tarballs")
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	policyPath := fs.String("policy", "", "optional JSON policy file path")
	flowDiffFlag := fs.String("flow-diff", "", "flow diff mode (off|shadow|warn|enforce); overrides the policy file")
	registry := fs.String("registry", "https://registry.npmjs.org", "upstream npm registry URL for tarball fetches and host allowlist")
	allowedHosts := fs.String("allowed-tarball-hosts", "", "comma-separated extra allowed tarball CDN hostnames/wildcards")
	allowPrivate := fs.Bool("allow-private-upstream", false, "allow private/RFC1918 registry targets")
	enableOSV := fs.Bool("osv", true, "enable OSV advisory lookups in online mode")
	concurrency := fs.Int("concurrency", 8, "maximum concurrent tarball inspections")
	maxInFlightMB := fs.Int64("max-inflight-mb", 256, "global in-flight archive inspection memory budget in MiB")
	jsonOut := fs.Bool("json", false, "output JSON")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 JSON")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: capgate lockdiff <base-lockfile> <head-lockfile> [--offline] [--profile balanced|strict|audit-only] [--policy policy.json] [--flow-diff off|shadow|warn|enforce] [--registry https://registry.npmjs.org] [--osv=true] [--concurrency 8] [--max-inflight-mb 256] [--json|--sarif]")
	}
	if *maxInFlightMB <= 0 || *maxInFlightMB > maxMemoryLimitMB {
		return fmt.Errorf("invalid --max-inflight-mb %d (must be between 1 and %d)", *maxInFlightMB, int64(maxMemoryLimitMB))
	}

	baseRaw, err := os.ReadFile(pos[0])
	if err != nil {
		return fmt.Errorf("read base lockfile %s: %w", pos[0], err)
	}
	headRaw, err := os.ReadFile(pos[1])
	if err != nil {
		return fmt.Errorf("read head lockfile %s: %w", pos[1], err)
	}

	baseLF, err := lockdiff.ParseLockfile(baseRaw)
	if err != nil {
		return fmt.Errorf("base lockfile %s: %w", pos[0], err)
	}
	headLF, err := lockdiff.ParseLockfile(headRaw)
	if err != nil {
		return fmt.Errorf("head lockfile %s: %w", pos[1], err)
	}

	var osvClient *osv.Client
	if !*offline && *enableOSV {
		osvClient = osv.NewClient(osv.Options{})
	}
	engine, err := buildPolicyEngine(fs, *profile, *policyPath, osvClient)
	if err != nil {
		return err
	}

	effectiveFlow := engine.FlowDiffMode()
	if *flowDiffFlag != "" {
		mode, err := flowdiff.ParseMode(*flowDiffFlag)
		if err != nil {
			return err
		}
		engine = engine.WithFlowDiff(mode)
		effectiveFlow = mode
	}

	parsedProfile, err := policy.ParseProfile(*profile)
	if err != nil {
		return err
	}

	rep, err := lockdiff.Evaluate(context.Background(), baseLF, headLF, lockdiff.Options{
		Offline:          *offline,
		RegistryURL:      *registry,
		AllowPrivate:     *allowPrivate,
		AllowedHosts:     splitCSV(*allowedHosts),
		Concurrency:      *concurrency,
		MaxInFlightBytes: mbToOptionBytes(*maxInFlightMB),
		TarballLimits:    tarball.DefaultLimits(),
		Engine:           engine,
		OSVClient:        osvClient,
		Profile:          parsedProfile,
		FlowDiff:         effectiveFlow,
		BasePath:         pos[0],
		HeadPath:         pos[1],
	})
	if err != nil {
		return err
	}

	if *sarifOut {
		if err := writePrettyJSON(stdout, lockdiff.ToSARIF(version, rep)); err != nil {
			return err
		}
	} else if *jsonOut {
		if err := writePrettyJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		printLockdiffReport(stdout, rep)
	}

	if !rep.Passed {
		return exitCodeError{code: 1}
	}
	return nil
}

func printLockdiffReport(w io.Writer, rep *lockdiff.Report) {
	fmt.Fprintf(w, "capgate lockdiff (%s, profile=%s, flow-diff=%s)\n", rep.Mode, rep.Profile, rep.FlowDiff)
	fmt.Fprintf(w, "Base: %s | Head: %s\n", rep.BaseLockfile, rep.HeadLockfile)
	fmt.Fprintf(w, "Changed: %d (added=%d, upgraded=%d, downgraded=%d, integrity-mutations=%d, removed=%d)\n",
		rep.TotalChanged, rep.Added, rep.Upgraded, rep.Downgraded, rep.IntegrityMutations, rep.Removed)
	fmt.Fprintf(w, "Verdicts: quarantined=%d, warned=%d, allowed=%d, errors=%d | passed=%v\n",
		rep.Quarantined, rep.Warned, rep.Allowed, rep.Errors, rep.Passed)

	if len(rep.Items) == 0 {
		fmt.Fprintln(w, "No transitive dependency changes detected.")
		return
	}
	fmt.Fprintln(w)
	for _, it := range rep.Items {
		trans := it.Change.NextVersion
		if it.Change.PrevVersion != "" {
			trans = it.Change.PrevVersion + " -> " + it.Change.NextVersion
		}
		line := fmt.Sprintf("  %-15s %-18s %s (%s)", it.Decision, it.Change.Kind, it.Change.Package, trans)
		if it.Error != "" {
			line += " — ERROR: " + it.Error
		} else if strings.TrimSpace(it.Reason) != "" {
			line += " — " + it.Reason
		}
		fmt.Fprintln(w, line)
	}
}
