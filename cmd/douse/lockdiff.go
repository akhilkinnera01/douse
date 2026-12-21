package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/lockdiff"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

func runLockdiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lockdiff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseRef := fs.String("base", "", "git ref for the base lockfile (e.g. origin/main or HEAD~1)")
	headRef := fs.String("head", "", "optional git ref for the head lockfile (defaults to working tree; requires --base)")
	lockfilePath := fs.String("lockfile", "", "lockfile path to compare when using --base (default npm-shrinkwrap.json, else package-lock.json, else pnpm-lock.yaml)")
	offline := fs.Bool("offline", false, "check lockfile metadata only without fetching tarballs")
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	_ = fs.Bool("audit-only", false, "downgrade capability-delta quarantines to warnings without altering detection rules (blocklist and OSV malware advisories still quarantine)")
	compareProfile := fs.String("compare-profile", "", "optional second policy profile to dry-run for impact comparison (balanced|strict|audit-only)")
	policyPath := fs.String("policy", "", "optional JSON policy file path")
	_ = fs.String("policy-ref", "", policyRefFlagUsage)
	_ = fs.String("policy-sha256", "", policySHA256FlagUsage)
	_ = fs.Bool("allow-young-platform-binary", false, "allow platform-binary recompiles published less than 72h ago in balanced mode")
	flowDiffFlag := fs.String("flow-diff", "", "flow diff mode (off|shadow|warn|enforce); overrides the policy file")
	registry := fs.String("registry", "https://registry.npmjs.org", "upstream npm registry URL for tarball fetches and host allowlist")
	allowedHosts := fs.String("allowed-tarball-hosts", "", "comma-separated extra allowed tarball CDN hostnames/wildcards")
	allowPrivate := fs.Bool("allow-private-upstream", false, "allow private/RFC1918 registry targets")
	upstreamProxy := fs.String("upstream-proxy", "", "outbound HTTP/HTTPS proxy URL for upstream registry and OSV traffic (empty honors HTTPS_PROXY/HTTP_PROXY/NO_PROXY; \"direct\" disables proxying)")
	enableOSV := fs.Bool("osv", true, "enable OSV advisory lookups in online mode")
	osvURL := fs.String("osv-url", osv.DefaultBaseURL, "OSV API base URL")
	osvFailMode := fs.String("osv-fail-mode", string(proxy.FailOpen), "OSV lookup failure policy (open|closed): open records incomplete OSV coverage, closed exits 2 when any OSV lookup is unavailable")
	osvIncludePrivate := fs.Bool("osv-include-private", false, "allow sending private or unknown-origin package names and versions to the public api.osv.dev service (custom --osv-url endpoints always query all packages)")
	concurrency := fs.Int("concurrency", 8, "maximum concurrent tarball inspections")
	fetchTimeout := fs.Duration("fetch-timeout", 60*time.Second, "per-request timeout for registry packument and tarball downloads")
	maxInFlightMB := fs.Int64("max-inflight-mb", 256, "global in-flight archive inspection memory budget in MiB")
	maxMemoryMB := fs.Int64("max-memory-mb", defaultRunMemoryMB, "soft Go heap limit in MiB (0 disables; GOMEMLIMIT is honored when this flag is unset)")
	jsonOut := fs.Bool("json", false, "output JSON")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 JSON")
	markdownOut := fs.Bool("markdown", false, "output single-comment GitHub PR Markdown summary")
	approvalsRef := fs.String("approvals-ref", "", "git revision whose project approvals file is honored (default: the --base ref; an empty value reads none)")
	approvalsFile := fs.String("approvals", "", approvalsFileFlagUsage)

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return operationalExitError(err)
	}
	const lockdiffUsage = "usage: douse lockdiff (<base-lockfile> <head-lockfile> | --base <git-ref> [--head <git-ref>] [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml]) [--offline] [--profile balanced|strict|audit-only] [--audit-only] [--compare-profile strict] [--policy policy.json [--policy-ref <git-ref>] [--policy-sha256 <hex>]] [--allow-young-platform-binary=false] [--flow-diff off|shadow|warn|enforce] [--registry https://registry.npmjs.org] [--upstream-proxy http://proxy:3128|direct] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode open|closed] [--osv-include-private=false] [--concurrency 8] [--max-inflight-mb 256] [--approvals-ref <git-ref>] [--approvals douse-approvals.json] [--json|--sarif|--markdown]"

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

	lockfileFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "lockfile" {
			lockfileFlagSet = true
		}
	})

	var osvMode proxy.FailMode
	switch strings.ToLower(strings.TrimSpace(*osvFailMode)) {
	case "", string(proxy.FailOpen):
		osvMode = proxy.FailOpen
	case string(proxy.FailClosed):
		osvMode = proxy.FailClosed
	default:
		return operationalExitError(fmt.Errorf("--osv-fail-mode must be open or closed (got %q)", *osvFailMode))
	}

	if *maxInFlightMB <= 0 || *maxInFlightMB > maxMemoryLimitMB {
		return operationalExitError(fmt.Errorf("invalid --max-inflight-mb %d (must be between 1 and %d)", *maxInFlightMB, int64(maxMemoryLimitMB)))
	}
	if err := proxy.ValidateUpstreamProxy(*upstreamProxy); err != nil {
		return operationalExitError(fmt.Errorf("invalid --upstream-proxy: %w", err))
	}
	applyMemoryLimit(fs, *maxMemoryMB, stderr)

	var (
		baseRaw, headRaw     []byte
		baseLabel, headLabel string
		baseName, headName   string
		// approvalsDir is in the git repository that project approvals
		// are read from: the lockfile's, or the current directory's.
		approvalsDir = "."
	)
	if strings.TrimSpace(*baseRef) != "" {
		if len(pos) > 1 {
			return operationalExitError(errors.New(lockdiffUsage))
		}
		targetLockfile := strings.TrimSpace(*lockfilePath)
		explicitLockfile := lockfileFlagSet
		if len(pos) == 1 {
			if lockfileFlagSet {
				return operationalExitError(errors.New("douse lockdiff: specify lockfile path via --lockfile or positional argument, not both"))
			}
			targetLockfile = strings.TrimSpace(pos[0])
			explicitLockfile = true
		}
		if targetLockfile == "" {
			targetLockfile = defaultProjectLockfile(".")
		}
		baseRaw, headRaw, baseName, headName, baseLabel, headLabel, err = loadGitLockfiles(targetLockfile, explicitLockfile, strings.TrimSpace(*baseRef), strings.TrimSpace(*headRef))
		if err != nil {
			return operationalExitError(err)
		}
		approvalsDir = filepath.Dir(targetLockfile)
	} else {
		if strings.TrimSpace(*headRef) != "" {
			return operationalExitError(errors.New("douse lockdiff: --head requires --base"))
		}
		if len(pos) != 2 {
			return operationalExitError(errors.New(lockdiffUsage))
		}
		baseLabel, headLabel = pos[0], pos[1]
		baseName, headName = pos[0], pos[1]
		baseRaw, err = os.ReadFile(pos[0])
		if err != nil {
			return operationalExitError(fmt.Errorf("read base lockfile %s: %w", pos[0], err))
		}
		headRaw, err = os.ReadFile(pos[1])
		if err != nil {
			return operationalExitError(fmt.Errorf("read head lockfile %s: %w", pos[1], err))
		}
	}

	baseLF, err := lockdiff.ParseNamedLockfile(baseName, baseRaw)
	if err != nil {
		return operationalExitError(fmt.Errorf("base lockfile %s: %w", baseLabel, err))
	}
	headLF, err := lockdiff.ParseNamedLockfile(headName, headRaw)
	if err != nil {
		return operationalExitError(fmt.Errorf("head lockfile %s: %w", headLabel, err))
	}
	projectApprovals, err := lockdiffApprovals(fs, approvalsDir, *approvalsFile, *approvalsRef, strings.TrimSpace(*baseRef), strings.TrimSpace(*headRef))
	if err != nil {
		return operationalExitError(err)
	}

	var osvClient *osv.Client
	if !*offline && *enableOSV {
		validOSVURL, err := validateOSVURL(*osvURL)
		if err != nil {
			return operationalExitError(err)
		}
		osvClient, err = buildOSVClient(validOSVURL, *upstreamProxy)
		if err != nil {
			return operationalExitError(fmt.Errorf("invalid --upstream-proxy: %w", err))
		}
	}
	polSettings, err := readPolicySettings(fs, *profile, *policyPath)
	if err != nil {
		return operationalExitError(err)
	}
	engine, err := newPolicyEngine(polSettings, osvClient)
	if err != nil {
		return operationalExitError(err)
	}

	effectiveFlow := engine.FlowDiffMode()
	if *flowDiffFlag != "" {
		mode, err := flowdiff.ParseMode(*flowDiffFlag)
		if err != nil {
			return operationalExitError(err)
		}
		engine = engine.WithFlowDiff(mode)
		effectiveFlow = mode
	}

	// The profile in force is the engine's: a policy file's profile applies
	// unless --profile was given, and the lockfile-level rules below follow
	// it too.
	parsedProfile := engine.Profile()

	var (
		parsedCompare policy.Profile
		compareEngine *policy.Engine
	)
	if strings.TrimSpace(*compareProfile) != "" {
		parsedCompare, err = policy.ParseProfile(*compareProfile)
		if err != nil {
			return operationalExitError(err)
		}
		// The preview shows what this check would decide with --profile set
		// to the compared profile: the policy file still applies, with that
		// profile in place of its own.
		cmpSettings := polSettings
		cmpSettings.profile = string(parsedCompare)
		cmpSettings.explicitProfile = true
		compareEngine, err = newPolicyEngine(cmpSettings, osvClient)
		if err != nil {
			return operationalExitError(err)
		}
		compareEngine = compareEngine.WithFlowDiff(effectiveFlow)
	}

	rep, err := lockdiff.Evaluate(context.Background(), baseLF, headLF, lockdiff.Options{
		Offline:           *offline,
		RegistryURL:       *registry,
		AllowPrivate:      *allowPrivate,
		AllowedHosts:      splitCSV(*allowedHosts),
		UpstreamProxy:     *upstreamProxy,
		Concurrency:       *concurrency,
		FetchTimeout:      *fetchTimeout,
		MaxInFlightBytes:  mbToOptionBytes(*maxInFlightMB),
		TarballLimits:     tarball.DefaultLimits(),
		Engine:            engine,
		CompareProfile:    parsedCompare,
		CompareEngine:     compareEngine,
		OSVClient:         osvClient,
		OSVFailClosed:     osvMode == proxy.FailClosed,
		OSVPublicService:  lockdiff.IsPublicOSVEndpoint(*osvURL),
		OSVIncludePrivate: *osvIncludePrivate,
		Profile:           parsedProfile,
		FlowDiff:          effectiveFlow,
		BasePath:          baseLabel,
		HeadPath:          headLabel,
		Approvals:         projectApprovals,
	})
	if err != nil {
		return operationalExitError(err)
	}

	if *sarifOut {
		if err := writePrettyJSON(stdout, lockdiff.ToSARIF(version, rep)); err != nil {
			return operationalExitError(err)
		}
	} else if *jsonOut {
		if err := writePrettyJSON(stdout, rep); err != nil {
			return operationalExitError(err)
		}
	} else if *markdownOut {
		fmt.Fprint(stdout, lockdiff.ToMarkdown(version, rep))
	} else {
		printLockdiffReport(stdout, rep)
	}

	if !rep.Passed {
		if rep.HasSecurityBlockingFindings() {
			return exitCodeError{code: 1}
		}
		if rep.OperationalErrors > 0 || (rep.OSVEnabled && rep.OSVFailClosed && rep.OSVUnavailableCount > 0) {
			return exitCodeError{code: 2}
		}
		return exitCodeError{code: 1}
	}
	return nil
}

func validateGitRef(ref string) error {
	if ref == "" {
		return errors.New("git ref must not be empty")
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid git ref %q: must not start with '-'", ref)
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c <= 0x20 || c == 0x7f || c == ':' {
			return fmt.Errorf("invalid git ref %q: contains disallowed character", ref)
		}
	}
	return nil
}

var projectLockfilePrecedence = []string{
	"npm-shrinkwrap.json",
	"package-lock.json",
	"pnpm-lock.yaml",
}

func gitRelInDir(gitRelDir, name string) string {
	if gitRelDir == "" || gitRelDir == "." {
		return name
	}
	return path.Join(gitRelDir, name)
}

func checkShrinkwrapShadowingOnDisk(lockfilePath string) error {
	if filepath.Base(lockfilePath) != "package-lock.json" {
		return nil
	}
	shrinkwrap := filepath.Join(filepath.Dir(lockfilePath), "npm-shrinkwrap.json")
	if _, err := os.Stat(shrinkwrap); err == nil {
		return fmt.Errorf("lockfile %s is shadowed by %s (npm installs from npm-shrinkwrap.json); omit --lockfile or pass --lockfile %s", lockfilePath, shrinkwrap, shrinkwrap)
	}
	return nil
}

func gitBlobExists(repoRoot, ref, gitRelPath string) bool {
	_, _, err := runGit(repoRoot, "cat-file", "-e", ref+":"+gitRelPath)
	return err == nil
}

func selectActiveGitLockfile(repoRoot, ref, gitRelDir string) (string, bool) {
	for _, name := range projectLockfilePrecedence {
		cand := gitRelInDir(gitRelDir, name)
		if gitBlobExists(repoRoot, ref, cand) {
			return cand, true
		}
	}
	return "", false
}

func loadGitLockfiles(lockfilePath string, explicitLockfile bool, baseRef, headRef string) (baseRaw, headRaw []byte, baseName, headName, baseLabel, headLabel string, err error) {
	if err := validateGitRef(baseRef); err != nil {
		return nil, nil, "", "", "", "", fmt.Errorf("base ref: %w", err)
	}
	if headRef != "" {
		if err := validateGitRef(headRef); err != nil {
			return nil, nil, "", "", "", "", fmt.Errorf("head ref: %w", err)
		}
	}

	absLockfile, err := filepath.Abs(lockfilePath)
	if err != nil {
		return nil, nil, "", "", "", "", fmt.Errorf("resolve lockfile path %s: %w", lockfilePath, err)
	}
	// Resolve symlinks on the nearest existing directory so filepath.Rel matches
	// `git rev-parse --show-toplevel` on platforms with symlinked temp dirs (e.g. macOS /var -> /private/var).
	searchDir := filepath.Dir(absLockfile)
	if resolvedDir, err := filepath.EvalSymlinks(searchDir); err == nil {
		absLockfile = filepath.Join(resolvedDir, filepath.Base(absLockfile))
		searchDir = resolvedDir
	}

	topOut, topErr, err := runGit(searchDir, "rev-parse", "--show-toplevel")
	if err != nil {
		msg := strings.TrimSpace(topErr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, nil, "", "", "", "", fmt.Errorf("locate git repository for %s: %s", lockfilePath, msg)
	}
	repoRoot := strings.TrimSpace(string(topOut))
	if resolvedRoot, err := filepath.EvalSymlinks(repoRoot); err == nil {
		repoRoot = resolvedRoot
	}

	relPath, err := filepath.Rel(repoRoot, absLockfile)
	if err != nil {
		return nil, nil, "", "", "", "", fmt.Errorf("compute repo-relative path for %s: %w", lockfilePath, err)
	}
	gitRelPath := filepath.ToSlash(relPath)
	if gitRelPath == "." || gitRelPath == ".." || strings.HasPrefix(gitRelPath, "../") {
		return nil, nil, "", "", "", "", fmt.Errorf("lockfile %s is outside git repository %s", lockfilePath, repoRoot)
	}
	gitRelDir := path.Dir(gitRelPath)
	if gitRelDir == "." {
		gitRelDir = ""
	}

	// Verify git refs upfront so ref errors stay clear even when probing lockfile precedence.
	if err := verifyGitCommitRef(repoRoot, baseRef); err != nil {
		return nil, nil, "", "", "", "", err
	}
	if headRef != "" {
		if err := verifyGitCommitRef(repoRoot, headRef); err != nil {
			return nil, nil, "", "", "", "", err
		}
	}

	// Select the active head lockfile (respecting npm's shrinkwrap precedence
	// and refusing shadowed package-lock.json when explicitly pinned).
	headGitRel := gitRelPath
	if headRef != "" {
		if !explicitLockfile {
			if active, ok := selectActiveGitLockfile(repoRoot, headRef, gitRelDir); ok {
				headGitRel = active
			}
		} else if path.Base(headGitRel) == "package-lock.json" {
			shrinkRel := gitRelInDir(gitRelDir, "npm-shrinkwrap.json")
			if gitBlobExists(repoRoot, headRef, shrinkRel) {
				return nil, nil, "", "", "", "", fmt.Errorf("lockfile %s at %q is shadowed by %s (npm installs from npm-shrinkwrap.json); omit --lockfile or pass --lockfile %s", headGitRel, headRef, shrinkRel, shrinkRel)
			}
		}
		headRaw, err = readGitBlob(repoRoot, headRef, headGitRel)
		if err != nil {
			return nil, nil, "", "", "", "", err
		}
		headName = headGitRel
		headLabel = headRef + ":" + headGitRel
	} else {
		if explicitLockfile {
			if err := checkShrinkwrapShadowingOnDisk(lockfilePath); err != nil {
				return nil, nil, "", "", "", "", err
			}
		}
		headRaw, err = os.ReadFile(absLockfile)
		if err != nil {
			return nil, nil, "", "", "", "", fmt.Errorf("read working-tree lockfile %s: %w", lockfilePath, err)
		}
		headName = lockfilePath
		headLabel = lockfilePath
	}

	// Select the active base lockfile in the same directory so switching
	// between npm-shrinkwrap.json, package-lock.json, and pnpm-lock.yaml across
	// revisions is compared cleanly instead of failing or missing changes.
	baseGitRel := headGitRel
	if !explicitLockfile {
		if activeBase, ok := selectActiveGitLockfile(repoRoot, baseRef, gitRelDir); ok {
			baseGitRel = activeBase
		} else {
			// A first lockfile has an empty baseline, but only after Git
			// confirms all supported paths are absent at the valid base ref.
			args := []string{"ls-tree", "-z", baseRef, "--"}
			for _, name := range projectLockfilePrecedence {
				args = append(args, ":(literal)"+gitRelInDir(gitRelDir, name))
			}
			entries, errOut, err := runGit(repoRoot, args...)
			if err != nil {
				return nil, nil, "", "", "", "", fmt.Errorf("check base lockfiles at git ref %q: %w: %s", baseRef, err, strings.TrimSpace(errOut))
			}
			if len(entries) == 0 {
				empty := []byte(`{"lockfileVersion":3,"packages":{}}`)
				return empty, headRaw, "package-lock.json", headName, baseRef + ":no lockfile", headLabel, nil
			}
		}
	} else if slices.Contains(projectLockfilePrecedence, path.Base(headGitRel)) {
		// Even when --lockfile package-lock.json is explicitly given after a PR
		// removes npm-shrinkwrap.json, baseRef installed from npm-shrinkwrap.json
		// if it existed there, so compare against baseRef's effective lockfile.
		if path.Base(baseGitRel) == "package-lock.json" {
			shrinkRel := gitRelInDir(gitRelDir, "npm-shrinkwrap.json")
			if gitBlobExists(repoRoot, baseRef, shrinkRel) {
				baseGitRel = shrinkRel
			}
		}
		if !gitBlobExists(repoRoot, baseRef, baseGitRel) {
			if activeBase, ok := selectActiveGitLockfile(repoRoot, baseRef, gitRelDir); ok {
				baseGitRel = activeBase
			}
		}
	}
	baseRaw, err = readGitBlob(repoRoot, baseRef, baseGitRel)
	if err != nil {
		return nil, nil, "", "", "", "", err
	}
	baseName = baseGitRel
	baseLabel = baseRef + ":" + baseGitRel
	return baseRaw, headRaw, baseName, headName, baseLabel, headLabel, nil
}

func verifyGitCommitRef(repoRoot, ref string) error {
	if _, errOut, err := runGit(repoRoot, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}"); err != nil {
		msg := strings.TrimSpace(errOut)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("resolve git ref %q: %s", ref, msg)
	}
	return nil
}

func readGitBlob(repoRoot, ref, gitRelPath string) ([]byte, error) {
	if err := verifyGitCommitRef(repoRoot, ref); err != nil {
		return nil, err
	}
	out, errOut, err := runGit(repoRoot, "show", ref+":"+gitRelPath)
	if err != nil {
		msg := strings.TrimSpace(errOut)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("read %s at git ref %q: %s", gitRelPath, ref, msg)
	}
	return out, nil
}

func runGit(dir string, args ...string) ([]byte, string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.String(), err
}

func printLockdiffReport(w io.Writer, rep *lockdiff.Report) {
	auditLabel := ""
	if rep.AuditOnly && rep.Profile != policy.ProfileAuditOnly {
		auditLabel = ", audit-only=on"
	}
	osvLabel := rep.OSVStatus
	if osvLabel == "" {
		if rep.OSVEnabled {
			osvLabel = "checked"
		} else {
			osvLabel = "disabled"
		}
	}
	fmt.Fprintf(w, "douse lockdiff (%s, profile=%s%s, flow-diff=%s, osv=%s)\n", rep.Mode, rep.Profile, auditLabel, rep.FlowDiff, osvLabel)
	fmt.Fprintf(w, "Base: %s | Head: %s\n", rep.BaseLockfile, rep.HeadLockfile)
	if rep.Policy != nil {
		fmt.Fprintln(w, describePolicySource(*rep.Policy))
	}
	fmt.Fprintf(w, "Changed: %d (added=%d, upgraded=%d, downgraded=%d, integrity-mutations=%d, removed=%d)\n",
		rep.TotalChanged, rep.Added, rep.Upgraded, rep.Downgraded, rep.IntegrityMutations, rep.Removed)
	fmt.Fprintf(w, "Verdicts: quarantined=%d, warned=%d, allowed=%d, errors=%d | passed=%v\n",
		rep.Quarantined, rep.Warned, rep.Allowed, rep.Errors, rep.Passed)
	if rep.OSVUnavailableCount > 0 {
		fmt.Fprintf(w, "WARNING: OSV advisory coverage incomplete (%d change(s) unavailable; pass --osv-fail-mode closed to gate on live OSV)\n", rep.OSVUnavailableCount)
	}
	if rep.OSVSkippedPrivate+rep.OSVSkippedUnknown > 0 {
		fmt.Fprintf(w, "Note: Public OSV exclusions by change (private=%d, unknown_origin=%d); pass --osv-include-private or configure --osv-url to query them.\n",
			rep.OSVSkippedPrivate, rep.OSVSkippedUnknown)
	}
	printProjectApprovals(w, rep.ProjectApprovals)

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
		if it.ReviewID != "" {
			line += " [" + it.ReviewID + "]"
		}
		if it.Error != "" {
			line += ": ERROR: " + it.Error
		} else if strings.TrimSpace(it.Reason) != "" {
			line += ": " + it.Reason
		}
		fmt.Fprintln(w, line)
		if len(it.DependencyPaths) > 0 {
			fmt.Fprintf(w, "      via: %s\n", it.DependencyPaths[0])
		}
	}
	if cmp := rep.PolicyComparison; cmp != nil {
		fmt.Fprintf(w, "\nPolicy Dry-Run Impact (%s -> %s):\n", cmp.BaseProfile, cmp.CompareProfile)
		if len(cmp.NewlyQuarantined) == 0 && len(cmp.NewlyWarned) == 0 && len(cmp.NewlyAllowed) == 0 {
			fmt.Fprintln(w, "  No verdict changes between profiles on this diff.")
			return
		}
		if len(cmp.NewlyQuarantined) > 0 {
			wsNote := ""
			if len(cmp.AffectedWorkspaces) > 0 {
				wsNote = fmt.Sprintf(" (workspaces: %s)", strings.Join(cmp.AffectedWorkspaces, ", "))
			}
			fmt.Fprintf(w, "  Newly quarantined: %d%s\n", len(cmp.NewlyQuarantined), wsNote)
			for _, d := range cmp.NewlyQuarantined {
				fmt.Fprintf(w, "    - %s@%s (%s -> %s): %s\n", d.Package, d.Version, d.BaseDecision, d.CompareDecision, d.CompareReason)
			}
		}
		if len(cmp.NewlyWarned) > 0 {
			fmt.Fprintf(w, "  Newly warned: %d\n", len(cmp.NewlyWarned))
		}
		if len(cmp.NewlyAllowed) > 0 {
			fmt.Fprintf(w, "  Newly allowed: %d\n", len(cmp.NewlyAllowed))
		}
	}
}

// defaultProjectLockfile returns the lockfile Douse reviews in dir when none
// is named, matching npm's precedence: npm-shrinkwrap.json first, then
// package-lock.json, then pnpm-lock.yaml.
func defaultProjectLockfile(dir string) string {
	for _, name := range projectLockfilePrecedence {
		cand := filepath.Join(dir, name)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return filepath.Join(dir, "package-lock.json")
}
