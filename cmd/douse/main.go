// Command douse provides the CLI for the douse npm security proxy,
// local tarball capability inspection/diffing, human SHA-512 approvals, and audit logs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/eval"
	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/hints"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/proxy"
	"github.com/akhilkinnera01/douse/internal/sarif"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// version is the release this binary reports in `douse version`, its reports
// and its logs. Release builds set it from the git tag with
// -ldflags "-X main.version=<tag>". Source builds, go install and the container
// image keep this default, so the release workflow refuses a tag that does not
// match it.
var version = "v1.2.2"

// runSlowCheckAfter controls how long a single package check in `douse run`
// may take before printing a single-line progress message on stderr.
var runSlowCheckAfter = 3 * time.Second

// runTestHTTPClient optionally overrides the upstream HTTP client inside
// `douse run` for deterministic in-process Go tests. Always nil in production.
var runTestHTTPClient *http.Client

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

type exitCodeError struct {
	code int
	msg  string
}

func (e exitCodeError) Error() string {
	return e.msg
}

// operationalExitError wraps CLI/I/O/git/config failures as exit code 2 so CI
// workflows can distinguish operational failures (2) from confirmed security
// findings (1) and clean runs (0).
func operationalExitError(err error) error {
	if err == nil {
		return nil
	}
	var ec exitCodeError
	if errors.As(err, &ec) {
		return err
	}
	if errors.Is(err, flag.ErrHelp) {
		return exitCodeError{code: 2}
	}
	return exitCodeError{code: 2, msg: err.Error()}
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var ec exitCodeError
		if errors.As(err, &ec) {
			if ec.msg != "" {
				fmt.Fprintf(os.Stderr, "douse: %s\n", ec.msg)
			}
			os.Exit(ec.code)
		}
		fmt.Fprintf(os.Stderr, "douse: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "start":
		return runStart(rest, stdout, stderr)
	case "run":
		return runRun(rest, stdout, stderr)
	case "inspect":
		return runInspect(rest, stdout, stderr)
	case "diff":
		return runDiff(rest, stdout, stderr)
	case "lockdiff":
		return runLockdiff(rest, stdout, stderr)
	case "scan":
		return runScan(rest, stdout, stderr)
	case "explain":
		return runExplain(rest, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr)
	case "approve":
		return runApprove(rest, stdout, stderr)
	case "revoke":
		return runRevoke(rest, stdout, stderr)
	case "approvals":
		return runApprovals(rest, stdout, stderr)
	case "clear-malware-mark":
		return runClearMalwareMark(rest, stdout, stderr)
	case "allowlist":
		return runAllowlist(rest, stdout, stderr)
	case "seed":
		return runSeed(rest, stdout, stderr)
	case "audit":
		return runAudit(rest, stdout, stderr)
	case "bench":
		return runBench(rest, stdout, stderr)
	case "replay":
		return runReplay(rest, stdout, stderr)
	case "calibrate":
		return runCalibrate(rest, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "douse %s\n", version)
		return nil
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `douse: capability-delta security proxy for npm

Usage:
  douse start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--upstream-proxy http://proxy:3128|direct] [--data-dir ~/.douse] [--profile balanced|strict|audit-only] [--audit-only] [--policy policy.json [--policy-ref <git-ref>] [--policy-sha256 <hex>]] [--allow-young-platform-binary=false] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode open|closed] [--fail-mode closed|open] [--require-publish-timestamps=true] [--max-cache-mb 1024] [--max-audit-mb 10] [--audit-webhook https://...] [--audit-webhook-secret-env DOUSE_AUDIT_WEBHOOK_SECRET] [--audit-webhook-token-env DOUSE_AUDIT_WEBHOOK_TOKEN] [--audit-webhook-allow-private=false] [--max-concurrent-fetches 32] [--max-inflight-mb 320] [--max-memory-mb 512] [--max-packument-mb 64] [--max-tarball-mb 48] [--max-uncompressed-mb 256] [--max-files 12000] [--max-file-mb 16] [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--allow-private-upstream=false] [--allowed-tarball-hosts ""] [--trust-proxy-headers=false] [--approvals-ref origin/main] [--approvals douse-approvals.json] [--log-format text|json]
  douse run [--upstream https://registry.npmjs.org] [--upstream-proxy http://proxy:3128|direct] [--data-dir ~/.douse] [--profile balanced|strict|audit-only] [--audit-only] [--policy policy.json [--policy-ref <git-ref>] [--policy-sha256 <hex>]] [--allow-young-platform-binary=false] [--fail-on-quarantine=true] [--require-full-coverage=false] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode open|closed] [--fail-mode closed|open] [--require-publish-timestamps=true] [--audit-webhook https://...] [--audit-webhook-secret-env DOUSE_AUDIT_WEBHOOK_SECRET] [--audit-webhook-token-env DOUSE_AUDIT_WEBHOOK_TOKEN] [--audit-webhook-allow-private=false] [--max-memory-mb 384] [--max-packument-mb 64] [--max-tarball-mb 48] [--max-uncompressed-mb 256] [--max-files 12000] [--max-file-mb 16] [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--ignore-scripts=true] [--approvals-ref origin/main] [--approvals douse-approvals.json] -- <cmd> [args...]
  douse inspect <tarball.tgz> [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--json|--sarif]
  douse diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--audit-only] [--policy policy.json] [--flow-diff off|shadow|warn|enforce] [--json|--sarif]
  douse lockdiff (<base-lockfile> <head-lockfile> | --base <git-ref> [--head <git-ref>] [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml]) [--offline] [--profile balanced|strict|audit-only] [--audit-only] [--compare-profile strict] [--policy policy.json [--policy-ref <git-ref>] [--policy-sha256 <hex>]] [--flow-diff off|shadow|warn|enforce] [--registry https://registry.npmjs.org] [--upstream-proxy http://proxy:3128|direct] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode open|closed] [--osv-include-private=false] [--concurrency 8] [--max-inflight-mb 256] [--max-memory-mb 384] [--approvals-ref <git-ref>] [--approvals douse-approvals.json] [--json|--sarif|--markdown]
  douse scan [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml] [--osv=true] [--osv-url https://api.osv.dev] [--osv-fail-mode closed|open] [--osv-include-private=false] [--fail-on-cve=false] [--data-dir ~/.douse] [--json|--sarif|--markdown]
  douse explain [--last | <pkg>@<ver> | <review-id>] [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml] [--json] [--data-dir ~/.douse]
  douse doctor [--data-dir ~/.douse] [--osv=true] [--json]
  douse seed --lockfile package-lock.json [--data-dir ~/.douse] [--json]
  douse approve (<pkg>@<ver> | <review-id>) [--sha512 <hex>] [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.douse]
  douse revoke <pkg>@<ver> [--data-dir ~/.douse]
  douse approvals add (<pkg>@<ver> | <review-id>) --reason "..." [--sha512 <hex>] [--ttl 90d | --expires YYYY-MM-DD] [--by name] [--reference URL] [--replace] [--file douse-approvals.json] [--data-dir ~/.douse]
  douse approvals list [--ref <git-ref>] [--file douse-approvals.json] [--json]
  douse approvals revoke (<pkg>@<ver> | <review-id>) [--file douse-approvals.json]
  douse clear-malware-mark <pkg>@<ver> --reason "..." [--by user] [--data-dir ~/.douse]   # after checking an OSV malware advisory; restart douse afterwards
  douse allowlist [--json] [--data-dir ~/.douse]
  douse audit [--limit 20] [--verify] [--json] [--data-dir ~/.douse]
  douse audit repair [--json] [--data-dir ~/.douse]   # move an incomplete last line, as a crash leaves it, out of audit.jsonl
  douse bench [--concurrency 50] [--json]   # offline fixture smoke & latency tier suite
  douse replay [--profile balanced|strict] [--flow-diff off|shadow|warn|enforce] [--json]   # end-to-end real-proxy incident & benign replay suite
  douse calibrate [--packages "lodash,axios,..."] [--packages-file list.txt] [--pairs 3] [--concurrency 8] [--profile balanced|strict] [--registry https://registry.npmjs.org] [--json]
  douse version
`)
}

func runStart(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:4873", "listen address (on a loopback address, only requests to localhost, a loopback IP or the --public-base-url host are answered)")
	upstream := fs.String("upstream", "https://registry.npmjs.org", "upstream npm registry URL")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")
	enableOSV := fs.Bool("osv", true, "enable OSV advisory lookups (malware quarantine and CVE context)")
	osvURL := fs.String("osv-url", osv.DefaultBaseURL, "OSV API base URL")
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	_ = fs.Bool("audit-only", false, "downgrade capability-delta quarantines to warnings without altering detection rules (blocklist and OSV malware advisories still quarantine)")
	policyPath := fs.String("policy", "", "optional JSON policy file path")
	_ = fs.String("policy-ref", "", policyRefFlagUsage)
	_ = fs.String("policy-sha256", "", policySHA256FlagUsage)
	_ = fs.Bool("allow-young-platform-binary", false, "allow same-path binary recompiles in pure OS+CPU platform packages younger than 72h in balanced mode")
	failMode := fs.String("fail-mode", string(proxy.FailClosed), "what to do when a check that a verdict depends on cannot complete (closed|open): closed refuses the request, open carries on without the check")
	osvFailMode := fs.String("osv-fail-mode", string(proxy.FailOpen), "OSV lookup failure policy (open|closed): open installs and records the lookup as unavailable, closed answers 503")
	requireTimestamps := fs.Bool("require-publish-timestamps", true, "require registry publish timestamps for aged cold-cache continuity anchors and new dependencies (set false for private registries without time map)")
	maxCacheMB := fs.Int64("max-cache-mb", 1024, "CAS tarball disk quota in MiB (<=0 disables)")
	maxAuditMB := fs.Int64("max-audit-mb", 10, "audit.jsonl rotation threshold in MiB (<=0 disables)")
	auditWebhook := fs.String("audit-webhook", "", "optional external HTTP/HTTPS webhook URL for hash-chained audit events")
	auditWebhookSecretEnv := fs.String("audit-webhook-secret-env", "DOUSE_AUDIT_WEBHOOK_SECRET", "env var holding optional HMAC-SHA256 signing secret for --audit-webhook")
	auditWebhookTokenEnv := fs.String("audit-webhook-token-env", "DOUSE_AUDIT_WEBHOOK_TOKEN", "env var holding optional Bearer token for --audit-webhook")
	auditWebhookAllowPrivate := fs.Bool("audit-webhook-allow-private", false, "allow private/RFC1918 targets for --audit-webhook")
	maxConcFetches := fs.Int("max-concurrent-fetches", 32, "maximum concurrent upstream tarball inspections")
	maxInFlightMB := fs.Int64("max-inflight-mb", 320, "global in-flight archive memory budget in MiB")
	maxMemoryMB := fs.Int64("max-memory-mb", defaultStartMemoryMB, "soft Go heap limit in MiB (0 disables; GOMEMLIMIT is honored when this flag is unset)")
	maxPackumentMB := fs.Int64("max-packument-mb", 64, "maximum upstream packument JSON payload size in MiB")
	maxTarballMB := fs.Int64("max-tarball-mb", 48, "maximum compressed tarball size in MiB")
	maxUncompressedMB := fs.Int64("max-uncompressed-mb", 256, "maximum decompressed tarball size in MiB")
	maxFiles := fs.Int("max-files", tarball.DefaultMaxFiles, "maximum file entries allowed inside a tarball")
	maxFileMB := fs.Int64("max-file-mb", 16, "maximum single extracted file size in MiB")
	maxFileTokens := fs.Int("max-file-tokens", tarball.DefaultMaxFileTokens, "maximum lexer tokens in one source file of a tarball (inspection memory follows tokens, not bytes)")
	maxArchiveTokens := fs.Int64("max-archive-tokens", tarball.DefaultMaxArchiveTokens, "maximum lexer tokens summed over the source files of a tarball")
	allowPrivate := fs.Bool("allow-private-upstream", false, "allow private/RFC1918 upstream registry targets (for internal enterprise registries)")
	allowedHosts := fs.String("allowed-tarball-hosts", "", "comma-separated extra allowed tarball CDN hostnames/wildcards")
	upstreamProxy := fs.String("upstream-proxy", "", "outbound HTTP/HTTPS proxy URL for upstream registry and OSV traffic (empty honors HTTPS_PROXY/HTTP_PROXY/NO_PROXY; \"direct\" disables proxying)")
	publicBaseURL := fs.String("public-base-url", "", "fixed public origin URL (e.g. https://douse.internal) used when rewriting packument tarball URLs")
	trustProxy := fs.Bool("trust-proxy-headers", false, "trust X-Forwarded-Proto header from reverse proxy")
	verifyWarmCacheAuth := fs.Bool("verify-warm-cache-auth", false, "verify upstream archive download entitlement on every warm cache hit, even for unauthenticated requests")
	approvalsRef := fs.String("approvals-ref", "", "git revision whose project approvals file douse honors, read once at startup, such as origin/main (off when empty)")
	approvalsFile := fs.String("approvals", "", approvalsFileFlagUsage)
	logFormat := fs.String("log-format", "text", "structured log format (text|json)")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if err := validateQuotaLimits(*maxCacheMB, *maxAuditMB, *maxInFlightMB); err != nil {
		return err
	}
	if err := proxy.ValidateUpstreamProxy(*upstreamProxy); err != nil {
		return fmt.Errorf("invalid --upstream-proxy: %w", err)
	}
	applyMemoryLimit(fs, *maxMemoryMB, stderr)

	maxPackBytes, tarballLimits, err := parseArchiveLimits(*maxPackumentMB, *maxTarballMB, *maxUncompressedMB, *maxFileMB, *maxFiles, *maxFileTokens, *maxArchiveTokens)
	if err != nil {
		return err
	}
	projectApprovals, err := proxyApprovals(*approvalsFile, *approvalsRef)
	if err != nil {
		return err
	}

	logger, err := buildLogger(stderr, *logFormat)
	if err != nil {
		return err
	}

	auditSink, err := buildAuditSink(*auditWebhook, *auditWebhookSecretEnv, *auditWebhookTokenEnv, *auditWebhookAllowPrivate, logger)
	if err != nil {
		return err
	}
	defer func() {
		if auditSink != nil {
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = auditSink.Close(flushCtx)
		}
	}()

	st, err := store.NewWithOptions(*dataDir, store.Options{
		MaxTarballCacheBytes: mbToOptionBytes(*maxCacheMB),
		MaxAuditBytes:        mbToOptionBytes(*maxAuditMB),
		AuditSink:            auditSink,
	})
	if err != nil {
		return err
	}

	var osvClient *osv.Client
	if *enableOSV {
		validOSVURL, err := validateOSVURL(*osvURL)
		if err != nil {
			return err
		}
		osvClient, err = buildOSVClient(validOSVURL, *upstreamProxy)
		if err != nil {
			return fmt.Errorf("invalid --upstream-proxy: %w", err)
		}
	}
	engine, err := buildPolicyEngine(fs, *profile, *policyPath, osvClient)
	if err != nil {
		return err
	}

	effectiveFailMode := normalizeFailMode(*failMode, proxy.FailClosed)
	effectiveOSVFailMode := normalizeFailMode(*osvFailMode, proxy.FailOpen)
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:                   *upstream,
		ListenAddr:                    *addr,
		PublicBaseURL:                 *publicBaseURL,
		Store:                         st,
		Engine:                        engine,
		OSVClient:                     osvClient,
		FailMode:                      effectiveFailMode,
		OSVFailMode:                   effectiveOSVFailMode,
		AllowMissingPublishTimestamps: !*requireTimestamps,
		MaxConcurrentFetches:          *maxConcFetches,
		MaxInFlightBytes:              mbToOptionBytes(*maxInFlightMB),
		MaxPackumentBytes:             maxPackBytes,
		TarballLimits:                 tarballLimits,
		AllowPrivateUpstream:          *allowPrivate,
		AllowedTarballHosts:           splitCSV(*allowedHosts),
		UpstreamProxy:                 *upstreamProxy,
		TrustProxyHeaders:             *trustProxy,
		VerifyWarmCacheAuth:           *verifyWarmCacheAuth,
		Approvals:                     projectApprovals,
		Logger:                        logger,
	})
	if err != nil {
		return err
	}

	warnOSVFailModeWithoutOSV(logger, *enableOSV, effectiveOSVFailMode)
	fmt.Fprintf(stdout, "douse listening on %s -> %s (data-dir: %s, osv: %v, osv-fail-mode: %s, fail-mode: %s)\n", *addr, *upstream, st.BaseDir(), *enableOSV, effectiveOSVFailMode, effectiveFailMode)
	if src := engine.Source(); src != nil {
		fmt.Fprintln(stdout, describePolicySource(*src))
	}
	if projectApprovals != nil {
		for _, line := range describeProjectApprovals(projectApprovals.Summary(time.Now())) {
			fmt.Fprintln(stdout, line)
		}
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		return err
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		ret := <-errCh
		logger.Info("douse proxy shutdown summary", "event", "proxy_shutdown", "metrics", srv.Metrics(), "telemetry", srv.Telemetry())
		return ret
	}
}

func runRun(args []string, stdout, stderr io.Writer) error {
	runStart := time.Now()
	stopProfile := startOptionalProfile()
	defer stopProfile()

	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	upstream := fs.String("upstream", "https://registry.npmjs.org", "upstream npm registry URL")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")
	enableOSV := fs.Bool("osv", true, "enable OSV advisory lookups (malware quarantine and CVE context)")
	osvURL := fs.String("osv-url", osv.DefaultBaseURL, "OSV API base URL")
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	_ = fs.Bool("audit-only", false, "downgrade capability-delta quarantines to warnings without altering detection rules (blocklist and OSV malware advisories still quarantine)")
	policyPath := fs.String("policy", "", "optional JSON policy file path")
	_ = fs.String("policy-ref", "", policyRefFlagUsage)
	_ = fs.String("policy-sha256", "", policySHA256FlagUsage)
	_ = fs.Bool("allow-young-platform-binary", false, "allow same-path binary recompiles in pure OS+CPU platform packages younger than 72h in balanced mode")
	failMode := fs.String("fail-mode", string(proxy.FailClosed), "what to do when a check that a verdict depends on cannot complete (closed|open): closed refuses the request, open carries on without the check")
	osvFailMode := fs.String("osv-fail-mode", string(proxy.FailOpen), "OSV lookup failure policy (open|closed): open installs and records the lookup as unavailable, closed answers 503")
	requireTimestamps := fs.Bool("require-publish-timestamps", true, "require registry publish timestamps for aged cold-cache continuity anchors and new dependencies (set false for private registries without time map)")
	ignoreScripts := fs.Bool("ignore-scripts", true, "inject NPM_CONFIG_IGNORE_SCRIPTS=true into wrapped command")
	failOnQuarantine := fs.Bool("fail-on-quarantine", true, "exit 1 if Douse quarantined any package during the run or found refused artifacts in node_modules even when the wrapped command exited 0 (set false to explicitly accept an incomplete install)")
	requireFullCoverage := fs.Bool("require-full-coverage", false, "exit 1 if post-run tree coverage cannot be verified or finds any installed artifact without a current Douse verdict (including other-registry packages, refused, stale, never judged, unattributed, or tracking truncated)")
	maxCacheMB := fs.Int64("max-cache-mb", 1024, "CAS tarball disk quota in MiB (<=0 disables)")
	maxAuditMB := fs.Int64("max-audit-mb", 10, "audit.jsonl rotation threshold in MiB (<=0 disables)")
	auditWebhook := fs.String("audit-webhook", "", "optional external HTTP/HTTPS webhook URL for hash-chained audit events")
	auditWebhookSecretEnv := fs.String("audit-webhook-secret-env", "DOUSE_AUDIT_WEBHOOK_SECRET", "env var holding optional HMAC-SHA256 signing secret for --audit-webhook")
	auditWebhookTokenEnv := fs.String("audit-webhook-token-env", "DOUSE_AUDIT_WEBHOOK_TOKEN", "env var holding optional Bearer token for --audit-webhook")
	auditWebhookAllowPrivate := fs.Bool("audit-webhook-allow-private", false, "allow private/RFC1918 targets for --audit-webhook")
	maxConcFetches := fs.Int("max-concurrent-fetches", 32, "maximum concurrent upstream tarball inspections")
	maxInFlightMB := fs.Int64("max-inflight-mb", 320, "global in-flight archive memory budget in MiB")
	maxMemoryMB := fs.Int64("max-memory-mb", defaultRunMemoryMB, "soft Go heap limit in MiB (0 disables; GOMEMLIMIT is honored when this flag is unset)")
	maxPackumentMB := fs.Int64("max-packument-mb", 64, "maximum upstream packument JSON payload size in MiB")
	maxTarballMB := fs.Int64("max-tarball-mb", 48, "maximum compressed tarball size in MiB")
	maxUncompressedMB := fs.Int64("max-uncompressed-mb", 256, "maximum decompressed tarball size in MiB")
	maxFiles := fs.Int("max-files", tarball.DefaultMaxFiles, "maximum file entries allowed inside a tarball")
	maxFileMB := fs.Int64("max-file-mb", 16, "maximum single extracted file size in MiB")
	maxFileTokens := fs.Int("max-file-tokens", tarball.DefaultMaxFileTokens, "maximum lexer tokens in one source file of a tarball (inspection memory follows tokens, not bytes)")
	maxArchiveTokens := fs.Int64("max-archive-tokens", tarball.DefaultMaxArchiveTokens, "maximum lexer tokens summed over the source files of a tarball")
	allowPrivate := fs.Bool("allow-private-upstream", false, "allow private/RFC1918 upstream registry targets")
	allowedHosts := fs.String("allowed-tarball-hosts", "", "comma-separated extra allowed tarball CDN hostnames/wildcards")
	upstreamProxy := fs.String("upstream-proxy", "", "outbound HTTP/HTTPS proxy URL for upstream registry and OSV traffic (empty honors HTTPS_PROXY/HTTP_PROXY/NO_PROXY; \"direct\" disables proxying)")
	approvalsRef := fs.String("approvals-ref", "", "git revision whose project approvals file douse honors, such as origin/main (off when empty)")
	approvalsFile := fs.String("approvals", "", approvalsFileFlagUsage)
	logFormat := fs.String("log-format", "text", "structured log format (text|json)")

	// Until the wrapped command starts, every failure is a setting or a
	// startup failure: exit 2, so that CI tells it from a quarantine (1).
	cmdArgs, err := splitFlagsAndCommand(fs, args)
	if err != nil {
		return operationalExitError(err)
	}
	if err := validateQuotaLimits(*maxCacheMB, *maxAuditMB, *maxInFlightMB); err != nil {
		return operationalExitError(err)
	}
	if err := proxy.ValidateUpstreamProxy(*upstreamProxy); err != nil {
		return operationalExitError(fmt.Errorf("invalid --upstream-proxy: %w", err))
	}
	applyMemoryLimit(fs, *maxMemoryMB, stderr)
	if len(cmdArgs) == 0 {
		return operationalExitError(errors.New("usage: douse run [flags] -- <cmd> [args...]"))
	}

	maxPackBytes, tarballLimits, err := parseArchiveLimits(*maxPackumentMB, *maxTarballMB, *maxUncompressedMB, *maxFileMB, *maxFiles, *maxFileTokens, *maxArchiveTokens)
	if err != nil {
		return operationalExitError(err)
	}

	safeStderr := &lockedWriter{w: stderr}
	jsonLogs := strings.EqualFold(strings.TrimSpace(*logFormat), "json")
	logger, err := buildLogger(safeStderr, *logFormat)
	if err != nil {
		return operationalExitError(err)
	}
	// rejectConfig ends the run with exit 2, and with --log-format json
	// reports why as a JSON event rather than as plain text on stderr.
	rejectConfig := func(err error) error {
		if jsonLogs {
			logger.Error("douse run rejected configuration", "event", "run_config_rejected", "exit_code", 2, "error", err.Error())
			return exitCodeError{code: 2}
		}
		return exitCodeError{code: 2, msg: err.Error()}
	}

	var validOSVURL string
	if *enableOSV {
		validOSVURL, err = validateOSVURL(*osvURL)
		if err != nil {
			return rejectConfig(err)
		}
	}
	projectApprovals, err := proxyApprovals(*approvalsFile, *approvalsRef)
	if err != nil {
		if jsonLogs {
			logger.Error("douse run rejected configuration", "event", "run_config_rejected", "exit_code", 2, "error", err.Error())
			return exitCodeError{code: 2}
		}
		return exitCodeError{code: 2, msg: err.Error()}
	}
	if projectApprovals != nil {
		sum := projectApprovals.Summary(time.Now())
		if jsonLogs {
			logger.Info("project approvals", "event", "project_approvals", "source", sum.Source, "found", sum.Found,
				"entries", sum.Entries, "expired", sum.Expired, "pending", len(sum.Pending))
		} else {
			for _, line := range describeProjectApprovals(sum) {
				fmt.Fprintf(safeStderr, "[douse] %s\n", line)
			}
		}
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	callerEnv := os.Environ()
	absDataDir, err := filepath.Abs(*dataDir)
	if err != nil {
		return rejectConfig(fmt.Errorf("resolve --data-dir: %w", err))
	}
	// npm and npx get an empty cache of their own for each run, so that every
	// package the command installs or runs is fetched through Douse and checked
	// on this run. With the user's cache, npx runs a package it installed
	// earlier, and npm takes archives it already has, without asking the
	// registry, whether or not they ever came through Douse.
	npmCache, err := store.NewRunDir(absDataDir, "npm-cache")
	if err != nil {
		return rejectConfig(fmt.Errorf("create an npm cache for this run: %w", err))
	}
	defer func() { _ = npmCache.Remove() }()
	runEnv := setNPMConfigEnvVar(callerEnv, "NPM_CONFIG_CACHE", npmCache.Path())
	if *ignoreScripts {
		runEnv = setNPMConfigEnvVar(runEnv, "NPM_CONFIG_IGNORE_SCRIPTS", "true")
	}

	probeStart := time.Now()
	runPlan, err := validateEffectiveNPMRunConfigOpts(sigCtx, *upstream, cmdArgs, runEnv, *ignoreScripts)
	probeDur := time.Since(probeStart)
	if err != nil {
		return rejectConfig(err)
	}
	// npm writes its debug logs into its cache unless logs-dir is set, and the
	// run's cache is removed when the command exits. Keep the logs, whose path
	// npm prints when a command fails, in the data directory instead.
	if !runPlan.logsDirSet && envValueCaseInsensitive(callerEnv, "NPM_CONFIG_LOGS_DIR") == "" {
		runEnv = setNPMConfigEnvVar(runEnv, "NPM_CONFIG_LOGS_DIR", filepath.Join(absDataDir, "npm-logs"))
	}

	effectiveUpstream := *upstream
	if proxy.IsCanonicalPublicNPMRegistry(effectiveUpstream) {
		effectiveUpstream = "https://registry.npmjs.org"
	}
	effectiveRegistryProxy, err := resolveRunUpstreamProxy(*upstreamProxy, callerEnv, runPlan.proxyCfg, effectiveUpstream)
	if err != nil {
		return rejectConfig(err)
	}
	var effectiveOSVProxy string
	if *enableOSV {
		effectiveOSVProxy, err = resolveRunUpstreamProxy(*upstreamProxy, callerEnv, runPlan.proxyCfg, validOSVURL)
		if err != nil {
			return rejectConfig(err)
		}
	}
	if strings.TrimSpace(*upstreamProxy) == "" && !hasEnvProxy(callerEnv) &&
		runPlan.proxyCfg.redacted && runPlan.proxyCfg.httpProxy == "" && runPlan.proxyCfg.httpsProxy == "" {
		if jsonLogs {
			logger.Warn("npm redacted authenticated .npmrc proxy", "event", "npmrc_proxy_redacted")
		} else {
			fmt.Fprintf(safeStderr, "[douse] warning: npm redacted an authenticated proxy setting from .npmrc; pass --upstream-proxy or set HTTPS_PROXY so Douse can route upstream fetches through your corporate proxy\n")
		}
	}

	startupStart := time.Now()
	auditSink, err := buildAuditSink(*auditWebhook, *auditWebhookSecretEnv, *auditWebhookTokenEnv, *auditWebhookAllowPrivate, logger)
	if err != nil {
		return rejectConfig(err)
	}
	defer func() {
		if auditSink != nil {
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = auditSink.Close(flushCtx)
		}
	}()

	st, err := store.NewWithOptions(*dataDir, store.Options{
		MaxTarballCacheBytes: mbToOptionBytes(*maxCacheMB),
		MaxAuditBytes:        mbToOptionBytes(*maxAuditMB),
		AuditSink:            auditSink,
	})
	if err != nil {
		return rejectConfig(err)
	}

	var osvClient *osv.Client
	if *enableOSV {
		osvClient, err = buildOSVClient(validOSVURL, effectiveOSVProxy)
		if err != nil {
			return rejectConfig(fmt.Errorf("invalid --upstream-proxy: %w", err))
		}
	}
	engine, err := buildPolicyEngine(fs, *profile, *policyPath, osvClient)
	if err != nil {
		return rejectConfig(err)
	}
	if src := engine.Source(); src != nil {
		if jsonLogs {
			logger.Info("policy file", "event", "policy_file", "policy", src)
		} else {
			fmt.Fprintf(safeStderr, "[douse] %s\n", describePolicySource(*src))
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return rejectConfig(fmt.Errorf("bind ephemeral loopback proxy: %w", err))
	}
	proxyURL := "http://" + ln.Addr().String()

	effectiveFailMode := normalizeFailMode(*failMode, proxy.FailClosed)
	effectiveOSVFailMode := normalizeFailMode(*osvFailMode, proxy.FailOpen)
	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL:                   effectiveUpstream,
		ListenAddr:                    ln.Addr().String(),
		PublicBaseURL:                 proxyURL,
		Store:                         st,
		Engine:                        engine,
		OSVClient:                     osvClient,
		FailMode:                      effectiveFailMode,
		OSVFailMode:                   effectiveOSVFailMode,
		AllowMissingPublishTimestamps: !*requireTimestamps,
		MaxConcurrentFetches:          *maxConcFetches,
		MaxInFlightBytes:              mbToOptionBytes(*maxInFlightMB),
		MaxPackumentBytes:             maxPackBytes,
		TarballLimits:                 tarballLimits,
		AllowPrivateUpstream:          *allowPrivate,
		AllowedTarballHosts:           splitCSV(*allowedHosts),
		UpstreamProxy:                 effectiveRegistryProxy,
		Approvals:                     projectApprovals,
		TrackRunSummary:               true,
		SlowCheckAfter:                runSlowCheckAfter,
		OnSlowCheck: func(pkg, ver, stage string) {
			if jsonLogs {
				logger.Info("slow check", "event", "slow_check", "package", pkg, "version", ver, "stage", stage)
				return
			}
			fmt.Fprintf(safeStderr, "[douse] %s for %s@%s...\n", stage, pkg, ver)
		},
		HTTPClient: runTestHTTPClient,
		Logger:     logger,
	})
	if err != nil {
		_ = ln.Close()
		return rejectConfig(err)
	}
	if _, err := exec.LookPath(cmdArgs[0]); err != nil {
		_ = ln.Close()
		return rejectConfig(fmt.Errorf("wrapped command not found: %w", err))
	}
	warnOSVFailModeWithoutOSV(logger, *enableOSV, effectiveOSVFailMode)

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.StartListener(ln)
	}()
	startupDur := time.Since(startupStart)

	cmd := exec.CommandContext(sigCtx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = safeStderr
	env := setNPMConfigEnvVar(runEnv, "NPM_CONFIG_REGISTRY", proxyURL)
	env = ensureChildLoopbackNoProxy(env, runPlan.proxyCfg)
	if runPlan.isNPM && !hasEnvVarCaseInsensitive(callerEnv, "NPM_CONFIG_UPDATE_NOTIFIER") {
		// Suppress npm's background update-notifier fetch (GET /npm) inside the
		// ephemeral wrapper unless explicitly configured; otherwise npm can exit
		// while that request is still in flight and cancel it mid-proxy.
		env = setNPMConfigEnvVar(env, "NPM_CONFIG_UPDATE_NOTIFIER", "false")
	}
	if runPlan.isPnpm {
		env = setPnpmRunEnv(env, proxyURL, *ignoreScripts)
	}
	cmd.Env = env

	var beforeLocks map[string]bool
	var lockNormDur time.Duration
	if !runPlan.isGlobal {
		snapStart := time.Now()
		beforeLocks = snapshotRunLockfiles(runPlan.lockRoot, proxyURL)
		lockNormDur += time.Since(snapStart)
	}
	childStart := time.Now()
	cmdErr := cmd.Run()
	childDur := time.Since(childStart)

	shutdownStart := time.Now()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := srv.Shutdown(shutdownCtx)
	serveErr := <-srvErrCh
	proxyErr := errors.Join(shutdownErr, serveErr)
	shutdownDur := time.Since(shutdownStart)

	// Audit post-run coverage BEFORE normalizing lockfiles so raw proxy-listener
	// resolved URLs written by npm into node_modules/.package-lock.json retain
	// explicit registry provenance during reconciliation.
	summary := srv.RunSummary()
	covStart := time.Now()
	coverage := auditRunCoverage(runPlan, proxyURL, srv, summary)
	covDur := time.Since(covStart)

	var lockErr error
	if !runPlan.isGlobal && summary.Metrics.RequestsTotal > 0 {
		normStart := time.Now()
		lockErr = normalizeRunLockfiles(runPlan.lockRoot, beforeLocks, proxyURL, srv.PublicLockfileBinding)
		lockNormDur += time.Since(normStart)
	}
	stop()

	timing := RunTiming{
		TotalMs:             roundDurationMs(time.Since(runStart)),
		ConfigProbeMs:       roundDurationMs(probeDur),
		ProxyStartupMs:      roundDurationMs(startupDur),
		ChildCommandMs:      roundDurationMs(childDur),
		ProxyShutdownMs:     roundDurationMs(shutdownDur),
		LockfileNormalizeMs: roundDurationMs(lockNormDur),
		CoverageAuditMs:     roundDurationMs(covDur),
	}
	resources := captureRunResources(cmd)

	childCode, finalCode, finalErr := resolveRunExit(cmdErr, proxyErr, lockErr, summary, coverage, *failOnQuarantine, *requireFullCoverage)
	summaryCtx := runSummaryContext{
		DataDir:             st.BaseDir(),
		NPMCommand:          runPlan.isNPM,
		Profile:             string(engine.Profile()),
		AuditOnly:           engine.AuditOnly(),
		FlowDiff:            string(engine.FlowDiffMode()),
		OSVEnabled:          *enableOSV,
		FailMode:            string(effectiveFailMode),
		OSVFailMode:         string(effectiveOSVFailMode),
		FailOnQuarantine:    *failOnQuarantine,
		RequireFullCoverage: *requireFullCoverage,
		ChildExitCode:       childCode,
		ExitCode:            finalCode,
		ProxyErr:            proxyErr,
		LockfileErr:         lockErr,
		LockRoot:            runPlan.lockRoot,
		Coverage:            coverage,
		Timing:              timing,
		Resources:           resources,
		Policy:              engine.Source(),
	}
	if jsonLogs {
		logRunSummaryJSON(logger, summary, summaryCtx, cmdErr)
	} else {
		printRunSummary(safeStderr, summary, summaryCtx, cmdErr)
	}
	return finalErr
}

func resolveRunExit(cmdErr, proxyErr, lockErr error, summary proxy.RunSummary, coverage RunCoverage, failOnQuarantine, requireFullCoverage bool) (childCode int, finalCode int, finalErr error) {
	if cmdErr != nil {
		var exitErr *exec.ExitError
		if errors.As(cmdErr, &exitErr) {
			code := exitErr.ExitCode()
			return code, code, exitCodeError{code: code}
		}
		return -1, 2, cmdErr
	}
	if failOnQuarantine && (summary.HasUnresolvedQuarantines() || coverage.HasRefusedInstalledArtifacts()) {
		return 0, 1, exitCodeError{code: 1}
	}
	if summary.HasUnresolvedRefusals() {
		return 0, 2, exitCodeError{code: 2}
	}
	if proxyErr != nil {
		return 0, 2, exitCodeError{code: 2}
	}
	if lockErr != nil {
		return 0, 2, exitCodeError{code: 2}
	}
	if requireFullCoverage && coverage.HasIncompleteCoverage() {
		return 0, 1, exitCodeError{code: 1}
	}
	return 0, 0, nil
}

type runSummaryContext struct {
	DataDir             string
	NPMCommand          bool // the wrapped command is npm or npx
	Profile             string
	AuditOnly           bool
	FlowDiff            string
	OSVEnabled          bool
	FailMode            string
	OSVFailMode         string
	FailOnQuarantine    bool
	RequireFullCoverage bool
	ChildExitCode       int
	ExitCode            int
	ProxyErr            error
	LockfileErr         error
	LockRoot            string
	Coverage            RunCoverage
	Timing              RunTiming
	Resources           RunResources
	// Policy is the policy file the run enforced, or nil when it enforced
	// a profile alone.
	Policy *policy.Source
}

func formatRunRefusalTarget(ref proxy.RunRefusal) string {
	if ref.Version != "" {
		return ref.Package + "@" + ref.Version
	}
	if ref.TarballFile != "" {
		return ref.Package + " (" + ref.TarballFile + ")"
	}
	return ref.Package + " (metadata)"
}

func logRunSummaryJSON(logger *slog.Logger, summary proxy.RunSummary, ctx runSummaryContext, cmdErr error) {
	if logger == nil {
		return
	}
	level := slog.LevelInfo
	if ctx.ExitCode != 0 || ctx.ProxyErr != nil || ctx.LockfileErr != nil || summary.HasUnresolvedRefusals() || summary.HasUnresolvedQuarantines() {
		level = slog.LevelError
	} else if len(summary.Warned) > 0 || summary.WarnedOmitted > 0 || summary.WarnedOverflowEvents > 0 {
		level = slog.LevelWarn
	}
	attrs := []slog.Attr{
		slog.String("event", "run_summary"),
		slog.String("version", version),
		slog.String("profile", ctx.Profile),
		slog.String("flow_diff", ctx.FlowDiff),
		slog.Bool("osv_enabled", ctx.OSVEnabled),
		slog.String("fail_mode", ctx.FailMode),
		slog.String("osv_fail_mode", ctx.OSVFailMode),
		slog.Bool("fail_on_quarantine", ctx.FailOnQuarantine),
		slog.Int("child_exit_code", ctx.ChildExitCode),
		slog.Int("exit_code", ctx.ExitCode),
		slog.Int("unresolved_refusals", summary.UnresolvedRefusals),
		slog.Int("refusal_overflow_events", summary.RefusalOverflowEvents),
		slog.Int("unresolved_quarantines", summary.UnresolvedQuarantines),
		slog.Int("quarantine_overflow_events", summary.QuarantineOverflowEvents),
		slog.Int("recovered_refusals", summary.RecoveredRefusals),
		slog.Any("coverage", ctx.Coverage),
		slog.Any("timing", ctx.Timing),
		slog.Any("resources", ctx.Resources),
		slog.Any("summary", summary),
	}
	if ctx.Policy != nil {
		attrs = append(attrs, slog.Any("policy", ctx.Policy))
	}
	if ctx.AuditOnly {
		attrs = append(attrs, slog.Bool("audit_only", true))
	}
	if ctx.RequireFullCoverage {
		attrs = append(attrs, slog.Bool("require_full_coverage", true))
	}
	if cmdErr != nil {
		attrs = append(attrs, slog.String("child_error", cmdErr.Error()))
	}
	if ctx.ProxyErr != nil {
		attrs = append(attrs, slog.String("proxy_error", ctx.ProxyErr.Error()))
	}
	if ctx.LockfileErr != nil {
		attrs = append(attrs, slog.String("lockfile_error", ctx.LockfileErr.Error()))
	}
	logger.LogAttrs(context.Background(), level, "douse run summary", attrs...)
}

func printRunSummary(w io.Writer, summary proxy.RunSummary, ctx runSummaryContext, cmdErr error) {
	m := summary.Metrics
	refCount := max(summary.UnresolvedRefusals, len(summary.Refusals))
	hasRefusals := summary.HasUnresolvedRefusals()
	hasQuarantines := summary.HasUnresolvedQuarantines()
	fmt.Fprintf(w, "[douse] requests=%d fast_lane=%d warns=%d approved=%d quarantined=%d cache_hits=%d upstream=%d refusals=%d\n",
		m.RequestsTotal, m.FastLaneAllows, m.Warns, m.Approvals, m.Quarantines, m.CacheHits, m.UpstreamFetches, refCount)

	osvState := "off"
	if ctx.OSVEnabled {
		unavail := max(summary.OSVUnavailable, int(m.OSVLookupErrors))
		if unavail > 0 {
			osvState = fmt.Sprintf("unavailable (%d lookup(s) failed; integrity & static checks completed)", unavail)
		} else {
			osvState = "on"
		}
	}
	auditLabel := ""
	if ctx.AuditOnly && ctx.Profile != string(policy.ProfileAuditOnly) {
		auditLabel = " | audit-only=on"
	}
	osvFailPart := ""
	if ctx.OSVEnabled && ctx.OSVFailMode != "" {
		osvFailPart = " | osv-fail-mode=" + ctx.OSVFailMode
	}
	fmt.Fprintf(w, "[douse] %s | profile=%s%s | flow-diff=%s | osv=%s%s | fail-mode=%s\n",
		version, ctx.Profile, auditLabel, ctx.FlowDiff, osvState, osvFailPart, ctx.FailMode)
	printRunCoverageLine(w, ctx.Coverage)

	printCoverageExitNotice := func() {
		if cmdErr != nil {
			return
		}
		refusedExit := ctx.FailOnQuarantine && ctx.Coverage.HasRefusedInstalledArtifacts()
		fullCovExit := ctx.RequireFullCoverage && ctx.Coverage.HasIncompleteCoverage()
		if !hasQuarantines && ctx.Coverage.HasRefusedInstalledArtifacts() {
			if refusedExit {
				fmt.Fprintf(w, "[douse] Exiting 1 because the installed tree contains %d artifact(s) that Douse refuses on record. Remove node_modules and reinstall through Douse (or pass --fail-on-quarantine=false to ignore).\n", ctx.Coverage.NPMFulfilledVerdictRefused)
				return
			}
			if !fullCovExit && ctx.ExitCode == 0 {
				fmt.Fprintln(w, "[douse] Not failing on refused installed artifact(s) because --fail-on-quarantine=false was explicitly set.")
				return
			}
			if ctx.ExitCode == 1 && fullCovExit {
				fmt.Fprintln(w, "[douse] Not failing on refused installed artifact(s) via --fail-on-quarantine=false; --require-full-coverage still fails this run.")
			}
		}
		if fullCovExit && ctx.ExitCode == 1 && !(hasQuarantines && ctx.FailOnQuarantine) {
			if ctx.Coverage.InstalledTreeSource != "node_modules/.package-lock.json" {
				fmt.Fprintf(w, "[douse] Exiting 1 because --require-full-coverage is set and installed tree coverage could not be verified (source=%s).\n", ctx.Coverage.InstalledTreeSource)
			} else if ctx.Coverage.InstalledOtherRegistry > 0 {
				fmt.Fprintf(w, "[douse] Exiting 1 because --require-full-coverage is set and %d installed artifact(s) bypassed Douse via another registry.\n", ctx.Coverage.InstalledOtherRegistry)
			} else {
				fmt.Fprintln(w, "[douse] Exiting 1 because --require-full-coverage is set and not all installed artifacts have a current Douse verdict.")
			}
		}
	}

	if summary.TarballDecisions == 0 && !hasRefusals && !hasQuarantines && ctx.ProxyErr == nil && ctx.LockfileErr == nil {
		switch {
		case m.RequestsTotal == 0 && ctx.NPMCommand:
			fmt.Fprintln(w, "[douse] npm made no registry requests. Douse inspected no downloads on this run.")
		case m.RequestsTotal == 0:
			fmt.Fprintln(w, "[douse] The command made no registry requests through Douse, so Douse checked no package on this run. Yarn 2 and later ignore NPM_CONFIG_REGISTRY, and package managers take the packages they already have from their own caches.")
		case ctx.NPMCommand:
			// npm starts every run with an empty cache, so there is no
			// cache it could have taken archives from.
			fmt.Fprintln(w, "[douse] No package tarballs were downloaded through Douse on this run (metadata requests only).")
		default:
			fmt.Fprintln(w, "[douse] No package tarballs were downloaded through Douse on this run (metadata requests only; package-manager cache may have satisfied archives).")
		}
		printCoverageExitNotice()
		return
	}

	lockRoot := "."
	if strings.TrimSpace(ctx.LockRoot) != "" {
		lockRoot = ctx.LockRoot
	}
	var lfGraph = loadOptionalLockfileGraph(defaultProjectLockfile(lockRoot))
	explain := hints.InStore("douse explain --last", ctx.DataDir)

	quarCount := max(summary.UnresolvedQuarantines, len(summary.Quarantined))
	if hasQuarantines {
		if cmdErr == nil {
			fmt.Fprintf(w, "[douse] WARNING: Install incomplete. The command exited 0, but Douse blocked %d package(s) (likely optional dependencies):\n", quarCount)
		} else {
			fmt.Fprintf(w, "[douse] Install blocked by Douse (%d quarantined package(s)):\n", quarCount)
		}
		for _, ev := range summary.Quarantined {
			base := "none"
			if ev.PrevVersion != "" {
				base = ev.PrevVersion
			}
			rid := model.ReviewID(ev.Package, ev.Version, ev.SHA512)
			ridSuffix := ""
			if rid != "" {
				ridSuffix = " [" + rid + "]"
			}
			fmt.Fprintf(w, "  - %s@%s%s (baseline: %s): %s\n", ev.Package, ev.Version, ridSuffix, base, ev.Reason)
			if lfGraph != nil {
				if paths, _ := lfGraph.TracePaths(ev.Package, ev.Version, 1); len(paths) > 0 {
					fmt.Fprintf(w, "    via: %s\n", paths[0])
				}
			}
		}
		if summary.QuarantinedOmitted > 0 {
			fmt.Fprintf(w, "  ... and %d more quarantined package(s) omitted\n", summary.QuarantinedOmitted)
		}
		if summary.QuarantineOverflowEvents > 0 {
			fmt.Fprintf(w, "  ... plus %d additional quarantine event(s) after tracking capacity was reached (may include retries)\n", summary.QuarantineOverflowEvents)
		}
		if explain != "" {
			fmt.Fprintf(w, "  Next step: run `%s` to inspect evidence and recovery options.\n", explain)
		}
		if cmdErr == nil {
			if ctx.FailOnQuarantine {
				fmt.Fprintln(w, "  Exiting 1 because Douse blocked package(s) during this install. Pass --fail-on-quarantine=false to intentionally accept an incomplete install.")
			} else if ctx.ExitCode == 0 {
				fmt.Fprintln(w, "  Allowing exit 0 because --fail-on-quarantine=false was explicitly set.")
			} else {
				fmt.Fprintln(w, "  Not failing on quarantined package(s) because --fail-on-quarantine=false was set; other coverage, inspection, proxy, or lockfile errors still fail this run.")
			}
		}
	}
	printCoverageExitNotice()

	if hasRefusals {
		if cmdErr == nil {
			fmt.Fprintf(w, "[douse] ERROR: Install incomplete. The command exited 0, but Douse could not complete inspection for %d package(s):\n", refCount)
		} else {
			fmt.Fprintf(w, "[douse] Inspection failed for %d package(s):\n", refCount)
		}
		for _, ref := range summary.Refusals {
			fmt.Fprintf(w, "  - %s (HTTP %d): %s\n", formatRunRefusalTarget(ref), ref.StatusCode, ref.Message)
		}
		if summary.RefusalsOmitted > 0 {
			fmt.Fprintf(w, "  ... and %d more unresolved refusal(s) omitted\n", summary.RefusalsOmitted)
		}
		if summary.RefusalOverflowEvents > 0 {
			fmt.Fprintf(w, "  ... plus %d additional refusal event(s) after tracking capacity was reached (may include retries)\n", summary.RefusalOverflowEvents)
		}
		if cmdErr == nil && ctx.ExitCode == 2 {
			fmt.Fprintln(w, "  Exiting 2 because Douse could not complete inspection for one or more requested package(s).")
		}
	}

	if ctx.ProxyErr != nil {
		fmt.Fprintf(w, "[douse] ERROR: Local proxy did not shut down cleanly: %v\n", ctx.ProxyErr)
		if cmdErr == nil && ctx.ExitCode == 2 && !hasRefusals {
			fmt.Fprintln(w, "  Exiting 2 because in-flight proxy inspections may not have finished before shutdown.")
		}
	}

	if ctx.LockfileErr != nil {
		fmt.Fprintf(w, "[douse] ERROR: Lockfile normalization failed: %v\n", ctx.LockfileErr)
		if cmdErr == nil && ctx.ExitCode == 2 && !hasRefusals && ctx.ProxyErr == nil {
			fmt.Fprintln(w, "  Exiting 2 because the lockfile could not be verified as portable.")
		}
	}

	if len(summary.Warned) > 0 || summary.WarnedOmitted > 0 || summary.WarnedOverflowEvents > 0 {
		fmt.Fprintf(w, "[douse] Installed with warnings (%d):\n", len(summary.Warned)+summary.WarnedOmitted)
		for _, ev := range summary.Warned {
			base := "none"
			if ev.PrevVersion != "" {
				base = ev.PrevVersion
			}
			rid := model.ReviewID(ev.Package, ev.Version, ev.SHA512)
			ridSuffix := ""
			if rid != "" {
				ridSuffix = " [" + rid + "]"
			}
			fmt.Fprintf(w, "  - %s@%s%s (baseline: %s): %s\n", ev.Package, ev.Version, ridSuffix, base, ev.Reason)
			if lfGraph != nil {
				if paths, _ := lfGraph.TracePaths(ev.Package, ev.Version, 1); len(paths) > 0 {
					fmt.Fprintf(w, "    via: %s\n", paths[0])
				}
			}
		}
		if summary.WarnedOmitted > 0 {
			fmt.Fprintf(w, "  ... and %d more warned package(s) omitted\n", summary.WarnedOmitted)
		}
		if summary.WarnedOverflowEvents > 0 {
			fmt.Fprintf(w, "  ... plus %d additional warning event(s) after tracking capacity was reached (may include retries)\n", summary.WarnedOverflowEvents)
		}
		if explain != "" {
			fmt.Fprintf(w, "  Details: run `%s`.\n", explain)
		}
	}
}

func splitFlagsAndCommand(fs *flag.FlagSet, args []string) ([]string, error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if err := fs.Parse(args[:i]); err != nil {
				return nil, err
			}
			return args[i+1:], nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if err := fs.Parse(args[:i]); err != nil {
				return nil, err
			}
			return args[i:], nil
		}
		name := strings.TrimLeft(arg, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if fl := fs.Lookup(name); fl != nil {
			if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
			}
		}
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func validateQuotaLimits(cache, audit, inflight int64) error {
	for _, limit := range []struct {
		name string
		mb   int64
	}{{"max-cache-mb", cache}, {"max-audit-mb", audit}, {"max-inflight-mb", inflight}} {
		if limit.mb > maxMemoryLimitMB {
			return fmt.Errorf("--%s exceeds the largest representable MiB limit (%d)", limit.name, int64(maxMemoryLimitMB))
		}
	}
	return nil
}

func mbToOptionBytes(mb int64) int64 {
	if mb <= 0 {
		return -1
	}
	return mb * (1 << 20)
}

func parseArchiveLimits(maxPackMB, maxTarballMB, maxUncompMB, maxFileMB int64, maxFiles, maxFileTokens int, maxArchiveTokens int64) (int64, tarball.Limits, error) {
	if maxPackMB <= 0 || maxPackMB > maxMemoryLimitMB {
		return 0, tarball.Limits{}, fmt.Errorf("invalid --max-packument-mb %d (must be between 1 and %d)", maxPackMB, int64(maxMemoryLimitMB))
	}
	if maxTarballMB <= 0 || maxTarballMB > maxMemoryLimitMB {
		return 0, tarball.Limits{}, fmt.Errorf("invalid --max-tarball-mb %d (must be between 1 and %d)", maxTarballMB, int64(maxMemoryLimitMB))
	}
	if maxUncompMB <= 0 || maxUncompMB > maxMemoryLimitMB {
		return 0, tarball.Limits{}, fmt.Errorf("invalid --max-uncompressed-mb %d (must be between 1 and %d)", maxUncompMB, int64(maxMemoryLimitMB))
	}
	if maxFiles <= 0 {
		return 0, tarball.Limits{}, fmt.Errorf("invalid --max-files %d (must be > 0)", maxFiles)
	}
	if maxFileMB <= 0 || maxFileMB > maxMemoryLimitMB {
		return 0, tarball.Limits{}, fmt.Errorf("invalid --max-file-mb %d (must be between 1 and %d)", maxFileMB, int64(maxMemoryLimitMB))
	}
	limits, err := withTokenLimits(tarball.Limits{
		MaxCompressedBytes:   maxTarballMB << 20,
		MaxUncompressedBytes: maxUncompMB << 20,
		MaxFiles:             maxFiles,
		MaxSingleFileBytes:   maxFileMB << 20,
	}, maxFileTokens, maxArchiveTokens)
	if err != nil {
		return 0, tarball.Limits{}, err
	}
	return maxPackMB << 20, limits, nil
}

// withTokenLimits returns limits with the per-file and per-archive token
// limits of --max-file-tokens and --max-archive-tokens.
func withTokenLimits(limits tarball.Limits, maxFileTokens int, maxArchiveTokens int64) (tarball.Limits, error) {
	if maxFileTokens <= 0 {
		return tarball.Limits{}, fmt.Errorf("invalid --max-file-tokens %d (must be > 0)", maxFileTokens)
	}
	if maxArchiveTokens <= 0 {
		return tarball.Limits{}, fmt.Errorf("invalid --max-archive-tokens %d (must be > 0)", maxArchiveTokens)
	}
	limits.MaxFileTokens = maxFileTokens
	limits.MaxArchiveTokens = maxArchiveTokens
	return limits, nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// normalizeFailMode reads a --fail-mode or --osv-fail-mode value as the
// proxy does: case and surrounding space are ignored, and an empty value
// means def. proxy.NewServer rejects a result that is neither closed nor
// open, so once it accepts one, that is the mode in effect.
func normalizeFailMode(raw string, def proxy.FailMode) proxy.FailMode {
	if mode := proxy.FailMode(strings.ToLower(strings.TrimSpace(raw))); mode != "" {
		return mode
	}
	return def
}

// warnOSVFailModeWithoutOSV warns that --osv-fail-mode closed does nothing
// when --osv=false turns the lookups off: with no lookup to fail, no install
// is refused for lack of an OSV answer, and every install goes ahead without
// an OSV check.
func warnOSVFailModeWithoutOSV(logger *slog.Logger, enableOSV bool, osvFailMode proxy.FailMode) {
	if !enableOSV && osvFailMode == proxy.FailClosed {
		logger.Warn("--osv-fail-mode closed has no effect with --osv=false; installs go ahead without an OSV advisory check")
	}
}

func buildLogger(w io.Writer, format string) (*slog.Logger, error) {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("invalid log-format %q (want text or json)", format)
	}
}

func buildAuditSink(rawURL, secretEnv, tokenEnv string, allowPrivate bool, logger *slog.Logger) (store.AuditSink, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, nil
	}
	var secret, token string
	// The CAPGATE_ names are read for installations from before the rename.
	// They will be removed in v2.0.0.
	if name := strings.TrimSpace(secretEnv); name != "" {
		secret = os.Getenv(name)
		if secret == "" && name == "DOUSE_AUDIT_WEBHOOK_SECRET" {
			secret = os.Getenv("CAPGATE_AUDIT_WEBHOOK_SECRET")
		}
	}
	if name := strings.TrimSpace(tokenEnv); name != "" {
		token = os.Getenv(name)
		if token == "" && name == "DOUSE_AUDIT_WEBHOOK_TOKEN" {
			token = os.Getenv("CAPGATE_AUDIT_WEBHOOK_TOKEN")
		}
	}
	return store.NewWebhookAuditSink(store.WebhookSinkConfig{
		URL:          rawURL,
		Secret:       secret,
		BearerToken:  token,
		AllowPrivate: allowPrivate,
		Logger:       logger,
	})
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 JSON")
	maxFileTokens := fs.Int("max-file-tokens", tarball.DefaultMaxFileTokens, "maximum lexer tokens in one source file of the tarball")
	maxArchiveTokens := fs.Int64("max-archive-tokens", tarball.DefaultMaxArchiveTokens, "maximum lexer tokens summed over the source files of the tarball")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: douse inspect <tarball.tgz> [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--json|--sarif]")
	}
	limits, err := withTokenLimits(tarball.DefaultLimits(), *maxFileTokens, *maxArchiveTokens)
	if err != nil {
		return err
	}

	fp, err := inspectTarballFile(pos[0], limits)
	if err != nil {
		return err
	}

	if *sarifOut {
		return writePrettyJSON(stdout, sarif.FromFingerprint(version, fp))
	}
	if *jsonOut {
		return writePrettyJSON(stdout, fp)
	}

	fmt.Fprintf(stdout, "Package:      %s@%s\n", fp.Package, fp.Version)
	fmt.Fprintf(stdout, "SHA-512:      %s\n", fp.SHA512)
	fmt.Fprintf(stdout, "Capabilities: %s\n", fp.Capabilities.String())
	fmt.Fprintf(stdout, "binding.gyp:  %v\n", fp.HasBindingGyp)
	fmt.Fprintf(stdout, "Files:        %d (%d bytes)\n", fp.FileCount, fp.TotalBytes)

	if len(fp.Scripts) > 0 {
		fmt.Fprintln(stdout, "Scripts:")
		keys := make([]string, 0, len(fp.Scripts))
		for k := range fp.Scripts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "  %s: %s\n", k, fp.Scripts[k])
		}
	}

	if len(fp.MCPArtifacts) > 0 {
		fmt.Fprintf(stdout, "MCP Artifacts (%d):\n", len(fp.MCPArtifacts))
		for _, a := range fp.MCPArtifacts {
			fmt.Fprintf(stdout, "  %s (%s)\n", a.Source, a.Path)
		}
	}

	if len(fp.Evidence) > 0 {
		fmt.Fprintf(stdout, "Evidence (%d):\n", len(fp.Evidence))
		for _, ev := range fp.Evidence {
			fmt.Fprintf(stdout, "  %s:%d [%s] %s (%s)\n", ev.File, ev.Line, ev.CapName, ev.Reason, strings.TrimSpace(ev.Snippet))
		}
	}

	return nil
}

func runDiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	_ = fs.Bool("audit-only", false, "downgrade capability-delta quarantines to warnings without altering detection rules (blocklist and OSV malware advisories still quarantine)")
	policyPath := fs.String("policy", "", "optional JSON policy file path")
	_ = fs.Bool("allow-young-platform-binary", false, "allow same-path binary recompiles in pure OS+CPU platform packages younger than 72h in balanced mode")
	jsonOut := fs.Bool("json", false, "output JSON")
	sarifOut := fs.Bool("sarif", false, "output OASIS SARIF 2.1.0 JSON")
	flowDiff := fs.String("flow-diff", "", "flow diff mode (off|shadow|warn|enforce); overrides the policy file")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: douse diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--flow-diff off|shadow|warn|enforce] [--json|--sarif]")
	}

	engine, err := buildPolicyEngine(fs, *profile, *policyPath, nil)
	if err != nil {
		return err
	}
	if *flowDiff != "" {
		mode, err := flowdiff.ParseMode(*flowDiff)
		if err != nil {
			return err
		}
		engine = engine.WithFlowDiff(mode)
	}
	skipFlow := engine.FlowDiffMode() == flowdiff.ModeOff

	prevFP, err := inspectTarballFileOpts(pos[0], tarball.DefaultLimits(), skipFlow)
	if err != nil {
		return fmt.Errorf("inspect prev: %w", err)
	}
	nextFP, err := inspectTarballFileOpts(pos[1], tarball.DefaultLimits(), skipFlow)
	if err != nil {
		return fmt.Errorf("inspect new: %w", err)
	}

	start := time.Now()
	delta := proxy.ComputeFullDelta(&prevFP, &nextFP)
	delta.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0

	decision := engine.Evaluate(delta, nextFP, &prevFP, nil, nil)

	if *sarifOut {
		return writePrettyJSON(stdout, sarif.FromDecision(version, decision))
	}
	if *jsonOut {
		return writePrettyJSON(stdout, decision)
	}

	fmt.Fprintf(stdout, "Package:            %s (%s -> %s)\n", decision.Delta.Package, prevFP.Version, nextFP.Version)
	fmt.Fprintf(stdout, "New SHA-512:        %s\n", decision.Delta.NewSHA512)
	fmt.Fprintf(stdout, "Decision:           %s\n", decision.Decision)
	fmt.Fprintf(stdout, "Reason:             %s\n", decision.Reason)
	fmt.Fprintf(stdout, "Added Caps:         %s\n", decision.Delta.Added.String())
	fmt.Fprintf(stdout, "Removed Caps:       %s\n", decision.Delta.Removed.String())
	fmt.Fprintf(stdout, "Behavioral Coupling:%v\n", decision.Delta.BehavioralCoupling)

	if len(decision.Delta.MCPDiffs) > 0 {
		fmt.Fprintf(stdout, "MCP Diffs (%d):\n", len(decision.Delta.MCPDiffs))
		for _, md := range decision.Delta.MCPDiffs {
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", md.Kind, md.Source, md.Detail)
		}
	}

	if decision.Delta.FlowBaseline != "" {
		fmt.Fprintf(stdout, "Flow Baseline:      %s\n", decision.Delta.FlowBaseline)
	}
	if len(decision.Delta.FlowFindings) > 0 {
		fmt.Fprintf(stdout, "Flow Findings (%d):\n", len(decision.Delta.FlowFindings))
		for _, f := range decision.Delta.FlowFindings {
			fmt.Fprintf(stdout, "  T%d %s %s %s:%d\n", f.Tier, f.Rule, f.Key, f.File, f.Line)
		}
	}

	if len(decision.ForensicLines) > 0 {
		fmt.Fprintln(stdout, "Forensics:")
		for _, line := range decision.ForensicLines {
			fmt.Fprintf(stdout, "  %s\n", line)
		}
	}

	return nil
}

func runApprove(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sha512Hex := fs.String("sha512", "", "exact SHA-512 hex digest of tarball (optional: resolved from local store when recorded and not malware-marked)")
	ttl := fs.Duration("ttl", 0, "optional approval expiration duration (e.g. 24h, 72h)")
	by := fs.String("by", currentUser(), "approving operator")
	reason := fs.String("reason", "", "approval justification")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: douse approve (<pkg>@<ver> | <review-id>) [--sha512 <hex>] [--ttl 24h] [--by user] [--reason \"...\"] [--data-dir ~/.douse]")
	}
	if *ttl < 0 {
		return errors.New("ttl must be non-negative")
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	var pkg, ver string
	spec := strings.TrimSpace(pos[0])
	if model.IsReviewID(spec) {
		events, err := st.QueryAudit(0)
		if err != nil {
			return err
		}
		var found bool
		pkg, ver, found, err = lookupPackageByReviewID(st, events, spec)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no recorded decision matching review ID %s in %s", spec, *dataDir)
		}
	} else {
		pkg, ver, err = parsePkgVersion(spec)
		if err != nil {
			return err
		}
	}

	digest := strings.ToLower(strings.TrimSpace(*sha512Hex))
	resolvedFromStore := false
	if digest == "" {
		digest, err = resolveRecordedSHA512(st, pkg, ver, *dataDir)
		if err != nil {
			return err
		}
		resolvedFromStore = true
	}

	now := time.Now().UTC()
	var expiresAt *time.Time
	if *ttl > 0 {
		exp := now.Add(*ttl)
		expiresAt = &exp
	}
	rec := model.ApprovalRecord{
		Package:    pkg,
		Version:    ver,
		SHA512:     digest,
		ApprovedBy: *by,
		Reason:     *reason,
		ApprovedAt: now,
		ExpiresAt:  expiresAt,
	}
	if err := st.PutApproval(rec); err != nil {
		return err
	}

	rid := model.ReviewID(rec.Package, rec.Version, rec.SHA512)
	if resolvedFromStore {
		fmt.Fprintf(stdout, "Resolved recorded SHA-512 for %s@%s [%s] from %s (%s)\n", rec.Package, rec.Version, rid, *dataDir, shortExplainHash(rec.SHA512))
	}
	if expiresAt != nil {
		fmt.Fprintf(stdout, "Approved %s@%s (review_id=%s, sha512=%s, by=%s, expires=%s)\n", rec.Package, rec.Version, rid, rec.SHA512, rec.ApprovedBy, expiresAt.Format(time.RFC3339))
	} else {
		fmt.Fprintf(stdout, "Approved %s@%s (review_id=%s, sha512=%s, by=%s)\n", rec.Package, rec.Version, rid, rec.SHA512, rec.ApprovedBy)
	}
	return nil
}

func resolveRecordedSHA512(st *store.Store, pkg, ver, dataDir string) (string, error) {
	var sha string
	if rec, err := st.GetDecision(pkg, ver); err == nil && rec != nil {
		if rec.HasMalwareAdvisory() {
			return "", fmt.Errorf("refusing to approve %s@%s: OSV malware advisory %s is on record (SHA-512 approvals cannot override malware advisories)",
				pkg, ver, policy.FormatAdvisoryIDs(rec.MalwareAdvisories, rec.MalwareOmitted))
		}
		sha = strings.ToLower(strings.TrimSpace(rec.SHA512))
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}

	if sha == "" {
		if idxSHA, err := st.GetVersionSHA512(pkg, ver); err == nil {
			sha = strings.ToLower(strings.TrimSpace(idxSHA))
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}

	if events, err := st.QueryAudit(0); err == nil {
		for i := len(events) - 1; i >= 0; i-- {
			ev := events[i]
			if ev.Package != pkg || ev.NewVersion != ver {
				continue
			}
			if ev.Decision == model.DecisionMalwareMarkCleared {
				break
			}
			if len(ev.MalwareAdvisories) > 0 || ev.MalwareOmitted > 0 {
				return "", fmt.Errorf("refusing to approve %s@%s: OSV malware advisory %s is recorded in audit log (SHA-512 approvals cannot override malware advisories)",
					pkg, ver, policy.FormatAdvisoryIDs(ev.MalwareAdvisories, ev.MalwareOmitted))
			}
			if sha == "" && strings.TrimSpace(ev.SHA512) != "" {
				sha = strings.ToLower(strings.TrimSpace(ev.SHA512))
			}
			break
		}
	}

	if !isValidSHA512Hex(sha) {
		return "", fmt.Errorf("no recorded SHA-512 digest found for %s@%s in %s; pass --sha512 <hex> explicitly", pkg, ver, dataDir)
	}
	return sha, nil
}

func isValidSHA512Hex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func runRevoke(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: douse revoke <pkg>@<ver> [--data-dir ~/.douse]")
	}

	pkg, ver, err := parsePkgVersion(pos[0])
	if err != nil {
		return err
	}
	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}
	// A project approval lives in the reviewed approvals file, not in this
	// store, so the next check honors it again: say so rather than let the
	// revocation look complete.
	var projectNote string
	if rec, err := st.GetDecision(pkg, ver); err == nil && rec.State == model.TrustApproved && rec.ApprovalSource != "" {
		projectNote = fmt.Sprintf("the project approval in %s allowed %s@%s, and checks that read it keep honoring it: run `douse approvals revoke %s@%s` in a change of its own to withdraw it",
			rec.ApprovalSource, pkg, ver, pkg, ver)
	}
	if err := st.DeleteApproval(pkg, ver); err != nil {
		if errors.Is(err, store.ErrNotFound) && projectNote != "" {
			return fmt.Errorf("no local approval of %s@%s to revoke: %s", pkg, ver, projectNote)
		}
		return err
	}
	if err := st.MarkRevoked(pkg, ver, "approval revoked via CLI"); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Revoked approval for %s@%s\n", pkg, ver)
	if projectNote != "" {
		fmt.Fprintf(stdout, "Note: %s.\n", projectNote)
	}
	return nil
}

// runClearMalwareMark clears the OSV malware advisories on record for a
// version, which keep it quarantined while OSV gives no answer for it, after
// an operator has checked them: for an advisory that OSV withdrew while it
// could not be reached, or with OSV turned off. It writes an audit event
// naming the advisories before it clears them. A running douse holds the
// mark in memory and keeps refusing the version until it restarts, and an
// answer from OSV that still lists an advisory records it again.
func runClearMalwareMark(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("clear-malware-mark", flag.ContinueOnError)
	fs.SetOutput(stderr)
	by := fs.String("by", currentUser(), "operator clearing the mark")
	reason := fs.String("reason", "", "why the advisory no longer applies (required)")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*reason) == "" {
		return errors.New("usage: douse clear-malware-mark <pkg>@<ver> --reason \"...\" [--by user] [--data-dir ~/.douse]")
	}
	pkg, ver, err := parsePkgVersion(pos[0])
	if err != nil {
		return err
	}
	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}
	was := ""
	_, err = st.ClearMalwareAdvisories(pkg, ver, func(rec model.DecisionRecord) model.AuditEvent {
		was = "OSV malware advisory " + policy.FormatAdvisoryIDs(rec.MalwareAdvisories, rec.MalwareOmitted)
		return model.AuditEvent{
			Timestamp:       time.Now().UTC(),
			Package:         pkg,
			NewVersion:      ver,
			SHA512:          rec.SHA512,
			Decision:        model.DecisionMalwareMarkCleared,
			Reason:          fmt.Sprintf("malware mark cleared via CLI by %s: %s (was %s)", *by, strings.TrimSpace(*reason), was),
			MalwareOnRecord: rec.MalwareAdvisories,
			OnRecordOmitted: rec.MalwareOmitted,
		}
	})
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no OSV malware advisory is on record for %s@%s", pkg, ver)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Cleared the malware mark of %s@%s (was %s) and recorded it in the audit log.\n", pkg, ver, was)
	fmt.Fprintln(stdout, "Restart douse: a running proxy keeps refusing the version until then. An OSV answer that still lists an advisory marks it again.")
	return nil
}

func buildOSVClient(baseURL, upstreamProxy string) (*osv.Client, error) {
	opts := osv.Options{BaseURL: baseURL}
	if strings.TrimSpace(upstreamProxy) != "" {
		proxyFn, err := proxy.UpstreamProxyFunc(upstreamProxy)
		if err != nil {
			return nil, err
		}
		opts.ProxyFunc = proxyFn
	}
	return osv.NewClient(opts), nil
}

func buildPolicyEngine(fs *flag.FlagSet, profileName, policyPath string, osvClient *osv.Client) (*policy.Engine, error) {
	s, err := readPolicySettings(fs, profileName, policyPath)
	if err != nil {
		return nil, err
	}
	return newPolicyEngine(s, osvClient)
}

// policySettings are the command-line settings a policy engine is built from.
type policySettings struct {
	profile string
	// explicitProfile is set when --profile was given: it then replaces the
	// policy file's profile.
	explicitProfile bool
	// auditOnly is --audit-only, when it was given on the CLI.
	auditOnly    *bool
	policyData   []byte
	policySource *policy.Source
	// allowYoungBin is --allow-young-platform-binary, when it was given.
	allowYoungBin *bool
}

func readPolicySettings(fs *flag.FlagSet, profileName, policyPath string) (policySettings, error) {
	s := policySettings{profile: profileName}
	if fs != nil {
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "profile":
				s.explicitProfile = true
			case "audit-only":
				audit := strings.EqualFold(f.Value.String(), "true")
				s.auditOnly = &audit
			case "allow-young-platform-binary":
				allow := strings.EqualFold(f.Value.String(), "true")
				s.allowYoungBin = &allow
			}
		})
	}
	pin, err := policyPinFlags(fs, policyPath)
	if err != nil {
		return s, err
	}
	if strings.TrimSpace(policyPath) != "" {
		data, src, err := readPolicySource(policyPath, pin)
		if err != nil {
			return s, err
		}
		s.policyData = data
		s.policySource = &src
	}
	return s, nil
}

func newPolicyEngine(s policySettings, osvClient *osv.Client) (*policy.Engine, error) {
	opts, err := policy.OptionsForProfile(policy.Profile(s.profile))
	if err != nil {
		return nil, err
	}
	opts.OSVClient = osvClient
	if s.policySource != nil {
		opts, err = policy.ParsePolicyFile(s.policyData, s.policySource.String(), opts)
		if err != nil {
			return nil, err
		}
		src := *s.policySource
		opts.Source = &src
		if s.explicitProfile {
			// Explicit CLI --profile takes precedence over the policy file's default profile
			// while preserving blocklists, deny_capabilities, and slopsquat settings.
			// When --profile audit-only overlays a strict policy file, preserve ProfileStrict
			// and all configured detection switches while enabling AuditOnly so audit-only
			// reports identically to strict enforcement (#166).
			profOpts, err := policy.OptionsForProfile(policy.Profile(s.profile))
			if err != nil {
				return nil, err
			}
			if profOpts.Profile == policy.ProfileAuditOnly {
				opts.AuditOnly = true
				if opts.Profile != policy.ProfileStrict {
					opts.Profile = policy.ProfileAuditOnly
				}
			} else {
				opts.Profile = profOpts.Profile
				opts.AuditOnly = profOpts.AuditOnly
				opts.QuarantineOnAnyAddedCapability = profOpts.QuarantineOnAnyAddedCapability
				opts.QuarantineBrandNewWithAnyCap = profOpts.QuarantineBrandNewWithAnyCap
				opts.QuarantinePlatformBinaryRecompile = profOpts.QuarantinePlatformBinaryRecompile
			}
		}
		opts.OSVClient = osvClient
	}
	if s.auditOnly != nil {
		cliAuditOnlyProfile := s.explicitProfile && strings.EqualFold(strings.TrimSpace(s.profile), string(policy.ProfileAuditOnly))
		if (opts.Profile == policy.ProfileAuditOnly || cliAuditOnlyProfile) && !*s.auditOnly {
			return nil, fmt.Errorf("policy: profile %q conflicts with --audit-only=false", policy.ProfileAuditOnly)
		}
		opts.AuditOnly = *s.auditOnly
	}
	if s.allowYoungBin != nil {
		opts.AllowYoungPlatformBinaryRecompile = *s.allowYoungBin
	}
	return policy.NewEngine(opts), nil
}

func runAllowlist(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("allowlist", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")
	jsonOut := fs.Bool("json", false, "output JSON")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	recs, err := st.ListApprovals()
	if err != nil {
		return err
	}

	if *jsonOut {
		if recs == nil {
			recs = []model.ApprovalRecord{}
		}
		return writePrettyJSON(stdout, recs)
	}

	if len(recs) == 0 {
		fmt.Fprintln(stdout, "No approvals recorded.")
		return nil
	}

	for _, r := range recs {
		fmt.Fprintf(stdout, "%s@%s\treview_id=%s\tsha512=%s\tby=%s\tat=%s\treason=%q\n",
			r.Package, r.Version, model.ReviewID(r.Package, r.Version, r.SHA512), r.SHA512, r.ApprovedBy, r.ApprovedAt.Format(time.RFC3339), r.Reason)
	}
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}

	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	limit := fs.Int("limit", 20, "maximum number of recent events to display")
	verify := fs.Bool("verify", false, "verify cryptographic SHA-256 hash chain across audit.jsonl")
	jsonOut := fs.Bool("json", false, "output JSON")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	repair := len(pos) == 1 && pos[0] == "repair"
	if len(pos) > 0 && !repair {
		return errors.New("usage: douse audit [--limit 20] [--verify] [--json] [--data-dir ~/.douse] | douse audit repair [--json] [--data-dir ~/.douse]")
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	if repair {
		res, err := st.RepairAuditTail()
		if *jsonOut {
			_ = writePrettyJSON(stdout, res)
			return err
		}
		if err != nil {
			return err
		}
		if !res.Repaired {
			fmt.Fprintln(stdout, "The audit log ends in a complete line; nothing to repair.")
			return nil
		}
		fmt.Fprintf(stdout, "Moved an incomplete last line of %d bytes (sha256 %s) from audit.jsonl to %s, and recorded the repair in the log.\n",
			res.Bytes, res.SHA256, res.SavedTo)
		return nil
	}

	if *verify {
		res, err := st.VerifyAuditChain()
		if *jsonOut {
			_ = writePrettyJSON(stdout, res)
			return err
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Audit chain valid: %d events (%d chained, %d legacy, head=%s)\n",
			res.TotalEvents, res.ChainedEvents, res.LegacyEvents, res.HeadHash)
		printAuditRetention(stdout, res)
		return nil
	}

	events, err := st.QueryAudit(*limit)
	if err != nil {
		return err
	}

	if *jsonOut {
		if events == nil {
			events = []model.AuditEvent{}
		}
		return writePrettyJSON(stdout, events)
	}

	if len(events) == 0 {
		fmt.Fprintln(stdout, "No audit events recorded.")
		return nil
	}

	for _, ev := range events {
		caps := "NONE"
		if len(ev.AddedCaps) > 0 {
			caps = strings.Join(ev.AddedCaps, ",")
		}
		target := ev.Package + "@" + ev.NewVersion
		if ev.Package == "" {
			// Not about a package, such as the record of a rotation.
			target = "-"
		}
		fmt.Fprintf(stdout, "%s\t%s\tprev=%s\tbaseline=%s\tdecision=%s\tadded=%s\tcache_hit=%v\tlatency=%.2fms\t%s\n",
			ev.Timestamp.Format(time.RFC3339),
			target,
			ev.PrevVersion,
			ev.BaselineSource,
			ev.Decision,
			caps,
			ev.CacheHit,
			ev.LatencyMs,
			ev.Reason,
		)
	}
	return nil
}

// printAuditRetention reports what the retained audit log no longer holds:
// events rotation deleted, with or without a record, and events whose text
// or lists were cut to the line limit.
func printAuditRetention(w io.Writer, res store.AuditVerifyResult) {
	if res.HistoryDropped {
		if !res.OldestEvent.IsZero() {
			fmt.Fprintf(w, "Retained history starts at %s; older events were deleted.\n", res.OldestEvent.UTC().Format(time.RFC3339))
		}
		if res.DroppedEvents > 0 {
			fmt.Fprintf(w, "Rotation deleted %d events and recorded each deletion in the log.\n", res.DroppedEvents)
		}
		if res.UnrecordedDrop {
			fmt.Fprintln(w, "Warning: the oldest retained event does not follow the deleted history on record, so events were deleted without a record: by a douse version that wrote none, by hand, or by tampering.")
		}
	}
	if res.TruncatedEvents > 0 {
		fmt.Fprintf(w, "%d events have text or lists cut to the audit line limit (marked \"truncated\").\n", res.TruncatedEvents)
	}
}

func runBench(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	concurrency := fs.Int("concurrency", 50, "number of concurrent singleflight workers")
	jsonOut := fs.Bool("json", false, "output JSON")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	report, err := eval.Run(eval.Options{Concurrency: *concurrency})
	if err != nil {
		return err
	}

	if *jsonOut {
		return writePrettyJSON(stdout, report)
	}

	fmt.Fprint(stdout, eval.FormatMarkdown(report))
	return nil
}

func runReplay(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	flowMode := fs.String("flow-diff", "", "include destination-comparison scenarios (off|shadow|warn|enforce)")
	fs.SetOutput(stderr)
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy profile (balanced|strict)")
	jsonOut := fs.Bool("json", false, "output JSON")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	mode := flowdiff.Mode("")
	if *flowMode != "" {
		var err error
		mode, err = flowdiff.ParseMode(*flowMode)
		if err != nil {
			return err
		}
	}
	report, err := eval.RunProxyReplay(context.Background(), eval.ReplayOptions{
		FlowDiff: mode,
		Profile:  policy.Profile(strings.ToLower(strings.TrimSpace(*profile))),
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := writePrettyJSON(stdout, report); err != nil {
			return err
		}
	} else {
		fmt.Fprint(stdout, eval.FormatReplayMarkdown(report))
	}
	if !report.AllPassed {
		return errors.New("replay evaluation failed one or more cases")
	}
	return nil
}

func runCalibrate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("calibrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registryURL := fs.String("registry", "https://registry.npmjs.org", "npm registry base URL")
	flowMode := fs.String("flow-diff", "shadow", "destination comparison (off|shadow|warn|enforce)")
	pkgsCSV := fs.String("packages", "", "comma-separated package list (default: curated adversarial benign set)")
	pkgsFile := fs.String("packages-file", "", "newline-separated file of npm package names (# comments allowed)")
	pairs := fs.Int("pairs", 3, "consecutive stable release pairs per package")
	concurrency := fs.Int("concurrency", 8, "concurrent package fetches")
	profile := fs.String("profile", string(policy.ProfileBalanced), "policy guardrail profile (balanced|strict|audit-only)")
	jsonOut := fs.Bool("json", false, "output JSON")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	pkgs := splitCSV(*pkgsCSV)
	if strings.TrimSpace(*pkgsFile) != "" {
		filePkgs, err := loadPackagesFile(*pkgsFile)
		if err != nil {
			return err
		}
		pkgs = append(pkgs, filePkgs...)
	}

	report, err := eval.RunCalibration(context.Background(), eval.CalibrateOptions{
		FlowDiff:    flowdiff.Mode(*flowMode),
		RegistryURL: *registryURL,
		Packages:    pkgs,
		PairsPerPkg: *pairs,
		Concurrency: *concurrency,
		Profile:     policy.Profile(*profile),
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writePrettyJSON(stdout, report)
	}
	fmt.Fprint(stdout, eval.FormatCalibrationMarkdown(report))
	return nil
}

func loadPackagesFile(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read packages-file %s: %w", path, err)
	}
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		pkg := strings.TrimSpace(line)
		if pkg == "" {
			continue
		}
		if _, dup := seen[pkg]; dup {
			continue
		}
		seen[pkg] = struct{}{}
		out = append(out, pkg)
	}
	return out, nil
}

func inspectTarballFile(path string, limits tarball.Limits) (model.Fingerprint, error) {
	return inspectTarballFileOpts(path, limits, false)
}

func inspectTarballFileOpts(path string, limits tarball.Limits, skipFlow bool) (model.Fingerprint, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.Fingerprint{}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limits.MaxCompressedBytes+1))
	if err != nil {
		return model.Fingerprint{}, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limits.MaxCompressedBytes {
		return model.Fingerprint{}, fmt.Errorf("%s exceeds max compressed tarball size (%d bytes)", path, limits.MaxCompressedBytes)
	}

	sha512Hex := store.SHA512Hex(data)
	res, err := tarball.InspectBytes(data, limits)
	if err != nil {
		return model.Fingerprint{}, err
	}

	pkg := strings.TrimSpace(res.PackageJSON.Name)
	if pkg == "" {
		pkg = filepath.Base(path)
	}
	ver := strings.TrimSpace(res.PackageJSON.Version)
	if ver == "" {
		ver = "0.0.0"
	}
	return capability.BuildFingerprintFromInput(capability.FingerprintInput{
		Package:              pkg,
		Version:              ver,
		SHA512:               sha512Hex,
		HasManifest:          res.HasPackage,
		ManifestName:         res.PackageJSON.Name,
		ManifestVersion:      res.PackageJSON.Version,
		HasPlatformTarget:    res.PackageJSON.HasPlatformTarget(),
		Scripts:              res.PackageJSON.Scripts,
		HasBindingGyp:        res.HasBindingGyp || res.PackageJSON.Gypfile,
		Files:                res.SourceFiles,
		FileTokenCounts:      res.FileTokenCounts,
		BinaryDigests:        res.BinaryDigests,
		ReachableFiles:       res.ReachableFiles,
		ExtraArtifacts:       res.MCPArtifacts,
		NativeBinaries:       res.NativeBinaries,
		WasmModules:          res.WasmModules,
		Dependencies:         res.PackageJSON.Dependencies,
		OptionalDependencies: res.PackageJSON.OptionalDependencies,
		PeerDependencies:     res.PackageJSON.PeerDependencies,
		SkipFlow:             skipFlow,
	})
}

func parsePkgVersion(spec string) (string, string, error) {
	spec = strings.TrimSpace(spec)
	idx := strings.LastIndex(spec, "@")
	if idx <= 0 || idx >= len(spec)-1 {
		return "", "", fmt.Errorf("invalid package@version %q", spec)
	}
	return spec[:idx], spec[idx+1:], nil
}

// parseInterspersedFlags parses flags with fs even when positional arguments
// appear before flags (e.g. `douse inspect pkg.tgz --json`).
func parseInterspersedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs []string
	var posArgs []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if eqIdx := strings.IndexByte(name, '='); eqIdx >= 0 {
				continue
			}
			if fl := fs.Lookup(name); fl != nil {
				if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
					continue
				}
				if i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			}
			continue
		}
		posArgs = append(posArgs, arg)
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, nil
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return u
	}
	return "user"
}
