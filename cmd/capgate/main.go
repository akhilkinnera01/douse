// Command capgate provides the CLI for the capgate zero-wait npm security proxy,
// local tarball capability inspection/diffing, human SHA-512 approvals, and audit logs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/akhilkinnera/capgate/internal/capability"
	"github.com/akhilkinnera/capgate/internal/eval"
	"github.com/akhilkinnera/capgate/internal/model"
	"github.com/akhilkinnera/capgate/internal/osv"
	"github.com/akhilkinnera/capgate/internal/policy"
	"github.com/akhilkinnera/capgate/internal/proxy"
	"github.com/akhilkinnera/capgate/internal/store"
	"github.com/akhilkinnera/capgate/internal/tarball"
)

const version = "v0.1.0"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "capgate: %v\n", err)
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
	case "inspect":
		return runInspect(rest, stdout, stderr)
	case "diff":
		return runDiff(rest, stdout, stderr)
	case "approve":
		return runApprove(rest, stdout, stderr)
	case "allowlist":
		return runAllowlist(rest, stdout, stderr)
	case "audit":
		return runAudit(rest, stdout, stderr)
	case "bench":
		return runBench(rest, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "capgate %s\n", version)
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
	fmt.Fprint(w, `capgate — zero-wait capability-delta security proxy for npm

Usage:
  capgate start [--addr :4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--osv=true]
  capgate inspect <tarball.tgz> [--json]
  capgate diff <prev.tgz> <new.tgz> [--json]
  capgate approve <pkg>@<ver> --sha512 <hex> [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
  capgate version
`)
}

func runStart(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".capgate"
	}

	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":4873", "listen address")
	upstream := fs.String("upstream", "https://registry.npmjs.org", "upstream npm registry URL")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")
	enableOSV := fs.Bool("osv", true, "enable OSV emergency CVE lookup")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	var osvClient *osv.Client
	if *enableOSV {
		osvClient = osv.NewClient(osv.Options{})
	}
	opts := policy.DefaultOptions()
	opts.OSVClient = osvClient
	engine := policy.NewEngine(opts)

	srv, err := proxy.NewServer(proxy.Config{
		UpstreamURL: *upstream,
		ListenAddr:  *addr,
		Store:       st,
		Engine:      engine,
		OSVClient:   osvClient,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "capgate listening on %s -> %s (data-dir: %s, osv: %v)\n", *addr, *upstream, st.BaseDir(), *enableOSV)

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
		return <-errCh
	}
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: capgate inspect <tarball.tgz> [--json]")
	}

	fp, err := inspectTarballFile(pos[0])
	if err != nil {
		return err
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
			fmt.Fprintf(stdout, "  %s:%d — [%s] %s (%s)\n", ev.File, ev.Line, ev.CapName, ev.Reason, strings.TrimSpace(ev.Snippet))
		}
	}

	return nil
}

func runDiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: capgate diff <prev.tgz> <new.tgz> [--json]")
	}

	prevFP, err := inspectTarballFile(pos[0])
	if err != nil {
		return fmt.Errorf("inspect prev: %w", err)
	}
	nextFP, err := inspectTarballFile(pos[1])
	if err != nil {
		return fmt.Errorf("inspect new: %w", err)
	}

	start := time.Now()
	delta := proxy.ComputeFullDelta(&prevFP, &nextFP)
	delta.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0

	engine := policy.NewEngine(policy.DefaultOptions())
	decision := engine.Evaluate(delta, nextFP, &prevFP, nil, nil)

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
		defaultDataDir = ".capgate"
	}

	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sha512Hex := fs.String("sha512", "", "exact SHA-512 hex digest of tarball")
	by := fs.String("by", currentUser(), "approving operator")
	reason := fs.String("reason", "", "approval justification")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*sha512Hex) == "" {
		return errors.New("usage: capgate approve <pkg>@<ver> --sha512 <hex> [--by user] [--reason \"...\"] [--data-dir ~/.capgate]")
	}

	pkg, ver, err := parsePkgVersion(pos[0])
	if err != nil {
		return err
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	rec := model.ApprovalRecord{
		Package:    pkg,
		Version:    ver,
		SHA512:     *sha512Hex,
		ApprovedBy: *by,
		Reason:     *reason,
		ApprovedAt: time.Now().UTC(),
	}
	if err := st.PutApproval(rec); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Approved %s@%s (sha512=%s, by=%s)\n", rec.Package, rec.Version, strings.ToLower(strings.TrimSpace(rec.SHA512)), rec.ApprovedBy)
	return nil
}

func runAllowlist(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".capgate"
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
		fmt.Fprintf(stdout, "%s@%s\tsha512=%s\tby=%s\tat=%s\treason=%q\n",
			r.Package, r.Version, r.SHA512, r.ApprovedBy, r.ApprovedAt.Format(time.RFC3339), r.Reason)
	}
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".capgate"
	}

	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	limit := fs.Int("limit", 20, "maximum number of recent events to display")
	jsonOut := fs.Bool("json", false, "output JSON")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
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
		fmt.Fprintf(stdout, "%s\t%s@%s\tprev=%s\tdecision=%s\tadded=%s\tcache_hit=%v\tlatency=%.2fms\t%s\n",
			ev.Timestamp.Format(time.RFC3339),
			ev.Package,
			ev.NewVersion,
			ev.PrevVersion,
			ev.Decision,
			caps,
			ev.CacheHit,
			ev.LatencyMs,
			ev.Reason,
		)
	}
	return nil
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

func inspectTarballFile(path string) (model.Fingerprint, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.Fingerprint{}, err
	}
	defer f.Close()

	limits := tarball.DefaultLimits()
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
	hasGyp := res.HasBindingGyp || res.PackageJSON.Gypfile

	return capability.BuildFingerprint(
		pkg,
		ver,
		sha512Hex,
		res.PackageJSON.Scripts,
		hasGyp,
		res.SourceFiles,
		res.MCPArtifacts,
	), nil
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
// appear before flags (e.g. `capgate inspect pkg.tgz --json`).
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
