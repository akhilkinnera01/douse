package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/douse/internal/proxy"
)

const (
	npmConfigProbeTimeout = 15 * time.Second
	maxNPMProbeStdout     = 4 << 20
	maxNPMProbeStderr     = 64 << 10
)

var (
	npmConfigListTailFlags = []string{
		"--json",
		"--no-parseable",
		"--no-long",
		"--no-all",
		"--no-usage",
		"--no-version",
		"--no-versions",
		"--no-timing",
		"--no-progress",
		"--no-update-notifier",
		"--loglevel=error",
	}
	npmPrefixTailFlags = []string{
		"--no-json",
		"--no-parseable",
		"--no-long",
		"--no-usage",
		"--no-version",
		"--no-versions",
		"--no-timing",
		"--no-progress",
		"--ignore-scripts",
		"--no-update-notifier",
		"--loglevel=error",
	}
)

type npmInvocation struct {
	isNPM        bool
	tool         string // "npm" or "npx"
	toolPath     string
	toolArgs     []string
	ambiguousErr error
}

type npmProxyConfig struct {
	httpProxy  string
	httpsProxy string
	noProxy    []string
	redacted   bool // npm omitted proxy/https-proxy keys from config JSON (for example, credentials)
}

func (c npmProxyConfig) active() bool {
	return c.httpProxy != "" || c.httpsProxy != "" || c.redacted
}

func (c npmProxyConfig) effectiveForScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "https":
		if c.httpsProxy != "" {
			return c.httpsProxy
		}
		return c.httpProxy
	case "http":
		return c.httpProxy
	default:
		return ""
	}
}

type npmRunPlan struct {
	isNPM           bool
	isPnpm          bool
	isGlobal        bool
	lockRoot        string
	scopeRegistries map[string]string
	proxyCfg        npmProxyConfig
	logsDirSet      bool // npm's logs-dir is set by a flag, the environment or a config file
}

type npmEffectiveConfig struct {
	Registry            string `json:"registry"`
	Global              bool   `json:"global"`
	ReplaceRegistryHost string `json:"replace-registry-host"`
	Cache               string `json:"cache"`
	LogsDir             string `json:"logs-dir"`
	IgnoreScripts       *bool  `json:"ignore-scripts"`
}

type npmProbeResult struct {
	effective       npmEffectiveConfig
	sentinel        npmEffectiveConfig
	prefix          string
	scopeRegistries map[string]string
	proxyCfg        npmProxyConfig
}

// npmConfigProbeHook allows unit tests to stub npm config/prefix probes
// without spawning npm. Always nil in production binaries.
var npmConfigProbeHook func(ctx context.Context, tool, toolPath string, probeArgs []string, env []string, sentinelRegistry string) (npmProbeResult, error)

func detectNPMInvocation(cmdArgs []string) npmInvocation {
	if len(cmdArgs) == 0 {
		return npmInvocation{}
	}
	if kind := npmToolKind(cmdArgs[0]); kind != "" {
		return npmInvocation{
			isNPM:    true,
			tool:     kind,
			toolPath: cmdArgs[0],
			toolArgs: cmdArgs[1:],
		}
	}
	if isWindowsCmdExe(cmdArgs[0]) {
		return unwrapWindowsCmdInvocation(cmdArgs[1:])
	}
	return npmInvocation{}
}

func pathBaseAnyOS(p string) string {
	p = strings.TrimSpace(p)
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
		p = p[idx+1:]
	}
	return strings.ToLower(p)
}

func npmToolKind(exe string) string {
	switch pathBaseAnyOS(exe) {
	case "npm", "npm.cmd", "npm.exe", "npm.bat":
		return "npm"
	case "npx", "npx.cmd", "npx.exe", "npx.bat":
		return "npx"
	default:
		return ""
	}
}

func isWindowsCmdExe(exe string) bool {
	switch pathBaseAnyOS(exe) {
	case "cmd", "cmd.exe":
		return true
	default:
		return false
	}
}

func unwrapWindowsCmdInvocation(args []string) npmInvocation {
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(strings.TrimSpace(args[i]))
		switch {
		case low == "/c" || low == "/k":
			rest := args[i+1:]
			if len(rest) == 0 {
				return npmInvocation{}
			}
			if kind := npmToolKind(rest[0]); kind != "" {
				return npmInvocation{
					isNPM:    true,
					tool:     kind,
					toolPath: rest[0],
					toolArgs: rest[1:],
				}
			}
			if len(rest) == 1 && strings.ContainsAny(rest[0], " \t") {
				toks := splitSimpleCommandString(rest[0])
				if len(toks) > 0 {
					if kind := npmToolKind(toks[0]); kind != "" {
						if strings.ContainsAny(rest[0], "&|;") {
							return npmInvocation{
								isNPM:        true,
								tool:         kind,
								ambiguousErr: errors.New("ambiguous cmd.exe shell command string invoking npm/npx; pass npm/npx and its arguments directly instead of chaining shell operators"),
							}
						}
						return npmInvocation{
							isNPM:    true,
							tool:     kind,
							toolPath: toks[0],
							toolArgs: toks[1:],
						}
					}
				}
			}
			return npmInvocation{}
		case isCmdExeOption(low):
			continue
		default:
			return npmInvocation{}
		}
	}
	return npmInvocation{}
}

func isCmdExeOption(arg string) bool {
	switch arg {
	case "/a", "/u", "/q", "/d", "/s", "/e:on", "/e:off", "/f:on", "/f:off", "/v:on", "/v:off":
		return true
	default:
		return strings.HasPrefix(arg, "/t:")
	}
}

func splitSimpleCommandString(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inToken := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			inToken = true
		case ' ', '\t':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// isWorkspaceSelectorToken reports whether arg is a workspace selection flag
// token (`-w`, `-ws`, `--workspace`, `--workspaces`, `--no-workspaces`, with
// any leading-hyphen count accepted by nopt). `npm config list` and
// `npm prefix` reject workspace flags with ENOWORKSPACES even though workspace
// selectors do not alter default registry configuration. We drop only the
// flag token itself, never a subsequent argument, so a following registry flag
// (e.g. `-w -reg https://...`) remains visible to npm's own parser.
func isWorkspaceSelectorToken(arg string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	trimmed := strings.TrimLeft(arg, "-")
	if trimmed == "" {
		return false
	}
	name, _, _ := strings.Cut(trimmed, "=")
	switch strings.ToLower(name) {
	case "w", "ws", "workspace", "workspaces", "no-workspaces":
		return true
	default:
		return false
	}
}

// prepareNPMProbeArgs passes the wrapped command's arguments up to `--`
// directly to npm's own CLI parser (dropping only workspace selector tokens
// rejected by `npm config list` / `npm prefix`). Delegating argument parsing
// to npm itself ensures single-hyphen flags (`-reg`, `-registry`), repeated
// hyphens (`---registry`), shorthand aliases (`--local`, `-C`), and arbitrary
// npx option-value pairs follow npm's exact parser semantics, while
// conservatively rejecting ambiguous npx invocations that pass registry flags
// without separating command arguments after `--`.
func prepareNPMProbeArgs(toolArgs []string) []string {
	out := make([]string, 0, len(toolArgs))
	for _, arg := range toolArgs {
		if arg == "--" {
			break
		}
		if isWorkspaceSelectorToken(arg) {
			continue
		}
		out = append(out, arg)
	}
	return out
}

func resolveNPMBinary(tool, toolPath string) (string, error) {
	if tool == "npm" && toolPath != "" {
		if strings.ContainsAny(toolPath, `/\`) {
			return toolPath, nil
		}
		if found, err := exec.LookPath(toolPath); err == nil {
			return found, nil
		}
	}
	if tool == "npx" && strings.ContainsAny(toolPath, `/\`) {
		dir := filepath.Dir(toolPath)
		base := pathBaseAnyOS(toolPath)
		candidate := "npm" + strings.TrimPrefix(base, "npx")
		full := filepath.Join(dir, candidate)
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return full, nil
		}
	}
	return exec.LookPath("npm")
}

func probeEffectiveNPMConfig(ctx context.Context, tool, toolPath string, probeArgs []string, env []string, sentinelRegistry string) (npmProbeResult, error) {
	if npmConfigProbeHook != nil {
		return npmConfigProbeHook(ctx, tool, toolPath, probeArgs, env, sentinelRegistry)
	}
	npmBin, err := resolveNPMBinary(tool, toolPath)
	if err != nil {
		return npmProbeResult{}, fmt.Errorf("locate npm to validate effective registry configuration: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, npmConfigProbeTimeout)
	defer cancel()

	runProbe := func(runEnv []string, maxOut int64, head, tail []string) (string, string, error) {
		args := make([]string, 0, len(head)+len(probeArgs)+len(tail))
		args = append(args, head...)
		args = append(args, probeArgs...)
		args = append(args, tail...)

		cmd := exec.CommandContext(probeCtx, npmBin, args...)
		cmd.Env = runEnv
		outBuf := &limitedBuffer{limit: maxOut}
		errBuf := &limitedBuffer{limit: maxNPMProbeStderr}
		cmd.Stdout = outBuf
		cmd.Stderr = errBuf
		err := cmd.Run()
		if outBuf.truncated {
			return "", errBuf.String(), errors.New("npm probe output exceeded size limit")
		}
		return outBuf.String(), errBuf.String(), err
	}

	sentinelEnv := setNPMConfigEnvVar(env, "NPM_CONFIG_REGISTRY", sentinelRegistry)

	var (
		cfgOut, cfgErrOut       string
		cfgErr                  error
		sentOut, sentErrOut     string
		sentErr                 error
		prefixOut, prefixErrOut string
		prefixErr               error
		wg                      sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		cfgOut, cfgErrOut, cfgErr = runProbe(env, maxNPMProbeStdout, []string{"config", "list"}, npmConfigListTailFlags)
	}()
	go func() {
		defer wg.Done()
		sentOut, sentErrOut, sentErr = runProbe(sentinelEnv, maxNPMProbeStdout, []string{"config", "list"}, npmConfigListTailFlags)
	}()
	go func() {
		defer wg.Done()
		prefixOut, prefixErrOut, prefixErr = runProbe(env, maxNPMProbeStderr, []string{"prefix"}, npmPrefixTailFlags)
	}()
	wg.Wait()

	if cfgErr != nil {
		detail := redactDiagnosticText(strings.TrimSpace(cfgErrOut))
		if detail != "" {
			return npmProbeResult{}, fmt.Errorf("inspect effective npm configuration: %w (%s)", cfgErr, detail)
		}
		return npmProbeResult{}, fmt.Errorf("inspect effective npm configuration: %w", cfgErr)
	}
	var eff npmEffectiveConfig
	if err := json.Unmarshal([]byte(cfgOut), &eff); err != nil {
		return npmProbeResult{}, fmt.Errorf("parse effective npm configuration JSON: %w", err)
	}
	scopeRegs := extractNPMScopeRegistries([]byte(cfgOut))
	proxyCfg := extractNPMProxyConfig([]byte(cfgOut), true)

	if sentErr != nil {
		detail := redactDiagnosticText(strings.TrimSpace(sentErrOut))
		if detail != "" {
			return npmProbeResult{}, fmt.Errorf("verify npm CLI registry precedence: %w (%s)", sentErr, detail)
		}
		return npmProbeResult{}, fmt.Errorf("verify npm CLI registry precedence: %w", sentErr)
	}
	var sent npmEffectiveConfig
	if err := json.Unmarshal([]byte(sentOut), &sent); err != nil {
		return npmProbeResult{}, fmt.Errorf("parse npm CLI precedence JSON: %w", err)
	}

	if eff.Global {
		return npmProbeResult{effective: eff, sentinel: sent, scopeRegistries: scopeRegs, proxyCfg: proxyCfg}, nil
	}
	if prefixErr != nil {
		detail := redactDiagnosticText(strings.TrimSpace(prefixErrOut))
		if detail != "" {
			return npmProbeResult{}, fmt.Errorf("resolve effective npm project prefix: %w (%s)", prefixErr, detail)
		}
		return npmProbeResult{}, fmt.Errorf("resolve effective npm project prefix: %w", prefixErr)
	}
	prefix := strings.TrimSpace(prefixOut)
	if idx := strings.IndexAny(prefix, "\r\n"); idx >= 0 {
		prefix = strings.TrimSpace(prefix[:idx])
	}
	if prefix == "" {
		return npmProbeResult{}, errors.New("resolve effective npm project prefix: empty prefix returned")
	}
	return npmProbeResult{effective: eff, sentinel: sent, prefix: prefix, scopeRegistries: scopeRegs, proxyCfg: proxyCfg}, nil
}

func extractNPMScopeRegistries(cfgJSON []byte) map[string]string {
	var raw map[string]any
	if err := json.Unmarshal(cfgJSON, &raw); err != nil || len(raw) == 0 {
		return nil
	}
	var out map[string]string
	for k, v := range raw {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !strings.HasPrefix(lk, "@") || !strings.HasSuffix(lk, ":registry") {
			continue
		}
		scope := strings.TrimSuffix(lk, ":registry")
		if scope == "@" || strings.ContainsAny(scope, "/ ") {
			continue
		}
		val, ok := v.(string)
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[scope] = val
	}
	return out
}

func extractNPMProxyConfig(cfgJSON []byte, detectRedacted bool) npmProxyConfig {
	var raw map[string]any
	if err := json.Unmarshal(cfgJSON, &raw); err != nil || len(raw) == 0 {
		return npmProxyConfig{}
	}
	var cfg npmProxyConfig
	if v, ok := raw["proxy"].(string); ok {
		cfg.httpProxy = strings.TrimSpace(v)
	}
	if v, ok := raw["https-proxy"].(string); ok {
		cfg.httpsProxy = strings.TrimSpace(v)
	}
	appendNoProxy := func(rawVal string) {
		for _, item := range strings.Split(rawVal, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				cfg.noProxy = append(cfg.noProxy, trimmed)
			}
		}
	}
	switch v := raw["noproxy"].(type) {
	case string:
		appendNoProxy(v)
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				appendNoProxy(s)
			}
		}
	}
	if detectRedacted {
		if _, hasNPMVer := raw["npm-version"]; hasNPMVer {
			_, hasProxy := raw["proxy"]
			_, hasHTTPSProxy := raw["https-proxy"]
			if !hasProxy || !hasHTTPSProxy {
				cfg.redacted = true
			}
		}
	}
	return cfg
}

func sameCanonicalRegistryOrigin(got, want string) bool {
	ug, err1 := url.Parse(strings.TrimSpace(got))
	uw, err2 := url.Parse(strings.TrimSpace(want))
	if err1 != nil || err2 != nil {
		return false
	}
	if !strings.EqualFold(ug.Scheme, uw.Scheme) || !strings.EqualFold(ug.Host, uw.Host) || ug.User != nil {
		return false
	}
	gp := strings.TrimRight(ug.Path, "/")
	wp := strings.TrimRight(uw.Path, "/")
	return gp == wp && ug.RawQuery == uw.RawQuery && ug.Fragment == uw.Fragment
}

// validateEffectiveNPMRunConfig validates that a wrapped npm/npx command uses
// the public npm registry (https://registry.npmjs.org), the only default
// registry douse run supports, and does not override NPM_CONFIG_REGISTRY,
// NPM_CONFIG_CACHE, or NPM_CONFIG_IGNORE_SCRIPTS via CLI arguments before
// Douse binds its proxy or starts npm.
func validateEffectiveNPMRunConfig(ctx context.Context, upstream string, cmdArgs []string, env []string) (npmRunPlan, error) {
	enforceIgnoreScripts := strings.EqualFold(strings.TrimSpace(envValueCaseInsensitive(env, "NPM_CONFIG_IGNORE_SCRIPTS")), "true")
	return validateEffectiveNPMRunConfigOpts(ctx, upstream, cmdArgs, env, enforceIgnoreScripts)
}

func validateEffectiveNPMRunConfigOpts(ctx context.Context, upstream string, cmdArgs []string, env []string, enforceIgnoreScripts bool) (npmRunPlan, error) {
	inv := detectNPMInvocation(cmdArgs)
	if !inv.isNPM {
		if pinv := detectPnpmInvocation(cmdArgs); pinv.isPnpm {
			return validateEffectivePnpmRunConfig(ctx, upstream, pinv, env)
		}
		return npmRunPlan{lockRoot: "."}, nil
	}
	if inv.ambiguousErr != nil {
		return npmRunPlan{}, inv.ambiguousErr
	}
	if !proxy.IsCanonicalPublicNPMRegistry(upstream) {
		return npmRunPlan{}, fmt.Errorf(
			"unsupported --upstream %q for npm/npx: douse run supports only the public npm registry (https://registry.npmjs.org); use 'douse start --upstream ... --public-base-url ...' for custom or private default registries",
			redactURLForDiagnostic(upstream),
		)
	}

	probeArgs := prepareNPMProbeArgs(inv.toolArgs)
	sentinel := "https://douse-probe-" + strings.ToLower(rand.Text()) + ".invalid/"
	res, err := probeEffectiveNPMConfig(ctx, inv.tool, inv.toolPath, probeArgs, env, sentinel)
	if err != nil {
		return npmRunPlan{}, err
	}

	if !sameCanonicalRegistryOrigin(res.sentinel.Registry, sentinel) {
		return npmRunPlan{}, fmt.Errorf(
			"CLI arguments override NPM_CONFIG_REGISTRY (effective registry %q) and would bypass Douse; remove CLI registry flags (or separate executed-command flags after '--' for npx) and use Douse's public npm registry default (https://registry.npmjs.org)",
			redactURLForDiagnostic(res.sentinel.Registry),
		)
	}

	if !proxy.IsCanonicalPublicNPMRegistry(res.effective.Registry) {
		return npmRunPlan{}, fmt.Errorf(
			"unsupported effective npm default registry %q: douse run supports only the public npm registry (https://registry.npmjs.org); remove custom default registry overrides (.npmrc, NPM_CONFIG_REGISTRY, or config files) or use 'douse start --upstream ... --public-base-url ...' for custom default registries",
			redactURLForDiagnostic(res.effective.Registry),
		)
	}

	if res.effective.ReplaceRegistryHost != "npmjs" {
		gotVal := redactDiagnosticText(res.effective.ReplaceRegistryHost)
		if gotVal == "" {
			gotVal = "(empty)"
		}
		return npmRunPlan{}, fmt.Errorf(
			"unsupported effective npm replace-registry-host %q: douse run requires exact replace-registry-host=npmjs ('always' can route private locked tarballs to the public registry, while 'never', case variants, or custom hostnames can bypass Douse on canonical public lockfiles); remove replace-registry-host overrides (.npmrc, NPM_CONFIG_REPLACE_REGISTRY_HOST, or CLI flags)",
			gotVal,
		)
	}

	// douse run puts its own empty cache in NPM_CONFIG_CACHE. Only a CLI
	// flag outranks the environment, and it would bring back packages that
	// npm cached outside this run.
	if want := envValueCaseInsensitive(env, "NPM_CONFIG_CACHE"); want != "" && !sameLocalPath(res.effective.Cache, want) {
		if strings.TrimSpace(res.effective.Cache) == "" {
			return npmRunPlan{}, errors.New(
				"npm omitted effective cache from 'npm config list --json' (npm redacts config values whose path contains a UUID or token-like segment, or the probe returned an empty cache), so Douse could not verify that CLI arguments do not override NPM_CONFIG_CACHE; use a --data-dir path without UUID/token-like segments and ensure no CLI --cache flag is set",
			)
		}
		return npmRunPlan{}, fmt.Errorf(
			"CLI arguments override NPM_CONFIG_CACHE (effective cache %q): douse run gives npm an empty cache of its own so that every package comes through Douse, and another cache would let npm install or run packages it cached without Douse; remove CLI cache flags (or separate executed-command flags after '--' for npx)",
			redactDiagnosticText(res.effective.Cache),
		)
	}

	// douse run injects NPM_CONFIG_IGNORE_SCRIPTS=true unless the caller
	// explicitly passed --ignore-scripts=false. Only a CLI flag outranks the
	// environment, and it would silently allow package lifecycle scripts.
	if enforceIgnoreScripts {
		if res.effective.IgnoreScripts == nil {
			return npmRunPlan{}, errors.New(
				"npm omitted effective ignore-scripts from 'npm config list --json', so Douse could not verify that lifecycle scripts remain disabled; pass 'douse run --ignore-scripts=false' only if you intentionally allow lifecycle scripts",
			)
		}
		if !*res.effective.IgnoreScripts {
			return npmRunPlan{}, errors.New(
				"CLI arguments override NPM_CONFIG_IGNORE_SCRIPTS (effective ignore-scripts=false): douse run disables package lifecycle scripts by default; remove CLI --no-ignore-scripts / --ignore-scripts=false flags (or pass 'douse run --ignore-scripts=false' explicitly to allow lifecycle scripts)",
			)
		}
	}

	return npmRunPlan{
		isNPM:           true,
		isGlobal:        res.effective.Global,
		lockRoot:        res.prefix,
		scopeRegistries: res.scopeRegistries,
		proxyCfg:        res.proxyCfg,
		logsDirSet:      strings.TrimSpace(res.effective.LogsDir) != "",
	}, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int64
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - int64(b.buf.Len())
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > rem {
		b.truncated = true
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

var (
	diagURLCredRe  = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
	diagTokenRe    = regexp.MustCompile(`(?i)(_authToken|_auth|_password|authorization\s*:\s*bearer|bearer)\s*[=:]?\s*([^\s"';,]+)`)
	diagCtrlCharRe = regexp.MustCompile(`[\x00-\x1f\x7f]+`)
)

func redactURLForDiagnostic(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "(empty)"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[invalid registry URL]"
	}
	clean := &url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   u.Path,
	}
	return clean.String()
}

func redactDiagnosticText(s string) string {
	if s == "" {
		return ""
	}
	s = diagURLCredRe.ReplaceAllString(s, `${1}[redacted]@`)
	s = diagTokenRe.ReplaceAllString(s, `${1}=[redacted]`)
	s = diagCtrlCharRe.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		s = s[:256] + "..."
	}
	return s
}

func validateOSVURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("--osv-url must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid --osv-url %q: expected http:// or https:// URL", redactURLForDiagnostic(raw))
	}
	if u.User != nil {
		return "", errors.New("invalid --osv-url: embedded URL credentials are not permitted")
	}
	return trimmed, nil
}

// envValueCaseInsensitive returns the value of the last entry of env named
// key, ignoring case, or "" if there is none.
func envValueCaseInsensitive(env []string, key string) string {
	val := ""
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, key) {
			val = v
		}
	}
	return val
}

// sameLocalPath reports whether two absolute paths name the same location,
// ignoring case on Windows.
func sameLocalPath(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func hasEnvVarCaseInsensitive(env []string, key string) bool {
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// setNPMConfigEnvVar replaces all case-insensitive variants of an npm_config_*
// environment variable so a mixed-case caller variable (e.g. Npm_Config_Registry)
// cannot survive alongside Douse's injected variable.
func setNPMConfigEnvVar(env []string, upperKey, val string) []string {
	lowerKey := strings.ToLower(upperKey)
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, upperKey) {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, upperKey+"="+val)
	if runtime.GOOS != "windows" && lowerKey != upperKey {
		out = append(out, lowerKey+"="+val)
	}
	return out
}

func hasEnvProxy(env []string) bool {
	for _, k := range []string{
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"ALL_PROXY",
		"NPM_CONFIG_PROXY",
		"NPM_CONFIG_HTTPS_PROXY",
		"PNPM_CONFIG_PROXY",
		"PNPM_CONFIG_HTTPS_PROXY",
	} {
		if strings.TrimSpace(envValueCaseInsensitive(env, k)) != "" {
			return true
		}
	}
	return false
}

func resolveRunUpstreamProxy(explicitProxy string, callerEnv []string, cfg npmProxyConfig, targetRaw string) (string, error) {
	trimmedExplicit := strings.TrimSpace(explicitProxy)
	if trimmedExplicit != "" {
		return trimmedExplicit, nil
	}
	if strings.TrimSpace(targetRaw) == "" {
		return "", nil
	}
	targetURL, err := url.Parse(strings.TrimSpace(targetRaw))
	if err != nil || targetURL.Scheme == "" {
		return "", nil
	}
	scheme := strings.ToLower(targetURL.Scheme)
	if scheme == "https" && strings.TrimSpace(envValueCaseInsensitive(callerEnv, "HTTPS_PROXY")) != "" {
		return "", nil
	}
	if scheme == "http" && strings.TrimSpace(envValueCaseInsensitive(callerEnv, "HTTP_PROXY")) != "" {
		return "", nil
	}
	npmVal := cfg.effectiveForScheme(scheme)
	if npmVal == "" {
		return "", nil
	}
	var noProxyParts []string
	if v := strings.TrimSpace(envValueCaseInsensitive(callerEnv, "NO_PROXY")); v != "" {
		noProxyParts = append(noProxyParts, v)
	}
	if v := strings.TrimSpace(envValueCaseInsensitive(callerEnv, "NPM_CONFIG_NOPROXY")); v != "" {
		noProxyParts = append(noProxyParts, v)
	}
	noProxyParts = append(noProxyParts, cfg.noProxy...)
	if proxy.MatchesNoProxy(targetURL, strings.Join(noProxyParts, ",")) {
		return "direct", nil
	}
	if err := proxy.ValidateUpstreamProxy(npmVal); err != nil {
		return "", fmt.Errorf("invalid .npmrc proxy configuration: %w", err)
	}
	return npmVal, nil
}

// ensureChildLoopbackNoProxy ensures the wrapped package manager talks directly
// to Douse's local loopback listener (127.0.0.1) even when corporate proxies
// are configured in the environment or only in .npmrc. Existing NO_PROXY and
// .npmrc noproxy entries are preserved so scoped external registries keep
// working as configured.
func ensureChildLoopbackNoProxy(env []string, npmProxy npmProxyConfig) []string {
	if !npmProxy.active() && !hasEnvProxy(env) {
		return env
	}
	var parts []string
	seen := make(map[string]struct{})
	has127 := false
	hasLocalhost := false
	addCSV := func(raw string) {
		for _, item := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			parts = append(parts, trimmed)
			if trimmed == "*" || trimmed == "127.0.0.1" {
				has127 = true
			}
			if trimmed == "*" || strings.EqualFold(trimmed, "localhost") {
				hasLocalhost = true
			}
		}
	}
	addCSV(envValueCaseInsensitive(env, "NO_PROXY"))
	addCSV(envValueCaseInsensitive(env, "NPM_CONFIG_NOPROXY"))
	for _, entry := range npmProxy.noProxy {
		addCSV(entry)
	}
	if !has127 {
		parts = append(parts, "127.0.0.1")
	}
	if !hasLocalhost {
		parts = append(parts, "localhost")
	}
	joined := strings.Join(parts, ",")
	env = setNPMConfigEnvVar(env, "NO_PROXY", joined)
	env = setNPMConfigEnvVar(env, "NPM_CONFIG_NOPROXY", joined)
	return env
}

// Compile-time check that limitedBuffer implements io.Writer.
var _ io.Writer = (*limitedBuffer)(nil)
