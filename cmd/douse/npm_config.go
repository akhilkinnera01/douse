package main

import (
	"bytes"
	"context"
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

type npmInvocation struct {
	isNPM    bool
	tool     string // "npm" or "npx"
	toolPath string
	toolArgs []string
}

type npmRunPlan struct {
	isNPM    bool
	isGlobal bool
	lockRoot string
}

type npmEffectiveConfig struct {
	Registry string `json:"registry"`
	Global   bool   `json:"global"`
}

// npmConfigProbeHook allows unit tests to stub npm config/prefix probes
// without spawning npm. Always nil in production binaries.
var npmConfigProbeHook func(ctx context.Context, tool, toolPath string, forwardedFlags []string, env []string) (npmEffectiveConfig, string, error)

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
	i := 0
	for i < len(args) {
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
			i++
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

func isRegistryOverrideFlag(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	low = strings.TrimPrefix(low, "no-")
	if low == ":registry" {
		return true
	}
	// npm's nopt parser accepts unambiguous prefixes of "registry" starting at
	// "--reg" (no other npm config key begins with "reg").
	return len(low) >= 3 && strings.HasPrefix("registry", low)
}

func canonicalConfigValueFlag(name string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	switch {
	case len(low) >= 5 && strings.HasPrefix("userconfig", low):
		return "--userconfig", true
	case len(low) >= 7 && strings.HasPrefix("globalconfig", low):
		return "--globalconfig", true
	case len(low) >= 5 && strings.HasPrefix("prefix", low):
		return "--prefix", true
	case len(low) >= 5 && strings.HasPrefix("location", low):
		return "--location", true
	default:
		return "", false
	}
}

func isNPXValueFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
		return false
	}
	switch arg {
	case "-p", "-c", "-w", "-C":
		return true
	}
	if !strings.HasPrefix(arg, "--") {
		return false
	}
	low := strings.ToLower(strings.TrimPrefix(arg, "--"))
	switch low {
	case "package", "call", "cache", "workspace", "node-options", "shell", "script-shell", "loglevel", "before", "tag":
		return true
	}
	_, ok := canonicalConfigValueFlag(low)
	return ok
}

// scanNPMCLIArgs inspects wrapped npm/npx arguments before npm runs. It
// rejects CLI registry flags (which outrank NPM_CONFIG_REGISTRY and would
// bypass Douse) and collects config-location flags (--userconfig,
// --globalconfig, --prefix/-C, --location, --global/-g) for the effective
// configuration probe.
func scanNPMCLIArgs(tool string, args []string) ([]string, error) {
	var forwarded []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if tool == "npx" {
				// npx stops parsing its own flags at the first positional
				// command/package argument; subsequent flags belong to that command.
				break
			}
			continue
		}

		// Short options.
		if !strings.HasPrefix(arg, "--") {
			if arg == "-g" {
				forwarded = append(forwarded, "--global")
				continue
			}
			if arg == "-C" {
				if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					forwarded = append(forwarded, "--prefix="+args[i])
				}
				continue
			}
			if strings.HasPrefix(arg, "-C=") {
				forwarded = append(forwarded, "--prefix="+strings.TrimPrefix(arg, "-C="))
				continue
			}
			if len(arg) > 2 && strings.HasPrefix(arg, "-C") {
				forwarded = append(forwarded, "--prefix="+arg[2:])
				continue
			}
			if tool == "npx" && isNPXValueFlag(arg) && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
			continue
		}

		// Long options (--name or --name=value).
		rawName := strings.TrimPrefix(arg, "--")
		name, val, hasEq := strings.Cut(rawName, "=")
		lowName := strings.ToLower(name)

		if isRegistryOverrideFlag(lowName) {
			return nil, fmt.Errorf("CLI flag %q overrides NPM_CONFIG_REGISTRY and would bypass Douse; remove it and use Douse's public npm registry default (https://registry.npmjs.org)", "--"+name)
		}

		if lowName == "global" {
			if hasEq {
				forwarded = append(forwarded, "--global="+val)
			} else {
				forwarded = append(forwarded, "--global")
			}
			continue
		}
		if lowName == "no-global" {
			forwarded = append(forwarded, "--no-global")
			continue
		}

		if canon, ok := canonicalConfigValueFlag(lowName); ok {
			if hasEq {
				forwarded = append(forwarded, canon+"="+val)
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				forwarded = append(forwarded, canon+"="+args[i])
			} else {
				forwarded = append(forwarded, canon)
			}
			continue
		}

		if tool == "npx" && !hasEq && isNPXValueFlag(arg) && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
		}
	}
	return forwarded, nil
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

func probeEffectiveNPMConfig(ctx context.Context, tool, toolPath string, forwardedFlags []string, env []string) (npmEffectiveConfig, string, error) {
	if npmConfigProbeHook != nil {
		return npmConfigProbeHook(ctx, tool, toolPath, forwardedFlags, env)
	}
	npmBin, err := resolveNPMBinary(tool, toolPath)
	if err != nil {
		return npmEffectiveConfig{}, "", fmt.Errorf("locate npm to validate effective registry configuration: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, npmConfigProbeTimeout)
	defer cancel()

	runProbe := func(maxOut int64, extra ...string) (string, string, error) {
		args := make([]string, 0, len(forwardedFlags)+len(extra)+3)
		args = append(args, forwardedFlags...)
		args = append(args, "--ignore-scripts", "--no-update-notifier", "--loglevel=error")
		args = append(args, extra...)

		cmd := exec.CommandContext(probeCtx, npmBin, args...)
		cmd.Env = env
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

	var (
		cfgOut, cfgErrOut       string
		cfgErr                  error
		prefixOut, prefixErrOut string
		prefixErr               error
		wg                      sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cfgOut, cfgErrOut, cfgErr = runProbe(maxNPMProbeStdout, "config", "list", "--json")
	}()
	go func() {
		defer wg.Done()
		prefixOut, prefixErrOut, prefixErr = runProbe(maxNPMProbeStderr, "prefix")
	}()
	wg.Wait()

	if cfgErr != nil {
		detail := redactDiagnosticText(strings.TrimSpace(cfgErrOut))
		if detail != "" {
			return npmEffectiveConfig{}, "", fmt.Errorf("inspect effective npm configuration: %w (%s)", cfgErr, detail)
		}
		return npmEffectiveConfig{}, "", fmt.Errorf("inspect effective npm configuration: %w", cfgErr)
	}

	var cfg npmEffectiveConfig
	if err := json.Unmarshal([]byte(cfgOut), &cfg); err != nil {
		return npmEffectiveConfig{}, "", fmt.Errorf("parse effective npm configuration JSON: %w", err)
	}

	if cfg.Global {
		return cfg, "", nil
	}
	if prefixErr != nil {
		detail := redactDiagnosticText(strings.TrimSpace(prefixErrOut))
		if detail != "" {
			return npmEffectiveConfig{}, "", fmt.Errorf("resolve effective npm project prefix: %w (%s)", prefixErr, detail)
		}
		return npmEffectiveConfig{}, "", fmt.Errorf("resolve effective npm project prefix: %w", prefixErr)
	}
	prefix := strings.TrimSpace(prefixOut)
	if prefix == "" {
		return npmEffectiveConfig{}, "", errors.New("resolve effective npm project prefix: empty prefix returned")
	}
	if idx := strings.IndexAny(prefix, "\r\n"); idx >= 0 {
		prefix = strings.TrimSpace(prefix[:idx])
	}
	return cfg, prefix, nil
}

// validateEffectiveNPMRunConfig validates that a wrapped npm/npx command uses
// the supported v1.2.0 public npm registry (https://registry.npmjs.org) before
// Douse binds its proxy or starts npm.
func validateEffectiveNPMRunConfig(ctx context.Context, upstream string, cmdArgs []string, env []string) (npmRunPlan, error) {
	inv := detectNPMInvocation(cmdArgs)
	if !inv.isNPM {
		return npmRunPlan{lockRoot: "."}, nil
	}
	if !proxy.IsCanonicalPublicNPMRegistry(upstream) {
		return npmRunPlan{}, fmt.Errorf(
			"unsupported --upstream %q for npm/npx: douse run supports only the public npm registry (https://registry.npmjs.org) in v1.2.0; use 'douse start --upstream ... --public-base-url ...' for custom or private default registries",
			redactURLForDiagnostic(upstream),
		)
	}
	forwardedFlags, err := scanNPMCLIArgs(inv.tool, inv.toolArgs)
	if err != nil {
		return npmRunPlan{}, err
	}
	cfg, prefix, err := probeEffectiveNPMConfig(ctx, inv.tool, inv.toolPath, forwardedFlags, env)
	if err != nil {
		return npmRunPlan{}, err
	}
	if !proxy.IsCanonicalPublicNPMRegistry(cfg.Registry) {
		return npmRunPlan{}, fmt.Errorf(
			"unsupported effective npm default registry %q: douse run supports only the public npm registry (https://registry.npmjs.org) in v1.2.0; remove custom default registry overrides (.npmrc, NPM_CONFIG_REGISTRY, or config files) or use 'douse start --upstream ... --public-base-url ...' for custom default registries",
			redactURLForDiagnostic(cfg.Registry),
		)
	}
	return npmRunPlan{
		isNPM:    true,
		isGlobal: cfg.Global,
		lockRoot: prefix,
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

// Compile-time check that limitedBuffer implements io.Writer.
var _ io.Writer = (*limitedBuffer)(nil)
