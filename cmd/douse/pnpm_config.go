package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/akhilkinnera01/douse/internal/proxy"
)

// pnpm reads its settings from npm_config_* variables up to pnpm 10 and from
// pnpm_config_* variables from pnpm 11 on, so douse run sets both.
const (
	pnpmRegistryEnv      = "PNPM_CONFIG_REGISTRY"
	pnpmIgnoreScriptsEnv = "PNPM_CONFIG_IGNORE_SCRIPTS"
)

type pnpmInvocation struct {
	isPnpm   bool
	tool     string // "pnpm" or "pnpx"
	toolPath string
	toolArgs []string
}

type pnpmProbeResult struct {
	// registry is pnpm's default registry with the caller's environment.
	registry string
	// listedRegistry is the registry pnpm config list reports. Unlike pnpm
	// config get, it includes a registry set in pnpm-workspace.yaml.
	listedRegistry string
	// sentinel is pnpm's default registry once Douse's registry variables
	// hold a sentinel URL. It must be the sentinel, or pnpm would not use
	// the registry douse run gives it.
	sentinel        string
	scopeRegistries map[string]string
	proxyCfg        npmProxyConfig
}

// pnpmConfigProbeHook allows unit tests to stub pnpm config probes without
// spawning pnpm. Always nil in production binaries.
var pnpmConfigProbeHook func(ctx context.Context, tool, toolPath, dir string, env []string, sentinelRegistry string) (pnpmProbeResult, error)

func pnpmToolKind(exe string) string {
	switch pathBaseAnyOS(exe) {
	case "pnpm", "pnpm.cmd", "pnpm.exe", "pnpm.bat":
		return "pnpm"
	case "pnpx", "pnpx.cmd", "pnpx.exe", "pnpx.bat":
		return "pnpx"
	default:
		return ""
	}
}

func detectPnpmInvocation(cmdArgs []string) pnpmInvocation {
	if len(cmdArgs) == 0 {
		return pnpmInvocation{}
	}
	kind := pnpmToolKind(cmdArgs[0])
	if kind == "" {
		return pnpmInvocation{}
	}
	return pnpmInvocation{isPnpm: true, tool: kind, toolPath: cmdArgs[0], toolArgs: cmdArgs[1:]}
}

// pnpmOptionName returns the lower-case option name of a command-line token
// such as --registry=URL, -registry or ---registry, or "" for a token that is
// not an option. pnpm accepts one, two or three leading hyphens.
func pnpmOptionName(arg string) string {
	if !strings.HasPrefix(arg, "-") {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
	return strings.ToLower(name)
}

// findPnpmRegistryOverride returns the first argument before "--" that sets
// pnpm's default registry on the command line. pnpm lets the command line
// outrank the environment, so such an argument would send every request
// around Douse. pnpm also accepts unambiguous abbreviations of an option
// name, which for registry means three letters or more.
func findPnpmRegistryOverride(toolArgs []string) string {
	for _, arg := range toolArgs {
		if arg == "--" {
			return ""
		}
		name := pnpmOptionName(arg)
		if name == "" {
			continue
		}
		if name == "config.registry" || (len(name) >= 3 && strings.HasPrefix("registry", name)) {
			return arg
		}
	}
	return ""
}

// pnpmProbeDir returns the directory pnpm reads its project configuration
// from: the value of the last -C or --dir option before "--", or "".
func pnpmProbeDir(toolArgs []string) string {
	dir := ""
	for i := 0; i < len(toolArgs); i++ {
		arg := toolArgs[i]
		if arg == "--" {
			break
		}
		if arg == "-C" || pnpmOptionName(arg) == "dir" {
			if _, val, ok := strings.Cut(arg, "="); ok {
				dir = val
			} else if i+1 < len(toolArgs) {
				dir = toolArgs[i+1]
				i++
			}
			continue
		}
		if val, ok := strings.CutPrefix(arg, "-C="); ok {
			dir = val
		}
	}
	return dir
}

func resolvePnpmBinary(tool, toolPath string) (string, error) {
	if tool == "pnpm" {
		if strings.ContainsAny(toolPath, `/\`) {
			return toolPath, nil
		}
		return exec.LookPath(toolPath)
	}
	// pnpx is pnpm dlx; ask the pnpm installed beside it.
	if strings.ContainsAny(toolPath, `/\`) {
		candidate := filepath.Join(filepath.Dir(toolPath), "pnpm"+strings.TrimPrefix(pathBaseAnyOS(toolPath), "pnpx"))
		if found, err := exec.LookPath(candidate); err == nil {
			return found, nil
		}
	}
	return exec.LookPath("pnpm")
}

func probeEffectivePnpmConfig(ctx context.Context, tool, toolPath, dir string, env []string, sentinelRegistry string) (pnpmProbeResult, error) {
	if pnpmConfigProbeHook != nil {
		return pnpmConfigProbeHook(ctx, tool, toolPath, dir, env, sentinelRegistry)
	}
	pnpmBin, err := resolvePnpmBinary(tool, toolPath)
	if err != nil {
		return pnpmProbeResult{}, fmt.Errorf("locate pnpm to validate effective registry configuration: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, npmConfigProbeTimeout)
	defer cancel()

	quiet := setNPMConfigEnvVar(env, "NPM_CONFIG_UPDATE_NOTIFIER", "false")
	quiet = setNPMConfigEnvVar(quiet, "PNPM_CONFIG_UPDATE_NOTIFIER", "false")
	sentinelEnv := setNPMConfigEnvVar(quiet, "NPM_CONFIG_REGISTRY", sentinelRegistry)
	sentinelEnv = setNPMConfigEnvVar(sentinelEnv, pnpmRegistryEnv, sentinelRegistry)

	runProbe := func(runEnv []string, args ...string) (string, error) {
		cmd := exec.CommandContext(probeCtx, pnpmBin, args...)
		cmd.Env = runEnv
		cmd.Dir = dir
		outBuf := &limitedBuffer{limit: maxNPMProbeStdout}
		errBuf := &limitedBuffer{limit: maxNPMProbeStderr}
		cmd.Stdout = outBuf
		cmd.Stderr = errBuf
		err := cmd.Run()
		if outBuf.truncated {
			return "", errors.New("pnpm probe output exceeded size limit")
		}
		if err != nil {
			detail := redactDiagnosticText(strings.TrimSpace(errBuf.String()))
			if detail == "" {
				detail = redactDiagnosticText(strings.TrimSpace(outBuf.String()))
			}
			if detail != "" {
				return "", fmt.Errorf("%w (%s)", err, detail)
			}
			return "", err
		}
		return outBuf.String(), nil
	}

	var (
		regOut, sentOut, listOut string
		regErr, sentErr, listErr error
		wg                       sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		regOut, regErr = runProbe(quiet, "config", "get", "registry")
	}()
	go func() {
		defer wg.Done()
		sentOut, sentErr = runProbe(sentinelEnv, "config", "get", "registry")
	}()
	go func() {
		defer wg.Done()
		listOut, listErr = runProbe(quiet, "config", "list", "--json")
	}()
	wg.Wait()

	if regErr != nil {
		return pnpmProbeResult{}, fmt.Errorf("inspect effective pnpm registry: %w", regErr)
	}
	if sentErr != nil {
		return pnpmProbeResult{}, fmt.Errorf("verify pnpm registry precedence: %w", sentErr)
	}
	if listErr != nil {
		return pnpmProbeResult{}, fmt.Errorf("inspect effective pnpm configuration: %w", listErr)
	}
	var listed struct {
		Registry string `json:"registry"`
	}
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil {
		return pnpmProbeResult{}, fmt.Errorf("parse effective pnpm configuration JSON: %w", err)
	}
	return pnpmProbeResult{
		registry:        firstLine(regOut),
		listedRegistry:  strings.TrimSpace(listed.Registry),
		sentinel:        firstLine(sentOut),
		scopeRegistries: extractNPMScopeRegistries([]byte(listOut)),
		proxyCfg:        extractNPMProxyConfig([]byte(listOut), false),
	}, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

// validateEffectivePnpmRunConfig checks, before Douse binds its proxy, that
// a wrapped pnpm command will send its default-registry requests to the
// registry douse run sets in the environment, and that the project does not
// already use another default registry Douse would replace.
func validateEffectivePnpmRunConfig(ctx context.Context, upstream string, inv pnpmInvocation, env []string) (npmRunPlan, error) {
	if !proxy.IsCanonicalPublicNPMRegistry(upstream) {
		return npmRunPlan{}, fmt.Errorf(
			"unsupported --upstream %q for pnpm: douse run supports only the public npm registry (https://registry.npmjs.org) in v1.2.0; use 'douse start --upstream ... --public-base-url ...' for custom or private default registries",
			redactURLForDiagnostic(upstream),
		)
	}
	if arg := findPnpmRegistryOverride(inv.toolArgs); arg != "" {
		name, _, _ := strings.Cut(arg, "=")
		return npmRunPlan{}, fmt.Errorf(
			"CLI argument %q sets pnpm's registry and would bypass Douse; remove CLI registry flags (or separate arguments for the executed command after '--')",
			redactDiagnosticText(name),
		)
	}

	sentinel := "https://douse-probe-" + strings.ToLower(rand.Text()) + ".invalid/"
	res, err := probeEffectivePnpmConfig(ctx, inv.tool, inv.toolPath, pnpmProbeDir(inv.toolArgs), env, sentinel)
	if err != nil {
		return npmRunPlan{}, err
	}
	if !sameCanonicalRegistryOrigin(res.sentinel, sentinel) {
		return npmRunPlan{}, fmt.Errorf(
			"pnpm does not take its registry from NPM_CONFIG_REGISTRY or PNPM_CONFIG_REGISTRY (effective registry %q) and would bypass Douse; this pnpm version or its configuration is not supported by douse run, use 'douse start' and set the registry in pnpm's own configuration",
			redactURLForDiagnostic(res.sentinel),
		)
	}
	registries := []string{res.registry}
	if res.listedRegistry != "" {
		registries = append(registries, res.listedRegistry)
	}
	for _, reg := range registries {
		if !proxy.IsCanonicalPublicNPMRegistry(reg) {
			return npmRunPlan{}, fmt.Errorf(
				"unsupported effective pnpm default registry %q: douse run supports only the public npm registry (https://registry.npmjs.org) in v1.2.0; remove custom default registry overrides (.npmrc, pnpm-workspace.yaml, NPM_CONFIG_REGISTRY or PNPM_CONFIG_REGISTRY) or use 'douse start --upstream ... --public-base-url ...' for custom default registries",
				redactURLForDiagnostic(reg),
			)
		}
	}
	return npmRunPlan{
		isPnpm:          true,
		lockRoot:        ".",
		scopeRegistries: res.scopeRegistries,
		proxyCfg:        res.proxyCfg,
	}, nil
}

// setPnpmRunEnv adds the pnpm 11 and later names of the variables douse run
// sets for npm, so every supported pnpm version uses Douse.
func setPnpmRunEnv(env []string, proxyURL string, ignoreScripts bool) []string {
	env = setNPMConfigEnvVar(env, pnpmRegistryEnv, proxyURL)
	if ignoreScripts {
		env = setNPMConfigEnvVar(env, pnpmIgnoreScriptsEnv, "true")
	}
	if noProxy := strings.TrimSpace(envValueCaseInsensitive(env, "NO_PROXY")); noProxy != "" {
		env = setNPMConfigEnvVar(env, "PNPM_CONFIG_NOPROXY", noProxy)
	}
	return env
}
