package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDetectPnpmInvocation(t *testing.T) {
	cases := []struct {
		args     []string
		wantTool string
	}{
		{[]string{"pnpm", "install"}, "pnpm"},
		{[]string{"/usr/local/bin/pnpm", "install", "--frozen-lockfile"}, "pnpm"},
		{[]string{`C:\Users\dev\AppData\Local\pnpm\pnpm.exe`, "install"}, "pnpm"},
		{[]string{"pnpm.cmd", "add", "zod"}, "pnpm"},
		{[]string{"pnpx", "cowsay", "hi"}, "pnpx"},
		{[]string{"npm", "install"}, ""},
		{[]string{"pnpm-run", "x"}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		got := detectPnpmInvocation(tc.args)
		if got.tool != tc.wantTool || got.isPnpm != (tc.wantTool != "") {
			t.Fatalf("detectPnpmInvocation(%v) = %+v, want tool %q", tc.args, got, tc.wantTool)
		}
		if got.isPnpm && strings.Join(got.toolArgs, "|") != strings.Join(tc.args[1:], "|") {
			t.Fatalf("toolArgs = %v, want %v", got.toolArgs, tc.args[1:])
		}
	}
}

// The spellings below were checked against pnpm 10.28.0, which sends its
// requests to the registry they name instead of NPM_CONFIG_REGISTRY.
func TestFindPnpmRegistryOverride(t *testing.T) {
	refused := [][]string{
		{"install", "--registry=https://evil.test/"},
		{"install", "--registry", "https://evil.test/"},
		{"--registry", "https://evil.test/", "install"},
		{"install", "--reg=https://evil.test/"},
		{"install", "--regi=https://evil.test/"},
		{"install", "--registr=https://evil.test/"},
		{"install", "-registry=https://evil.test/"},
		{"install", "---registry=https://evil.test/"},
		{"install", "--config.registry=https://evil.test/"},
		{"install", "--REGISTRY=https://evil.test/"},
		{"add", "zod", "--registry", "https://evil.test/", "--", "x"},
	}
	for _, args := range refused {
		if findPnpmRegistryOverride(args) == "" {
			t.Fatalf("findPnpmRegistryOverride(%v) found nothing", args)
		}
	}
	allowed := [][]string{
		{"install", "--frozen-lockfile"},
		{"install", "--registry-supports-time-field"},
		{"install", "--reporter=ndjson", "--resolution-mode=highest"},
		{"install", "--re=x"},
		{"exec", "tool", "--", "--registry=https://script-arg.test/"},
		{"add", "registry"},
		{"install", "--@acme:registry=https://acme.test/"},
	}
	for _, args := range allowed {
		if got := findPnpmRegistryOverride(args); got != "" {
			t.Fatalf("findPnpmRegistryOverride(%v) = %q, want none", args, got)
		}
	}
}

func TestPnpmProbeDir(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"install"}, ""},
		{[]string{"-C", "apps/web", "install"}, "apps/web"},
		{[]string{"install", "-C=apps/web"}, "apps/web"},
		{[]string{"--dir", "apps/web", "install"}, "apps/web"},
		{[]string{"install", "--dir=apps/api", "--dir=apps/web"}, "apps/web"},
		{[]string{"exec", "tool", "--", "--dir", "elsewhere"}, ""},
	}
	for _, tc := range cases {
		if got := pnpmProbeDir(tc.args); got != tc.want {
			t.Fatalf("pnpmProbeDir(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestValidateEffectivePnpmRunConfigStubbed(t *testing.T) {
	prevHook := pnpmConfigProbeHook
	t.Cleanup(func() { pnpmConfigProbeHook = prevHook })
	const public = "https://registry.npmjs.org"

	probe := func(registry, listed string, honorEnv bool) func(context.Context, string, string, string, []string, string) (pnpmProbeResult, error) {
		return func(_ context.Context, _, _, _ string, _ []string, sentinel string) (pnpmProbeResult, error) {
			res := pnpmProbeResult{registry: registry, listedRegistry: listed, sentinel: registry}
			if honorEnv {
				res.sentinel = sentinel
			}
			res.scopeRegistries = map[string]string{"@jsr": "https://npm.jsr.io/"}
			return res, nil
		}
	}

	pnpmConfigProbeHook = probe("https://registry.npmjs.org/", "https://registry.npmjs.org/", true)
	plan, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "install"}, nil)
	if err != nil {
		t.Fatalf("expected a pnpm plan, got %v", err)
	}
	if !plan.isPnpm || plan.isNPM || plan.lockRoot != "." || plan.scopeRegistries["@jsr"] == "" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	pnpmConfigProbeHook = probe("https://registry.npmjs.org/", "", false)
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "install"}, nil); err == nil || !strings.Contains(err.Error(), "does not take its registry") {
		t.Fatalf("expected a refusal when pnpm ignores the registry variables, got %v", err)
	}

	pnpmConfigProbeHook = probe("https://npm.internal.example/", "https://npm.internal.example/", true)
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "install"}, nil); err == nil || !strings.Contains(err.Error(), "unsupported effective pnpm default registry") {
		t.Fatalf("expected a refusal for a private default registry, got %v", err)
	}

	pnpmConfigProbeHook = probe("https://registry.npmjs.org/", "https://npm.internal.example/", true)
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "install"}, nil); err == nil || !strings.Contains(err.Error(), "npm.internal.example") {
		t.Fatalf("expected a refusal for a registry set in pnpm-workspace.yaml, got %v", err)
	}

	called := false
	pnpmConfigProbeHook = func(context.Context, string, string, string, []string, string) (pnpmProbeResult, error) {
		called = true
		return pnpmProbeResult{}, nil
	}
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "install", "--reg", "https://evil.test/"}, nil); err == nil || !strings.Contains(err.Error(), "would bypass Douse") {
		t.Fatalf("expected a refusal for a CLI registry flag, got %v", err)
	}
	if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://npm.internal.example", []string{"pnpm", "install"}, nil); err == nil || !strings.Contains(err.Error(), "unsupported --upstream") {
		t.Fatalf("expected a refusal for a custom upstream, got %v", err)
	}
	if called {
		t.Fatal("pnpm was probed although the command was refused from its arguments")
	}

	// Other commands are still run without a probe.
	plan, err = validateEffectiveNPMRunConfig(context.Background(), public, []string{"node", "script.js"}, nil)
	if err != nil || plan.isPnpm || plan.isNPM {
		t.Fatalf("unexpected plan for a non package manager command: %+v %v", plan, err)
	}
}

func TestSetPnpmRunEnv(t *testing.T) {
	env := setPnpmRunEnv([]string{"Pnpm_Config_Registry=https://evil.test/", "HOME=/home/dev"}, "http://127.0.0.1:4873/", true)
	joined := "\n" + strings.Join(env, "\n") + "\n"
	if strings.Contains(joined, "evil.test") {
		t.Fatalf("caller registry variable survived: %v", env)
	}
	if !strings.Contains(joined, "\nPNPM_CONFIG_REGISTRY=http://127.0.0.1:4873/\n") || !strings.Contains(joined, "\nPNPM_CONFIG_IGNORE_SCRIPTS=true\n") {
		t.Fatalf("missing pnpm variables: %v", env)
	}
	env = setPnpmRunEnv(nil, "http://127.0.0.1:4873/", false)
	if strings.Contains(strings.Join(env, "\n"), "IGNORE_SCRIPTS") {
		t.Fatalf("ignore-scripts set although disabled: %v", env)
	}
}

// TestValidateEffectivePnpmRunConfigRealPnpm runs the probe against the pnpm
// on PATH, when there is one.
func TestValidateEffectivePnpmRunConfigRealPnpm(t *testing.T) {
	if _, err := exec.LookPath("pnpm"); err != nil {
		t.Skip("pnpm not installed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("probe test uses POSIX environment handling")
	}
	const public = "https://registry.npmjs.org"
	setup := func(t *testing.T, files map[string]string) (string, []string) {
		t.Helper()
		home := t.TempDir()
		userConfig := filepath.Join(home, ".npmrc")
		if err := os.WriteFile(userConfig, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		project := t.TempDir()
		files["package.json"] = `{"name":"probe","version":"1.0.0"}`
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(project, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env := []string{
			"HOME=" + home,
			"NPM_CONFIG_USERCONFIG=" + userConfig,
			"PATH=" + os.Getenv("PATH"),
		}
		return project, env
	}

	project, env := setup(t, map[string]string{".npmrc": "@acme:registry=https://acme.example/\n"})
	plan, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "-C", project, "install"}, env)
	if err != nil {
		t.Fatalf("clean project refused: %v", err)
	}
	if !plan.isPnpm || plan.scopeRegistries["@acme"] != "https://acme.example/" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	project, env = setup(t, map[string]string{".npmrc": "registry=https://npm.internal.example/\n"})
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "--dir", project, "install"}, env); err == nil || !strings.Contains(err.Error(), "npm.internal.example") {
		t.Fatalf("expected a refusal for a private registry in .npmrc, got %v", err)
	}

	project, env = setup(t, map[string]string{"pnpm-workspace.yaml": "packages: []\nregistry: https://npm.internal.example/\n"})
	if _, err := validateEffectiveNPMRunConfig(context.Background(), public, []string{"pnpm", "-C", project, "install"}, env); err == nil || !strings.Contains(err.Error(), "npm.internal.example") {
		t.Fatalf("expected a refusal for a private registry in pnpm-workspace.yaml, got %v", err)
	}
}
