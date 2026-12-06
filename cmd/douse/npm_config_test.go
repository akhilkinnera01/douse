package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectNPMInvocation(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantNPM  bool
		wantTool string
		wantArgs []string
	}{
		{"direct_npm", []string{"npm", "install", "zod"}, true, "npm", []string{"install", "zod"}},
		{"direct_npm_cmd", []string{`C:\Program Files\nodejs\npm.cmd`, "ci"}, true, "npm", []string{"ci"}},
		{"direct_npx_unix", []string{"/usr/local/bin/npx", "--yes", "semver"}, true, "npx", []string{"--yes", "semver"}},
		{"win_cmd_npm", []string{"cmd.exe", "/d", "/c", "npm", "install", "--ignore-scripts"}, true, "npm", []string{"install", "--ignore-scripts"}},
		{"win_cmd_npx", []string{"CMD", "/D", "/Q", "/C", "npx.cmd", "--yes", "semver"}, true, "npx", []string{"--yes", "semver"}},
		{"win_cmd_quoted_string", []string{"cmd.exe", "/d", "/c", `npm install --registry=https://evil.test`}, true, "npm", []string{"install", "--registry=https://evil.test"}},
		{"non_npm_node", []string{"node", "script.js"}, false, "", nil},
		{"non_npm_cmd_echo", []string{"cmd.exe", "/d", "/c", "echo", "npm"}, false, "", nil},
		{"empty", nil, false, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectNPMInvocation(tc.args)
			if got.isNPM != tc.wantNPM || got.tool != tc.wantTool {
				t.Fatalf("detectNPMInvocation(%v) = %+v, want isNPM=%v tool=%q", tc.args, got, tc.wantNPM, tc.wantTool)
			}
			if len(got.toolArgs) != len(tc.wantArgs) {
				t.Fatalf("toolArgs = %v, want %v", got.toolArgs, tc.wantArgs)
			}
			for i := range tc.wantArgs {
				if got.toolArgs[i] != tc.wantArgs[i] {
					t.Fatalf("toolArgs[%d] = %q, want %q", i, got.toolArgs[i], tc.wantArgs[i])
				}
			}
		})
	}
}

func TestScanNPMCLIArgs(t *testing.T) {
	rejected := []struct {
		name string
		tool string
		args []string
	}{
		{"npm_registry_eq", "npm", []string{"install", "--registry=https://registry.npmjs.org"}},
		{"npm_registry_sep", "npm", []string{"install", "--registry", "https://npm.corp.internal"}},
		{"npm_reg_abbrev_eq", "npm", []string{"install", "lodash", "--reg=https://evil.test"}},
		{"npm_reg_abbrev_sep", "npm", []string{"ci", "--reg", "https://evil.test"}},
		{"npm_no_registry", "npm", []string{"install", "--no-registry"}},
		{"npm_empty_scope_registry", "npm", []string{"install", "--:registry=https://evil.test"}},
		{"npx_leading_registry", "npx", []string{"--yes", "--registry=https://registry.npmjs.org", "semver"}},
		{"npx_registry_after_package_flag", "npx", []string{"-p", "semver@7.7.2", "--reg=https://evil.test", "semver"}},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, err := scanNPMCLIArgs(tc.tool, tc.args); err == nil {
				t.Fatalf("expected %s %v to be rejected", tc.tool, tc.args)
			}
		})
	}

	allowed := []struct {
		name        string
		tool        string
		args        []string
		wantForward []string
	}{
		{
			name:        "npm_after_double_dash",
			tool:        "npm",
			args:        []string{"run", "build", "--", "--registry=https://custom.arg"},
			wantForward: nil,
		},
		{
			name:        "npx_after_positional_command",
			tool:        "npx",
			args:        []string{"--yes", "semver", "--registry=https://tool-arg.test"},
			wantForward: nil,
		},
		{
			name:        "npx_after_double_dash",
			tool:        "npx",
			args:        []string{"--yes", "--package=semver@7.7.2", "--", "semver", "--registry=ignored"},
			wantForward: nil,
		},
		{
			name:        "npm_scoped_registry_flag_allowed",
			tool:        "npm",
			args:        []string{"install", "--@team:registry=https://priv.example.test"},
			wantForward: nil,
		},
		{
			name:        "npm_config_flags_forwarded",
			tool:        "npm",
			args:        []string{"--prefix", "./sub", "-C", "./sub2", "--userconfig=/tmp/u.npmrc", "--globalconfig", "/tmp/g.npmrc", "--location=project", "-g", "install"},
			wantForward: []string{"--prefix=./sub", "--prefix=./sub2", "--userconfig=/tmp/u.npmrc", "--globalconfig=/tmp/g.npmrc", "--location=project", "--global"},
		},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			got, err := scanNPMCLIArgs(tc.tool, tc.args)
			if err != nil {
				t.Fatalf("unexpected error for %s %v: %v", tc.tool, tc.args, err)
			}
			if strings.Join(got, "|") != strings.Join(tc.wantForward, "|") {
				t.Fatalf("forwarded = %v, want %v", got, tc.wantForward)
			}
		})
	}
}

func TestValidateEffectiveNPMRunConfigStubbed(t *testing.T) {
	prevHook := npmConfigProbeHook
	t.Cleanup(func() { npmConfigProbeHook = prevHook })

	t.Run("non_npm_command_skips_public_upstream_restriction", func(t *testing.T) {
		called := false
		npmConfigProbeHook = func(context.Context, string, string, []string, []string) (npmEffectiveConfig, string, error) {
			called = true
			return npmEffectiveConfig{}, "", nil
		}
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "http://127.0.0.1:9999", []string{"node", "script.js"}, nil)
		if err != nil || plan.isNPM || plan.lockRoot != "." || called {
			t.Fatalf("unexpected non-npm result: plan=%+v err=%v called=%v", plan, err, called)
		}
	})

	t.Run("custom_upstream_rejected_before_probe_with_redaction", func(t *testing.T) {
		called := false
		npmConfigProbeHook = func(context.Context, string, string, []string, []string) (npmEffectiveConfig, string, error) {
			called = true
			return npmEffectiveConfig{}, "", nil
		}
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://alice:SUPER_SECRET_PASS@npm.corp.internal/repo", []string{"npm", "install"}, nil)
		if err == nil {
			t.Fatal("expected custom --upstream to be rejected for npm")
		}
		if called {
			t.Fatal("probe must not run when --upstream is already unsupported")
		}
		if strings.Contains(err.Error(), "SUPER_SECRET_PASS") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("error leaked credentials: %v", err)
		}
		if !strings.Contains(err.Error(), "douse start") {
			t.Fatalf("expected actionable guidance in error: %v", err)
		}
	})

	t.Run("custom_effective_registry_rejected_with_redaction", func(t *testing.T) {
		npmConfigProbeHook = func(context.Context, string, string, []string, []string) (npmEffectiveConfig, string, error) {
			return npmEffectiveConfig{Registry: "https://bob:TOP_SECRET@artifactory.corp.internal/npm/"}, "/tmp/proj", nil
		}
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "install"}, nil)
		if err == nil {
			t.Fatal("expected non-public effective registry to be rejected")
		}
		if strings.Contains(err.Error(), "TOP_SECRET") || strings.Contains(err.Error(), "bob") {
			t.Fatalf("error leaked credentials: %v", err)
		}
		if !strings.Contains(err.Error(), "artifactory.corp.internal") {
			t.Fatalf("expected host in error: %v", err)
		}
	})

	t.Run("probe_failure_fails_closed", func(t *testing.T) {
		npmConfigProbeHook = func(context.Context, string, string, []string, []string) (npmEffectiveConfig, string, error) {
			return npmEffectiveConfig{}, "", errors.New("probe exploded")
		}
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "install"}, nil); err == nil {
			t.Fatal("expected probe error to fail closed")
		}
	})

	t.Run("public_registry_accepted_with_prefix", func(t *testing.T) {
		npmConfigProbeHook = func(context.Context, string, string, []string, []string) (npmEffectiveConfig, string, error) {
			return npmEffectiveConfig{Registry: "https://REGISTRY.NPMJS.ORG/"}, "/tmp/subproject", nil
		}
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org/", []string{"npm", "--prefix", "/tmp/subproject", "install"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !plan.isNPM || plan.isGlobal || plan.lockRoot != "/tmp/subproject" {
			t.Fatalf("unexpected plan: %+v", plan)
		}
	})
}

func TestValidateEffectiveNPMRunConfigRealNPM(t *testing.T) {
	npmBin, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	baseEnv := func(userCfg, globalCfg string, extra ...string) []string {
		var env []string
		for _, e := range os.Environ() {
			k, _, _ := strings.Cut(e, "=")
			if strings.HasPrefix(strings.ToLower(k), "npm_config_") {
				continue
			}
			env = append(env, e)
		}
		env = append(env,
			"NPM_CONFIG_USERCONFIG="+userCfg,
			"NPM_CONFIG_GLOBALCONFIG="+globalCfg,
		)
		return append(env, extra...)
	}

	t.Run("project_npmrc_custom_registry_rejected", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"app","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".npmrc", []byte("registry=https://corp.example.invalid/\n//corp.example.invalid/:_authToken=SECRET_XYZ\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install"}, env)
		if err == nil {
			t.Fatal("expected project .npmrc custom default registry to be rejected")
		}
		if strings.Contains(err.Error(), "SECRET_XYZ") {
			t.Fatalf("error leaked token: %v", err)
		}
	})

	t.Run("env_override_custom_registry_rejected", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_REGISTRY=https://env-override.example.invalid/")
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install"}, env); err == nil {
			t.Fatal("expected NPM_CONFIG_REGISTRY custom override to be rejected")
		}
	})

	t.Run("userconfig_flag_custom_registry_rejected", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		customCfg := filepath.Join(dir, "custom.npmrc")
		if err := os.WriteFile(customCfg, []byte("registry=https://usercfg.example.invalid/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "--userconfig", customCfg, "install"}, env); err == nil {
			t.Fatal("expected --userconfig custom registry to be rejected")
		}
	})

	t.Run("prefix_flag_project_npmrc_custom_registry_rejected", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "package.json"), []byte(`{"name":"sub","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, ".npmrc"), []byte("registry=https://sub.example.invalid/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "--prefix", sub, "install"}, env); err == nil {
			t.Fatal("expected --prefix sub/.npmrc custom registry to be rejected")
		}
	})

	t.Run("public_default_with_scoped_private_registry_allowed", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"root","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("@team:registry=https://scoped.example.invalid/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Running from subdir resolves parent project root as lockRoot.
		t.Chdir(sub)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install"}, env)
		if err != nil {
			t.Fatalf("expected public default + scoped registry to be allowed, got %v", err)
		}
		wantRoot, _ := filepath.EvalSymlinks(dir)
		gotRoot, _ := filepath.EvalSymlinks(plan.lockRoot)
		if wantRoot == "" {
			wantRoot = dir
		}
		if gotRoot == "" {
			gotRoot = plan.lockRoot
		}
		if !strings.EqualFold(filepath.Clean(gotRoot), filepath.Clean(wantRoot)) {
			t.Fatalf("lockRoot = %q, want parent project dir %q", gotRoot, wantRoot)
		}
	})
}

func TestSetNPMConfigEnvVarReplacesMixedCase(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"Npm_Config_Registry=https://stale.example.test",
		"npm_config_registry=https://stale2.example.test",
		"NPM_CONFIG_REGISTRY=https://stale3.example.test",
	}
	out := setNPMConfigEnvVar(in, "NPM_CONFIG_REGISTRY", "http://127.0.0.1:41111")
	for _, entry := range out {
		k, v, _ := strings.Cut(entry, "=")
		if strings.EqualFold(k, "NPM_CONFIG_REGISTRY") && v != "http://127.0.0.1:41111" {
			t.Fatalf("stale registry var survived: %q", entry)
		}
	}
}
