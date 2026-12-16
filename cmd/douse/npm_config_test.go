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
		name          string
		args          []string
		wantNPM       bool
		wantTool      string
		wantArgs      []string
		wantAmbiguous bool
	}{
		{"direct_npm", []string{"npm", "install", "zod"}, true, "npm", []string{"install", "zod"}, false},
		{"direct_npm_cmd", []string{`C:\Program Files\nodejs\npm.cmd`, "ci"}, true, "npm", []string{"ci"}, false},
		{"direct_npx_unix", []string{"/usr/local/bin/npx", "--yes", "semver"}, true, "npx", []string{"--yes", "semver"}, false},
		{"win_cmd_npm", []string{"cmd.exe", "/d", "/c", "npm", "install", "--ignore-scripts"}, true, "npm", []string{"install", "--ignore-scripts"}, false},
		{"win_cmd_npx", []string{"CMD", "/D", "/Q", "/C", "npx.cmd", "--yes", "semver"}, true, "npx", []string{"--yes", "semver"}, false},
		{"win_cmd_quoted_string", []string{"cmd.exe", "/d", "/c", `npm install -reg https://evil.test`}, true, "npm", []string{"install", "-reg", "https://evil.test"}, false},
		{"win_cmd_chained_ambiguous", []string{"cmd.exe", "/d", "/c", `npm install && echo done`}, true, "npm", nil, true},
		{"non_npm_node", []string{"node", "script.js"}, false, "", nil, false},
		{"non_npm_cmd_echo", []string{"cmd.exe", "/d", "/c", "echo", "npm"}, false, "", nil, false},
		{"empty", nil, false, "", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectNPMInvocation(tc.args)
			if got.isNPM != tc.wantNPM || got.tool != tc.wantTool || (got.ambiguousErr != nil) != tc.wantAmbiguous {
				t.Fatalf("detectNPMInvocation(%v) = %+v, want isNPM=%v tool=%q ambiguous=%v", tc.args, got, tc.wantNPM, tc.wantTool, tc.wantAmbiguous)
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

func TestPrepareNPMProbeArgs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "stops_at_double_dash",
			in:   []string{"run", "build", "--", "--registry=https://script-arg.test"},
			want: []string{"run", "build"},
		},
		{
			name: "preserves_all_registry_and_alias_spellings_before_double_dash",
			in:   []string{"install", "-reg", "https://a.test", "---registry=https://b.test", "--local", "-C", "./sub"},
			want: []string{"install", "-reg", "https://a.test", "---registry=https://b.test", "--local", "-C", "./sub"},
		},
		{
			name: "drops_workspace_flag_token_only_without_consuming_following_flag",
			in:   []string{"install", "-w", "-reg", "https://evil.test", "--workspace=apps/web", "--workspaces", "---workspaces"},
			want: []string{"install", "-reg", "https://evil.test"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := prepareNPMProbeArgs(tc.in)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("prepareNPMProbeArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestValidateEffectiveNPMRunConfigStubbed(t *testing.T) {
	prevHook := npmConfigProbeHook
	t.Cleanup(func() { npmConfigProbeHook = prevHook })

	t.Run("non_npm_command_skips_public_upstream_restriction", func(t *testing.T) {
		called := false
		npmConfigProbeHook = func(context.Context, string, string, []string, []string, string) (npmProbeResult, error) {
			called = true
			return npmProbeResult{}, nil
		}
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "http://127.0.0.1:9999", []string{"node", "script.js"}, nil)
		if err != nil || plan.isNPM || plan.lockRoot != "." || called {
			t.Fatalf("unexpected non-npm result: plan=%+v err=%v called=%v", plan, err, called)
		}
	})

	t.Run("custom_upstream_rejected_before_probe_with_redaction", func(t *testing.T) {
		called := false
		npmConfigProbeHook = func(context.Context, string, string, []string, []string, string) (npmProbeResult, error) {
			called = true
			return npmProbeResult{}, nil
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

	t.Run("sentinel_mismatch_rejects_cli_override_even_when_public", func(t *testing.T) {
		npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, _ string) (npmProbeResult, error) {
			return npmProbeResult{
				effective: npmEffectiveConfig{Registry: "https://registry.npmjs.org/"},
				sentinel:  npmEffectiveConfig{Registry: "https://registry.npmjs.org/"},
				prefix:    "/tmp/proj",
			}, nil
		}
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "install", "-reg", "https://registry.npmjs.org/"}, nil)
		if err == nil || !strings.Contains(err.Error(), "override NPM_CONFIG_REGISTRY") {
			t.Fatalf("expected CLI override rejection, got %v", err)
		}
	})

	t.Run("custom_effective_registry_rejected_with_redaction", func(t *testing.T) {
		npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, sentinel string) (npmProbeResult, error) {
			return npmProbeResult{
				effective: npmEffectiveConfig{Registry: "https://bob:TOP_SECRET@artifactory.corp.internal/npm/"},
				sentinel:  npmEffectiveConfig{Registry: sentinel},
				prefix:    "/tmp/proj",
			}, nil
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
		npmConfigProbeHook = func(context.Context, string, string, []string, []string, string) (npmProbeResult, error) {
			return npmProbeResult{}, errors.New("probe exploded")
		}
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "install"}, nil); err == nil {
			t.Fatal("expected probe error to fail closed")
		}
	})

	t.Run("public_registry_accepted_with_prefix", func(t *testing.T) {
		npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, sentinel string) (npmProbeResult, error) {
			return npmProbeResult{
				effective: npmEffectiveConfig{Registry: "https://REGISTRY.NPMJS.ORG/", ReplaceRegistryHost: "npmjs"},
				sentinel:  npmEffectiveConfig{Registry: sentinel},
				prefix:    "/tmp/subproject",
			}, nil
		}
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org/", []string{"npm", "--prefix", "/tmp/subproject", "install"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !plan.isNPM || plan.isGlobal || plan.lockRoot != "/tmp/subproject" {
			t.Fatalf("unexpected plan: %+v", plan)
		}
	})

	t.Run("unsupported_replace_registry_host_rejected", func(t *testing.T) {
		for _, val := range []string{"", "always", "never", "NPMJS", "Npmjs", " npmjs ", "artifactory.corp.internal"} {
			npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, sentinel string) (npmProbeResult, error) {
				return npmProbeResult{
					effective: npmEffectiveConfig{Registry: "https://registry.npmjs.org/", ReplaceRegistryHost: val},
					sentinel:  npmEffectiveConfig{Registry: sentinel},
					prefix:    "/tmp/proj",
				}, nil
			}
			_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "ci"}, nil)
			if err == nil || !strings.Contains(err.Error(), "replace-registry-host") {
				t.Fatalf("replace-registry-host=%q: expected rejection, got %v", val, err)
			}
		}
	})
}

func TestValidateEffectiveNPMRunConfigRealNPM(t *testing.T) {
	npmBin, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("requires npm")
	}
	npxBin, _ := exec.LookPath("npx")
	if npxBin == "" {
		npxBin = "npx"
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
		for _, flag := range []string{"--userconfig", "-userconfig", "---userconfig"} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, flag, customCfg, "install"}, env); err == nil {
				t.Fatalf("expected %s custom registry to be rejected", flag)
			}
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

	t.Run("cli_registry_flag_variants_rejected_even_when_public", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		variants := [][]string{
			{npmBin, "install", "--registry=https://registry.npmjs.org/"},
			{npmBin, "install", "--registry", "https://registry.npmjs.org/"},
			{npmBin, "install", "--reg=https://registry.npmjs.org/"},
			{npmBin, "install", "--reg", "https://registry.npmjs.org/"},
			{npmBin, "install", "-reg", "https://registry.npmjs.org/"},
			{npmBin, "install", "-reg=https://registry.npmjs.org/"},
			{npmBin, "install", "-registry", "https://registry.npmjs.org/"},
			{npmBin, "install", "-registry=https://registry.npmjs.org/"},
			{npmBin, "install", "---registry=https://registry.npmjs.org/"},
			{npmBin, "install", "---registry", "https://evil.example.invalid/"},
			{npmBin, "install", "----registry=https://registry.npmjs.org/"},
			{npmBin, "install", "-w", "-reg", "https://registry.npmjs.org/"},
		}
		for _, args := range variants {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err == nil {
				t.Fatalf("expected CLI registry variant %v to be rejected", args[1:])
			}
		}
	})

	t.Run("npx_arbitrary_value_flags_and_ambiguous_registry_flags_rejected", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		rejected := [][]string{
			{npxBin, "--fetch-timeout", "5000", "-reg", "https://registry.npmjs.org/", "semver"},
			{npxBin, "--user-agent", "custom-agent", "-registry=https://registry.npmjs.org/", "semver"},
			{npxBin, "--yes", "--package", "semver@7.7.2", "---registry", "https://registry.npmjs.org/", "semver"},
			{npxBin, "-y", "-p", "semver@7.7.2", "-reg", "https://evil.example.invalid/", "semver"},
			// Ambiguous invocation without `--` is conservatively rejected.
			{npxBin, "--yes", "semver", "--registry=https://evil.example.invalid/"},
		}
		for _, args := range rejected {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err == nil {
				t.Fatalf("expected npx invocation %v to be rejected", args[1:])
			}
		}

		// Properly separated executed-command args after `--` are allowed.
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org",
			[]string{npxBin, "--yes", "--package=semver@7.7.2", "--", "semver", "--registry=https://ignored.arg"}, env); err != nil {
			t.Fatalf("expected npx args after `--` to be allowed, got %v", err)
		}
	})

	t.Run("local_shorthand_overrides_global_env_for_registry_and_prefix", func(t *testing.T) {
		// Case A: NPM_CONFIG_GLOBAL=true + --local / -local must inspect project .npmrc and reject custom registry.
		dirCustom := t.TempDir()
		t.Chdir(dirCustom)
		if err := os.WriteFile("package.json", []byte(`{"name":"local-priv","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".npmrc", []byte("registry=https://local-private.example.invalid/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		envGlobal := baseEnv(filepath.Join(dirCustom, "u.npmrc"), filepath.Join(dirCustom, "g.npmrc"), "NPM_CONFIG_GLOBAL=true")
		for _, flag := range []string{"--local", "-local", "--no-global", "--global=false"} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install", flag}, envGlobal); err == nil {
				t.Fatalf("expected NPM_CONFIG_GLOBAL=true with %s to read project .npmrc and reject custom registry", flag)
			}
		}

		// Case B: NPM_CONFIG_GLOBAL=true + --local with public project resolves isGlobal=false and project lockRoot.
		dirPublic := t.TempDir()
		t.Chdir(dirPublic)
		if err := os.WriteFile("package.json", []byte(`{"name":"local-pub","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		envGlobalPub := baseEnv(filepath.Join(dirPublic, "u.npmrc"), filepath.Join(dirPublic, "g.npmrc"), "NPM_CONFIG_GLOBAL=true")
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install", "--local"}, envGlobalPub)
		if err != nil {
			t.Fatalf("expected public project with --local to succeed, got %v", err)
		}
		if plan.isGlobal {
			t.Fatal("expected isGlobal=false when --local overrides NPM_CONFIG_GLOBAL=true")
		}
		wantRoot, _ := filepath.EvalSymlinks(dirPublic)
		gotRoot, _ := filepath.EvalSymlinks(plan.lockRoot)
		if wantRoot == "" {
			wantRoot = dirPublic
		}
		if gotRoot == "" {
			gotRoot = plan.lockRoot
		}
		if !strings.EqualFold(filepath.Clean(gotRoot), filepath.Clean(wantRoot)) {
			t.Fatalf("lockRoot with --local = %q, want %q", gotRoot, wantRoot)
		}
	})

	t.Run("replace_registry_host_overrides_rejected", func(t *testing.T) {
		// .npmrc override (`always`, `never`, case variants, or custom host).
		for _, val := range []string{"always", "never", "NPMJS", "Npmjs", "private.example.invalid"} {
			dir := t.TempDir()
			t.Chdir(dir)
			if err := os.WriteFile("package.json", []byte(`{"name":"rrh","version":"1.0.0"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(".npmrc", []byte("replace-registry-host="+val+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, env); err == nil {
				t.Fatalf("expected .npmrc replace-registry-host=%s to be rejected", val)
			}
		}

		// Environment variable overrides (including case variants).
		dir := t.TempDir()
		t.Chdir(dir)
		for _, val := range []string{"always", "never", "NPMJS", "Npmjs"} {
			envVal := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_REPLACE_REGISTRY_HOST="+val)
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, envVal); err == nil {
				t.Fatalf("expected NPM_CONFIG_REPLACE_REGISTRY_HOST=%q to be rejected", val)
			}
		}

		// CLI flag spellings (double, single, and triple hyphen, including case variants).
		envClean := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		for _, args := range [][]string{
			{npmBin, "ci", "--replace-registry-host=always"},
			{npmBin, "ci", "-replace-registry-host", "always"},
			{npmBin, "ci", "---replace-registry-host=never"},
			{npmBin, "ci", "--replace-registry-host=NPMJS"},
			{npmBin, "ci", "-replace-registry-host=Npmjs"},
			{npxBin, "--yes", "--replace-registry-host=always", "semver"},
		} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, envClean); err == nil {
				t.Fatalf("expected CLI %v to be rejected", args[1:])
			}
		}

		// Explicit exact replace-registry-host=npmjs remains allowed.
		envNPMJS := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_REPLACE_REGISTRY_HOST=npmjs")
		if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, envNPMJS); err != nil {
			t.Fatalf("expected replace-registry-host=npmjs to be allowed, got %v", err)
		}
	})

	t.Run("public_default_with_scoped_private_registry_and_workspace_allowed", func(t *testing.T) {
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
		// Running from subdir resolves parent project root as lockRoot, even with -w.
		t.Chdir(sub)
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install", "-w", "sub"}, env)
		if err != nil {
			t.Fatalf("expected public default + scoped registry + workspace to be allowed, got %v", err)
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

	t.Run("cli_cache_overrides_rejected", func(t *testing.T) {
		// douse run sets NPM_CONFIG_CACHE to an empty cache of its own. A
		// CLI flag outranks it and would hand npm a cache filled outside
		// the run; .npmrc files do not outrank it.
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"cache-app","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(".npmrc", []byte("cache="+filepath.Join(dir, "project-cache")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runCache := filepath.Join(dir, "run-cache")
		otherCache := filepath.Join(dir, "other-cache")
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_CACHE="+runCache)
		for _, args := range [][]string{
			{npmBin, "ci", "--cache", otherCache},
			{npmBin, "install", "--cache=" + otherCache},
			{npmBin, "install", "-cache", otherCache},
			{npxBin, "--yes", "--cache", otherCache, "semver"},
		} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err == nil {
				t.Fatalf("expected CLI cache override %v to be rejected", args[1:])
			}
		}
		for _, args := range [][]string{
			{npmBin, "ci"},
			{npmBin, "install", "--cache", runCache},
			{npxBin, "--yes", "--", "semver", "--cache", otherCache},
		} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err != nil {
				t.Fatalf("expected %v to keep the cache that douse run set, got %v", args[1:], err)
			}
		}
	})

	t.Run("configured_logs_dir_detected", func(t *testing.T) {
		// douse run moves npm's debug logs out of its per-run cache only
		// when no logs-dir is configured.
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"logs-app","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"))
		plan, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, env)
		if err != nil || plan.logsDirSet {
			t.Fatalf("without a logs-dir setting: logsDirSet=%v err=%v", plan.logsDirSet, err)
		}
		if err := os.WriteFile(".npmrc", []byte("logs-dir="+filepath.Join(dir, "logs")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err = validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, env)
		if err != nil || !plan.logsDirSet {
			t.Fatalf("with logs-dir in .npmrc: logsDirSet=%v err=%v", plan.logsDirSet, err)
		}
	})

	t.Run("cli_ignore_scripts_overrides_rejected", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"scripts-app","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		// .npmrc ignore-scripts=false is overridden by NPM_CONFIG_IGNORE_SCRIPTS=true.
		if err := os.WriteFile(".npmrc", []byte("ignore-scripts=false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_IGNORE_SCRIPTS=true")
		for _, args := range [][]string{
			{npmBin, "install", "--no-ignore-scripts"},
			{npmBin, "install", "--ignore-scripts=false"},
			{npmBin, "ci", "--ignore-scripts", "false"},
			{npxBin, "--yes", "--no-ignore-scripts", "semver"},
		} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err == nil || !strings.Contains(err.Error(), "override NPM_CONFIG_IGNORE_SCRIPTS") {
				t.Fatalf("expected CLI ignore-scripts override %v to be rejected, got %v", args[1:], err)
			}
		}
		for _, args := range [][]string{
			{npmBin, "ci"},
			{npmBin, "install", "--ignore-scripts"},
			{npxBin, "--yes", "--", "semver", "--no-ignore-scripts"},
		} {
			if _, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", args, env); err != nil {
				t.Fatalf("expected %v to keep ignore-scripts=true, got %v", args[1:], err)
			}
		}
		// Explicitly opting out via douse run --ignore-scripts=false allows CLI script flags.
		if _, err := validateEffectiveNPMRunConfigOpts(context.Background(), "https://registry.npmjs.org", []string{npmBin, "install", "--no-ignore-scripts"}, env, false); err != nil {
			t.Fatalf("expected enforceIgnoreScripts=false to allow --no-ignore-scripts, got %v", err)
		}
	})

	t.Run("missing_redacted_cache_diagnostic_distinguished_from_override", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.WriteFile("package.json", []byte(`{"name":"uuid-cache-app","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		// npm 11 redacts cache paths containing UUIDs and omits "cache" from config list --json.
		// Douse must stay fail-closed without falsely accusing the user of a CLI --cache flag.
		uuidCache := filepath.Join(dir, "dab51ee5-3db3-4f95-884c-6a545439fb29", "npm-cache")
		env := baseEnv(filepath.Join(dir, "u.npmrc"), filepath.Join(dir, "g.npmrc"), "NPM_CONFIG_CACHE="+uuidCache)
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{npmBin, "ci"}, env)
		if err != nil {
			if strings.Contains(err.Error(), "CLI arguments override NPM_CONFIG_CACHE") {
				t.Fatalf("omitted/redacted cache must not accuse caller of CLI override: %v", err)
			}
			if !strings.Contains(err.Error(), "npm omitted effective cache") {
				t.Fatalf("unexpected error for omitted/redacted cache: %v", err)
			}
		}
	})
}

func TestValidateEffectiveNPMRunConfigMissingFieldsDiagnostics(t *testing.T) {
	prevHook := npmConfigProbeHook
	t.Cleanup(func() { npmConfigProbeHook = prevHook })

	t.Run("omitted_cache_does_not_claim_cli_override", func(t *testing.T) {
		npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, sentinel string) (npmProbeResult, error) {
			return npmProbeResult{
				effective: npmEffectiveConfig{
					Registry:            "https://registry.npmjs.org/",
					ReplaceRegistryHost: "npmjs",
					Cache:               "",
				},
				sentinel: npmEffectiveConfig{Registry: sentinel},
				prefix:   "/tmp/proj",
			}, nil
		}
		_, err := validateEffectiveNPMRunConfig(context.Background(), "https://registry.npmjs.org", []string{"npm", "ci"}, []string{"NPM_CONFIG_CACHE=/tmp/run-cache"})
		if err == nil || !strings.Contains(err.Error(), "npm omitted effective cache") || strings.Contains(err.Error(), "CLI arguments override NPM_CONFIG_CACHE") {
			t.Fatalf("unexpected error for omitted cache: %v", err)
		}
	})

	t.Run("omitted_ignore_scripts_fails_closed", func(t *testing.T) {
		npmConfigProbeHook = func(_ context.Context, _, _ string, _ []string, _ []string, sentinel string) (npmProbeResult, error) {
			return npmProbeResult{
				effective: npmEffectiveConfig{
					Registry:            "https://registry.npmjs.org/",
					ReplaceRegistryHost: "npmjs",
					IgnoreScripts:       nil,
				},
				sentinel: npmEffectiveConfig{Registry: sentinel},
				prefix:   "/tmp/proj",
			}, nil
		}
		_, err := validateEffectiveNPMRunConfigOpts(context.Background(), "https://registry.npmjs.org", []string{"npm", "ci"}, []string{"NPM_CONFIG_IGNORE_SCRIPTS=true"}, true)
		if err == nil || !strings.Contains(err.Error(), "npm omitted effective ignore-scripts") {
			t.Fatalf("unexpected error for omitted ignore-scripts: %v", err)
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
