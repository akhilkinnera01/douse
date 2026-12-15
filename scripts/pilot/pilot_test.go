package pilot_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests run pilot.mjs and stub-registry.mjs with the local Node.js. They
// use fake tokens and loopback servers only, so nothing leaves the machine.

const fakeToken = "pilot-test-token-7f3a91c2d4e5b6a7"

func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s not found on PATH", name)
	}
}

// cleanEnv returns the environment without npm settings inherited from the
// caller, with HOME pointing at home and the extra variables added.
func cleanEnv(home string, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "NPM_CONFIG_") || upper == "HOME" || upper == "USERPROFILE" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "USERPROFILE="+home, "GIT_TERMINAL_PROMPT=0")
	return append(env, extra...)
}

// with returns a copy of env with more variables, so callers never share a
// backing array.
func with(env []string, extra ...string) []string {
	out := make([]string, 0, len(env)+len(extra))
	return append(append(out, env...), extra...)
}

type result struct {
	stdout string
	stderr string
	code   int
}

func runNode(t *testing.T, dir string, env []string, stdin string, args ...string) result {
	t.Helper()
	cmd := exec.Command("node", args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run node %v: %v", args, err)
	}
	return result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func scriptPath(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRedactRemovesCredentialsPathsAndPrivateNames(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	home := filepath.Join(root, "home-pilotperson")
	project := filepath.Join(root, "project")
	writeFile(t, filepath.Join(project, ".npmrc"), strings.Join([]string{
		"@acme:registry=https://npm.acme-internal.example/",
		"//npm.acme-internal.example/:_authToken=${PILOT_TEST_TOKEN}",
		"//npm.acme-internal.example/:username=deploy-bot-acme",
		"",
	}, "\n"))
	jsonHome := strings.Trim(mustJSON(t, home), `"`)
	input := strings.Join([]string{
		"//npm.acme-internal.example/:_authToken=" + fakeToken,
		"//other.example/:_authToken=literal-value-not-in-env-123",
		"//127.0.0.1:4873/:_authToken=${PILOT_TEST_TOKEN}",
		"Authorization: Bearer " + fakeToken,
		`{"authorization":"Basic dXNlcjpwYXNzd29yZA=="}`,
		"header value " + base64.StdEncoding.EncodeToString([]byte(fakeToken)),
		"https://alice:s3cret-pass@npm.acme-internal.example/@acme%2fwidget",
		"https://registry.npmjs.org/semver/-/semver-7.7.2.tgz?X-Amz-Signature=abcdef012345",
		"npm_" + strings.Repeat("a1B2", 9),
		"ghp_" + strings.Repeat("Z9y8", 9),
		"github_pat_" + strings.Repeat("Q", 30),
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"log at " + filepath.Join(home, ".npm", "_logs", "debug.log"),
		`json path "` + jsonHome + `"`,
		"/home/someone/work and /Users/someone/work and C:\\Users\\someone\\AppData and \"C:\\\\Users\\\\someone\\\\npm\"",
		"package @acme/widget from https://npm.acme-internal.example/",
		"added 172 packages in 3s from https://registry.npmjs.org/semver/-/semver-7.7.2.tgz",
		"//127.0.0.1:4873/:_authToken=${NPM_TOKEN}",
		"user deploy-bot-acme logged in",
		"npm_config_@acme:registry is set",
		"",
	}, "\n")
	env := cleanEnv(home, "PILOT_TEST_TOKEN="+fakeToken, "NPM_CONFIG_USERCONFIG="+filepath.Join(root, "missing.npmrc"))
	res := runNode(t, project, env, input, scriptPath(t, "pilot.mjs"), "redact")
	if res.code != 0 {
		t.Fatalf("redact exit %d: %s", res.code, res.stderr)
	}
	out := res.stdout
	for _, secret := range []string{
		fakeToken,
		base64.StdEncoding.EncodeToString([]byte(fakeToken)),
		"literal-value-not-in-env-123",
		"dXNlcjpwYXNzd29yZA==",
		"s3cret-pass",
		"alice",
		"abcdef012345",
		strings.Repeat("a1B2", 9),
		strings.Repeat("Z9y8", 9),
		strings.Repeat("Q", 30),
		"dozjgNryP4J3jVmNHl0w5N",
		"pilotperson",
		"someone",
		"acme",
		"deploy-bot",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted output still contains %q:\n%s", secret, out)
		}
	}
	for _, want := range []string{
		"//<host-1>/:_authToken=[REDACTED]",
		"//127.0.0.1:4873/:_authToken=${PILOT_TEST_TOKEN}",
		"Authorization: Bearer [REDACTED]",
		"https://[REDACTED]@<host-1>/@<scope-1>%2fwidget",
		"semver-7.7.2.tgz?[REDACTED]",
		"<home>",
		"/home/<user>/work",
		"/Users/<user>/work",
		`C:\Users\<user>\AppData`,
		"package @<scope-1>/widget from https://<host-1>/",
		"added 172 packages in 3s from https://registry.npmjs.org/semver/-/semver-7.7.2.tgz",
		"//127.0.0.1:4873/:_authToken=${NPM_TOKEN}",
		"user [REDACTED] logged in",
		"npm_config_@<scope-1>:registry is set",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("redacted output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckRefusesRecordsWithSecretsOrHomePaths(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	home := filepath.Join(root, "home-pilotperson")
	env := cleanEnv(home, "PILOT_TEST_TOKEN="+fakeToken)
	cases := []struct {
		name   string
		record string
		leak   bool
	}{
		{"clean", `{"kind":"douse-pilot-record","path":"<home>/x"}`, false},
		{"known secret", `{"note":"` + fakeToken + `"}`, true},
		{"bearer", `{"note":"Bearer abcdefghijklmnop"}`, true},
		{"url credentials", `{"note":"https://bob:pw@registry.example/"}`, true},
		{"home path", `{"note":` + mustJSON(t, filepath.Join(home, "project")) + `}`, true},
		{"other home", `{"note":"/home/someone/project"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(root, tc.name+".json")
			writeFile(t, path, tc.record)
			res := runNode(t, root, env, "", scriptPath(t, "pilot.mjs"), "check", path)
			if tc.leak && res.code != 3 {
				t.Fatalf("check exit %d, want 3: %s", res.code, res.stderr)
			}
			if !tc.leak && res.code != 0 {
				t.Fatalf("check exit %d, want 0: %s", res.code, res.stderr)
			}
			if strings.Contains(res.stderr+res.stdout, fakeToken) {
				t.Fatal("check printed the secret it found")
			}
		})
	}
}

func TestCompareLockfilesCountsChangesAndOrigins(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	before := `{"lockfileVersion":3,"packages":{
"":{"name":"x","dependencies":{"a":"1.0.0","b":"1.0.0"}},
"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-a1"},
"node_modules/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz","integrity":"sha512-b1"},
"node_modules/c":{"version":"1.0.0","resolved":"https://registry.npmjs.org/c/-/c-1.0.0.tgz","integrity":"sha512-c1"}}}`
	after := `{"lockfileVersion":3,"packages":{
"":{"name":"x","dependencies":{"a":"1.0.0","b":"2.0.0","d":"1.0.0"}},
"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-a1"},
"node_modules/b":{"version":"2.0.0","resolved":"https://registry.npmjs.org/b/-/b-2.0.0.tgz","integrity":"sha512-b2"},
"node_modules/d":{"version":"1.0.0","resolved":"http://127.0.0.1:4873/d/-/d-1.0.0.tgz","integrity":"sha512-d1"}}}`
	writeFile(t, filepath.Join(root, "before", "package-lock.json"), before)
	writeFile(t, filepath.Join(root, "after", "package-lock.json"), after)
	res := runNode(t, root, cleanEnv(root), "", scriptPath(t, "pilot.mjs"), "compare-lockfiles",
		filepath.Join(root, "before", "package-lock.json"), filepath.Join(root, "after", "package-lock.json"))
	if res.code != 0 {
		t.Fatalf("compare exit %d: %s", res.code, res.stderr)
	}
	var got struct {
		Added            int            `json:"added"`
		Removed          int            `json:"removed"`
		VersionChanged   int            `json:"version_changed"`
		IntegrityChanged int            `json:"integrity_changed"`
		ResolvedChanged  int            `json:"resolved_changed"`
		OtherChanged     int            `json:"other_changed"`
		Origins          map[string]int `json:"resolved_origins_after_changes"`
		Identical        bool           `json:"identical"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &got); err != nil {
		t.Fatalf("decode %q: %v", res.stdout, err)
	}
	if got.Added != 1 || got.Removed != 1 || got.VersionChanged != 1 || got.IntegrityChanged != 1 || got.ResolvedChanged != 1 || got.OtherChanged != 1 || got.Identical {
		t.Fatalf("unexpected comparison: %+v", got)
	}
	if got.Origins["loopback"] != 1 || got.Origins["public"] != 1 {
		t.Fatalf("unexpected origins: %+v", got.Origins)
	}
}

func TestResidueFindsLoopbackURLsButNotConfiguredRegistries(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	project := filepath.Join(root, "project")
	writeFile(t, filepath.Join(project, ".npmrc"), "@local:registry=http://localhost:4874/\nregistry=http://127.0.0.1:4873/\n")
	writeFile(t, filepath.Join(project, "package-lock.json"), `{"lockfileVersion":3,"packages":{
"node_modules/a":{"resolved":"http://127.0.0.1:39001/a/-/a-1.0.0.tgz"},
"node_modules/@local/b":{"resolved":"http://localhost:4874/@local/b/-/b-1.0.0.tgz"},
"node_modules/c":{"resolved":"https://registry.npmjs.org/c/-/c-1.0.0.tgz"}}}`)
	cache := filepath.Join(root, "cache")
	writeFile(t, filepath.Join(cache, "_cacache", "index-v5", "aa", "bb", "entry"),
		"x\t"+`{"key":"make-fetch-happen:request-cache:http://127.0.0.1:39001/a/-/a-1.0.0.tgz"}`+"\n"+
			"y\t"+`{"key":"make-fetch-happen:request-cache:https://registry.npmjs.org/c/-/c-1.0.0.tgz"}`+"\n")
	res := runNode(t, root, cleanEnv(root, "NPM_CONFIG_USERCONFIG="+filepath.Join(root, "missing.npmrc")), "",
		scriptPath(t, "pilot.mjs"), "residue", "--project", project, "--npm-cache", cache)
	if res.code != 0 {
		t.Fatalf("residue exit %d: %s", res.code, res.stderr)
	}
	var got struct {
		Project map[string]struct {
			LoopbackURLs  int `json:"loopback_urls"`
			RegistryLines int `json:"registry_lines_to_loopback"`
		} `json:"project"`
		NPMCache struct {
			IndexEntries int `json:"index_entries"`
			LoopbackKeys int `json:"loopback_keys"`
		} `json:"npm_cache"`
		LoopbackReferences int `json:"loopback_references"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &got); err != nil {
		t.Fatalf("decode %q: %v", res.stdout, err)
	}
	// The project's own registries (localhost:4874 and 127.0.0.1:4873) are
	// configuration, not residue; the run port 39001 is.
	if n := got.Project["package-lock.json"].LoopbackURLs; n != 1 {
		t.Errorf("lockfile loopback URLs = %d, want 1", n)
	}
	if n := got.Project[".npmrc"].RegistryLines; n != 0 {
		t.Errorf(".npmrc registry lines to loopback = %d, want 0", n)
	}
	if got.NPMCache.IndexEntries != 2 || got.NPMCache.LoopbackKeys != 1 {
		t.Errorf("npm cache = %+v, want 2 entries and 1 loopback key", got.NPMCache)
	}
	if got.LoopbackReferences != 2 {
		t.Errorf("loopback references = %d, want 2", got.LoopbackReferences)
	}
}

// syncBuffer collects a child's output while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// stubRegistry starts stub-registry.mjs and returns its URL and a function
// that reads its request counts.
func stubRegistry(t *testing.T, env []string) (string, func() map[string]int) {
	t.Helper()
	cmd := exec.Command("node", scriptPath(t, "stub-registry.mjs"), "--port", "0")
	cmd.Env = with(env, "PILOT_STUB_TOKEN="+fakeToken)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := new(syncBuffer)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	lines := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		lines <- line
		_, _ = io.Copy(io.Discard, stdout)
	}()
	var ready struct {
		URL string `json:"url"`
	}
	select {
	case line := <-lines:
		if err := json.Unmarshal([]byte(line), &ready); err != nil || ready.URL == "" {
			t.Fatalf("stub registry did not start: %q %v\n%s", line, err, stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("stub registry did not start\n%s", stderr.String())
	}
	if strings.Contains(stderr.String(), fakeToken) {
		t.Fatal("stub registry printed the token")
	}
	stats := func() map[string]int {
		resp, err := http.Get(ready.URL + "-/pilot-stub/stats")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]int
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	return ready.URL, stats
}

func TestStubRegistryRequiresTheToken(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	url, stats := stubRegistry(t, cleanEnv(root))
	get := func(path, auth string) (int, []byte) {
		req, err := http.NewRequest(http.MethodGet, url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	if code, _ := get("@pilot-fixture%2fgreeting", ""); code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d, want 401", code)
	}
	if code, _ := get("@pilot-fixture%2fgreeting", "Bearer wrong-token-000000"); code != http.StatusForbidden {
		t.Fatalf("with a wrong token: %d, want 403", code)
	}
	code, body := get("@pilot-fixture%2fgreeting", "Bearer "+fakeToken)
	if code != http.StatusOK {
		t.Fatalf("with the token: %d, want 200", code)
	}
	var packument struct {
		Versions map[string]struct {
			Scripts map[string]string `json:"scripts"`
			Dist    struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		} `json:"versions"`
		Time map[string]string `json:"time"`
	}
	if err := json.Unmarshal(body, &packument); err != nil {
		t.Fatal(err)
	}
	if len(packument.Versions) != 3 || packument.Time["1.0.0"] == "" || packument.Time["1.0.1"] == "" || packument.Time["1.1.0"] == "" {
		t.Fatalf("unexpected packument: %s", body)
	}
	if len(packument.Versions["1.0.1"].Scripts) != 0 {
		t.Fatal("1.0.1 should change no capability")
	}
	if _, ok := packument.Versions["1.1.0"].Scripts["postinstall"]; !ok {
		t.Fatal("1.1.0 should add an install script for Douse to review")
	}
	for version, v := range packument.Versions {
		path := strings.TrimPrefix(v.Dist.Tarball, strings.TrimSuffix(url, "/"))
		code, tgz := get(strings.TrimPrefix(path, "/"), "Bearer "+fakeToken)
		if code != http.StatusOK {
			t.Fatalf("tarball %s: %d", version, code)
		}
		sum := sha512.Sum512(tgz)
		if want := "sha512-" + base64.StdEncoding.EncodeToString(sum[:]); want != v.Dist.Integrity {
			t.Fatalf("tarball %s integrity %s, packument says %s", version, want, v.Dist.Integrity)
		}
	}
	got := stats()
	if got["unauthorized"] != 1 || got["forbidden"] != 1 || got["packuments"] != 1 || got["tarballs"] != 3 {
		t.Fatalf("unexpected stats: %v", got)
	}
}

// npmCommand runs npm through cmd.exe on Windows, where it is a batch file.
func npmCommand(args ...string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.Command("cmd.exe", append([]string{"/d", "/c", "npm"}, args...)...)
	}
	return exec.Command("npm", args...)
}

func run(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
	}
}

func buildDouse(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "douse")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, "../../cmd/douse")
	cmd.Env = with(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build douse: %v\n%s", err, output)
	}
	return out
}

// fixtureRepo creates a git repository whose only dependency comes from the
// stub registry, with the token referenced from the environment as npm users
// do, and a lockfile written by npm.
func fixtureRepo(t *testing.T, env []string, registry string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "fixture")
	host := strings.TrimSuffix(strings.TrimPrefix(registry, "http:"), "/")
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"pilot-fixture-app","version":"1.0.0","private":true,"dependencies":{"@pilot-fixture/greeting":"1.0.0"}}`+"\n")
	writeFile(t, filepath.Join(dir, ".npmrc"), "@pilot-fixture:registry="+registry+"\n"+host+"/:_authToken=${PILOT_STUB_TOKEN}\n")
	writeFile(t, filepath.Join(dir, ".gitignore"), "node_modules/\n")
	install := npmCommand("install", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", filepath.Join(dir, "..", "fixture-cache"))
	install.Dir = dir
	install.Env = env
	run(t, install)
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "-A"},
		{"-c", "user.name=Pilot Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "-m", "fixture"},
	} {
		git := exec.Command("git", args...)
		git.Dir = dir
		git.Env = env
		run(t, git)
	}
	return dir
}

func TestMeasureRejectsScopeOptionsWithoutAnEndpoint(t *testing.T) {
	requireTool(t, "node")
	root := t.TempDir()
	env := cleanEnv(root)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"scope in run mode needs its registry", []string{"--start-scope", "@acme"}, "needs --start-upstream"},
		{"upstream needs a douse start", []string{"--start-upstream", "https://npm.example.test/"}, "need --douse-mode start or --start-scope"},
		{"start arguments need a douse start", []string{"--start-arg=--allow-private-upstream"}, "need --douse-mode start or --start-scope"},
		{"scope data dir is for run mode", []string{"--douse-mode", "start", "--start-data-dir", root}, "in start mode use --data-dir"},
		{"seed reads npm lockfiles", []string{"--repo", pnpmRepo(t, env), "--seed"}, "does not read pnpm-lock.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A later --repo wins, so the pnpm case can name its own repository.
			args := append([]string{scriptPath(t, "pilot.mjs"), "measure", "--repo", root}, tc.args...)
			res := runNode(t, root, env, "", args...)
			if res.code != 2 || !strings.Contains(res.stderr, tc.want) {
				t.Errorf("exit %d, stderr:\n%s\nwant exit 2 and %q", res.code, res.stderr, tc.want)
			}
		})
	}
}

// A measurement that fails part way, here because the Douse binary does not
// exist, must not leave its clones, npm caches and data directories behind.
func TestMeasureRemovesItsWorkDirectoryWhenItFails(t *testing.T) {
	requireTool(t, "node")
	requireTool(t, "git")
	requireTool(t, "npm")
	root := t.TempDir()
	tmp := t.TempDir()
	env := cleanEnv(root, "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "package.json"), `{"name":"empty-app","version":"1.0.0","private":true}`+"\n")
	writeFile(t, filepath.Join(repo, "package-lock.json"), `{"name":"empty-app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"empty-app","version":"1.0.0"}}}`+"\n")
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "-A"},
		{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	res := runNode(t, root, env, "", scriptPath(t, "pilot.mjs"), "measure", "--repo", repo,
		"--douse", filepath.Join(root, "missing", "douse"), "--douse-mode", "start",
		"--phases", "douse-cold", "--out", filepath.Join(root, "record.json"))
	if res.code != 2 {
		t.Fatalf("exit %d, want 2; stderr:\n%s", res.code, res.stderr)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "douse-pilot-") {
			t.Errorf("work directory %s was left behind", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "record.json")); !os.IsNotExist(err) {
		t.Errorf("a failed measurement wrote a record (stat error %v)", err)
	}
}

// pnpmRepo commits a minimal pnpm project and returns its directory.
func pnpmRepo(t *testing.T, env []string) string {
	t.Helper()
	requireTool(t, "git")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"pnpm-app","version":"1.0.0","private":true}`+"\n")
	writeFile(t, filepath.Join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n")
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "-A"},
		{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir
}

type pilotRecord struct {
	Kind        string `json:"kind"`
	Rehearsal   bool   `json:"rehearsal"`
	Environment struct {
		DouseSHA256 string `json:"douse_sha256"`
	} `json:"environment"`
	Project struct {
		PackageManager string `json:"package_manager"`
		Packages       int    `json:"packages"`
		NPMRC          struct {
			PrivateScoped int `json:"private_scoped_registries"`
			AuthEntries   int `json:"auth_entries"`
		} `json:"npmrc"`
	} `json:"project"`
	Trials []struct {
		Phases []struct {
			Name               string `json:"name"`
			Skipped            string `json:"skipped"`
			ExitCode           int    `json:"exit_code"`
			DouseRequests      *int   `json:"douse_requests"`
			DouseScopeRequests *int   `json:"douse_scope_requests"`
			DouseSummary       *struct {
				ChildExitCode int `json:"child_exit_code"`
			} `json:"douse_summary"`
			Seed []struct {
				ExitCode int `json:"exit_code"`
				Seeded   int `json:"seeded"`
			} `json:"seed"`
			Usable struct {
				OK bool `json:"ok"`
			} `json:"usable"`
			Worktree struct {
				Clean bool `json:"clean"`
			} `json:"worktree"`
			Lockfile struct {
				Changed bool `json:"changed"`
			} `json:"lockfile"`
			Residue struct {
				Project map[string]struct {
					LoopbackURLs int `json:"loopback_urls"`
				} `json:"project"`
			} `json:"residue"`
			DouseAudit *struct {
				Quarantined []struct {
					Package   string   `json:"package"`
					Version   string   `json:"version"`
					AddedCaps []string `json:"added_caps"`
				} `json:"quarantined"`
			} `json:"douse_audit"`
		} `json:"phases"`
	} `json:"trials"`
}

func TestMeasureWithAuthenticatedScopedRegistry(t *testing.T) {
	if testing.Short() {
		t.Skip("builds douse and runs npm")
	}
	requireTool(t, "node")
	requireTool(t, "npm")
	requireTool(t, "git")
	requireTool(t, "go")
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	userConfig := filepath.Join(root, "user.npmrc")
	writeFile(t, userConfig, "")
	env := cleanEnv(home, "NPM_CONFIG_USERCONFIG="+userConfig, "PILOT_STUB_TOKEN="+fakeToken, "GIT_CONFIG_NOSYSTEM=1")
	registry, stats := stubRegistry(t, env)
	repo := fixtureRepo(t, env, registry)
	douse := buildDouse(t)
	bin, err := os.ReadFile(douse)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(bin)
	douseDigest := hex.EncodeToString(digest[:])

	measureEnv := env
	measure := func(name string, args ...string) (pilotRecord, string) {
		out := filepath.Join(root, name+".json")
		base := []string{scriptPath(t, "pilot.mjs"), "measure", "--repo", repo, "--douse", douse, "--label", name, "--rehearsal", "--out", out, "--douse-arg=--osv=false", "--secret-env", "PILOT_STUB_TOKEN"}
		res := runNode(t, root, measureEnv, "", append(base, args...)...)
		if res.code != 0 {
			t.Fatalf("measure %s exit %d:\n%s", name, res.code, res.stderr)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, leak := range []string{fakeToken, root, filepath.ToSlash(root), home, "pilot-fixture"} {
			if strings.Contains(text, leak) {
				t.Errorf("record %s contains %q", name, leak)
			}
		}
		var rec pilotRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Kind != "douse-pilot-record" || !rec.Rehearsal || len(rec.Trials) != 1 {
			t.Fatalf("unexpected record header: %+v", rec)
		}
		if rec.Project.PackageManager != "npm" || rec.Project.Packages != 1 || rec.Project.NPMRC.PrivateScoped != 1 || rec.Project.NPMRC.AuthEntries != 1 {
			t.Fatalf("unexpected project description: %+v", rec.Project)
		}
		if rec.Environment.DouseSHA256 != douseDigest {
			t.Errorf("record names douse build %q, want %q", rec.Environment.DouseSHA256, douseDigest)
		}
		return rec, text
	}

	t.Run("douse run sends the private scope straight to its registry", func(t *testing.T) {
		rec, _ := measure("run-mode")
		phases := rec.Trials[0].Phases
		if len(phases) != 6 {
			t.Fatalf("got %d phases, want 6", len(phases))
		}
		for _, ph := range phases {
			if ph.ExitCode != 0 || !ph.Usable.OK || !ph.Worktree.Clean || ph.Lockfile.Changed {
				t.Errorf("phase %s: %+v", ph.Name, ph)
			}
			if strings.HasPrefix(ph.Name, "douse-") && (ph.DouseRequests == nil || *ph.DouseRequests != 0) {
				t.Errorf("phase %s: Douse saw requests for a scope it does not serve", ph.Name)
			}
		}
	})

	t.Run("douse start forwards the token and quarantines the new install script", func(t *testing.T) {
		rec, _ := measure("start-mode", "--douse-mode", "start", "--start-upstream", registry, "--start-scope", "@pilot-fixture",
			"--start-auth-env", "PILOT_STUB_TOKEN", "--douse-arg=--allow-private-upstream",
			"--phases", "baseline-add,douse-add", "--add", "npm install @pilot-fixture/greeting@1.1.0")
		phases := rec.Trials[0].Phases
		if len(phases) != 2 || phases[0].Name != "baseline-add" || phases[1].Name != "douse-add" {
			t.Fatalf("unexpected phases: %+v", phases)
		}
		if phases[0].ExitCode != 0 || !phases[0].Lockfile.Changed {
			t.Errorf("baseline-add: %+v", phases[0])
		}
		added := phases[1]
		if added.ExitCode == 0 || added.Lockfile.Changed {
			t.Errorf("douse-add should fail without touching the lockfile: %+v", added)
		}
		if added.DouseRequests == nil || *added.DouseRequests == 0 {
			t.Errorf("douse-add: Douse saw no requests")
		}
		if added.DouseAudit == nil || len(added.DouseAudit.Quarantined) != 1 {
			t.Fatalf("douse-add: unexpected audit summary %+v", added.DouseAudit)
		}
		q := added.DouseAudit.Quarantined[0]
		if q.Package != "@<scope-1>/greeting" || q.Version != "1.1.0" || len(q.AddedCaps) == 0 {
			t.Errorf("unexpected quarantine: %+v", q)
		}
	})

	t.Run("a teammate without Douse installs the change douse run made", func(t *testing.T) {
		// add-churn reinstalls in the douse-add checkout and removes it, so
		// add-ci must not depend on that checkout still being there.
		rec, _ := measure("run-handoff", "--phases", "douse-add,add-churn,add-ci", "--add", "npm install @pilot-fixture/greeting@1.0.1")
		phases := rec.Trials[0].Phases
		if len(phases) != 3 {
			t.Fatalf("got %d phases, want 3", len(phases))
		}
		if added := phases[0]; added.ExitCode != 0 || !added.Lockfile.Changed {
			t.Fatalf("douse-add should change the lockfile: %+v", added)
		}
		if churn := phases[1]; churn.Skipped != "" || churn.ExitCode != 0 {
			t.Fatalf("add-churn should run after a successful douse-add: %+v", churn)
		}
		if ci := phases[2]; ci.Name != "add-ci" || ci.ExitCode != 0 || !ci.Usable.OK || ci.Lockfile.Changed || !ci.Worktree.Clean {
			t.Errorf("add-ci should install the committed change unchanged: %+v", ci)
		}
	})

	t.Run("a lockfile written through douse start breaks installs once it is gone", func(t *testing.T) {
		// npm would retry the refused connection for about a minute.
		measureEnv = with(env, "npm_config_fetch_retries=0")
		defer func() { measureEnv = env }()
		rec, _ := measure("start-handoff", "--douse-mode", "start", "--start-upstream", registry, "--start-scope", "@pilot-fixture",
			"--start-auth-env", "PILOT_STUB_TOKEN", "--douse-arg=--allow-private-upstream",
			"--phases", "douse-add,add-ci", "--add", "npm install @pilot-fixture/greeting@1.0.1")
		phases := rec.Trials[0].Phases
		if len(phases) != 2 {
			t.Fatalf("got %d phases, want 2", len(phases))
		}
		added := phases[0]
		if added.ExitCode != 0 || !added.Lockfile.Changed {
			t.Fatalf("douse-add should change the lockfile: %+v", added)
		}
		if got := added.Residue.Project["package-lock.json"].LoopbackURLs; got == 0 {
			t.Errorf("douse-add: the lockfile should point at douse start, found %d loopback URLs", got)
		}
		if ci := phases[1]; ci.ExitCode == 0 || ci.Usable.OK {
			t.Errorf("add-ci should fail while the lockfile points at a stopped douse start: %+v", ci)
		}
	})

	t.Run("douse run with a scope-only douse start inspects new versions of the scope", func(t *testing.T) {
		rec, _ := measure("run-with-scope-endpoint", "--start-scope", "@pilot-fixture", "--start-upstream", registry,
			"--start-auth-env", "PILOT_STUB_TOKEN", "--start-arg=--allow-private-upstream", "--start-arg=--osv=false", "--seed",
			"--phases", "douse-cold,baseline-add,douse-add", "--add", "npm install @pilot-fixture/greeting@1.1.0")
		phases := rec.Trials[0].Phases
		if len(phases) != 3 {
			t.Fatalf("got %d phases, want 3", len(phases))
		}
		if cold := phases[0]; cold.ExitCode != 0 || !cold.Usable.OK || cold.DouseSummary == nil || cold.DouseScopeRequests == nil {
			t.Errorf("douse-cold should install through douse run with the scope endpoint beside it: %+v", cold)
		}
		// Both data directories are seeded from the lockfile, once.
		if seed := phases[0].Seed; len(seed) != 2 || seed[0].ExitCode != 0 || seed[0].Seeded != 1 || seed[1].ExitCode != 0 || seed[1].Seeded != 1 {
			t.Errorf("douse-cold: unexpected seed results %+v", seed)
		}
		if seed := phases[2].Seed; seed != nil {
			t.Errorf("douse-add seeded again: %+v", seed)
		}
		added := phases[2]
		if added.ExitCode == 0 || added.Lockfile.Changed || added.DouseSummary == nil {
			t.Errorf("douse-add should fail under douse run without touching the lockfile: %+v", added)
		}
		if added.DouseScopeRequests == nil || *added.DouseScopeRequests == 0 {
			t.Errorf("douse-add: the scope endpoint saw no requests")
		}
		if added.DouseAudit == nil || len(added.DouseAudit.Quarantined) != 1 || added.DouseAudit.Quarantined[0].Package != "@<scope-1>/greeting" {
			t.Errorf("douse-add: unexpected audit summary %+v", added.DouseAudit)
		}
	})

	if got := stats(); got["unauthorized"] != 0 || got["forbidden"] != 0 {
		t.Errorf("some requests reached the registry without the token: %v", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
