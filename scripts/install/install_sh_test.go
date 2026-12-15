package install_test

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// shells returns the POSIX shells to run install.sh with: sh, plus dash and
// bash when they are separate programs.
func shells(t *testing.T) []string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS; the install.ps1 tests cover Windows")
	}
	var found []string
	seen := map[string]bool{}
	for _, name := range []string{"sh", "dash", "bash"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		found = append(found, path)
	}
	if len(found) == 0 {
		t.Skip("no POSIX shell found")
	}
	return found
}

func forEachShell(t *testing.T, test func(t *testing.T, shell string)) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) { test(t, shell) })
	}
}

// The script may use only these programs. Each test builds its own PATH that
// holds just these, so a test can take one away.
var shTools = []string{
	"awk", "cat", "chmod", "cp", "curl", "gzip", "grep", "head", "id", "mkdir", "mktemp", "mv",
	"openssl", "rm", "sed", "sha256sum", "shasum", "sysctl", "tar", "tr", "uname", "wget",
}

type shEnv struct {
	t     *testing.T
	shell string
	root  string
	home  string
	tmp   string
	stubs string
	tools string // PATH value with only shTools and the stubs
	path  string // PATH the script runs with; tools unless a test changes it
	gh    *fakeGitHub
	env   map[string]string
}

func newShEnv(t *testing.T, shell string, without ...string) *shEnv {
	t.Helper()
	// The script prints directories with symlinks resolved (macOS keeps
	// temporary directories under a symlink), so the expectations do too.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &shEnv{
		t:     t,
		shell: shell,
		root:  root,
		home:  filepath.Join(root, "home"),
		tmp:   filepath.Join(root, "tmp"),
		stubs: filepath.Join(root, "stubs"),
		gh:    newFakeGitHub(t),
		env:   map[string]string{"SHELL": "/bin/bash"},
	}
	for _, dir := range []string{e.home, e.tmp, e.stubs} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	skip := map[string]bool{}
	for _, tool := range without {
		skip[tool] = true
	}
	// Mirror the host PATH, in order, with only the allowed tools in each
	// directory. Keeping the order and every copy lets a wrapper on the host
	// PATH (some systems put one in front of rm or tar) reach the program it
	// wraps.
	dirs := []string{e.stubs}
	for i, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		mirror := filepath.Join(root, "path", strconv.Itoa(i))
		for _, tool := range shTools {
			if skip[tool] {
				continue
			}
			target := filepath.Join(dir, tool)
			info, err := os.Stat(target)
			if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
				continue
			}
			if err := os.MkdirAll(mirror, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(mirror, tool)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(mirror); err == nil {
			dirs = append(dirs, mirror)
		}
	}
	e.tools = strings.Join(dirs, ":")
	e.path = e.tools
	return e
}

func (e *shEnv) hasTool(name string) bool {
	for _, dir := range filepath.SplitList(e.tools) {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// addCosign puts the fake cosign on PATH; it exits with status and logs its
// calls to the returned file.
func (e *shEnv) addCosign(status string) string {
	e.t.Helper()
	if err := os.Symlink(buildProgram(e.t, "fakecosign"), filepath.Join(e.stubs, "cosign")); err != nil {
		e.t.Fatal(err)
	}
	log := filepath.Join(e.root, "cosign.log")
	e.env["FAKE_COSIGN_LOG"] = log
	e.env["FAKE_COSIGN_EXIT"] = status
	return log
}

func (e *shEnv) binDir() string { return filepath.Join(e.home, ".local", "bin") }

func (e *shEnv) installed() string { return filepath.Join(e.binDir(), "douse") }

func (e *shEnv) environ() []string {
	env := []string{"PATH=" + e.path, "HOME=" + e.home, "TMPDIR=" + e.tmp}
	for k, v := range e.env {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func scriptPath(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// run runs install.sh with args and returns its output and exit status.
func (e *shEnv) run(args ...string) (string, int) {
	e.t.Helper()
	cmd := exec.Command(e.shell, append([]string{scriptPath(e.t, "install.sh")}, args...)...)
	cmd.Dir = e.root
	cmd.Env = e.environ()
	return e.finish(cmd)
}

func (e *shEnv) finish(cmd *exec.Cmd) (string, int) {
	e.t.Helper()
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			e.t.Fatalf("run install.sh: %v", err)
		}
		code = exit.ExitCode()
	}
	// However the script ends, it must remove its temporary directory.
	if left := dirNames(e.t, e.tmp); len(left) != 0 {
		e.t.Errorf("install.sh left %q in TMPDIR", left)
	}
	return string(out), code
}

// install runs install.sh against the fake GitHub.
func (e *shEnv) install(args ...string) (string, int) {
	e.t.Helper()
	return e.run(append(args, "--base-url", e.gh.downloadURL(), "--api-url", e.gh.apiURL())...)
}

func (e *shEnv) mustInstall(args ...string) string {
	e.t.Helper()
	out, code := e.install(args...)
	if code != 0 {
		e.t.Fatalf("install.sh %q exited %d:\n%s", args, code, out)
	}
	return out
}

// mustFail checks that the run failed with one of the messages and left no
// staged copy behind.
func (e *shEnv) mustFail(out string, code int, messages ...string) {
	e.t.Helper()
	if code != 1 {
		e.t.Fatalf("exit status %d, want 1:\n%s", code, out)
	}
	found := false
	for _, message := range messages {
		if message != "" && strings.Contains(out, "douse installer: error: "+message) {
			found = true
		}
	}
	if !found {
		e.t.Errorf("output lacks the error %q:\n%s", messages, out)
	}
	for _, name := range dirNames(e.t, e.binDir()) {
		if strings.HasPrefix(name, ".douse.") {
			e.t.Errorf("staged copy %s left in %s", name, e.binDir())
		}
	}
}

func (e *shEnv) publish(tag string, binary []byte) map[string][]byte {
	e.t.Helper()
	assets := release(e.t, tag, binary)
	e.gh.publish(tag, assets)
	return assets
}

func platform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func TestInstallShInstallsTheLatestVerifiedRelease(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		e := newShEnv(t, shell)
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		e.gh.setLatest("v1.2.0")

		out := e.mustInstall()
		wantContains(t, out,
			"Installing douse v1.2.0 for "+platform()+".",
			"cosign is not installed, so the signature on checksums.txt was not checked",
			"Verified "+archiveName("v1.2.0")+" against checksums.txt (SHA-256).",
			"Installed douse v1.2.0 at "+e.installed()+".",
			e.binDir()+" is not on your PATH yet.",
			`    export PATH="$HOME/.local/bin:$PATH"`,
			"Then open a new terminal and check it with: douse version",
		)
		rc := "~/.bashrc"
		if runtime.GOOS == "darwin" {
			rc = "~/.bash_profile"
		}
		wantContains(t, out, "add this line to "+rc+":")
		if got := runVersion(t, e.installed()); got != "douse v1.2.0" {
			t.Errorf("installed binary reports %q", got)
		}
		info, err := os.Stat(e.installed())
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o755 {
			t.Errorf("installed binary mode = %v, want 0755", mode)
		}
		if names := dirNames(t, e.binDir()); len(names) != 1 {
			t.Errorf("install directory holds %q, want only douse", names)
		}
		for _, path := range []string{"/api/latest", "/download/v1.2.0/checksums.txt", "/download/v1.2.0/" + archiveName("v1.2.0")} {
			if !e.gh.requested(path) {
				t.Errorf("installer did not request %s", path)
			}
		}
		if e.gh.requested("/download/v1.2.0/checksums.txt.sigstore.json") {
			t.Error("installer fetched the signature bundle without cosign")
		}
	})
}

func TestInstallShNamedVersionSkipsTheLookup(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		for _, arg := range [][]string{{"--version", "1.1.0"}, {"--version=v1.1.0"}} {
			e := newShEnv(t, shell)
			e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.gh.setLatest("v1.2.0")

			out := e.mustInstall(arg...)
			wantContains(t, out, "Installed douse v1.1.0 at "+e.installed()+".")
			if got := runVersion(t, e.installed()); got != "douse v1.1.0" {
				t.Errorf("%q installed %q", arg, got)
			}
			if e.gh.requested("/api/latest") {
				t.Errorf("%q looked up the latest release", arg)
			}
		}
	})
}

func TestInstallShUpgradesInPlaceWhileDouseRuns(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		e := newShEnv(t, shell)
		e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		e.gh.setLatest("v1.2.0")
		e.mustInstall("--version", "v1.1.0")
		before, err := os.Stat(e.installed())
		if err != nil {
			t.Fatal(err)
		}

		// Writing over the file of a running program fails on Linux ("text
		// file busy") and can kill it on macOS; the upgrade must rename a new
		// file into place instead.
		running := exec.Command(e.installed(), "wait")
		stdin, err := running.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := running.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := running.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(stdout, make([]byte, len("waiting\n"))); err != nil {
			t.Fatal(err)
		}

		out := e.mustInstall()
		wantContains(t, out, "Updated douse from v1.1.0 to v1.2.0 at "+e.installed()+".")
		if got := runVersion(t, e.installed()); got != "douse v1.2.0" {
			t.Errorf("after the upgrade the binary reports %q", got)
		}
		after, err := os.Stat(e.installed())
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(before, after) {
			t.Error("the upgrade rewrote the old file instead of replacing it")
		}
		if err := stdin.Close(); err != nil {
			t.Fatal(err)
		}
		if err := running.Wait(); err != nil {
			t.Errorf("the douse that ran during the upgrade failed: %v", err)
		}

		out = e.mustInstall("--version", "v1.2.0")
		wantContains(t, out, "Reinstalled douse v1.2.0 at "+e.installed()+".")
		out = e.mustInstall("--version", "v1.1.0")
		wantContains(t, out, "Updated douse from v1.2.0 to v1.1.0 at "+e.installed()+".")
		if got := runVersion(t, e.installed()); got != "douse v1.1.0" {
			t.Errorf("after the downgrade the binary reports %q", got)
		}
		if names := dirNames(t, e.binDir()); len(names) != 1 {
			t.Errorf("install directory holds %q, want only douse", names)
		}
	})
}

func TestInstallShRefusesWhatItCannotVerify(t *testing.T) {
	good := func(t *testing.T) []byte { return fakeDouse(t, "v1.2.0") }
	cases := []struct {
		name      string
		assets    func(t *testing.T) map[string][]byte
		message   string
		orMessage string
	}{
		{
			name: "checksum mismatch",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				assets[archiveName("v1.2.0")] = buildArchive(t, releaseEntries(fakeDouse(t, "v1.2.0", "name=tampered")))
				return assets
			},
			message: "checksum mismatch for " + archiveName("v1.2.0") + ": checksums.txt lists ",
		},
		{
			name: "no checksum entry",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				assets["checksums.txt"] = checksums(map[string][]byte{"douse_1.2.0_plan9_amd64.tar.gz": []byte("x")})
				return assets
			},
			message: "checksums.txt for v1.2.0 has no single SHA-256 entry for " + archiveName("v1.2.0"),
		},
		{
			name: "two checksum entries",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				assets["checksums.txt"] = append(assets["checksums.txt"], checksums(map[string][]byte{archiveName("v1.2.0"): []byte("x")})...)
				return assets
			},
			message: "checksums.txt for v1.2.0 has no single SHA-256 entry for " + archiveName("v1.2.0"),
		},
		{
			name: "malformed checksum entry",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				assets["checksums.txt"] = []byte("not-a-digest  " + archiveName("v1.2.0") + "\n")
				return assets
			},
			message: "checksums.txt for v1.2.0 has no single SHA-256 entry for " + archiveName("v1.2.0"),
		},
		{
			name: "no checksums.txt",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				delete(assets, "checksums.txt")
				return assets
			},
			message: "could not download checksums.txt from ",
		},
		{
			name: "no build for this platform",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", good(t))
				delete(assets, archiveName("v1.2.0"))
				return assets
			},
			message: "could not download " + archiveName("v1.2.0") + " from ",
		},
		{
			name: "archive without douse",
			assets: func(t *testing.T) map[string][]byte {
				assets := map[string][]byte{archiveName("v1.2.0"): buildArchive(t, releaseEntries(good(t))[1:])}
				assets["checksums.txt"] = checksums(assets)
				return assets
			},
			message: "could not extract douse from " + archiveName("v1.2.0"),
		},
		{
			name: "douse is a symlink",
			assets: func(t *testing.T) map[string][]byte {
				entries := releaseEntries(good(t))
				entries[0] = archiveEntry{name: "douse", symlink: "/bin/sh"}
				assets := map[string][]byte{archiveName("v1.2.0"): buildArchive(t, entries)}
				assets["checksums.txt"] = checksums(assets)
				return assets
			},
			message: archiveName("v1.2.0") + " does not contain a douse binary",
			// Some tar setups store a link that leads out of the extraction
			// directory as a plain file holding its target. The version
			// check then refuses that file instead.
			orMessage: `the downloaded binary reports "" instead of "douse v1.2.0"`,
		},
		{
			name: "binary reports another version",
			assets: func(t *testing.T) map[string][]byte {
				return release(t, "v1.2.0", fakeDouse(t, "v1.1.0"))
			},
			message: `the downloaded binary reports "douse v1.1.0" instead of "douse v1.2.0". Nothing was installed`,
		},
		{
			name: "binary is not douse",
			assets: func(t *testing.T) map[string][]byte {
				return release(t, "v1.2.0", fakeDouse(t, "v1.2.0", "name=notdouse"))
			},
			message: `the downloaded binary reports "notdouse v1.2.0" instead of "douse v1.2.0"`,
		},
		{
			name: "binary fails",
			assets: func(t *testing.T) map[string][]byte {
				return release(t, "v1.2.0", fakeDouse(t, "v1.2.0", "exitCode=3"))
			},
			message: "the downloaded douse does not run here (exit status 3: douse v1.2.0)",
		},
	}
	forEachShell(t, func(t *testing.T, shell string) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newShEnv(t, shell)
				e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
				e.gh.publish("v1.2.0", tc.assets(t))
				out, code := e.install("--version", "v1.2.0")
				e.mustFail(out, code, tc.message, tc.orMessage)
				if _, err := os.Stat(e.installed()); !os.IsNotExist(err) {
					t.Errorf("a failed install left %s: %v", e.installed(), err)
				}

				// A failed upgrade leaves the installed version alone.
				e.mustInstall("--version", "v1.1.0")
				out, code = e.install("--version", "v1.2.0")
				e.mustFail(out, code, tc.message, tc.orMessage)
				if got := runVersion(t, e.installed()); got != "douse v1.1.0" {
					t.Errorf("a failed upgrade changed the installed binary to %q", got)
				}
			})
		}
	})
}

func TestInstallShFailsClosedWithoutASHA256Tool(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		e := newShEnv(t, shell, "sha256sum", "shasum", "openssl")
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		out, code := e.install("--version", "v1.2.0")
		e.mustFail(out, code, "no SHA-256 tool found, so the download cannot be verified")
		if _, err := os.Stat(e.binDir()); !os.IsNotExist(err) {
			t.Errorf("install directory created before verification: %v", err)
		}
	})
}

func TestInstallShHashToolFallbacks(t *testing.T) {
	for _, tc := range []struct {
		tool    string
		without []string
	}{
		{tool: "shasum", without: []string{"sha256sum", "openssl"}},
		{tool: "openssl", without: []string{"sha256sum", "shasum"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			forEachShell(t, func(t *testing.T, shell string) {
				e := newShEnv(t, shell, tc.without...)
				if !e.hasTool(tc.tool) {
					t.Skipf("%s is not installed", tc.tool)
				}
				e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
				out := e.mustInstall("--version", "v1.2.0")
				wantContains(t, out, "Verified "+archiveName("v1.2.0")+" against checksums.txt (SHA-256).")

				// The fallback tools must catch a mismatch too.
				assets := release(t, "v1.2.1", fakeDouse(t, "v1.2.1"))
				assets[archiveName("v1.2.1")] = buildArchive(t, releaseEntries(fakeDouse(t, "v1.2.1", "name=tampered")))
				e.gh.publish("v1.2.1", assets)
				out, code := e.install("--version", "v1.2.1")
				e.mustFail(out, code, "checksum mismatch for "+archiveName("v1.2.1"))
			})
		})
	}
}

func TestInstallShDownloaders(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		t.Run("wget", func(t *testing.T) {
			e := newShEnv(t, shell, "curl")
			if !e.hasTool("wget") {
				t.Skip("wget is not installed")
			}
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.gh.setLatest("v1.2.0")
			out := e.mustInstall()
			wantContains(t, out, "Installed douse v1.2.0 at "+e.installed()+".")
		})
		t.Run("none", func(t *testing.T) {
			e := newShEnv(t, shell, "curl", "wget")
			out, code := e.install("--version", "v1.2.0")
			e.mustFail(out, code, "this script needs curl or wget to download douse")
		})
	})
}

func TestInstallShRejectsBadArguments(t *testing.T) {
	cases := []struct {
		args    []string
		message string
	}{
		{[]string{"--version", "1.2"}, "--version needs a release such as v1.2.0, not: 1.2"},
		{[]string{"--version", "v1.2.3.4"}, "--version needs a release"},
		{[]string{"--version", "v01.2.3"}, "--version needs a release"},
		{[]string{"--version", "v1.2.3/../../x"}, "--version needs a release"},
		{[]string{"--version", "v1.2.3 "}, "--version needs a release"},
		{[]string{"--version", "v1.2.3\nv1.2.4"}, "--version needs a release"},
		{[]string{"--version", "latest-1"}, "--version needs a release"},
		{[]string{"--version", ""}, "--version needs a release"},
		{[]string{"--version"}, "--version needs a value"},
		{[]string{"--dir"}, "--dir needs a value"},
		{[]string{"--dir", ""}, "--dir needs a directory"},
		{[]string{"--bogus"}, "unknown option: --bogus"},
		{[]string{"--base-url", "http://example.com/download"}, "--base-url must start with https://"},
		{[]string{"--base-url", "http://127.0.0.1:1@example.com/download"}, "--base-url must not carry credentials"},
		{[]string{"--base-url", "http://127.0.0.1.example.com/download"}, "--base-url must start with https://"},
		{[]string{"--base-url", "ftp://example.com/download"}, "--base-url must start with https://"},
		{[]string{"--base-url", "https://example.com/a b"}, "--base-url contains spaces or control characters"},
		{[]string{"--api-url", "http://example.com/latest"}, "--api-url must start with https://"},
		{[]string{"--verify-signature", "--no-verify-signature"}, "choose either --verify-signature or --no-verify-signature, not both"},
		{[]string{"--no-verify-signature", "--verify-signature"}, "choose either --verify-signature or --no-verify-signature, not both"},
	}
	forEachShell(t, func(t *testing.T, shell string) {
		for _, tc := range cases {
			e := newShEnv(t, shell)
			// Point the script at the fake GitHub first, so a check that let
			// bad input through would show up as a request below.
			out, code := e.run(append([]string{"--base-url", e.gh.downloadURL(), "--api-url", e.gh.apiURL()}, tc.args...)...)
			e.mustFail(out, code, tc.message)
			if n := e.gh.requestCount(); n != 0 {
				t.Errorf("%q made %d requests", tc.args, n)
			}
		}
	})
}

func TestInstallShLatestLookup(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		t.Run("compact JSON", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.gh.setLatest("v1.2.0")
			e.gh.compactAPI()
			out := e.mustInstall()
			wantContains(t, out, "Installed douse v1.2.0 at "+e.installed()+".")
		})
		t.Run("rate limited", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.gh.failAPI(403)
			out, code := e.install()
			e.mustFail(out, code, "could not look up the latest release at "+e.gh.apiURL()+". GitHub allows 60 unauthenticated API requests an hour; name the release with --version")
		})
		t.Run("no tag", func(t *testing.T) {
			e := newShEnv(t, shell)
			out, code := e.install()
			e.mustFail(out, code, "the response from "+e.gh.apiURL()+" names no release tag")
		})
		for _, tag := range []string{"v1.2.3;id", "../../etc", "v1.2"} {
			t.Run("tag "+tag, func(t *testing.T) {
				e := newShEnv(t, shell)
				e.gh.setLatest(tag)
				out, code := e.install()
				e.mustFail(out, code, "the latest release has a tag that is not a douse version: "+tag)
				if n := e.gh.requestCount(); n != 1 {
					t.Errorf("made %d requests after a bad tag, want only the lookup", n)
				}
			})
		}
	})
}

func TestInstallShSignature(t *testing.T) {
	bundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`)
	signed := func(t *testing.T, e *shEnv) map[string][]byte {
		assets := release(t, "v1.2.0", fakeDouse(t, "v1.2.0"))
		assets["checksums.txt.sigstore.json"] = bundle
		e.gh.publish("v1.2.0", assets)
		return assets
	}
	forEachShell(t, func(t *testing.T, shell string) {
		t.Run("verified", func(t *testing.T) {
			e := newShEnv(t, shell)
			log := e.addCosign("0")
			assets := signed(t, e)
			out := e.mustInstall("--version", "v1.2.0")
			wantContains(t, out, "Verified the cosign signature on checksums.txt.", "Installed douse v1.2.0")
			wantCosignCall(t, readCosignLog(t, log), "v1.2.0", bundle, assets["checksums.txt"])
		})
		t.Run("rejected", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.addCosign("1")
			signed(t, e)
			out, code := e.install("--version", "v1.2.0")
			e.mustFail(out, code, "cosign could not verify that checksums.txt for v1.2.0 was signed by the douse release workflow. Nothing was installed")
			wantContains(t, out, "none of the expected identities matched")
			if e.gh.requested("/download/v1.2.0/" + archiveName("v1.2.0")) {
				t.Error("downloaded the archive after the signature check failed")
			}
		})
		t.Run("rejected with --verify-signature", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.addCosign("1")
			signed(t, e)
			out, code := e.install("--version", "v1.2.0", "--verify-signature")
			e.mustFail(out, code, "cosign could not verify")
		})
		t.Run("no bundle", func(t *testing.T) {
			e := newShEnv(t, shell)
			log := e.addCosign("0")
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			out := e.mustInstall("--version", "v1.2.0")
			wantContains(t, out, "douse installer: warning: v1.2.0 has no checksums.txt.sigstore.json, so only the SHA-256 checksums were checked", "Installed douse v1.2.0")
			if calls := readCosignLog(t, log); len(calls) != 0 {
				t.Errorf("cosign ran without a bundle: %+v", calls)
			}
		})
		t.Run("no bundle with --verify-signature", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.addCosign("0")
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			out, code := e.install("--version", "v1.2.0", "--verify-signature")
			e.mustFail(out, code, "could not download checksums.txt.sigstore.json for v1.2.0, so its signature cannot be checked")
		})
		t.Run("no cosign with --verify-signature", func(t *testing.T) {
			e := newShEnv(t, shell)
			signed(t, e)
			out, code := e.install("--version", "v1.2.0", "--verify-signature")
			e.mustFail(out, code, "--verify-signature needs cosign v3 on your PATH")
		})
		t.Run("cosign older than v3", func(t *testing.T) {
			e := newShEnv(t, shell)
			log := e.addCosign("0")
			e.env["FAKE_COSIGN_VERSION"] = "v2.4.1"
			signed(t, e)
			out := e.mustInstall("--version", "v1.2.0")
			wantContains(t, out,
				"douse installer: warning: this cosign is v2.4.1, and checking the signature on checksums.txt needs v3 or later, so only the SHA-256 checksums were checked",
				"Installed douse v1.2.0")
			if calls := readCosignLog(t, log); len(calls) != 0 {
				t.Errorf("cosign v2.4.1 was asked to verify the signature: %+v", calls)
			}
			if e.gh.requested("/download/v1.2.0/checksums.txt.sigstore.json") {
				t.Error("fetched the bundle for a cosign that cannot check it")
			}
		})
		t.Run("cosign older than v3 with --verify-signature", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.addCosign("0")
			e.env["FAKE_COSIGN_VERSION"] = "v2.4.1"
			signed(t, e)
			out, code := e.install("--version", "v1.2.0", "--verify-signature")
			e.mustFail(out, code, "--verify-signature needs cosign v3 on your PATH, but this cosign is v2.4.1: https://docs.sigstore.dev/cosign/system_config/installation/")
			if e.gh.requested("/download/v1.2.0/" + archiveName("v1.2.0")) {
				t.Error("downloaded the archive without the signature check that --verify-signature asks for")
			}
		})
		// A later major version, or a build that reports no version, still
		// checks the signature.
		for _, version := range []string{"v10.0.0", "(devel)"} {
			t.Run("cosign "+version, func(t *testing.T) {
				e := newShEnv(t, shell)
				log := e.addCosign("0")
				e.env["FAKE_COSIGN_VERSION"] = version
				assets := signed(t, e)
				out := e.mustInstall("--version", "v1.2.0")
				wantContains(t, out, "Verified the cosign signature on checksums.txt.", "Installed douse v1.2.0")
				wantCosignCall(t, readCosignLog(t, log), "v1.2.0", bundle, assets["checksums.txt"])
			})
		}
		t.Run("--no-verify-signature", func(t *testing.T) {
			e := newShEnv(t, shell)
			log := e.addCosign("1")
			signed(t, e)
			out := e.mustInstall("--version", "v1.2.0", "--no-verify-signature")
			wantNotContains(t, out, "cosign")
			if calls := readCosignLog(t, log); len(calls) != 0 {
				t.Errorf("cosign ran with --no-verify-signature: %+v", calls)
			}
			if e.gh.requested("/download/v1.2.0/checksums.txt.sigstore.json") {
				t.Error("fetched the bundle with --no-verify-signature")
			}
		})
	})
}

func TestInstallShPathAdvice(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		setup := func(t *testing.T) *shEnv {
			e := newShEnv(t, shell)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			return e
		}
		t.Run("on PATH", func(t *testing.T) {
			e := setup(t)
			e.path = e.tools + ":" + e.binDir()
			out := e.mustInstall("--version", "v1.2.0")
			wantContains(t, out, "douse is on your PATH. Check it with: douse version")
			wantNotContains(t, out, "not on your PATH", "warning")
		})
		t.Run("shadowed", func(t *testing.T) {
			e := setup(t)
			other := filepath.Join(e.root, "other")
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "douse"), fakeDouse(t, "v1.0.0"), 0o755); err != nil {
				t.Fatal(err)
			}
			e.path = e.tools + ":" + other + ":" + e.binDir()
			out := e.mustInstall("--version", "v1.2.0")
			wantContains(t, out, "douse installer: warning: "+filepath.Join(other, "douse")+" comes before "+e.binDir()+" on your PATH")
		})
		for shellName, advice := range map[string]string{
			"/usr/bin/zsh":  "add this line to ~/.zshrc:\n\n    export PATH=\"$HOME/.local/bin:$PATH\"",
			"/usr/bin/fish": "run this once in fish:\n\n    fish_add_path \"$HOME/.local/bin\"",
			"/bin/ksh":      "add this line to ~/.profile:\n\n    export PATH=\"$HOME/.local/bin:$PATH\"",
		} {
			t.Run("SHELL="+shellName, func(t *testing.T) {
				e := setup(t)
				e.env["SHELL"] = shellName
				out := e.mustInstall("--version", "v1.2.0")
				wantContains(t, out, advice)
			})
		}
		t.Run("outside HOME", func(t *testing.T) {
			e := setup(t)
			dir := filepath.Join(e.root, "opt bin")
			out := e.mustInstall("--version", "v1.2.0", "--dir", dir)
			wantContains(t, out, "Installed douse v1.2.0 at "+filepath.Join(dir, "douse")+".", `    export PATH="`+dir+`:$PATH"`)
		})
		t.Run("relative dir", func(t *testing.T) {
			e := setup(t)
			out := e.mustInstall("--version", "v1.2.0", "--dir=rel/bin")
			dir := filepath.Join(e.root, "rel", "bin")
			wantContains(t, out, "Installed douse v1.2.0 at "+filepath.Join(dir, "douse")+".")
			if got := runVersion(t, filepath.Join(dir, "douse")); got != "douse v1.2.0" {
				t.Errorf("binary in relative dir reports %q", got)
			}
		})
		t.Run("colon in dir", func(t *testing.T) {
			e := setup(t)
			dir := filepath.Join(e.root, "a:b")
			out, code := e.install("--version", "v1.2.0", "--dir", dir)
			e.mustFail(out, code, dir+" contains a colon, so it can never be on PATH; choose another --dir")
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("the refused directory was created: %v", err)
			}
		})
		t.Run("no HOME", func(t *testing.T) {
			e := setup(t)
			e.home = ""
			out, code := e.install("--version", "v1.2.0")
			e.mustFail(out, code, "HOME is not set; choose an install directory with --dir")
		})
		t.Run("unwritable dir", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root can write to any directory")
			}
			e := setup(t)
			dir := filepath.Join(e.root, "locked")
			if err := os.MkdirAll(dir, 0o555); err != nil {
				t.Fatal(err)
			}
			out, code := e.install("--version", "v1.2.0", "--dir", dir)
			e.mustFail(out, code, "you cannot write to "+dir)
		})
	})
}

func TestUninstallSh(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		t.Run("installed", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.mustInstall("--version", "v1.2.0")
			data := filepath.Join(e.home, ".douse")
			if err := os.MkdirAll(data, 0o700); err != nil {
				t.Fatal(err)
			}
			stray := filepath.Join(e.binDir(), ".douse.123.tmp")
			if err := os.WriteFile(stray, []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
			keep := filepath.Join(e.binDir(), "other-tool")
			if err := os.WriteFile(keep, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			out, code := e.run("--uninstall")
			if code != 0 {
				t.Fatalf("--uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out,
				"Removed "+e.installed()+".",
				"If you added "+e.binDir()+" to PATH only for douse, you can remove that line from your shell startup file.",
				"Your douse data (audit log, approvals and cache) is still in "+data+".",
			)
			if names := dirNames(t, e.binDir()); len(names) != 1 || names[0] != "other-tool" {
				t.Errorf("after uninstall the install directory holds %q", names)
			}
			if _, err := os.Stat(data); err != nil {
				t.Errorf("uninstall touched the data directory: %v", err)
			}

			out, code = e.run("--uninstall")
			if code != 0 {
				t.Fatalf("second --uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out, "douse is not installed in "+e.binDir()+".")
		})
		t.Run("never installed", func(t *testing.T) {
			e := newShEnv(t, shell)
			out, code := e.run("--uninstall", "--dir", filepath.Join(e.root, "missing"))
			if code != 0 {
				t.Fatalf("--uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out, "douse is not installed in "+filepath.Join(e.root, "missing")+".")
		})
		t.Run("another copy on PATH", func(t *testing.T) {
			e := newShEnv(t, shell)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.mustInstall("--version", "v1.2.0")
			other := filepath.Join(e.root, "other")
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "douse"), fakeDouse(t, "v1.0.0"), 0o755); err != nil {
				t.Fatal(err)
			}
			e.path = e.tools + ":" + other
			out, code := e.run("--uninstall")
			if code != 0 {
				t.Fatalf("--uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out, "douse installer: warning: another douse is still on your PATH at "+filepath.Join(other, "douse"))
		})
	})
}

func TestInstallShRunsFromAPipe(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		e := newShEnv(t, shell)
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		script, err := os.ReadFile(scriptPath(t, "install.sh"))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shell, "-s", "--", "--version", "v1.2.0", "--base-url", e.gh.downloadURL())
		cmd.Dir = e.root
		cmd.Env = e.environ()
		cmd.Stdin = strings.NewReader(string(script))
		out, code := e.finish(cmd)
		if code != 0 {
			t.Fatalf("piped install exited %d:\n%s", code, out)
		}
		wantContains(t, out, "Installed douse v1.2.0 at "+e.installed()+".")
	})
}

func TestInstallShHelp(t *testing.T) {
	forEachShell(t, func(t *testing.T, shell string) {
		e := newShEnv(t, shell)
		out, code := e.run("--help")
		if code != 0 {
			t.Fatalf("--help exited %d:\n%s", code, out)
		}
		wantContains(t, out, "Usage: sh install.sh [options]", "--version VERSION", "--dir DIR", "--uninstall", "--verify-signature")
	})
}
