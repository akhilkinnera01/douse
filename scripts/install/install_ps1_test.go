package install_test

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// powerShells returns the PowerShell editions to run install.ps1 with:
// Windows PowerShell 5.1 and PowerShell 7 when they are installed. These tests
// never pass -AddToPath, so they leave the user's PATH alone; the installer CI
// job checks -AddToPath on a disposable runner.
func powerShells(t *testing.T) []string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is for Windows; the installer CI job runs these tests on windows-latest")
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("douse publishes Windows builds for amd64 only")
	}
	var found []string
	for _, name := range []string{"powershell", "pwsh"} {
		if path, err := exec.LookPath(name); err == nil {
			found = append(found, path)
		}
	}
	if len(found) == 0 {
		t.Skip("no PowerShell found")
	}
	return found
}

func forEachPowerShell(t *testing.T, test func(t *testing.T, ps string)) {
	for _, ps := range powerShells(t) {
		t.Run(strings.TrimSuffix(filepath.Base(ps), ".exe"), func(t *testing.T) { test(t, ps) })
	}
}

type psEnv struct {
	t            *testing.T
	ps           string
	root         string
	localAppData string
	profile      string
	temp         string
	stubs        string
	path         string
	gh           *fakeGitHub
	env          map[string]string
}

func newPSEnv(t *testing.T, ps string) *psEnv {
	t.Helper()
	root := t.TempDir()
	e := &psEnv{
		t:            t,
		ps:           ps,
		root:         root,
		localAppData: filepath.Join(root, "localappdata"),
		profile:      filepath.Join(root, "profile"),
		temp:         filepath.Join(root, "temp"),
		stubs:        filepath.Join(root, "stubs"),
		gh:           newFakeGitHub(t),
		env:          map[string]string{},
	}
	for _, dir := range []string{e.localAppData, e.profile, e.temp, e.stubs} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the host PATH, which PowerShell needs, minus any cosign, so each
	// test decides whether cosign exists.
	kept := []string{e.stubs}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if _, err := os.Stat(filepath.Join(dir, "cosign.exe")); err == nil {
			continue
		}
		kept = append(kept, dir)
	}
	e.path = strings.Join(kept, string(os.PathListSeparator))
	return e
}

func (e *psEnv) addCosign(status string) string {
	e.t.Helper()
	data, err := os.ReadFile(buildProgram(e.t, "fakecosign"))
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.stubs, "cosign.exe"), data, 0o755); err != nil {
		e.t.Fatal(err)
	}
	log := filepath.Join(e.root, "cosign.log")
	e.env["FAKE_COSIGN_LOG"] = log
	e.env["FAKE_COSIGN_EXIT"] = status
	return log
}

func (e *psEnv) binDir() string {
	return filepath.Join(e.localAppData, "Programs", "douse", "bin")
}

func (e *psEnv) installed() string { return filepath.Join(e.binDir(), "douse.exe") }

func (e *psEnv) environ() []string {
	override := map[string]string{
		"PATH":         e.path,
		"LOCALAPPDATA": e.localAppData,
		"USERPROFILE":  e.profile,
		"TEMP":         e.temp,
		"TMP":          e.temp,
	}
	for k, v := range e.env {
		override[strings.ToUpper(k)] = v
	}
	var env []string
	for _, kv := range os.Environ() {
		// Windows keeps entries such as "=C:=C:\dir"; the name ends at the
		// first "=" after the first character.
		i := strings.Index(kv[1:], "=") + 1
		if i <= 0 {
			continue
		}
		if _, ok := override[strings.ToUpper(kv[:i])]; ok {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range override {
		env = append(env, k+"="+v)
	}
	return env
}

func (e *psEnv) start(args ...string) *exec.Cmd {
	e.t.Helper()
	base := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath(e.t, "install.ps1")}
	cmd := exec.Command(e.ps, append(base, args...)...)
	cmd.Dir = e.root
	cmd.Env = e.environ()
	return cmd
}

// run runs install.ps1 with args and returns its output and exit code.
func (e *psEnv) run(args ...string) (string, int) {
	e.t.Helper()
	out, err := e.start(args...).CombinedOutput()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			e.t.Fatalf("run install.ps1: %v", err)
		}
		code = exit.ExitCode()
	}
	// However the script ends, it must remove its work directory.
	for _, name := range dirNames(e.t, e.temp) {
		if strings.HasPrefix(name, "douse-install-") {
			e.t.Errorf("install.ps1 left %s in TEMP", name)
		}
	}
	return string(out), code
}

func (e *psEnv) install(args ...string) (string, int) {
	e.t.Helper()
	return e.run(append(args, "-BaseUrl", e.gh.downloadURL(), "-ApiUrl", e.gh.apiURL())...)
}

func (e *psEnv) mustInstall(args ...string) string {
	e.t.Helper()
	out, code := e.install(args...)
	if code != 0 {
		e.t.Fatalf("install.ps1 %q exited %d:\n%s", args, code, out)
	}
	return out
}

func (e *psEnv) mustFail(out string, code int, message string) {
	e.t.Helper()
	if code != 1 {
		e.t.Fatalf("exit code %d, want 1:\n%s", code, out)
	}
	wantContains(e.t, out, "douse installer: error: "+message)
	for _, name := range dirNames(e.t, e.binDir()) {
		if strings.HasPrefix(name, "douse.staged-") {
			e.t.Errorf("staged copy %s left in %s", name, e.binDir())
		}
	}
}

func (e *psEnv) publish(tag string, binary []byte) map[string][]byte {
	e.t.Helper()
	assets := release(e.t, tag, binary)
	e.gh.publish(tag, assets)
	return assets
}

func TestInstallPS1InstallsTheLatestVerifiedRelease(t *testing.T) {
	forEachPowerShell(t, func(t *testing.T, ps string) {
		e := newPSEnv(t, ps)
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		e.gh.setLatest("v1.2.0")

		out := e.mustInstall()
		wantContains(t, out,
			"Installing douse v1.2.0 for windows/amd64.",
			"cosign is not installed, so the signature on checksums.txt was not checked",
			"Verified "+archiveName("v1.2.0")+" against checksums.txt (SHA-256).",
			"Installed douse v1.2.0 at "+e.installed()+".",
			e.binDir()+" is not on your PATH yet. To add it for your user, run this script again with -AddToPath,",
		)
		if got := runVersion(t, e.installed()); got != "douse v1.2.0" {
			t.Errorf("installed binary reports %q", got)
		}
		if names := dirNames(t, e.binDir()); len(names) != 1 {
			t.Errorf("install directory holds %q, want only douse.exe", names)
		}
		if !e.gh.requested("/api/latest") {
			t.Error("installer did not look up the latest release")
		}
	})
}

func TestInstallPS1NamedVersionSkipsTheLookup(t *testing.T) {
	forEachPowerShell(t, func(t *testing.T, ps string) {
		e := newPSEnv(t, ps)
		e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		e.gh.setLatest("v1.2.0")
		out := e.mustInstall("-Version", "1.1.0")
		wantContains(t, out, "Installed douse v1.1.0 at "+e.installed()+".")
		if e.gh.requested("/api/latest") {
			t.Error("-Version looked up the latest release")
		}
	})
}

func TestInstallPS1UpgradesWhileDouseRuns(t *testing.T) {
	forEachPowerShell(t, func(t *testing.T, ps string) {
		e := newPSEnv(t, ps)
		e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
		e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
		e.gh.setLatest("v1.2.0")
		e.mustInstall("-Version", "v1.1.0")

		// Windows refuses to overwrite or delete the file of a running
		// program, so the upgrade has to move it aside.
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
		if _, err := io.ReadFull(stdout, make([]byte, len("waiting"))); err != nil {
			t.Fatal(err)
		}

		out := e.mustInstall()
		wantContains(t, out,
			"Updated douse from v1.1.0 to v1.2.0 at "+e.installed()+".",
			"The previous douse.exe is still running, so it stays as "+filepath.Join(e.binDir(), "douse.old-"),
		)
		if got := runVersion(t, e.installed()); got != "douse v1.2.0" {
			t.Errorf("after the upgrade the binary reports %q", got)
		}
		if err := stdin.Close(); err != nil {
			t.Fatal(err)
		}
		if err := running.Wait(); err != nil {
			t.Errorf("the douse that ran during the upgrade failed: %v", err)
		}

		out = e.mustInstall("-Version", "v1.2.0")
		wantContains(t, out, "Reinstalled douse v1.2.0 at "+e.installed()+".")
		if names := dirNames(t, e.binDir()); len(names) != 1 {
			t.Errorf("the next install left %q, want only douse.exe", names)
		}
		out = e.mustInstall("-Version", "v1.1.0")
		wantContains(t, out, "Updated douse from v1.2.0 to v1.1.0 at "+e.installed()+".")
	})
}

func TestInstallPS1RefusesWhatItCannotVerify(t *testing.T) {
	cases := []struct {
		name    string
		assets  func(t *testing.T) map[string][]byte
		message string
	}{
		{
			name: "checksum mismatch",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", fakeDouse(t, "v1.2.0"))
				assets[archiveName("v1.2.0")] = buildArchive(t, releaseEntries(fakeDouse(t, "v1.2.0", "name=tampered")))
				return assets
			},
			message: "checksum mismatch for " + archiveName("v1.2.0") + ": checksums.txt lists ",
		},
		{
			name: "no checksum entry",
			assets: func(t *testing.T) map[string][]byte {
				assets := release(t, "v1.2.0", fakeDouse(t, "v1.2.0"))
				assets["checksums.txt"] = checksums(map[string][]byte{"douse_1.2.0_plan9_amd64.tar.gz": []byte("x")})
				return assets
			},
			message: "checksums.txt for v1.2.0 has no single SHA-256 entry for " + archiveName("v1.2.0"),
		},
		{
			name: "archive without douse.exe",
			assets: func(t *testing.T) map[string][]byte {
				assets := map[string][]byte{archiveName("v1.2.0"): buildArchive(t, releaseEntries(fakeDouse(t, "v1.2.0"))[1:])}
				assets["checksums.txt"] = checksums(assets)
				return assets
			},
			message: archiveName("v1.2.0") + " does not contain douse.exe",
		},
		{
			name: "binary reports another version",
			assets: func(t *testing.T) map[string][]byte {
				return release(t, "v1.2.0", fakeDouse(t, "v1.1.0"))
			},
			message: `the downloaded binary reports "douse v1.1.0" instead of "douse v1.2.0". Nothing was installed`,
		},
		{
			name: "binary fails",
			assets: func(t *testing.T) map[string][]byte {
				return release(t, "v1.2.0", fakeDouse(t, "v1.2.0", "exitCode=3"))
			},
			message: "the downloaded douse.exe does not run here (exit code 3): douse v1.2.0",
		},
	}
	forEachPowerShell(t, func(t *testing.T, ps string) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newPSEnv(t, ps)
				e.publish("v1.1.0", fakeDouse(t, "v1.1.0"))
				e.gh.publish("v1.2.0", tc.assets(t))
				e.mustInstall("-Version", "v1.1.0")
				out, code := e.install("-Version", "v1.2.0")
				e.mustFail(out, code, tc.message)
				if got := runVersion(t, e.installed()); got != "douse v1.1.0" {
					t.Errorf("a failed upgrade changed the installed binary to %q", got)
				}
			})
		}
	})
}

func TestInstallPS1RejectsBadArguments(t *testing.T) {
	cases := []struct {
		args    []string
		message string
	}{
		{[]string{"-Version", "1.2"}, "-Version needs a release such as v1.2.0, not: 1.2"},
		{[]string{"-Version", "v1.2.3/../x"}, "-Version needs a release"},
		{[]string{"-BaseUrl", "http://example.com/download"}, "-BaseUrl must start with https://"},
		{[]string{"-ApiUrl", "http://example.com/latest"}, "-ApiUrl must start with https://"},
		{[]string{"-VerifySignature", "-NoVerifySignature"}, "choose either -VerifySignature or -NoVerifySignature, not both"},
	}
	forEachPowerShell(t, func(t *testing.T, ps string) {
		for _, tc := range cases {
			e := newPSEnv(t, ps)
			hasBase, hasAPI := false, false
			for _, arg := range tc.args {
				if strings.EqualFold(arg, "-BaseUrl") {
					hasBase = true
				}
				if strings.EqualFold(arg, "-ApiUrl") {
					hasAPI = true
				}
			}
			var args []string
			if !hasBase {
				args = append(args, "-BaseUrl", e.gh.downloadURL())
			}
			if !hasAPI {
				args = append(args, "-ApiUrl", e.gh.apiURL())
			}
			args = append(args, tc.args...)
			out, code := e.run(args...)
			e.mustFail(out, code, tc.message)
			if n := e.gh.requestCount(); n != 0 {
				t.Errorf("%q made %d requests", tc.args, n)
			}
		}
	})
}

func TestInstallPS1Signature(t *testing.T) {
	bundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`)
	signed := func(t *testing.T, e *psEnv) map[string][]byte {
		assets := release(t, "v1.2.0", fakeDouse(t, "v1.2.0"))
		assets["checksums.txt.sigstore.json"] = bundle
		e.gh.publish("v1.2.0", assets)
		return assets
	}
	forEachPowerShell(t, func(t *testing.T, ps string) {
		t.Run("verified", func(t *testing.T) {
			e := newPSEnv(t, ps)
			log := e.addCosign("0")
			assets := signed(t, e)
			out := e.mustInstall("-Version", "v1.2.0")
			wantContains(t, out, "Verified the cosign signature on checksums.txt.", "Installed douse v1.2.0")
			wantCosignCall(t, readCosignLog(t, log), "v1.2.0", bundle, assets["checksums.txt"])
		})
		t.Run("rejected", func(t *testing.T) {
			e := newPSEnv(t, ps)
			e.addCosign("1")
			signed(t, e)
			out, code := e.install("-Version", "v1.2.0")
			e.mustFail(out, code, "cosign could not verify that checksums.txt for v1.2.0 was signed by the douse release workflow. Nothing was installed")
			if _, err := os.Stat(e.installed()); !os.IsNotExist(err) {
				t.Errorf("a rejected signature left %s: %v", e.installed(), err)
			}
		})
		t.Run("no bundle", func(t *testing.T) {
			e := newPSEnv(t, ps)
			e.addCosign("0")
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			out := e.mustInstall("-Version", "v1.2.0")
			wantContains(t, out, "v1.2.0 has no checksums.txt.sigstore.json, so only the SHA-256 checksums were checked", "Installed douse v1.2.0")
		})
		t.Run("no cosign with -VerifySignature", func(t *testing.T) {
			e := newPSEnv(t, ps)
			signed(t, e)
			out, code := e.install("-Version", "v1.2.0", "-VerifySignature")
			e.mustFail(out, code, "-VerifySignature needs cosign v3 on your PATH")
		})
		t.Run("cosign older than v3", func(t *testing.T) {
			e := newPSEnv(t, ps)
			log := e.addCosign("0")
			e.env["FAKE_COSIGN_VERSION"] = "v2.4.1"
			signed(t, e)
			out := e.mustInstall("-Version", "v1.2.0")
			// Windows PowerShell 5.1 wraps Write-Warning output at 120 columns.
			wantContains(t, strings.Join(strings.Fields(out), " "),
				"this cosign is v2.4.1, and checking the signature on checksums.txt needs v3 or later, so only the SHA-256 checksums were checked",
				"Installed douse v1.2.0")
			if calls := readCosignLog(t, log); len(calls) != 0 {
				t.Errorf("cosign v2.4.1 was asked to verify the signature: %+v", calls)
			}
			if e.gh.requested("/download/v1.2.0/checksums.txt.sigstore.json") {
				t.Error("fetched the bundle for a cosign that cannot check it")
			}
		})
		t.Run("cosign older than v3 with -VerifySignature", func(t *testing.T) {
			e := newPSEnv(t, ps)
			e.addCosign("0")
			e.env["FAKE_COSIGN_VERSION"] = "v2.4.1"
			signed(t, e)
			out, code := e.install("-Version", "v1.2.0", "-VerifySignature")
			e.mustFail(out, code, "-VerifySignature needs cosign v3 on your PATH, but this cosign is v2.4.1: https://docs.sigstore.dev/cosign/system_config/installation/")
			if e.gh.requested("/download/v1.2.0/" + archiveName("v1.2.0")) {
				t.Error("downloaded the archive without the signature check that -VerifySignature asks for")
			}
		})
		// A later major version, or a build that reports no version, still
		// checks the signature.
		for _, version := range []string{"v10.0.0", "(devel)"} {
			t.Run("cosign "+version, func(t *testing.T) {
				e := newPSEnv(t, ps)
				log := e.addCosign("0")
				e.env["FAKE_COSIGN_VERSION"] = version
				assets := signed(t, e)
				out := e.mustInstall("-Version", "v1.2.0")
				wantContains(t, out, "Verified the cosign signature on checksums.txt.", "Installed douse v1.2.0")
				wantCosignCall(t, readCosignLog(t, log), "v1.2.0", bundle, assets["checksums.txt"])
			})
		}
	})
}

func TestUninstallPS1(t *testing.T) {
	forEachPowerShell(t, func(t *testing.T, ps string) {
		t.Run("default directory", func(t *testing.T) {
			e := newPSEnv(t, ps)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			e.mustInstall("-Version", "v1.2.0")
			data := filepath.Join(e.profile, ".douse")
			if err := os.MkdirAll(data, 0o700); err != nil {
				t.Fatal(err)
			}

			out, code := e.run("-Uninstall")
			if code != 0 {
				t.Fatalf("-Uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out,
				"Removed "+e.installed()+".",
				"Your douse data (audit log, approvals and cache) is still in "+data+".",
			)
			if _, err := os.Stat(filepath.Dir(e.binDir())); !os.IsNotExist(err) {
				t.Errorf("uninstall left the empty douse folder: %v", err)
			}
			if _, err := os.Stat(data); err != nil {
				t.Errorf("uninstall touched the data directory: %v", err)
			}

			out, code = e.run("-Uninstall")
			if code != 0 {
				t.Fatalf("second -Uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out, "douse is not installed in "+e.binDir()+".")
		})
		t.Run("shared directory", func(t *testing.T) {
			e := newPSEnv(t, ps)
			e.publish("v1.2.0", fakeDouse(t, "v1.2.0"))
			dir := filepath.Join(e.root, "tools")
			e.mustInstall("-Version", "v1.2.0", "-Dir", dir)
			if err := os.WriteFile(filepath.Join(dir, "other.exe"), []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, code := e.run("-Uninstall", "-Dir", dir)
			if code != 0 {
				t.Fatalf("-Uninstall exited %d:\n%s", code, out)
			}
			wantContains(t, out, "Removed "+filepath.Join(dir, "douse.exe")+".")
			if names := dirNames(t, dir); len(names) != 1 || names[0] != "other.exe" {
				t.Errorf("after uninstall the directory holds %q", names)
			}
		})
	})
}
