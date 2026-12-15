package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestLinkerSetsReleaseVersion builds the CLI with the -X flag that release
// builds use and checks that `douse version` reports the injected value. The
// linker ignores -X for constants and unknown names without an error, so a
// rename or a switch back to a constant would otherwise go unnoticed.
func TestLinkerSetsReleaseVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the douse binary")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not found")
	}
	t.Parallel()

	const injected = "v0.0.0-linker-check"
	bin := filepath.Join(t.TempDir(), "douse")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command(goTool, "build", "-o", bin, "-ldflags=-X main.version="+injected, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("douse version: %v", err)
	}
	if got, want := strings.TrimSpace(string(out)), "douse "+injected; got != want {
		t.Fatalf("douse version printed %q, want %q", got, want)
	}
}
