package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunDirIsRemovedWithItsLock(t *testing.T) {
	base := t.TempDir()
	d, err := NewRunDir(base, "npm-cache")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(d.Path()) != filepath.Join(base, "npm-cache") {
		t.Fatalf("run directory %s is not under %s", d.Path(), filepath.Join(base, "npm-cache"))
	}
	entries, err := os.ReadDir(d.Path())
	if err != nil || len(entries) != 0 {
		t.Fatalf("new run directory is not empty (entries %v, err %v)", entries, err)
	}
	if err := os.WriteFile(filepath.Join(d.Path(), "cached.tgz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove(); err != nil {
		t.Fatal(err)
	}
	left, err := os.ReadDir(filepath.Join(base, "npm-cache"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("Remove left %d entries behind", len(left))
	}
}

// A process that is killed cannot remove its run directory. The next one
// removes it once nothing holds its lock, and leaves alone the directories of
// processes that are still running and lock files too new to judge.
func TestNewRunDirRemovesOnlyAbandonedRunDirs(t *testing.T) {
	if !runDirLocks {
		t.Skip("no file locks that tell a live holder from a dead one on this platform")
	}
	base := t.TempDir()
	old := time.Now().Add(-2 * runDirMinAge)

	newDir := func() *RunDir {
		t.Helper()
		d, err := NewRunDir(base, "npm-cache")
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	// abandon drops the lock without removing anything, as a killed
	// process would, and makes the lock file as old as wanted.
	abandon := func(d *RunDir, mtime time.Time) {
		t.Helper()
		unlockFile(d.lock)
		if err := d.lock.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(d.lockPath, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}

	killed := newDir()
	abandon(killed, old)
	justKilled := newDir()
	abandon(justKilled, time.Now())
	running := newDir()
	defer running.Remove()
	if err := os.Chtimes(running.lockPath, old, old); err != nil {
		t.Fatal(err)
	}

	next := newDir()
	defer next.Remove()

	if exists(killed.path) || exists(killed.lockPath) {
		t.Fatal("the directory of a killed process was not removed")
	}
	if !exists(justKilled.path) || !exists(justKilled.lockPath) {
		t.Fatal("a directory whose lock file is younger than runDirMinAge was removed")
	}
	if !exists(running.path) || !exists(running.lockPath) {
		t.Fatal("the directory of a running process was removed")
	}
}
