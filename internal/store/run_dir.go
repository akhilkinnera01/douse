package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// runDirMinAge is how old a run directory's lock file must be before another
// process looks at whether it was abandoned. NewRunDir locks the file right
// after creating it, and the wait keeps that moment out of reach.
const runDirMinAge = time.Minute

// RunDir is a directory in the data directory that belongs to one process
// for as long as it runs, such as the empty npm cache that douse run gives
// npm. The process holds an OS lock on <dir>.lock until it removes the
// directory, so that a later NewRunDir can remove the directories of
// processes that ended without removing theirs, and only those.
type RunDir struct {
	path     string
	lockPath string
	lock     *os.File
}

// NewRunDir creates an empty directory under baseDir/group and locks it,
// after removing the ones that ended processes left there. Its path is
// absolute.
func NewRunDir(baseDir, group string) (*RunDir, error) {
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("store: resolve baseDir: %w", err)
	}
	parent := filepath.Join(abs, group)
	if err := os.MkdirAll(parent, dirPerm); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", parent, err)
	}
	removeAbandonedRunDirs(parent)

	for range 4 {
		name := "run-" + strings.ToLower(rand.Text()[:16])
		lockPath := filepath.Join(parent, name+".lock")
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, filePerm)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("store: create %s: %w", lockPath, err)
		}
		d := &RunDir{path: filepath.Join(parent, name), lockPath: lockPath, lock: f}
		if runDirLocks {
			locked, err := lockFileNoWait(f)
			if err != nil || !locked {
				d.release()
				if err == nil {
					err = errors.New("held by another process")
				}
				return nil, fmt.Errorf("store: lock %s: %w", lockPath, err)
			}
		}
		if err := os.Mkdir(d.path, dirPerm); err != nil {
			d.release()
			return nil, fmt.Errorf("store: create %s: %w", d.path, err)
		}
		return d, nil
	}
	return nil, fmt.Errorf("store: could not pick a new directory name in %s", parent)
}

// Path returns the directory's path.
func (d *RunDir) Path() string {
	return d.path
}

// Remove deletes the directory and releases its lock. If the directory
// cannot be deleted whole, its lock file stays, so that a later NewRunDir
// finishes the job once this process has ended.
func (d *RunDir) Remove() error {
	if err := os.RemoveAll(d.path); err != nil {
		if runDirLocks {
			unlockFile(d.lock)
		}
		_ = d.lock.Close()
		return fmt.Errorf("store: remove %s: %w", d.path, err)
	}
	d.release()
	return nil
}

// release unlocks and deletes the lock file of a directory that is gone.
func (d *RunDir) release() {
	if runDirLocks {
		unlockFile(d.lock)
	}
	_ = d.lock.Close()
	_ = os.Remove(d.lockPath)
}

// removeAbandonedRunDirs removes the run directories in parent whose lock no
// process holds any longer: their owner was killed or crashed before it could
// remove them. A directory whose removal fails keeps its lock file, so a later
// call tries again.
func removeAbandonedRunDirs(parent string) {
	if !runDirLocks {
		return
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "run-") || !strings.HasSuffix(name, ".lock") {
			continue
		}
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < runDirMinAge {
			continue
		}
		lockPath := filepath.Join(parent, name)
		f, err := os.OpenFile(lockPath, os.O_RDWR, filePerm)
		if err != nil {
			continue
		}
		if locked, err := lockFileNoWait(f); err != nil || !locked {
			_ = f.Close()
			continue
		}
		d := &RunDir{path: strings.TrimSuffix(lockPath, ".lock"), lockPath: lockPath, lock: f}
		_ = d.Remove()
	}
}
