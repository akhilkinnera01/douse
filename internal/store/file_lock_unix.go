//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// acquireFileLock acquires an OS-kernel exclusive advisory lock (flock) on
// <targetPath>.lock. The lockfile is intentionally never unlinked while in use
// so concurrent processes always contend on the same inode, and the OS kernel
// automatically releases the lock if a holder crashes or is SIGKILLed (CG-09).
func acquireFileLock(targetPath string) (func(), error) {
	lockPath := targetPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), dirPerm); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return nil, fmt.Errorf("store: open lockfile %s: %w", lockPath, err)
	}

	deadline := time.Now().Add(fileLockTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("store: flock %s: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("store: timed out waiting for OS lock %s", lockPath)
		}
		time.Sleep(fileLockRetryWait)
	}
}

// runDirLocks reports whether lockFileNoWait can tell a live holder from a dead
// one, which removing abandoned run directories relies on.
const runDirLocks = true

// lockFileNoWait tries once to take an exclusive flock on f. It reports false,
// with no error, when another open file holds the lock.
func lockFileNoWait(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN):
			return false, nil
		default:
			return false, err
		}
	}
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
