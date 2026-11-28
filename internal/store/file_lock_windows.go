//go:build windows

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	winLockfileExclusiveLock   = 0x00000002
	winLockfileFailImmediately = 0x00000001
	winErrLockViolation        = syscall.Errno(33)
)

// acquireFileLock acquires an OS-kernel exclusive lock via Windows LockFileEx
// on <targetPath>.lock so crashed processes release locks atomically (CG-09).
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
		var ol syscall.Overlapped
		r1, _, callErr := procLockFileEx.Call(
			f.Fd(),
			uintptr(winLockfileExclusiveLock|winLockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 != 0 {
			return func() {
				var uol syscall.Overlapped
				_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uol)))
				_ = f.Close()
			}, nil
		}
		if callErr != winErrLockViolation && callErr != syscall.ERROR_IO_PENDING {
			_ = f.Close()
			return nil, fmt.Errorf("store: LockFileEx %s: %w", lockPath, callErr)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("store: timed out waiting for OS lock %s", lockPath)
		}
		time.Sleep(fileLockRetryWait)
	}
}
