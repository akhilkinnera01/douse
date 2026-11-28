package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	fileLockStaleAge = 30 * time.Second
	fileLockTimeout  = 5 * time.Second
)

// acquireFileLock creates an exclusive cross-platform lock file (<target>.lock)
// containing a unique random owner token. Unlock verifies ownership before
// removing the lock file so a stalled owner can never delete a replacement
// owner's lock.
func acquireFileLock(targetPath string) (func(), error) {
	lockPath := targetPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), dirPerm); err != nil {
		return nil, err
	}

	var randBytes [16]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return nil, fmt.Errorf("store: generate lock token: %w", err)
	}
	token := fmt.Sprintf("%d:%s", os.Getpid(), hex.EncodeToString(randBytes[:]))

	deadline := time.Now().Add(fileLockTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
		if err == nil {
			_, _ = f.WriteString(token + "\n")
			_ = f.Sync()
			_ = f.Close()
			return func() {
				// Only remove the lockfile if we still own it.
				if raw, readErr := os.ReadFile(lockPath); readErr == nil && strings.TrimSpace(string(raw)) == token {
					_ = os.Remove(lockPath)
				}
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// Reclaim abandoned lock files left behind by a crashed process.
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > fileLockStaleAge {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("store: timed out waiting for lock %s", lockPath)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
