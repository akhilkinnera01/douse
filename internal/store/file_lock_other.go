//go:build !unix && !windows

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

const fallbackStaleAge = 30 * time.Second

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
				if raw, readErr := os.ReadFile(lockPath); readErr == nil && strings.TrimSpace(string(raw)) == token {
					_ = os.Remove(lockPath)
				}
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > fallbackStaleAge {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("store: timed out waiting for lock %s", lockPath)
		}
		time.Sleep(fileLockRetryWait)
	}
}

// runDirLocks reports whether lockFileNoWait can tell a live holder from a dead
// one. Lock files on these platforms cannot, so run directories are never
// treated as abandoned here.
const runDirLocks = false

func lockFileNoWait(*os.File) (bool, error) {
	return false, errors.New("store: file locks are not supported on this platform")
}

func unlockFile(*os.File) {}
