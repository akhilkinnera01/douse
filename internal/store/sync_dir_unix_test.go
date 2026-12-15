//go:build unix

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFsyncDirSyncsADirectory(t *testing.T) {
	if err := fsyncDir(t.TempDir()); err != nil {
		t.Fatalf("fsyncDir of a directory: %v", err)
	}
	if err := fsyncDir(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fsyncDir of a missing directory = %v, want an error that it does not exist", err)
	}
}
