//go:build unix

package store

import (
	"errors"
	"os"
	"syscall"
)

// fsyncDir syncs the directory dir, so that a rename into it, or a file
// created in it, survives a power loss. A file system that cannot sync a
// directory answers EINVAL or ENOTSUP, and the rename is then as durable as
// it makes it.
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		err = nil
	}
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}
