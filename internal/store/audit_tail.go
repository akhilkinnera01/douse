package store

import (
	"errors"
	"os"
)

// auditFileNeedsLineBreak reports whether an audit file ends in a complete
// event that a write cut short before its line break, so the next line must
// start with one.
func auditFileNeedsLineBreak(path string) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}
