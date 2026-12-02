package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultDirPrefersDouseAndFallsBackToLegacyCapgate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	// 1. Fresh home -> defaults to ~/.douse.
	got, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir fresh: %v", err)
	}
	wantDouse := filepath.Join(home, ".douse")
	if got != wantDouse {
		t.Fatalf("fresh DefaultDir = %q, want %q", got, wantDouse)
	}

	// 2. Existing ~/.capgate without ~/.douse -> falls back to ~/.capgate.
	legacyDir := filepath.Join(home, ".capgate")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir legacy fallback: %v", err)
	}
	if got != legacyDir {
		t.Fatalf("legacy fallback DefaultDir = %q, want %q", got, legacyDir)
	}

	// 3. Once ~/.douse exists, ~/.douse wins over ~/.capgate.
	if err := os.MkdirAll(wantDouse, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir with both: %v", err)
	}
	if got != wantDouse {
		t.Fatalf("with both dirs DefaultDir = %q, want %q", got, wantDouse)
	}
}
