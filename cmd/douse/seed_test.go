package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/store"
)

func TestCLISeedIgnoresCaseVariantKeys(t *testing.T) {
	dir := t.TempDir()
	dataDir := t.TempDir()
	// Valid 64-byte SHA-512 SRI digests (base64 of "hello" and "world" hashes).
	realB64 := "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw=="
	decoyB64 := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	lockJSON := `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "node_modules/real-pkg": {
      "version": "1.0.0",
      "Version": "9.9.9",
      "integrity": "sha512-` + realB64 + `",
      "Integrity": "sha512-` + decoyB64 + `",
      "Link": true
    }
  },
  "Packages": null,
  "dependencies": {
    "decoy-pkg": {
      "version": "1.0.0",
      "integrity": "sha512-` + decoyB64 + `"
    }
  }
}`
	lockPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"seed", "--lockfile", lockPath, "--data-dir", dataDir}, &out, &errBuf); err != nil {
		t.Fatalf("seed failed: %v (stderr=%s)", err, errBuf.String())
	}

	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.GetDecision("real-pkg", "1.0.0")
	if err != nil || rec == nil {
		t.Fatalf("expected real-pkg@1.0.0 to be seeded, got rec=%+v err=%v", rec, err)
	}
	if rec.SHA512 != parseLockfileSHA512("sha512-"+realB64) {
		t.Fatalf("real-pkg@1.0.0 SHA512 = %q, want real digest (case-variant Integrity overrode it)", rec.SHA512)
	}
	if decoy, err := st.GetDecision("decoy-pkg", "1.0.0"); err == nil && decoy != nil {
		t.Fatalf("decoy-pkg should not be seeded when trailing Packages:null is present, got %+v", decoy)
	}
	if bogus, err := st.GetDecision("real-pkg", "9.9.9"); err == nil && bogus != nil {
		t.Fatalf("case-variant Version should not be seeded, got %+v", bogus)
	}
}

func TestCLISeedRejectsDuplicateKeysAndNonObjects(t *testing.T) {
	shaB64 := "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw=="
	for _, tc := range []struct {
		name    string
		body    string
		wantDup bool
	}{
		{
			name:    "duplicate top-level packages",
			body:    `{"lockfileVersion":3,"packages":{},"packages":{}}`,
			wantDup: true,
		},
		{
			name:    "duplicate integrity in entry",
			body:    `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","integrity":"sha512-` + shaB64 + `","integrity":"sha512-` + shaB64 + `"}}}`,
			wantDup: true,
		},
		{
			name:    "duplicate v1 dependency",
			body:    `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","integrity":"sha512-` + shaB64 + `"},"a":{"version":"2.0.0","integrity":"sha512-` + shaB64 + `"}}}`,
			wantDup: true,
		},
		{
			name: "top-level null",
			body: `null`,
		},
		{
			name: "trailing document",
			body: `{"lockfileVersion":3,"packages":{}}{}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			lockPath := filepath.Join(dir, "package-lock.json")
			if err := os.WriteFile(lockPath, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			err := run([]string{"seed", "--lockfile", lockPath, "--data-dir", t.TempDir()}, &out, &errBuf)
			if err == nil {
				t.Fatalf("seed(%s) succeeded, want error", tc.name)
			}
			if tc.wantDup && !errors.Is(err, jsonobj.ErrDuplicateKey) {
				t.Fatalf("seed(%s) err = %v, want ErrDuplicateKey", tc.name, err)
			}
		})
	}
}
