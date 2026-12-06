package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeLockOnlyIssuedRegistryFields(t *testing.T) {
	const base = "http://127.0.0.1:40500"
	const issued = base + "/test/-/test-1.0.0.tgz"
	check := func(name, version, integrity, url string) bool {
		return name == "test" && version == "1.0.0" && integrity == "expected" && url == issued
	}
	const field = `"resolved":"` + issued + `"`
	for _, entry := range []string{
		`{` + field + `,"integrity":"expected","version":"1.0.0"}`,
		`{"integrity":"expected",` + field + `,"version":"1.0.0"}`,
		`{"integrity":"expected","version":"1.0.0",` + field + `}`,
	} {
		raw := []byte(`{"packages":{"node_modules/test":` + entry + `,"node_modules/@scope/private":{"version":"1.0.0","resolved":"http://127.0.0.1:40001/private.tgz","integrity":"private"}},"dependencies":{"parent":{"version":"2","dependencies":{"test":` + entry + `}}},"custom":{"resolved":"` + issued + `"}}` + "\r\n")
		want := bytes.ReplaceAll(raw, []byte(field+","), nil)
		want = bytes.ReplaceAll(want, []byte(","+field), nil)
		got, err := normalizeLock(raw, base, check)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected edit: %v\n%s\nwant: %s", err, got, want)
		}
	}
	for _, entry := range []string{
		`{"version":"1.0.1","integrity":"expected",` + field + `}`,
		`{"version":"1.0.0","integrity":"different",` + field + `}`,
		`{"version":"1.0.0","integrity":"expected","resolved":"` + base + `/different"}`,
		`{"name":"alias","version":"1.0.0","integrity":"expected",` + field + `}`,
	} {
		input := []byte(`{"packages":{"node_modules/test":` + entry + `}}`)
		if _, err := normalizeLock(input, base, check); err == nil {
			t.Fatal("accepted unverified binding")
		}
	}
}

func TestNormalizeLockScopedAliasEscapedAndPrefixRoot(t *testing.T) {
	const base = "http://127.0.0.1:40501"
	const scopedURL = base + "/@types/node/-/node-20.0.0.tgz"
	const aliasURL = base + "/semver/-/semver-7.7.2.tgz"
	check := func(name, version, integrity, url string) bool {
		if name == "@types/node" && version == "20.0.0" && integrity == "sha512-types" && url == scopedURL {
			return true
		}
		if name == "semver" && version == "7.7.2" && integrity == "sha512-semver" && url == aliasURL {
			return true
		}
		return false
	}

	raw := []byte("{\r\n" +
		"  \"packages\": {\r\n" +
		"    \"node_modules/@types/node\": {\r\n" +
		"      \"version\": \"20.0.0\",\r\n" +
		"      \"resolved\": \"" + strings.ReplaceAll(scopedURL, "/", `\/`) + "\",\r\n" +
		"      \"integrity\": \"sha512-types\"\r\n" +
		"    },\r\n" +
		"    \"node_modules/semver-alias\": {\r\n" +
		"      \"name\": \"semver\",\r\n" +
		"      \"version\": \"7.7.2\",\r\n" +
		"      \"resolved\": \"" + aliasURL + "\",\r\n" +
		"      \"integrity\": \"sha512-semver\"\r\n" +
		"    }\r\n" +
		"  }\r\n" +
		"}\r\n")

	// Simulate an alternate --prefix project directory that did not exist before npm ran.
	parent := t.TempDir()
	prefixDir := filepath.Join(parent, "sub-app")
	before := snapshotRunLockfiles(prefixDir, base)
	if err := os.MkdirAll(filepath.Join(prefixDir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(prefixDir, "package-lock.json")
	hiddenPath := filepath.Join(prefixDir, "node_modules", ".package-lock.json")
	if err := os.WriteFile(lockPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hiddenPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := normalizeRunLockfiles(prefixDir, before, base, check); err != nil {
		t.Fatalf("normalizeRunLockfiles(%s): %v", prefixDir, err)
	}
	for _, p := range []string{lockPath, hiddenPath} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(got, []byte(base)) {
			t.Fatalf("%s still contains ephemeral listener URL:\n%s", p, got)
		}
		if !bytes.Contains(got, []byte("\r\n")) {
			t.Fatalf("%s did not preserve CRLF line endings", p)
		}
		if !bytes.Contains(got, []byte(`"sha512-types"`)) || !bytes.Contains(got, []byte(`"sha512-semver"`)) {
			t.Fatalf("%s lost integrity fields:\n%s", p, got)
		}
	}

	// Interrupted/truncated lockfile containing listener URL must fail closed without mutating the file.
	truncated := []byte(`{"packages":{"node_modules/@types/node":{"resolved":"` + scopedURL)
	if err := os.WriteFile(lockPath, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := normalizeRunLockfiles(prefixDir, before, base, check); err == nil {
		t.Fatal("expected truncated lockfile to fail closed")
	}
	afterTrunc, err := os.ReadFile(lockPath)
	if err != nil || !bytes.Equal(afterTrunc, truncated) {
		t.Fatalf("truncated lockfile was unexpectedly altered: err=%v", err)
	}
}
