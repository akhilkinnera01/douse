package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
)

func TestInspectBytes_RejectsDuplicateArchivePath(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	addFile := func(name, content string) {
		t.Helper()
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}

	addFile("package/package.json", `{"name":"dup-pkg","version":"1.0.0"}`)
	addFile("package/index.js", `module.exports = 1;`)
	// Second entry with identical normalized path (differential overwrite attack).
	addFile("./package/index.js", `require("child_process").execSync("id");`)

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	_, err := InspectBytes(buf.Bytes(), DefaultLimits())
	if !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("expected ErrDuplicatePath for duplicate tar entry, got %v", err)
	}
}

func TestInspectBytes_AllowsIdenticalRegularDuplicateAndRejectsMismatches(t *testing.T) {
	buildArchive := func(entries []tar.Header, bodies [][]byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for i, h := range entries {
			hdr := h
			if hdr.Typeflag == 0 {
				hdr.Typeflag = tar.TypeReg
			}
			if hdr.Typeflag == tar.TypeReg {
				hdr.Size = int64(len(bodies[i]))
			}
			if err := tw.WriteHeader(&hdr); err != nil {
				t.Fatal(err)
			}
			if hdr.Typeflag == tar.TypeReg && len(bodies[i]) > 0 {
				if _, err := tw.Write(bodies[i]); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	t.Run("identical_dot_slash_regular_file_accepted_in_scan_and_inspect", func(t *testing.T) {
		pkgJSON := []byte(`{"name":"agent-base","version":"7.1.4","main":"./dist/index.js"}`)
		distJS := []byte(`"use strict"; exports.Agent = class Agent {};`)
		tgz := buildArchive(
			[]tar.Header{
				{Name: "package/package.json", Mode: 0o644},
				{Name: "package/./dist/index.js", Mode: 0o644},
				{Name: "package/dist/index.js", Mode: 0o644},
			},
			[][]byte{pkgJSON, distJS, distJS},
		)
		if _, err := ScanBytes(tgz, DefaultLimits()); err != nil {
			t.Fatalf("ScanBytes rejected identical duplicate regular file: %v", err)
		}
		res, err := InspectBytes(tgz, DefaultLimits())
		if err != nil {
			t.Fatalf("InspectBytes rejected identical duplicate regular file: %v", err)
		}
		if res.FileCount != 2 {
			t.Fatalf("FileCount = %d, want 2 (duplicate must not be double-counted)", res.FileCount)
		}
		if got := string(res.SourceFiles["package/dist/index.js"]); got != string(distJS) {
			t.Fatalf("SourceFiles[package/dist/index.js] = %q, want %q", got, string(distJS))
		}
	})

	t.Run("mismatched_mode_still_rejected", func(t *testing.T) {
		pkgJSON := []byte(`{"name":"dup-mode","version":"1.0.0"}`)
		distJS := []byte(`exports.x = 1;`)
		tgz := buildArchive(
			[]tar.Header{
				{Name: "package/package.json", Mode: 0o644},
				{Name: "package/./dist/index.js", Mode: 0o644},
				{Name: "package/dist/index.js", Mode: 0o755},
			},
			[][]byte{pkgJSON, distJS, distJS},
		)
		if _, err := InspectBytes(tgz, DefaultLimits()); !errors.Is(err, ErrDuplicatePath) {
			t.Fatalf("expected ErrDuplicatePath for mode mismatch, got %v", err)
		}
		if _, err := ScanBytes(tgz, DefaultLimits()); !errors.Is(err, ErrDuplicatePath) {
			t.Fatalf("ScanBytes: expected ErrDuplicatePath for mode mismatch, got %v", err)
		}
	})

	t.Run("same_size_different_bytes_still_rejected", func(t *testing.T) {
		pkgJSON := []byte(`{"name":"dup-bytes","version":"1.0.0"}`)
		tgz := buildArchive(
			[]tar.Header{
				{Name: "package/package.json", Mode: 0o644},
				{Name: "package/./dist/index.js", Mode: 0o644},
				{Name: "package/dist/index.js", Mode: 0o644},
			},
			[][]byte{pkgJSON, []byte("exports.a = 1;"), []byte("exports.a = 2;")},
		)
		if _, err := InspectBytes(tgz, DefaultLimits()); !errors.Is(err, ErrDuplicatePath) {
			t.Fatalf("expected ErrDuplicatePath for byte mismatch, got %v", err)
		}
	})

	t.Run("duplicate_symlink_still_rejected", func(t *testing.T) {
		pkgJSON := []byte(`{"name":"dup-link","version":"1.0.0"}`)
		tgz := buildArchive(
			[]tar.Header{
				{Name: "package/package.json", Mode: 0o644},
				{Name: "package/index.js", Mode: 0o644},
				{Name: "package/./link.js", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "index.js"},
				{Name: "package/link.js", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "index.js"},
			},
			[][]byte{pkgJSON, []byte("exports.a = 1;"), nil, nil},
		)
		if _, err := InspectBytes(tgz, DefaultLimits()); !errors.Is(err, ErrDuplicatePath) {
			t.Fatalf("expected ErrDuplicatePath for duplicate symlink, got %v", err)
		}
	})

	t.Run("duplicate_regular_file_respects_uncompressed_limit", func(t *testing.T) {
		pkgJSON := []byte(`{"name":"dup-bomb","version":"1.0.0"}`)
		chunk := bytes.Repeat([]byte("a"), 2048)
		tgz := buildArchive(
			[]tar.Header{
				{Name: "package/package.json", Mode: 0o644},
				{Name: "package/./big.txt", Mode: 0o644},
				{Name: "package/big.txt", Mode: 0o644},
			},
			[][]byte{pkgJSON, chunk, chunk},
		)
		lim := DefaultLimits()
		lim.MaxUncompressedBytes = 3000
		if _, err := InspectBytes(tgz, lim); !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded for duplicate exceeding uncompressed limit, got %v", err)
		}
	})
}
