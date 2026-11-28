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
