package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func minimalValidTarball() []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	pj := []byte(`{"name":"fuzz","version":"1.0.0"}`)
	_ = tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(pj))})
	_, _ = tw.Write(pj)
	js := []byte(`export const x = 1;`)
	_ = tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: int64(len(js))})
	_, _ = tw.Write(js)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func FuzzInspectBytes(f *testing.F) {
	f.Add(minimalValidTarball())
	f.Add([]byte{})
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte("not a gzip archive at all"))

	limits := Limits{
		MaxCompressedBytes:   64 * 1024,
		MaxUncompressedBytes: 256 * 1024,
		MaxFiles:             128,
		MaxSingleFileBytes:   64 * 1024,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := InspectBytes(data, limits)
		if err != nil {
			return
		}
		if res.TotalBytes > limits.MaxUncompressedBytes {
			t.Fatalf("TotalBytes %d exceeded limit %d", res.TotalBytes, limits.MaxUncompressedBytes)
		}
		if res.FileCount > limits.MaxFiles {
			t.Fatalf("FileCount %d exceeded limit %d", res.FileCount, limits.MaxFiles)
		}
	})
}
