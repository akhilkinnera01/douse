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
		MaxFileTokens:        16 * 1024,
		MaxArchiveTokens:     64 * 1024,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := InspectBytes(data, limits)
		stats, scanErr := ScanBytes(data, limits)
		if err != nil {
			return
		}
		// Scan sizes memory for Inspect, so it must accept whatever Inspect
		// accepts and report the same numbers.
		if scanErr != nil {
			t.Fatalf("Inspect succeeded but Scan failed: %v", scanErr)
		}
		if stats != res.Stats {
			t.Fatalf("Scan stats %+v differ from Inspect stats %+v", stats, res.Stats)
		}
		if res.Stats.MaxFileTokens > limits.MaxFileTokens || res.Stats.SourceTokens > limits.MaxArchiveTokens {
			t.Fatalf("token stats %+v exceed limits", res.Stats)
		}
		if res.TotalBytes > limits.MaxUncompressedBytes {
			t.Fatalf("TotalBytes %d exceeded limit %d", res.TotalBytes, limits.MaxUncompressedBytes)
		}
		if res.FileCount > limits.MaxFiles {
			t.Fatalf("FileCount %d exceeded limit %d", res.FileCount, limits.MaxFiles)
		}
		// Determinism invariant: identical archive bytes must produce identical metadata.
		res2, err2 := InspectBytes(data, limits)
		if err2 != nil {
			t.Fatalf("non-deterministic InspectBytes error on second pass: %v", err2)
		}
		if res.FileCount != res2.FileCount || res.TotalBytes != res2.TotalBytes || res.HasBindingGyp != res2.HasBindingGyp || res.Stats != res2.Stats {
			t.Fatalf("non-deterministic InspectBytes output: (%d,%d,%v) vs (%d,%d,%v)",
				res.FileCount, res.TotalBytes, res.HasBindingGyp, res2.FileCount, res2.TotalBytes, res2.HasBindingGyp)
		}
	})
}
