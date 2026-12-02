package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func buildGzipTarWithHeader(t *testing.T, extra []byte, name, comment string, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Extra = extra
	gz.Name = name
	gz.Comment = comment
	tw := tar.NewWriter(gz)
	for path, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     path,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write tar header %s: %v", path, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", path, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func waitForCleanup(t *testing.T, collected *atomic.Bool, label string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if collected.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: backing buffer was not garbage-collected (retained by pool)", label)
}

func TestGzipReaderPoolDoesNotRetainInputOrHeaders(t *testing.T) {
	// 1. Valid tarball with large attacker-controlled gzip header metadata.
	var validCollected atomic.Bool
	func() {
		raw := buildGzipTarWithHeader(
			t,
			bytes.Repeat([]byte("X"), 32<<10),
			"attacker-name.tar",
			strings.Repeat("comment", 64),
			map[string][]byte{
				"package/package.json": []byte(`{"name":"pool-test","version":"1.0.0"}`),
				"package/index.js":     []byte(`module.exports = 1;`),
			},
		)
		// Embed inside a 2 MiB backing buffer so retention would pin megabytes.
		backing := make([]byte, 2<<20)
		copy(backing, raw)
		runtime.AddCleanup(&backing[0], func(flag *atomic.Bool) {
			flag.Store(true)
		}, &validCollected)

		res, err := InspectBytes(backing[:len(raw)], DefaultLimits())
		if err != nil {
			t.Fatalf("InspectBytes valid: %v", err)
		}
		if !res.HasPackage {
			t.Fatal("expected package.json")
		}
	}()
	waitForCleanup(t, &validCollected, "valid tarball buffer")

	// Confirm the pooled reader cleared its gzip.Header fields when released.
	if v := gzipReaderPool.Get(); v != nil {
		p := v.(*pooledGzipReader)
		if len(p.gz.Header.Extra) != 0 || p.gz.Header.Name != "" || p.gz.Header.Comment != "" {
			t.Fatalf("pooled gzip.Reader retained Header metadata: extra=%d name=%q comment=%q",
				len(p.gz.Header.Extra), p.gz.Header.Name, p.gz.Header.Comment)
		}
		gzipReaderPool.Put(p)
	}

	// 2. Corrupt gzip header input must not be pinned on error either.
	var corruptCollected atomic.Bool
	func() {
		backing := make([]byte, 2<<20)
		copy(backing, []byte{0x1f, 0x8b, 0x08, 0xff, 0x00, 0x01, 0x02, 0x03})
		runtime.AddCleanup(&backing[0], func(flag *atomic.Bool) {
			flag.Store(true)
		}, &corruptCollected)

		if _, err := InspectBytes(backing, DefaultLimits()); err == nil {
			t.Fatal("expected error for corrupt gzip header")
		}
	}()
	waitForCleanup(t, &corruptCollected, "corrupt gzip buffer")

	// 3. Truncated gzip mid-stream must not retain the caller's backing slice.
	var truncCollected atomic.Bool
	func() {
		raw := buildGzipTarWithHeader(
			t,
			nil, "", "",
			map[string][]byte{
				"package/package.json": []byte(`{"name":"trunc-test","version":"1.0.0"}`),
				"package/index.js":     bytes.Repeat([]byte("const a = 1;\n"), 5000),
			},
		)
		backing := make([]byte, 2<<20)
		truncLen := len(raw) / 2
		copy(backing, raw[:truncLen])
		runtime.AddCleanup(&backing[0], func(flag *atomic.Bool) {
			flag.Store(true)
		}, &truncCollected)

		if _, err := InspectBytes(backing[:truncLen], DefaultLimits()); err == nil {
			t.Fatal("expected error for truncated gzip stream")
		}
	}()
	waitForCleanup(t, &truncCollected, "truncated gzip buffer")
}

func TestStreamedBinaryUnderMaxSingleFileBytesMatchesFullHash(t *testing.T) {
	elf := make([]byte, 256<<10)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	for i := 8; i < len(elf); i++ {
		elf[i] = byte((i * 31) ^ (i >> 3))
	}
	wantELF := sha256.Sum256(elf)
	wantELFHex := hex.EncodeToString(wantELF[:])

	wasm := make([]byte, 128<<10)
	copy(wasm, []byte{0x00, 'a', 's', 'm', 1, 0, 0, 0})
	for i := 8; i < len(wasm); i++ {
		wasm[i] = byte((i * 17) ^ 0x5a)
	}
	wantWasm := sha256.Sum256(wasm)
	wantWasmHex := hex.EncodeToString(wantWasm[:])

	// Also include a >64 KiB non-binary .dat module loaded via require() so we
	// confirm non-binary files still fall through to moduleGraph & analysis.
	datPayload := append([]byte("const child = require('child_process'); child.exec('id');\n// "), bytes.Repeat([]byte("A"), 80<<10)...)

	raw := buildGzipTarWithHeader(t, nil, "", "", map[string][]byte{
		"package/package.json":   []byte(`{"name":"stream-bin-test","version":"1.0.0","main":"index.js"}`),
		"package/index.js":       []byte(`require('./payload.dat');`),
		"package/bin/addon.node": elf,
		"package/lib/mod.wasm":   wasm,
		"package/payload.dat":    datPayload,
	})

	res, err := InspectBytes(raw, DefaultLimits())
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	if got := res.BinaryDigests["package/bin/addon.node"]; got != wantELFHex {
		t.Fatalf("ELF sha256 mismatch: got %q want %q", got, wantELFHex)
	}
	if got := res.BinaryDigests["package/lib/mod.wasm"]; got != wantWasmHex {
		t.Fatalf("WASM sha256 mismatch: got %q want %q", got, wantWasmHex)
	}
	if len(res.NativeBinaries) != 1 || res.NativeBinaries[0] != "package/bin/addon.node" {
		t.Fatalf("unexpected NativeBinaries: %v", res.NativeBinaries)
	}
	if len(res.WasmModules) != 1 || res.WasmModules[0] != "package/lib/mod.wasm" {
		t.Fatalf("unexpected WasmModules: %v", res.WasmModules)
	}
	if _, ok := res.SourceFiles["package/payload.dat"]; !ok {
		t.Fatal("expected >64 KiB non-binary payload.dat loaded via require() to remain analyzed")
	}

	// Verify pure-binary archive keeps ScratchBytes bounded at <= 32 KiB.
	pureBin := buildGzipTarWithHeader(t, nil, "", "", map[string][]byte{
		"package/package.json":   []byte(`{"name":"pure-bin","version":"1.0.0","os":["linux"],"cpu":["x64"]}`),
		"package/bin/addon.node": elf,
	})
	stats, err := ScanBytes(pureBin, DefaultLimits())
	if err != nil {
		t.Fatalf("ScanBytes pure-bin: %v", err)
	}
	if stats.ScratchBytes > 32<<10 {
		t.Fatalf("expected streamed binary ScratchBytes <= 32 KiB, got %d", stats.ScratchBytes)
	}
}
