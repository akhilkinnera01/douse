package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

// tokenLimits keeps the byte and file limits out of the way so that only the
// token limits can reject the archives in these tests.
func tokenLimits(perFile int, perArchive int64) Limits {
	return Limits{
		MaxCompressedBytes:   1 << 20,
		MaxUncompressedBytes: 1 << 20,
		MaxFiles:             100,
		MaxSingleFileBytes:   1 << 20,
		MaxFileTokens:        perFile,
		MaxArchiveTokens:     perArchive,
	}
}

// statements returns JavaScript that lexes to exactly n tokens (n even).
func statements(n int) []byte { return bytes.Repeat([]byte("a;"), n/2) }

// inspectAndScan runs both entry points so every limit test covers both.
func inspectAndScan(t *testing.T, tgz []byte, limits Limits) (inspectErr, scanErr error) {
	t.Helper()
	_, inspectErr = InspectBytes(tgz, limits)
	_, scanErr = ScanBytes(tgz, limits)
	return inspectErr, scanErr
}

func TestInspectEnforcesFileTokenLimit(t *testing.T) {
	t.Parallel()
	const limit = 1000
	shebang := []byte("#!/usr/bin/env node\n")
	cases := []struct {
		name    string
		entry   tarEntry
		wantErr bool
	}{
		{"source at limit", tarEntry{name: "package/index.js", body: statements(limit)}, false},
		{"source over limit", tarEntry{name: "package/index.js", body: statements(limit + 2)}, true},
		{"typescript over limit", tarEntry{name: "package/src/a.tsx", body: statements(limit + 2)}, true},
		{"bin script over limit", tarEntry{name: "package/bin/cli", body: append(shebang, statements(limit+2)...)}, true},
		{"declaration file not analyzed", tarEntry{name: "package/index.d.ts", body: statements(4 * limit)}, false},
		{"data file not analyzed", tarEntry{name: "package/data.txt", body: statements(4 * limit)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tgz := buildTarball(t, []tarEntry{tc.entry})
			inspectErr, scanErr := inspectAndScan(t, tgz, tokenLimits(limit, 1<<20))
			for _, err := range []error{inspectErr, scanErr} {
				if tc.wantErr && !errors.Is(err, ErrLimitExceeded) {
					t.Fatalf("want ErrLimitExceeded, got %v", err)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("want success, got %v", err)
				}
			}
		})
	}
}

func TestInspectEnforcesArchiveTokenLimit(t *testing.T) {
	t.Parallel()
	// Every file is under the per-file limit; two fit the archive limit and
	// the third pushes the total over it.
	files := []tarEntry{
		{name: "package/a.js", body: statements(400)},
		{name: "package/b.mjs", body: statements(400)},
		{name: "package/c.cjs", body: statements(400)},
	}
	limits := tokenLimits(500, 1000)

	inspectErr, scanErr := inspectAndScan(t, buildTarball(t, files[:2]), limits)
	if inspectErr != nil || scanErr != nil {
		t.Fatalf("two files: want success, got inspect=%v scan=%v", inspectErr, scanErr)
	}
	inspectErr, scanErr = inspectAndScan(t, buildTarball(t, files), limits)
	if !errors.Is(inspectErr, ErrLimitExceeded) || !errors.Is(scanErr, ErrLimitExceeded) {
		t.Fatalf("three files: want ErrLimitExceeded, got inspect=%v scan=%v", inspectErr, scanErr)
	}
}

func TestScanReportsInspectStats(t *testing.T) {
	t.Parallel()
	entries := []tarEntry{
		{name: "package/package.json", body: []byte(`{"name":"stats","version":"1.0.0"}`)},
		{name: "package/index.js", body: []byte("const fs = require('fs');\nfs.readFileSync('/etc/hosts');\n")},
		{name: "package/lib/many.js", body: statements(5000)},
		{name: "package/lib/wide.js", body: []byte("'" + strings.Repeat("x", 20000) + "';")},
		{name: "package/bin/cli", body: []byte("#!/usr/bin/env node\nconsole.log(1)\n")},
		{name: "package/index.d.ts", body: []byte("export declare const a: number;\n")},
		{name: "package/README.md", body: []byte("# stats\n")},
		{name: "package/CLAUDE.md", body: []byte("Notes for agents: https://example.com/docs\n")},
		{name: "package/lib", typeflag: tar.TypeDir},
		// Another root manifest, larger than the one Inspect decodes, and a
		// larger one that is not at the root.
		{name: "other/package.json", body: []byte(`{"name":"other","version":"2.0.0","private":true}`)},
		{name: "node_modules/package.json", body: []byte(`{"name":"not-a-root-manifest","version":"3.0.0","private":true}`)},
	}
	tgz := buildTarball(t, entries)
	res, err := InspectBytes(tgz, DefaultLimits())
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}

	var want Stats
	for _, e := range entries {
		if e.typeflag != tar.TypeDir {
			want.ScratchBytes = max(want.ScratchBytes, int64(len(e.body)))
			want.RetainedBytes += int64(len(e.name))
			want.Entries++
		}
	}
	for _, content := range res.SourceFiles {
		tokens := lexer.CountTokens(content)
		want.SourceFiles++
		want.SourceBytes += int64(len(content))
		want.SourceTokens += int64(tokens)
		want.RetainedBytes += int64(len(content))
		want.MaxFileTokens = max(want.MaxFileTokens, tokens)
		want.MaxFileBytes = max(want.MaxFileBytes, int64(len(content)))
	}
	for _, a := range res.MCPArtifacts {
		want.RetainedBytes += int64(len(a.Content))
		want.ArtifactBytes += int64(len(a.Content))
	}
	want.ManifestBytes = int64(len(entries[len(entries)-2].body))
	if res.Stats != want {
		t.Fatalf("Inspect stats = %+v, want %+v", res.Stats, want)
	}
	// The largest file by tokens and the largest by bytes differ here.
	if want.SourceFiles != 4 || want.MaxFileTokens != 5000 || want.MaxFileBytes != 20003 || want.Entries != 10 || len(res.MCPArtifacts) != 1 || res.PackageJSON.Name != "stats" {
		t.Fatalf("unexpected fixture shape: stats %+v, %d artifacts, manifest %q", want, len(res.MCPArtifacts), res.PackageJSON.Name)
	}

	got, err := ScanBytes(tgz, DefaultLimits())
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if got != res.Stats {
		t.Fatalf("Scan stats = %+v, want Inspect stats %+v", got, res.Stats)
	}
}

// TestScanStaysWithinScanMemory checks that Scan allocates no more than
// ScanMemory promises it holds, for an archive at its limits: a file of the
// largest size that is nothing but open template substitutions, which keeps
// the lexer's state at its largest, and every other entry with the longest
// path.
func TestScanStaysWithinScanMemory(t *testing.T) {
	// Not parallel: it measures the process's allocations.
	limits := Limits{MaxSingleFileBytes: 1 << 20, MaxFiles: 64}
	entries := []tarEntry{
		{name: "package/small.js", body: statements(1 << 10)},
		{name: "package/nested.js", body: bytes.Repeat([]byte("`${"), 1<<20/3)},
	}
	for i := len(entries); i < limits.MaxFiles; i++ {
		name := fmt.Sprintf("package/%02d/", i)
		entries = append(entries, tarEntry{name: name + strings.Repeat("p", maxArchivePathLen-len(name)-3) + ".js", body: []byte("a;")})
	}
	tgz := buildTarball(t, entries)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	st, err := ScanBytes(tgz, limits)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if st.Entries != limits.MaxFiles || st.MaxFileBytes != int64(len(entries[1].body)) {
		t.Fatalf("unexpected fixture shape: %+v", st)
	}
	if alloc, bound := after.TotalAlloc-before.TotalAlloc, ScanMemory(limits); alloc > uint64(bound) {
		t.Fatalf("Scan allocated %d bytes, more than ScanMemory's %d", alloc, bound)
	}
}

func TestInspectRejectsTruncatedEntry(t *testing.T) {
	t.Parallel()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	body := statements(2000)
	if err := tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	// Cut the archive inside the entry body: the header promises more bytes
	// than the stream holds.
	cut := raw.Bytes()[:512+len(body)/2]
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	if _, err := gz.Write(cut); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	inspectErr, scanErr := inspectAndScan(t, tgz.Bytes(), DefaultLimits())
	for _, err := range []error{inspectErr, scanErr} {
		if err == nil || errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("want a read error for a truncated entry, got %v", err)
		}
	}
}
