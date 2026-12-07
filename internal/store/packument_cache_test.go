package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func diskPackumentCacheBytes(t *testing.T, baseDir string) int64 {
	t.Helper()
	var total int64
	root := filepath.Join(baseDir, packumentsDirName)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json.gz") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("walk packuments: %v", err)
	}
	return total
}

func TestPackumentCacheRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	const origin = "https://registry.npmjs.org"
	pubTime := time.Date(2025, 4, 1, 12, 34, 56, 0, time.UTC).UnixNano()
	in := CachedPackumentMeta{
		UpstreamOrigin: origin,
		Package:        "@scope/demo",
		ETag:           `W/"etag-v1"`,
		UpstreamBytes:  4096,
		HasTimeMap:     true,
		DistTags:       map[string]string{"latest": "1.2.3"},
		Versions: []CachedPackumentVersion{
			{
				Version:     "1.2.3",
				TarballURL:  origin + "/@scope/demo/-/demo-1.2.3.tgz",
				TarballFile: "demo-1.2.3.tgz",
				Integrity:   "sha512-abcdef",
				Shasum:      "0123456789abcdef",
				PublishedAt: pubTime,
			},
		},
	}
	if err := s.PutPackumentMeta(in); err != nil {
		t.Fatalf("PutPackumentMeta: %v", err)
	}

	hdr, ok := s.PeekPackumentMetaHeader(origin, "@scope/demo", 8192)
	if !ok || hdr.ETag != in.ETag || hdr.UpstreamBytes != 4096 || hdr.PayloadSize <= 0 {
		t.Fatalf("PeekPackumentMetaHeader mismatch: ok=%v hdr=%+v", ok, hdr)
	}
	if _, ok := s.PeekPackumentMetaHeader(origin, "@scope/demo", 2048); ok {
		t.Fatal("PeekPackumentMetaHeader must reject entry whose UpstreamBytes exceeds caller maxUpstreamBytes")
	}

	got, err := s.GetPackumentMeta(origin, "@scope/demo", 8192, 0)
	if err != nil {
		t.Fatalf("GetPackumentMeta: %v", err)
	}
	if got.ETag != in.ETag || got.UpstreamBytes != 4096 || !got.HasTimeMap || got.DistTags["latest"] != "1.2.3" || len(got.Versions) != 1 {
		t.Fatalf("meta round-trip mismatch: %+v", got)
	}
	v := got.Versions[0]
	if v.Version != "1.2.3" || v.TarballURL != in.Versions[0].TarballURL || v.Integrity != "sha512-abcdef" || v.PublishedAt != pubTime {
		t.Fatalf("version round-trip mismatch: %+v", v)
	}

	// Smaller maxUpstreamBytes or maxDecompressedBytes must reject the cached entry.
	if _, err := s.GetPackumentMeta(origin, "@scope/demo", 2048, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for smaller maxUpstreamBytes, got %v", err)
	}
	if _, err := s.GetPackumentMeta(origin, "@scope/demo", 8192, 64); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for smaller maxDecompressedBytes, got %v", err)
	}

	// Wrong origin or wrong package must NOT match.
	if _, err := s.GetPackumentMeta("https://other.example", "@scope/demo", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong origin, got %v", err)
	}
	if _, err := s.GetPackumentMeta(origin, "@scope/other", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong package, got %v", err)
	}

	// Empty ETag or non-positive UpstreamBytes entries must not be persisted.
	noETag := in
	noETag.Package = "no-etag"
	noETag.ETag = ""
	if err := s.PutPackumentMeta(noETag); err != nil {
		t.Fatalf("PutPackumentMeta(empty etag): %v", err)
	}
	if _, err := s.GetPackumentMeta(origin, "no-etag", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected empty-ETag entry not to be stored, got %v", err)
	}
	noBytes := in
	noBytes.Package = "no-bytes"
	noBytes.UpstreamBytes = 0
	if err := s.PutPackumentMeta(noBytes); err != nil {
		t.Fatalf("PutPackumentMeta(zero bytes): %v", err)
	}
	if _, err := s.GetPackumentMeta(origin, "no-bytes", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected zero-UpstreamBytes entry not to be stored, got %v", err)
	}

	// Abbreviated body round-trip + header peek + limit enforcement + corrupt gzip fail-safe.
	rawAbbr := []byte(`{"name":"@scope/demo","dist-tags":{"latest":"1.2.3"}}`)
	if err := s.PutPackumentAbbrev(origin, "@scope/demo", `W/"abbr-1"`, "application/vnd.npm.install-v1+json", rawAbbr); err != nil {
		t.Fatalf("PutPackumentAbbrev: %v", err)
	}
	abbrHdr, ok := s.PeekPackumentAbbrevHeader(origin, "@scope/demo", int64(len(rawAbbr)))
	if !ok || abbrHdr.ETag != `W/"abbr-1"` || abbrHdr.PayloadSize != int64(len(rawAbbr)) {
		t.Fatalf("PeekPackumentAbbrevHeader mismatch: ok=%v hdr=%+v", ok, abbrHdr)
	}
	if _, ok := s.PeekPackumentAbbrevHeader(origin, "@scope/demo", int64(len(rawAbbr))-1); ok {
		t.Fatal("PeekPackumentAbbrevHeader must reject entry exceeding maxBodyBytes")
	}
	if _, _, _, ok := s.GetPackumentAbbrev(origin, "@scope/demo", int64(len(rawAbbr))-1); ok {
		t.Fatal("GetPackumentAbbrev must reject entry exceeding maxBodyBytes")
	}
	et, ct, body, ok := s.GetPackumentAbbrev(origin, "@scope/demo", int64(len(rawAbbr)))
	if !ok || et != `W/"abbr-1"` || ct != "application/vnd.npm.install-v1+json" || !bytes.Equal(body, rawAbbr) {
		t.Fatalf("GetPackumentAbbrev mismatch: ok=%v et=%q ct=%q body=%q", ok, et, ct, string(body))
	}

	// Corrupt both files on disk -> peek and reads must safely report not found.
	metaPath := s.packCachePath(packMetaSubdir, origin, "@scope/demo")
	abbrPath := s.packCachePath(packAbbrSubdir, origin, "@scope/demo")
	if err := os.WriteFile(metaPath, []byte("not-gzip-data"), filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abbrPath, []byte("not-gzip-data"), filePerm); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.PeekPackumentMetaHeader(origin, "@scope/demo", 0); ok {
		t.Fatal("expected corrupt meta file peek to return ok=false")
	}
	if _, err := s.GetPackumentMeta(origin, "@scope/demo", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected corrupt meta file to return ErrNotFound, got %v", err)
	}
	if _, ok := s.PeekPackumentAbbrevHeader(origin, "@scope/demo", 0); ok {
		t.Fatal("expected corrupt abbrev file peek to return ok=false")
	}
	if _, _, _, ok := s.GetPackumentAbbrev(origin, "@scope/demo", 0); ok {
		t.Fatal("expected corrupt abbrev file to return ok=false")
	}
}

func TestPackumentCacheCrossProcessQuotaEnforcement(t *testing.T) {
	dir := t.TempDir()
	const origin = "https://registry.npmjs.org"

	// Build incompressible pseudo-random-ish bodies so each gzipped abbrev file
	// is ~750-800 B. With budget=2000 B, 2 entries fit (~1550 B) and the 3rd
	// entry (~2300 B) crosses the shared quota.
	makeBody := func(seed byte) []byte {
		var b strings.Builder
		b.WriteString(`{"name":"p","blob":"`)
		for i := range 600 {
			ch := byte('a' + ((int(seed)*31 + i*17 + (i*i)%23) % 26))
			b.WriteByte(ch)
		}
		b.WriteString(`"}`)
		return []byte(b.String())
	}

	const budget int64 = 2000
	opts := Options{MaxPackumentCacheBytes: budget}
	storeA, err := NewWithOptions(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewWithOptions(dir, opts)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Seed entry 0 via storeA (initializes packuments/.cache_usage with 1 scan).
	if err := storeA.PutPackumentAbbrev(origin, "pkg-0", `W/"0"`, "application/json", makeBody(1)); err != nil {
		t.Fatal(err)
	}
	d0 := diskPackumentCacheBytes(t, dir)
	if d0 <= 0 || d0 >= budget/2 {
		t.Fatalf("unexpected single entry size %d for budget %d", d0, budget)
	}

	// 2. storeA writes entry 1 (combined ~2*d0 <= budget) -> 0 extra scans.
	time.Sleep(15 * time.Millisecond)
	if err := storeA.PutPackumentAbbrev(origin, "pkg-1", `W/"1"`, "application/json", makeBody(2)); err != nil {
		t.Fatal(err)
	}
	if got := storeA.packEvictScans.Load(); got != 1 {
		t.Fatalf("storeA expected 1 scan (initial only), got %d", got)
	}

	// 3. storeB writes entry 2 -> combined exceeds shared quota -> storeB MUST
	//    observe storeA's bytes, evict oldest, and keep total disk <= budget.
	time.Sleep(15 * time.Millisecond)
	if err := storeB.PutPackumentAbbrev(origin, "pkg-2", `W/"2"`, "application/json", makeBody(3)); err != nil {
		t.Fatal(err)
	}
	combined := diskPackumentCacheBytes(t, dir)
	if combined > budget {
		t.Fatalf("cross-process packument cache usage = %d exceeds budget %d", combined, budget)
	}
	if got := storeB.packEvictScans.Load(); got != 1 {
		t.Fatalf("expected storeB to run 1 eviction scan upon crossing shared quota, got %d", got)
	}
	if _, _, _, ok := storeB.GetPackumentAbbrev(origin, "pkg-2", 0); !ok {
		t.Fatal("newly written pkg-2 must be retained after eviction")
	}

	// 4. Corrupt usage file -> next write reconciles cleanly.
	usagePath := filepath.Join(dir, packumentsDirName, packCacheUsageFile)
	if err := os.WriteFile(usagePath, []byte("bad\n"), filePerm); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if err := storeA.PutPackumentAbbrev(origin, fmt.Sprintf("pkg-%d", 3), `W/"3"`, "application/json", makeBody(4)); err != nil {
		t.Fatal(err)
	}
	finalDisk := diskPackumentCacheBytes(t, dir)
	if finalDisk > budget {
		t.Fatalf("packument cache usage after corrupt-hint recovery = %d exceeds budget %d", finalDisk, budget)
	}
	if reconciled, _, ok := readFingerprintUsageFile(usagePath); !ok || reconciled != finalDisk {
		t.Fatalf("reconciled packument usage = (%d, ok=%v), want exact disk total %d", reconciled, ok, finalDisk)
	}

	// 5. A single entry whose compressed size exceeds the configured budget must
	//    be skipped cleanly without breaching MaxPackumentCacheBytes.
	huge := make([]byte, 0, 8192)
	huge = append(huge, `{"blob":"`...)
	for i := range 6000 {
		huge = append(huge, byte('a'+((i*29+(i*i)%37)%26)))
	}
	huge = append(huge, `"}`...)
	if err := storeA.PutPackumentAbbrev(origin, "oversized-pkg", `W/"big"`, "application/json", huge); err != nil {
		t.Fatalf("PutPackumentAbbrev(oversized): %v", err)
	}
	if _, _, _, ok := storeA.GetPackumentAbbrev(origin, "oversized-pkg", 0); ok {
		t.Fatal("oversized entry exceeding MaxPackumentCacheBytes must not be persisted")
	}
	if afterHuge := diskPackumentCacheBytes(t, dir); afterHuge > budget {
		t.Fatalf("packument cache usage after oversized entry = %d exceeds budget %d", afterHuge, budget)
	}
}
