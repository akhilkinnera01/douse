package store

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	packumentsDirName          = "packuments"
	packMetaSubdir             = "meta"
	packAbbrSubdir             = "abbr"
	packCacheUsageFile         = ".cache_usage"
	packCacheReconcileInterval = 256

	// DefaultMaxPackumentCacheBytes caps the disk-backed conditional packument
	// cache (compact security metadata + abbreviated public packuments) at 64 MiB.
	DefaultMaxPackumentCacheBytes int64 = 64 << 20
	maxAbbrevDiskPackumentBytes   int64 = 8 << 20
	maxMetaDiskPackumentBytes     int64 = 32 << 20
	packumentCacheSchemaVersion         = 1
)

// CachedPackumentVersion is the compact on-disk representation of one version's
// security-relevant metadata extracted from a full upstream packument.
type CachedPackumentVersion struct {
	Version     string `json:"v"`
	TarballURL  string `json:"u,omitempty"`
	TarballFile string `json:"f,omitempty"`
	Integrity   string `json:"i,omitempty"`
	Shasum      string `json:"s,omitempty"`
	PublishedAt int64  `json:"t,omitempty"` // Unix nanoseconds UTC (0 = unknown)
}

// CachedPackumentMeta persists stripped security metadata for an anonymous
// canonical public packument alongside its upstream ETag so subsequent
// ephemeral runs can revalidate with conditional `If-None-Match` (`304 Not
// Modified`) without re-downloading multi-megabyte full packuments.
type CachedPackumentMeta struct {
	SchemaVersion  int                      `json:"schema_version"`
	UpstreamOrigin string                   `json:"upstream_origin"`
	Package        string                   `json:"package"`
	ETag           string                   `json:"etag"`
	FetchedAt      time.Time                `json:"fetched_at"`
	HasTimeMap     bool                     `json:"has_time_map"`
	DistTags       map[string]string        `json:"dist_tags,omitempty"`
	Versions       []CachedPackumentVersion `json:"versions"`
}

type cachedAbbrevEnvelope struct {
	SchemaVersion  int       `json:"schema_version"`
	UpstreamOrigin string    `json:"upstream_origin"`
	Package        string    `json:"package"`
	ETag           string    `json:"etag"`
	ContentType    string    `json:"content_type,omitempty"`
	FetchedAt      time.Time `json:"fetched_at"`
	Body           []byte    `json:"body"`
}

func packCacheDigest(origin, pkg string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(origin)) + "\x00" + strings.TrimSpace(pkg)))
	return hex.EncodeToString(sum[:])
}

func (s *Store) packCachePath(subdir, origin, pkg string) string {
	h := packCacheDigest(origin, pkg)
	return filepath.Join(s.baseDir, packumentsDirName, subdir, h[:2], h+".json.gz")
}

// GetPackumentMeta loads a previously stored anonymous public security
// packument entry for (origin, pkg). Returns ErrNotFound if absent or corrupt.
func (s *Store) GetPackumentMeta(origin, pkg string) (*CachedPackumentMeta, error) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return nil, ErrNotFound
	}
	path := s.packCachePath(packMetaSubdir, origin, pkg)
	s.packDiskMu.RLock()
	raw, err := readGzipFileBounded(path, maxMetaDiskPackumentBytes)
	s.packDiskMu.RUnlock()
	if err != nil {
		return nil, ErrNotFound
	}
	var entry CachedPackumentMeta
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, ErrNotFound
	}
	if entry.SchemaVersion != packumentCacheSchemaVersion ||
		!strings.EqualFold(entry.UpstreamOrigin, origin) ||
		entry.Package != pkg ||
		strings.TrimSpace(entry.ETag) == "" {
		return nil, ErrNotFound
	}
	return &entry, nil
}

// PutPackumentMeta atomically stores compact security packument metadata with
// its upstream ETag for conditional revalidation across processes. Only entries
// with non-empty origin, package, and ETag are persisted.
func (s *Store) PutPackumentMeta(entry CachedPackumentMeta) error {
	entry.UpstreamOrigin = strings.ToLower(strings.TrimSpace(entry.UpstreamOrigin))
	entry.Package = strings.TrimSpace(entry.Package)
	entry.ETag = strings.TrimSpace(entry.ETag)
	if entry.UpstreamOrigin == "" || entry.Package == "" || entry.ETag == "" {
		return nil
	}
	entry.SchemaVersion = packumentCacheSchemaVersion
	if entry.FetchedAt.IsZero() {
		entry.FetchedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxMetaDiskPackumentBytes {
		return nil
	}
	gz, err := compressGzipFast(raw)
	if err != nil {
		return err
	}
	path := s.packCachePath(packMetaSubdir, entry.UpstreamOrigin, entry.Package)
	return s.writePackCacheFile(path, gz)
}

// GetPackumentAbbrev loads a previously stored anonymous public abbreviated
// packument body and ETag for conditional `If-None-Match` revalidation.
func (s *Store) GetPackumentAbbrev(origin, pkg string) (etag, contentType string, body []byte, ok bool) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return "", "", nil, false
	}
	path := s.packCachePath(packAbbrSubdir, origin, pkg)
	s.packDiskMu.RLock()
	// Body is base64-encoded inside the JSON envelope (~4/3x expansion).
	raw, err := readGzipFileBounded(path, maxAbbrevDiskPackumentBytes*4/3+8192)
	s.packDiskMu.RUnlock()
	if err != nil {
		return "", "", nil, false
	}
	var env cachedAbbrevEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", "", nil, false
	}
	if env.SchemaVersion != packumentCacheSchemaVersion ||
		!strings.EqualFold(env.UpstreamOrigin, origin) ||
		env.Package != pkg ||
		strings.TrimSpace(env.ETag) == "" ||
		len(env.Body) == 0 {
		return "", "", nil, false
	}
	return env.ETag, env.ContentType, env.Body, true
}

// PutPackumentAbbrev persists an anonymous public abbreviated packument body
// with its ETag for conditional `If-None-Match` revalidation across processes.
func (s *Store) PutPackumentAbbrev(origin, pkg, etag, contentType string, body []byte) error {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	etag = strings.TrimSpace(etag)
	if origin == "" || pkg == "" || etag == "" || len(body) == 0 || int64(len(body)) > maxAbbrevDiskPackumentBytes {
		return nil
	}
	env := cachedAbbrevEnvelope{
		SchemaVersion:  packumentCacheSchemaVersion,
		UpstreamOrigin: origin,
		Package:        pkg,
		ETag:           etag,
		ContentType:    contentType,
		FetchedAt:      time.Now().UTC(),
		Body:           body,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	gz, err := compressGzipFast(raw)
	if err != nil {
		return err
	}
	path := s.packCachePath(packAbbrSubdir, origin, pkg)
	return s.writePackCacheFile(path, gz)
}

func (s *Store) writePackCacheFile(path string, gzBytes []byte) error {
	s.packDiskMu.Lock()
	defer s.packDiskMu.Unlock()

	maxBytes := s.opts.MaxPackumentCacheBytes
	if maxBytes > 0 {
		if int64(len(gzBytes)) > maxBytes {
			return nil
		}
		packRoot := filepath.Join(s.baseDir, packumentsDirName)
		if err := os.MkdirAll(packRoot, dirPerm); err != nil {
			return err
		}
		usagePath := filepath.Join(packRoot, packCacheUsageFile)
		unlockPack, lockErr := acquireFileLock(usagePath)
		if lockErr != nil {
			return lockErr
		}
		var prevSize int64
		if fi, err := os.Stat(path); err == nil {
			prevSize = fi.Size()
		}
		// Disk packument cache is a best-effort conditional revalidation cache
		// (not a security ledger): write atomically without an extra fsync per
		// entry while never exposing partial files to concurrent readers.
		if err := writeFileAtomicNoSync(path, gzBytes, filePerm); err != nil {
			unlockPack()
			return err
		}
		evictErr := s.accountAndEvictPackCacheLocked(usagePath, path, int64(len(gzBytes))-prevSize, maxBytes)
		unlockPack()
		return evictErr
	}

	return writeFileAtomicNoSync(path, gzBytes, filePerm)
}

func (s *Store) accountAndEvictPackCacheLocked(usagePath, keepPath string, delta, maxBytes int64) error {
	total, ops, ok := readFingerprintUsageFile(usagePath)
	if ok {
		total += delta
		if total < 0 {
			total = 0
		}
		ops++
	}
	if !ok || ops >= packCacheReconcileInterval || total > maxBytes {
		scanned, err := s.evictPackCacheLocked(keepPath, maxBytes)
		if err != nil {
			_ = os.Remove(usagePath)
			return err
		}
		writeFingerprintUsageFile(usagePath, scanned, 0)
		return nil
	}
	writeFingerprintUsageFile(usagePath, total, ops)
	return nil
}

func (s *Store) evictPackCacheLocked(keepPath string, maxBytes int64) (int64, error) {
	s.packEvictScans.Add(1)
	root := filepath.Join(s.baseDir, packumentsDirName)
	type entry struct {
		path    string
		size    int64
		modTime time.Time
	}
	var entries []entry
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json.gz") {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		total += info.Size()
		entries = append(entries, entry{path: p, size: info.Size(), modTime: info.ModTime()})
		return nil
	})
	if err != nil {
		return 0, err
	}
	if total <= maxBytes {
		return total, nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].modTime.Equal(entries[j].modTime) {
			return entries[i].modTime.Before(entries[j].modTime)
		}
		return entries[i].path < entries[j].path
	})
	for _, e := range entries {
		if total <= maxBytes {
			break
		}
		if e.path == keepPath {
			continue
		}
		if rmErr := os.Remove(e.path); rmErr == nil {
			total -= e.size
		}
	}
	return total, nil
}

func compressGzipFast(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readGzipFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	data, err := io.ReadAll(io.LimitReader(gr, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("cached packument exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func writeFileAtomicNoSync(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
