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
	"strconv"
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
	maxPackHeaderPeekBytes        int64 = 8 << 10
	// packumentMetaSchemaVersion 2 added the versions' install manifests;
	// entries written before it are refetched.
	packumentMetaSchemaVersion   = 2
	packumentAbbrevSchemaVersion = 1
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
	// Manifest is the 1-based index in CachedPackumentMeta.Manifests of the
	// version's install manifest, or 0 when its entry declares none.
	Manifest int `json:"m,omitempty"`
}

// CachedPackumentMeta persists stripped security metadata for an anonymous
// canonical public packument alongside its upstream ETag and raw upstream size
// so subsequent ephemeral runs can revalidate with conditional `If-None-Match`
// (`304 Not Modified`) while still enforcing the current process's
// MaxPackumentBytes ceiling.
type CachedPackumentMeta struct {
	SchemaVersion  int                      `json:"schema_version"`
	UpstreamOrigin string                   `json:"upstream_origin"`
	Package        string                   `json:"package"`
	ETag           string                   `json:"etag"`
	UpstreamBytes  int64                    `json:"upstream_bytes"`
	FetchedAt      time.Time                `json:"fetched_at"`
	HasTimeMap     bool                     `json:"has_time_map"`
	DistTags       map[string]string        `json:"dist_tags,omitempty"`
	Versions       []CachedPackumentVersion `json:"versions"`
	// Manifests holds the distinct install manifests of Versions, as the
	// proxy encodes them.
	Manifests []json.RawMessage `json:"manifests,omitempty"`
}

// PackumentDiskHeader holds lightweight envelope metadata peeked from the front
// of a gzipped disk packument entry without decompressing its payload body.
type PackumentDiskHeader struct {
	SchemaVersion  int
	UpstreamOrigin string
	Package        string
	ETag           string
	ContentType    string
	UpstreamBytes  int64
	PayloadSize    int64
	FetchedAt      time.Time
}

// Field order in both envelopes is intentional: all scalar header fields appear
// before the large payload field (`meta` / `body`) so PeekPackument*Header can
// validate origin, package, ETag, and size ceilings from <= 8 KiB of the gzip
// stream without decompressing the body.
type cachedMetaEnvelope struct {
	SchemaVersion  int             `json:"schema_version"`
	UpstreamOrigin string          `json:"upstream_origin"`
	Package        string          `json:"package"`
	ETag           string          `json:"etag"`
	UpstreamBytes  int64           `json:"upstream_bytes"`
	PayloadSize    int64           `json:"payload_size"`
	FetchedAt      time.Time       `json:"fetched_at,omitempty"`
	Meta           json.RawMessage `json:"meta"`
}

type cachedAbbrevEnvelope struct {
	SchemaVersion  int       `json:"schema_version"`
	UpstreamOrigin string    `json:"upstream_origin"`
	Package        string    `json:"package"`
	ETag           string    `json:"etag"`
	ContentType    string    `json:"content_type,omitempty"`
	PayloadSize    int64     `json:"payload_size"`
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

// PeekPackumentMetaHeader reads only the small leading envelope header of a
// cached compact security packument without decompressing the version list.
// Returns ok=false if absent, corrupt, mismatched, or if the cached entry's
// original upstream packument size exceeds maxUpstreamBytes (> 0).
func (s *Store) PeekPackumentMetaHeader(origin, pkg string, maxUpstreamBytes int64) (PackumentDiskHeader, bool) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return PackumentDiskHeader{}, false
	}
	path := s.packCachePath(packMetaSubdir, origin, pkg)
	s.packDiskMu.RLock()
	hdr, ok := peekPackumentEnvelopeHeader(path, "meta")
	s.packDiskMu.RUnlock()
	if !ok {
		return PackumentDiskHeader{}, false
	}
	if hdr.SchemaVersion != packumentMetaSchemaVersion ||
		!strings.EqualFold(hdr.UpstreamOrigin, origin) ||
		hdr.Package != pkg ||
		strings.TrimSpace(hdr.ETag) == "" ||
		hdr.UpstreamBytes <= 0 ||
		hdr.PayloadSize <= 0 ||
		hdr.PayloadSize > maxMetaDiskPackumentBytes {
		return PackumentDiskHeader{}, false
	}
	if maxUpstreamBytes > 0 && hdr.UpstreamBytes > maxUpstreamBytes {
		return PackumentDiskHeader{}, false
	}
	return hdr, true
}

// GetPackumentMeta loads a previously stored anonymous public security
// packument entry for (origin, pkg), strictly enforcing both maxUpstreamBytes
// (the current process's MaxPackumentBytes ceiling) and maxDecompressedBytes
// (the caller's admitted memory budget slice) during gzip decompression.
// Returns ErrNotFound if absent, corrupt, or exceeding either ceiling.
func (s *Store) GetPackumentMeta(origin, pkg string, maxUpstreamBytes, maxDecompressedBytes int64) (*CachedPackumentMeta, error) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return nil, ErrNotFound
	}
	limit := maxMetaDiskPackumentBytes
	if maxDecompressedBytes > 0 && maxDecompressedBytes < limit {
		limit = maxDecompressedBytes
	}
	path := s.packCachePath(packMetaSubdir, origin, pkg)
	s.packDiskMu.RLock()
	raw, err := readGzipFileBounded(path, limit+maxPackHeaderPeekBytes)
	s.packDiskMu.RUnlock()
	if err != nil {
		return nil, ErrNotFound
	}
	var env cachedMetaEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, ErrNotFound
	}
	if env.SchemaVersion != packumentMetaSchemaVersion ||
		!strings.EqualFold(env.UpstreamOrigin, origin) ||
		env.Package != pkg ||
		strings.TrimSpace(env.ETag) == "" ||
		env.UpstreamBytes <= 0 ||
		len(env.Meta) == 0 ||
		env.PayloadSize != int64(len(env.Meta)) {
		return nil, ErrNotFound
	}
	if maxUpstreamBytes > 0 && env.UpstreamBytes > maxUpstreamBytes {
		return nil, ErrNotFound
	}
	if maxDecompressedBytes > 0 && int64(len(env.Meta)) > maxDecompressedBytes {
		return nil, ErrNotFound
	}
	var entry CachedPackumentMeta
	if err := json.Unmarshal(env.Meta, &entry); err != nil {
		return nil, ErrNotFound
	}
	if entry.SchemaVersion != packumentMetaSchemaVersion ||
		!strings.EqualFold(entry.UpstreamOrigin, origin) ||
		entry.Package != pkg ||
		strings.TrimSpace(entry.ETag) != strings.TrimSpace(env.ETag) ||
		entry.UpstreamBytes != env.UpstreamBytes {
		return nil, ErrNotFound
	}
	return &entry, nil
}

// PutPackumentMeta atomically stores compact security packument metadata with
// its upstream ETag and original upstream packument byte length for conditional
// revalidation across processes. Only entries with non-empty origin, package,
// ETag, and positive UpstreamBytes are persisted.
func (s *Store) PutPackumentMeta(entry CachedPackumentMeta) error {
	entry.UpstreamOrigin = strings.ToLower(strings.TrimSpace(entry.UpstreamOrigin))
	entry.Package = strings.TrimSpace(entry.Package)
	entry.ETag = strings.TrimSpace(entry.ETag)
	if entry.UpstreamOrigin == "" || entry.Package == "" || entry.ETag == "" || entry.UpstreamBytes <= 0 {
		return nil
	}
	entry.SchemaVersion = packumentMetaSchemaVersion
	if entry.FetchedAt.IsZero() {
		entry.FetchedAt = time.Now().UTC()
	}
	metaJSON, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if int64(len(metaJSON)) > maxMetaDiskPackumentBytes {
		return nil
	}
	env := cachedMetaEnvelope{
		SchemaVersion:  packumentMetaSchemaVersion,
		UpstreamOrigin: entry.UpstreamOrigin,
		Package:        entry.Package,
		ETag:           entry.ETag,
		UpstreamBytes:  entry.UpstreamBytes,
		PayloadSize:    int64(len(metaJSON)),
		FetchedAt:      entry.FetchedAt,
		Meta:           json.RawMessage(metaJSON),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	gz, err := compressGzipFast(raw)
	if err != nil {
		return err
	}
	path := s.packCachePath(packMetaSubdir, entry.UpstreamOrigin, entry.Package)
	return s.writePackCacheFile(path, gz)
}

// PeekPackumentAbbrevHeader reads only the small leading envelope header of a
// cached abbreviated packument without decompressing its body. Returns ok=false
// if absent, corrupt, mismatched, or if the cached body exceeds maxBodyBytes (> 0).
func (s *Store) PeekPackumentAbbrevHeader(origin, pkg string, maxBodyBytes int64) (PackumentDiskHeader, bool) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return PackumentDiskHeader{}, false
	}
	path := s.packCachePath(packAbbrSubdir, origin, pkg)
	s.packDiskMu.RLock()
	hdr, ok := peekPackumentEnvelopeHeader(path, "body")
	s.packDiskMu.RUnlock()
	if !ok {
		return PackumentDiskHeader{}, false
	}
	if hdr.SchemaVersion != packumentAbbrevSchemaVersion ||
		!strings.EqualFold(hdr.UpstreamOrigin, origin) ||
		hdr.Package != pkg ||
		strings.TrimSpace(hdr.ETag) == "" ||
		hdr.PayloadSize <= 0 ||
		hdr.PayloadSize > maxAbbrevDiskPackumentBytes {
		return PackumentDiskHeader{}, false
	}
	if maxBodyBytes > 0 && hdr.PayloadSize > maxBodyBytes {
		return PackumentDiskHeader{}, false
	}
	return hdr, true
}

// GetPackumentAbbrev loads a previously stored anonymous public abbreviated
// packument body and ETag for conditional `If-None-Match` revalidation,
// strictly bounding gzip decompression and body size to maxBodyBytes (> 0).
func (s *Store) GetPackumentAbbrev(origin, pkg string, maxBodyBytes int64) (etag, contentType string, body []byte, ok bool) {
	origin = strings.ToLower(strings.TrimSpace(origin))
	pkg = strings.TrimSpace(pkg)
	if origin == "" || pkg == "" {
		return "", "", nil, false
	}
	limit := maxAbbrevDiskPackumentBytes
	if maxBodyBytes > 0 && maxBodyBytes < limit {
		limit = maxBodyBytes
	}
	path := s.packCachePath(packAbbrSubdir, origin, pkg)
	s.packDiskMu.RLock()
	// Body is base64-encoded inside the JSON envelope (~4/3x expansion).
	raw, err := readGzipFileBounded(path, limit*4/3+maxPackHeaderPeekBytes)
	s.packDiskMu.RUnlock()
	if err != nil {
		return "", "", nil, false
	}
	var env cachedAbbrevEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", "", nil, false
	}
	if env.SchemaVersion != packumentAbbrevSchemaVersion ||
		!strings.EqualFold(env.UpstreamOrigin, origin) ||
		env.Package != pkg ||
		strings.TrimSpace(env.ETag) == "" ||
		len(env.Body) == 0 ||
		env.PayloadSize != int64(len(env.Body)) {
		return "", "", nil, false
	}
	if maxBodyBytes > 0 && int64(len(env.Body)) > maxBodyBytes {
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
		SchemaVersion:  packumentAbbrevSchemaVersion,
		UpstreamOrigin: origin,
		Package:        pkg,
		ETag:           etag,
		ContentType:    contentType,
		PayloadSize:    int64(len(body)),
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

func peekPackumentEnvelopeHeader(path, stopKey string) (PackumentDiskHeader, bool) {
	f, err := os.Open(path)
	if err != nil {
		return PackumentDiskHeader{}, false
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return PackumentDiskHeader{}, false
	}
	defer gr.Close()

	dec := json.NewDecoder(io.LimitReader(gr, maxPackHeaderPeekBytes))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return PackumentDiskHeader{}, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return PackumentDiskHeader{}, false
	}

	var hdr PackumentDiskHeader
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return PackumentDiskHeader{}, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return PackumentDiskHeader{}, false
		}
		if key == stopKey {
			return hdr, true
		}
		valTok, err := dec.Token()
		if err != nil {
			return PackumentDiskHeader{}, false
		}
		switch key {
		case "schema_version":
			if n, ok := tokenInt64(valTok); ok {
				hdr.SchemaVersion = int(n)
			} else {
				return PackumentDiskHeader{}, false
			}
		case "upstream_origin":
			if s, ok := valTok.(string); ok {
				hdr.UpstreamOrigin = s
			} else {
				return PackumentDiskHeader{}, false
			}
		case "package":
			if s, ok := valTok.(string); ok {
				hdr.Package = s
			} else {
				return PackumentDiskHeader{}, false
			}
		case "etag":
			if s, ok := valTok.(string); ok {
				hdr.ETag = s
			} else {
				return PackumentDiskHeader{}, false
			}
		case "content_type":
			if s, ok := valTok.(string); ok {
				hdr.ContentType = s
			} else {
				return PackumentDiskHeader{}, false
			}
		case "upstream_bytes":
			if n, ok := tokenInt64(valTok); ok {
				hdr.UpstreamBytes = n
			} else {
				return PackumentDiskHeader{}, false
			}
		case "payload_size":
			if n, ok := tokenInt64(valTok); ok {
				hdr.PayloadSize = n
			} else {
				return PackumentDiskHeader{}, false
			}
		case "fetched_at":
			if s, ok := valTok.(string); ok {
				if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
					hdr.FetchedAt = ts
				}
			} else if valTok != nil {
				return PackumentDiskHeader{}, false
			}
		default:
			// Scalar optional fields are already consumed by dec.Token();
			// reject unexpected nested containers before stopKey.
			if _, isDelim := valTok.(json.Delim); isDelim {
				return PackumentDiskHeader{}, false
			}
		}
	}
	return PackumentDiskHeader{}, false
}

func tokenInt64(tok json.Token) (int64, bool) {
	num, ok := tok.(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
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
