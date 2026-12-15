// Package store implements a zero-CGO, concurrency-safe Content-Addressed
// Store (CAS) for verified npm tarballs, static fingerprints, latest version
// lookups, human approval records, and append-only audit logs.
package store

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"crypto/subtle"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// ErrNotFound is returned when a requested tarball, fingerprint, approval, or
// index entry does not exist in the store.
var ErrNotFound = errors.New("store: not found")

const (
	tarballsDirName          = "tarballs"
	fingerprintsDirName      = "fingerprints"
	fpCacheUsageFile         = ".cache_usage"
	fpCacheReconcileInterval = 256
	sha512DirName            = "sha512"
	latestIndexFile          = "latest_index.json"
	approvalsFile            = "approvals.json"
	decisionsFile            = "decisions.json"
	auditFile                = "audit.jsonl"

	// Strict owner-only permissions protect approvals, audit logs, and CAS artifacts on shared hosts.
	dirPerm  = 0o700
	filePerm = 0o600

	// DefaultMaxTarballCacheBytes caps cached .tgz disk usage at 1 GiB before LRU eviction.
	DefaultMaxTarballCacheBytes int64 = 1 << 30
	// DefaultMaxFingerprintCacheBytes caps cached fingerprint JSON usage at 256 MiB before LRU eviction.
	DefaultMaxFingerprintCacheBytes int64 = 256 << 20
	// DefaultMaxIndexEntries caps latest_index.json entries at 50,000 before pruning oldest versions.
	DefaultMaxIndexEntries = 50_000
	// DefaultMaxAuditBytes caps active audit.jsonl size at 10 MiB before rotation.
	DefaultMaxAuditBytes int64 = 10 << 20
	// DefaultMaxAuditBackups retains 3 rotated audit log backups (audit.jsonl.1..3).
	DefaultMaxAuditBackups = 3
)

// Options configures CAS tarball/fingerprint disk quotas, index bounds, and audit log rotation.
// Zero values use defaults; negative values disable the corresponding limit.
type Options struct {
	MaxTarballCacheBytes     int64
	MaxFingerprintCacheBytes int64
	MaxPackumentCacheBytes   int64
	MaxIndexEntries          int
	MaxAuditBytes            int64
	MaxAuditBackups          int
	AuditSink                AuditSink
}

func (o Options) withDefaults() Options {
	if o.MaxTarballCacheBytes == 0 {
		o.MaxTarballCacheBytes = DefaultMaxTarballCacheBytes
	}
	if o.MaxFingerprintCacheBytes == 0 {
		o.MaxFingerprintCacheBytes = DefaultMaxFingerprintCacheBytes
	}
	if o.MaxPackumentCacheBytes == 0 {
		o.MaxPackumentCacheBytes = DefaultMaxPackumentCacheBytes
	}
	if o.MaxIndexEntries == 0 {
		o.MaxIndexEntries = DefaultMaxIndexEntries
	}
	if o.MaxAuditBytes == 0 {
		o.MaxAuditBytes = DefaultMaxAuditBytes
	}
	if o.MaxAuditBackups == 0 {
		o.MaxAuditBackups = DefaultMaxAuditBackups
	}
	return o
}

// TarballStats summarizes current CAS tarball disk usage.
type TarballStats struct {
	FileCount  int   `json:"file_count"`
	TotalBytes int64 `json:"total_bytes"`
}

// fileStatStamp tracks the on-disk identity of a small JSON ledger file
// (inode via os.SameFile, byte length, and modification time) so in-memory
// caches stay consistent across processes sharing the same data directory.
type fileStatStamp struct {
	valid  bool
	exists bool
	info   os.FileInfo
}

func (st fileStatStamp) matches(fi os.FileInfo, err error) bool {
	if !st.valid {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return !st.exists
	}
	if err != nil || !st.exists {
		return false
	}
	return os.SameFile(fi, st.info) &&
		fi.Size() == st.info.Size() &&
		fi.ModTime().Equal(st.info.ModTime())
}

type versionSHA struct {
	version string
	sha512  string
}

// Store is a filesystem-backed Content-Addressed Store rooted at baseDir.
// All exported methods are safe for concurrent use with per-subsystem locking.
type Store struct {
	tarballMu  sync.RWMutex
	indexMu    sync.RWMutex
	approvalMu sync.RWMutex
	decisionMu sync.RWMutex
	auditMu    sync.RWMutex
	packDiskMu sync.RWMutex

	cacheSizeKnown bool
	cacheBytes     int64
	auditHeadKnown bool
	auditHeadHash  string
	auditHeadStamp fileStatStamp
	fpEvictScans   atomic.Int64
	packEvictScans atomic.Int64

	auditBatchMu  sync.Mutex
	auditQueue    []*pendingAuditAppend
	auditFlushing bool

	decisionBatchMu  sync.Mutex
	decisionQueue    []*pendingDecisionWrite
	decisionFlushing bool

	// Test-only hooks for deterministic persistence-failure and batching tests
	// (always nil in production).
	testWriteDecisionsHook  func(path string, data []byte, perm os.FileMode) error
	testBeforeDecisionBatch func()
	testAuditSyncHook       func(f *os.File) error
	testBeforeAuditBatch    func()
	testSyncDirHook         func(dir string) error

	// Stat-validated in-memory cache for latest_index.json (guarded by indexMu).
	latestStamp fileStatStamp
	latestCache map[string]string
	latestByPkg map[string][]versionSHA

	// Stat-validated in-memory cache for approvals.json (guarded by approvalMu).
	approvalsStamp fileStatStamp
	approvalsCache map[string]model.ApprovalRecord

	// Stat-validated in-memory cache + per-key encoded JSON cache for
	// decisions.json (guarded by decisionMu).
	decisionsStamp        fileStatStamp
	decisionsCache        map[string]model.DecisionRecord
	decisionsEncoded      map[string][]byte
	decisionsEncodedBytes int
	decisionsMalwareByPkg map[string][]string

	baseDir string
	opts    Options
}

// DefaultDir returns the default ~/.douse directory path. If ~/.douse does not
// exist yet while a legacy ~/.capgate directory exists, it returns ~/.capgate
// so upgraded installations keep their trust ledger, approvals, and malware marks.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("store: resolve home directory: %w", err)
	}
	douseDir := filepath.Join(home, ".douse")
	if _, err := os.Stat(douseDir); err == nil {
		return douseDir, nil
	}
	legacyDir := filepath.Join(home, ".capgate")
	if info, err := os.Stat(legacyDir); err == nil && info.IsDir() {
		return legacyDir, nil
	}
	return douseDir, nil
}

// New initializes a Store at baseDir with default disk quota and audit rotation options.
func New(baseDir string) (*Store, error) {
	return NewWithOptions(baseDir, Options{})
}

// NewWithOptions initializes a Store at baseDir with explicit quota and rotation options.
func NewWithOptions(baseDir string, opts Options) (*Store, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("store: baseDir cannot be empty")
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("store: resolve baseDir: %w", err)
	}

	for _, dir := range []string{
		abs,
		filepath.Join(abs, tarballsDirName, sha512DirName),
		filepath.Join(abs, fingerprintsDirName, sha512DirName),
	} {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return nil, fmt.Errorf("store: create directory %s: %w", dir, err)
		}
		// Best-effort tighten pre-existing directories to owner-only permissions.
		_ = os.Chmod(dir, dirPerm)
	}

	return &Store{
		baseDir: abs,
		opts:    opts.withDefaults(),
	}, nil
}

// BaseDir returns the resolved root directory of the store.
func (s *Store) BaseDir() string {
	return s.baseDir
}

// TarballPath returns the CAS filesystem path for the given SHA-512 hex digest.
func (s *Store) TarballPath(sha512Hex string) (string, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.baseDir, tarballsDirName, sha512DirName, norm[:2], norm+".tgz"), nil
}

// FingerprintPath returns the CAS filesystem path for a fingerprint JSON document.
func (s *Store) FingerprintPath(sha512Hex string) (string, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.baseDir, fingerprintsDirName, sha512DirName, norm[:2], norm+".json"), nil
}

// PutTarball verifies that data matches sha512Hex and atomically persists it
// at tarballs/sha512/<2hex>/<hex>.tgz, enforcing LRU disk quota eviction if configured.
// A file already at that path is kept only if it hashes to sha512Hex, and is
// replaced otherwise.
func (s *Store) PutTarball(sha512Hex string, data []byte) (string, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return "", err
	}
	if err := VerifySHA512Hex(data, norm); err != nil {
		return "", err
	}
	path, err := s.TarballPath(norm)
	if err != nil {
		return "", err
	}

	s.tarballMu.Lock()
	defer s.tarballMu.Unlock()

	oldSize, intact := keepIntactTarballLocked(path, norm)
	if intact {
		return path, nil
	}
	if err := writeFileAtomic(path, data, filePerm); err != nil {
		return "", fmt.Errorf("store: write tarball: %w", err)
	}
	if s.opts.MaxTarballCacheBytes > 0 {
		if !s.cacheSizeKnown {
			if _, total, err := s.scanTarballsLocked(); err == nil {
				s.cacheBytes = total
				s.cacheSizeKnown = true
			}
		} else {
			s.cacheBytes += int64(len(data)) - oldSize
		}
		if !s.cacheSizeKnown || s.cacheBytes > s.opts.MaxTarballCacheBytes {
			if err := s.evictTarballsLocked(path); err != nil {
				return "", fmt.Errorf("store: evict tarballs: %w", err)
			}
		}
	}
	return path, nil
}

// PutTarballFromReader streams r into a temporary CAS file using a bounded
// 32 KiB buffer, verifies its SHA-512 digest matches sha512Hex, and atomically
// commits it to tarballs/sha512/<2hex>/<hex>.tgz with LRU eviction. A file
// already at that path is kept only if it hashes to sha512Hex, and is replaced
// otherwise, so the path never holds bytes that were not verified.
func (s *Store) PutTarballFromReader(sha512Hex string, r io.Reader) (string, int64, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return "", 0, err
	}
	path, err := s.TarballPath(norm)
	if err != nil {
		return "", 0, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return "", 0, fmt.Errorf("store: prepare tarball dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", 0, fmt.Errorf("store: create tarball temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha512.New()
	bufPtr := streamHashBufPool.Get().(*[]byte)
	written, copyErr := io.CopyBuffer(io.MultiWriter(tmp, h), r, *bufPtr)
	streamHashBufPool.Put(bufPtr)
	if copyErr != nil {
		_ = tmp.Close()
		return "", written, fmt.Errorf("store: stream tarball: %w", copyErr)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
		_ = tmp.Close()
		return "", written, fmt.Errorf("%w: sha512 mismatch: got %s, want %s", ErrIntegrityMismatch, actual, norm)
	}
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return "", written, fmt.Errorf("store: chmod tarball: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", written, fmt.Errorf("store: sync tarball: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", written, fmt.Errorf("store: close tarball: %w", err)
	}

	s.tarballMu.Lock()
	defer s.tarballMu.Unlock()

	oldSize, intact := keepIntactTarballLocked(path, norm)
	if intact {
		return path, written, nil
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", written, fmt.Errorf("store: commit tarball: %w", err)
	}
	cleanup = false

	if s.opts.MaxTarballCacheBytes > 0 {
		if !s.cacheSizeKnown {
			if _, total, err := s.scanTarballsLocked(); err == nil {
				s.cacheBytes = total
				s.cacheSizeKnown = true
			}
		} else {
			s.cacheBytes += written - oldSize
		}
		if !s.cacheSizeKnown || s.cacheBytes > s.opts.MaxTarballCacheBytes {
			if err := s.evictTarballsLocked(path); err != nil {
				return "", written, fmt.Errorf("store: evict tarballs: %w", err)
			}
		}
	}
	return path, written, nil
}

// keepIntactTarballLocked reports whether path already holds the archive whose
// SHA-512 is norm, and touches its LRU mtime if so. A file there that does not
// hash to norm, because it was damaged on disk or written by something other
// than the store, is reported with its size, so that the caller replaces it
// with the verified archive and keeps the cache size right. Callers hold
// tarballMu for writing.
func keepIntactTarballLocked(path, norm string) (size int64, intact bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	size = fi.Size()
	f, err := os.Open(path)
	if err != nil {
		return size, false
	}
	got, _, err := SHA512HexReader(f)
	_ = f.Close()
	if err != nil || subtle.ConstantTimeCompare([]byte(got), []byte(norm)) != 1 {
		return size, false
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now)
	return size, true
}

// RemoveTarballIfDamaged deletes the cached archive for sha512Hex if its bytes
// no longer hash to sha512Hex, so that the next request fetches, inspects and
// stores it again instead of failing on the damaged copy. It reports whether
// it deleted the file, and leaves an intact or missing file as it is.
func (s *Store) RemoveTarballIfDamaged(sha512Hex string) (bool, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return false, err
	}
	path, err := s.TarballPath(norm)
	if err != nil {
		return false, err
	}

	s.tarballMu.Lock()
	defer s.tarballMu.Unlock()

	size, intact := keepIntactTarballLocked(path, norm)
	if intact {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("store: remove damaged tarball: %w", err)
	}
	if s.cacheSizeKnown {
		s.cacheBytes = max(s.cacheBytes-size, 0)
	}
	return true, nil
}

// OpenTarball opens the cached .tgz file for sha512Hex for bounded streaming
// without loading the entire archive into memory, returning the open file handle
// and its byte size. The caller must close the returned *os.File and verify
// integrity when serving untrusted/revalidated artifacts.
func (s *Store) OpenTarball(sha512Hex string) (*os.File, int64, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return nil, 0, err
	}
	path, err := s.TarballPath(norm)
	if err != nil {
		return nil, 0, err
	}

	s.tarballMu.RLock()
	f, err := os.Open(path)
	var size int64
	if err == nil {
		var fi os.FileInfo
		fi, err = f.Stat()
		if err == nil {
			size = fi.Size()
			now := time.Now()
			_ = os.Chtimes(path, now, now)
		} else {
			_ = f.Close()
		}
	}
	s.tarballMu.RUnlock()

	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, fmt.Errorf("store: open tarball: %w", err)
	}
	return f, size, nil
}

// GetTarball retrieves the raw .tgz bytes for sha512Hex, verifies its SHA-512
// integrity against disk corruption/tampering, and updates its LRU mtime.
func (s *Store) GetTarball(sha512Hex string) ([]byte, error) {
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return nil, err
	}
	path, err := s.TarballPath(norm)
	if err != nil {
		return nil, err
	}

	s.tarballMu.RLock()
	data, err := os.ReadFile(path)
	if err == nil {
		now := time.Now()
		_ = os.Chtimes(path, now, now)
	}
	s.tarballMu.RUnlock()

	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read tarball: %w", err)
	}
	if err := VerifySHA512Hex(data, norm); err != nil {
		return nil, err
	}
	return data, nil
}

// CacheStats returns the file count and total byte size of cached CAS tarballs.
func (s *Store) CacheStats() (TarballStats, error) {
	s.tarballMu.RLock()
	defer s.tarballMu.RUnlock()

	entries, total, err := s.scanTarballsLocked()
	if err != nil {
		return TarballStats{}, err
	}
	return TarballStats{
		FileCount:  len(entries),
		TotalBytes: total,
	}, nil
}

type cachedTarballEntry struct {
	path    string
	size    int64
	modTime time.Time
}

func (s *Store) scanTarballsLocked() ([]cachedTarballEntry, int64, error) {
	root := filepath.Join(s.baseDir, tarballsDirName, sha512DirName)
	var entries []cachedTarballEntry
	var total int64

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".tgz") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		entries = append(entries, cachedTarballEntry{
			path:    p,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		total += info.Size()
		return nil
	})
	return entries, total, err
}

func (s *Store) evictTarballsLocked(keepPath string) error {
	entries, total, err := s.scanTarballsLocked()
	if err != nil {
		return err
	}
	if total <= s.opts.MaxTarballCacheBytes {
		s.cacheBytes = total
		s.cacheSizeKnown = true
		return nil
	}

	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].modTime.Equal(entries[j].modTime) {
			return entries[i].modTime.Before(entries[j].modTime)
		}
		return entries[i].path < entries[j].path
	})

	for _, e := range entries {
		if total <= s.opts.MaxTarballCacheBytes {
			break
		}
		if e.path == keepPath {
			continue
		}
		if err := os.Remove(e.path); err == nil || errors.Is(err, os.ErrNotExist) {
			total -= e.size
		}
	}
	s.cacheBytes = total
	s.cacheSizeKnown = true
	return nil
}

// HasTarball reports whether a tarball for sha512Hex exists in the CAS.
func (s *Store) HasTarball(sha512Hex string) (bool, error) {
	path, err := s.TarballPath(sha512Hex)
	if err != nil {
		return false, err
	}

	s.tarballMu.RLock()
	defer s.tarballMu.RUnlock()

	_, err = os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// PutFingerprint atomically persists fp at fingerprints/sha512/<2hex>/<hex>.json
// and records pkg@version -> sha512 in latest_index.json when Package and Version are set.
func (s *Store) PutFingerprint(fp model.Fingerprint) error {
	norm, err := normalizeSHA512Hex(fp.SHA512)
	if err != nil {
		return err
	}
	fp.SHA512 = norm
	if fp.AnalyzedAt.IsZero() {
		fp.AnalyzedAt = time.Now().UTC()
	}

	path, err := s.FingerprintPath(norm)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(fp)
	if err != nil {
		return fmt.Errorf("store: marshal fingerprint: %w", err)
	}

	s.indexMu.Lock()
	defer s.indexMu.Unlock()

	if s.opts.MaxFingerprintCacheBytes > 0 {
		usagePath := filepath.Join(s.baseDir, fingerprintsDirName, fpCacheUsageFile)
		unlockFP, lockErr := acquireFileLock(usagePath)
		if lockErr != nil {
			return fmt.Errorf("store: lock fingerprint cache: %w", lockErr)
		}
		var prevSize int64
		if fi, statErr := os.Stat(path); statErr == nil {
			prevSize = fi.Size()
		}
		if err := writeFileAtomic(path, encoded, filePerm); err != nil {
			unlockFP()
			return fmt.Errorf("store: write fingerprint: %w", err)
		}
		evictErr := s.accountAndEvictFingerprintsLocked(usagePath, path, int64(len(encoded))-prevSize)
		unlockFP()
		if evictErr != nil {
			return fmt.Errorf("store: evict fingerprints: %w", evictErr)
		}
	} else {
		if err := writeFileAtomic(path, encoded, filePerm); err != nil {
			return fmt.Errorf("store: write fingerprint: %w", err)
		}
	}

	if fp.Package != "" && fp.Version != "" {
		if err := s.setLatestLocked(fp.Package, fp.Version, norm); err != nil {
			return err
		}
	}
	return nil
}

func readFingerprintUsageFile(path string) (int64, int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return 0, 0, false
	}
	total, err1 := strconv.ParseInt(fields[0], 10, 64)
	ops, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || total < 0 || ops < 0 {
		return 0, 0, false
	}
	return total, ops, true
}

func writeFingerprintUsageFile(path string, total int64, ops int) {
	if total < 0 {
		total = 0
	}
	if ops < 0 {
		ops = 0
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, filePerm)
	if err != nil {
		_ = os.Remove(path)
		return
	}
	_, writeErr := fmt.Fprintf(f, "%d %d\n", total, ops)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
	}
}

func (s *Store) accountAndEvictFingerprintsLocked(usagePath, keepPath string, delta int64) error {
	total, ops, ok := readFingerprintUsageFile(usagePath)
	if ok {
		total += delta
		if total < 0 {
			total = 0
		}
		ops++
	}
	if !ok || ops >= fpCacheReconcileInterval || total > s.opts.MaxFingerprintCacheBytes {
		scanned, err := s.evictFingerprintsLocked(keepPath)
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

func (s *Store) evictFingerprintsLocked(keepPath string) (int64, error) {
	s.fpEvictScans.Add(1)
	root := filepath.Join(s.baseDir, fingerprintsDirName, sha512DirName)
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
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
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
	if total <= s.opts.MaxFingerprintCacheBytes {
		return total, nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].modTime.Equal(entries[j].modTime) {
			return entries[i].modTime.Before(entries[j].modTime)
		}
		return entries[i].path < entries[j].path
	})
	for _, e := range entries {
		if total <= s.opts.MaxFingerprintCacheBytes {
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

// GetFingerprint loads the stored Fingerprint for sha512Hex.
func (s *Store) GetFingerprint(sha512Hex string) (*model.Fingerprint, error) {
	path, err := s.FingerprintPath(sha512Hex)
	if err != nil {
		return nil, err
	}

	s.indexMu.RLock()
	defer s.indexMu.RUnlock()

	return s.readFingerprintLocked(path)
}

// HasFingerprint reports whether a fingerprint for sha512Hex exists in the CAS.
func (s *Store) HasFingerprint(sha512Hex string) (bool, error) {
	path, err := s.FingerprintPath(sha512Hex)
	if err != nil {
		return false, err
	}

	s.indexMu.RLock()
	defer s.indexMu.RUnlock()

	_, err = os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) readFingerprintLocked(path string) (*model.Fingerprint, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read fingerprint: %w", err)
	}
	var fp model.Fingerprint
	if err := json.Unmarshal(data, &fp); err != nil {
		return nil, fmt.Errorf("store: decode fingerprint: %w", err)
	}
	return &fp, nil
}

// SetLatest records pkg@version -> sha512Hex in latest_index.json.
func (s *Store) SetLatest(pkg, version, sha512Hex string) error {
	if strings.TrimSpace(pkg) == "" || strings.TrimSpace(version) == "" {
		return errors.New("store: package and version are required")
	}
	norm, err := normalizeSHA512Hex(sha512Hex)
	if err != nil {
		return err
	}

	s.indexMu.Lock()
	defer s.indexMu.Unlock()

	return s.setLatestLocked(pkg, version, norm)
}

func (s *Store) setLatestLocked(pkg, version, sha512Hex string) error {
	targetPath := filepath.Join(s.baseDir, latestIndexFile)
	unlock, err := acquireFileLock(targetPath)
	if err != nil {
		return err
	}
	defer unlock()

	idx, err := s.ensureLatestIndexLoadedLocked(targetPath)
	if err != nil {
		return err
	}
	keepKey := pkgVersionKey(pkg, version)
	if existing, ok := idx[keepKey]; ok && existing == sha512Hex && (s.opts.MaxIndexEntries <= 0 || len(idx) <= s.opts.MaxIndexEntries) {
		return nil
	}
	idx[keepKey] = sha512Hex
	pruned := false
	if s.opts.MaxIndexEntries > 0 && len(idx) > s.opts.MaxIndexEntries {
		pruneIndexEntries(idx, s.opts.MaxIndexEntries, keepKey)
		pruned = true
	}
	encoded, err := json.Marshal(idx)
	if err != nil {
		s.invalidateLatestCacheLocked()
		return fmt.Errorf("store: marshal latest index: %w", err)
	}
	if err := writeFileAtomic(targetPath, encoded, filePerm); err != nil {
		s.invalidateLatestCacheLocked()
		return fmt.Errorf("store: write latest index: %w", err)
	}
	if pruned {
		s.latestByPkg = buildLatestByPkg(idx)
	} else {
		s.updateLatestByPkgLocked(pkg, version, sha512Hex)
	}
	if fi, statErr := os.Stat(targetPath); statErr == nil {
		s.latestStamp = fileStatStamp{valid: true, exists: true, info: fi}
	} else {
		s.latestStamp = fileStatStamp{}
	}
	return nil
}

func (s *Store) invalidateLatestCacheLocked() {
	s.latestStamp = fileStatStamp{}
	s.latestCache = nil
	s.latestByPkg = nil
}

func splitPkgVersionKey(k string) (pkg, ver string, ok bool) {
	at := strings.LastIndexByte(k, '@')
	if at <= 0 || at+1 >= len(k) {
		return "", "", false
	}
	return k[:at], k[at+1:], true
}

func buildLatestByPkg(idx map[string]string) map[string][]versionSHA {
	byPkg := make(map[string][]versionSHA, len(idx))
	for k, sha := range idx {
		if pkg, ver, ok := splitPkgVersionKey(k); ok {
			byPkg[pkg] = append(byPkg[pkg], versionSHA{version: ver, sha512: sha})
		}
	}
	return byPkg
}

func (s *Store) updateLatestByPkgLocked(pkg, version, sha512Hex string) {
	if s.latestByPkg == nil {
		s.latestByPkg = make(map[string][]versionSHA, 8)
	}
	list := s.latestByPkg[pkg]
	for i := range list {
		if list[i].version == version {
			list[i].sha512 = sha512Hex
			return
		}
	}
	s.latestByPkg[pkg] = append(list, versionSHA{version: version, sha512: sha512Hex})
}

func (s *Store) ensureLatestIndexLoadedLocked(path string) (map[string]string, error) {
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("store: stat latest index: %w", statErr)
	}
	if s.latestStamp.matches(fi, statErr) {
		if s.latestCache == nil {
			s.latestCache = make(map[string]string)
			s.latestByPkg = make(map[string][]versionSHA)
		}
		return s.latestCache, nil
	}
	if errors.Is(statErr, os.ErrNotExist) {
		s.latestCache = make(map[string]string)
		s.latestByPkg = make(map[string][]versionSHA)
		s.latestStamp = fileStatStamp{valid: true, exists: false}
		return s.latestCache, nil
	}
	idx, err := s.readLatestIndexFromDisk(path)
	if err != nil {
		return nil, err
	}
	s.latestCache = idx
	s.latestByPkg = buildLatestByPkg(idx)
	s.latestStamp = fileStatStamp{valid: true, exists: true, info: fi}
	return idx, nil
}

func (s *Store) withLatestIndexRead(fn func(idx map[string]string, byPkg map[string][]versionSHA)) error {
	path := filepath.Join(s.baseDir, latestIndexFile)
	s.indexMu.RLock()
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		s.indexMu.RUnlock()
		return fmt.Errorf("store: stat latest index: %w", statErr)
	}
	if s.latestStamp.matches(fi, statErr) {
		fn(s.latestCache, s.latestByPkg)
		s.indexMu.RUnlock()
		return nil
	}
	s.indexMu.RUnlock()

	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	idx, err := s.ensureLatestIndexLoadedLocked(path)
	if err != nil {
		return err
	}
	fn(idx, s.latestByPkg)
	return nil
}

func pruneIndexEntries(idx map[string]string, maxEntries int, keepKey string) {
	if len(idx) <= maxEntries {
		return
	}
	keys := make([]string, 0, len(idx))
	for k := range idx {
		if k != keepKey {
			keys = append(keys, k)
		}
	}
	// Deterministic eviction of oldest lexicographic/semver keys while retaining keepKey.
	sort.Strings(keys)
	toDrop := len(idx) - maxEntries
	for i := 0; i < toDrop && i < len(keys); i++ {
		delete(idx, keys[i])
	}
}

// GetVersionSHA512 looks up the SHA-512 hex digest for pkg@version in latest_index.json.
func (s *Store) GetVersionSHA512(pkg, version string) (string, error) {
	var hash string
	var ok bool
	err := s.withLatestIndexRead(func(idx map[string]string, _ map[string][]versionSHA) {
		hash, ok = idx[pkgVersionKey(pkg, version)]
	})
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotFound
	}
	return hash, nil
}

// GetPrevFingerprint finds the most recent strictly older previously indexed
// version of pkg (compareSemver(ver, currentVersion) < 0) excluding any version
// marked QUARANTINED or REVOKED in the durable decision ledger.
func (s *Store) GetPrevFingerprint(pkg, currentVersion string) (*model.Fingerprint, error) {
	return s.getPrevFingerprint(pkg, currentVersion, false, nil)
}

// GetTrustedPrevFingerprint finds the most recent strictly older version of pkg
// whose durable trust state is explicitly ADMITTED or APPROVED. Versions that
// were only OBSERVED, QUARANTINED, or REVOKED are never returned as baselines.
// When accept is not nil, versions whose decision record and fingerprint it
// rejects are skipped too, and the search moves on to older versions.
func (s *Store) GetTrustedPrevFingerprint(pkg, currentVersion string, accept func(model.DecisionRecord, *model.Fingerprint) bool) (*model.Fingerprint, error) {
	return s.getPrevFingerprint(pkg, currentVersion, true, accept)
}

func (s *Store) getPrevFingerprint(pkg, currentVersion string, requireTrusted bool, accept func(model.DecisionRecord, *model.Fingerprint) bool) (*model.Fingerprint, error) {
	var pkgVersions []versionSHA
	if err := s.withLatestIndexRead(func(_ map[string]string, byPkg map[string][]versionSHA) {
		if list := byPkg[pkg]; len(list) > 0 {
			pkgVersions = make([]versionSHA, len(list))
			copy(pkgVersions, list)
		}
	}); err != nil {
		return nil, err
	}
	if len(pkgVersions) == 0 {
		return nil, ErrNotFound
	}

	type candidate struct {
		version string
		sha512  string
		rec     model.DecisionRecord
	}
	var matches []candidate
	if err := s.withDecisionsRead(func(decisions map[string]model.DecisionRecord, _ map[string][]string) {
		for _, item := range pkgVersions {
			if item.version == "" || item.version == currentVersion {
				continue
			}
			// CG-02: Predecessor must be strictly older than currentVersion.
			if currentVersion != "" && compareSemver(item.version, currentVersion) >= 0 {
				continue
			}
			k := pkgVersionKey(pkg, item.version)
			rec, ok := decisions[k]
			if ok {
				// A version with an OSV malware advisory on record never serves
				// as a baseline, whatever its state says.
				if rec.State.IsDisallowedBaseline() || rec.HasMalwareAdvisory() {
					continue
				}
				if requireTrusted && !rec.State.IsTrustedBaseline() {
					continue
				}
				rec = cloneDecisionRecord(rec)
			} else if requireTrusted {
				continue
			}
			matches = append(matches, candidate{version: item.version, sha512: item.sha512, rec: rec})
		}
	}); err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, ErrNotFound
	}

	sort.Slice(matches, func(i, j int) bool {
		return compareSemver(matches[i].version, matches[j].version) > 0
	})

	for _, m := range matches {
		path, err := s.FingerprintPath(m.sha512)
		if err != nil {
			continue
		}
		fp, err := s.readFingerprintLocked(path)
		if err == nil {
			if accept != nil && !accept(m.rec, fp) {
				continue
			}
			return fp, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return nil, ErrNotFound
}

func (s *Store) loadLatestIndexLocked() (map[string]string, error) {
	return s.readLatestIndexFromDisk(filepath.Join(s.baseDir, latestIndexFile))
}

func (s *Store) readLatestIndexFromDisk(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]string), nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read latest index: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]string), nil
	}
	var idx map[string]string
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("store: decode latest index: %w", err)
	}
	if idx == nil {
		idx = make(map[string]string)
	}
	return idx, nil
}

func cloneApprovalRecord(rec model.ApprovalRecord) model.ApprovalRecord {
	if rec.ExpiresAt != nil {
		t := *rec.ExpiresAt
		rec.ExpiresAt = &t
	}
	return rec
}

// PutApproval atomically persists an ApprovalRecord in approvals.json.
func (s *Store) PutApproval(rec model.ApprovalRecord) error {
	if strings.TrimSpace(rec.Package) == "" || strings.TrimSpace(rec.Version) == "" {
		return errors.New("store: approval package and version are required")
	}
	norm, err := normalizeSHA512Hex(rec.SHA512)
	if err != nil {
		return err
	}
	rec = cloneApprovalRecord(rec)
	rec.SHA512 = norm
	if rec.ApprovedAt.IsZero() {
		rec.ApprovedAt = time.Now().UTC()
	}

	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()

	targetPath := filepath.Join(s.baseDir, approvalsFile)
	unlock, err := acquireFileLock(targetPath)
	if err != nil {
		return err
	}
	defer unlock()

	approvals, err := s.ensureApprovalsLoadedLocked(targetPath)
	if err != nil {
		return err
	}
	approvals[pkgVersionKey(rec.Package, rec.Version)] = cloneApprovalRecord(rec)

	encoded, err := json.Marshal(approvals)
	if err != nil {
		s.invalidateApprovalsCacheLocked()
		return fmt.Errorf("store: marshal approvals: %w", err)
	}
	if err := s.writeFileDurable(targetPath, encoded, filePerm); err != nil {
		s.invalidateApprovalsCacheLocked()
		return fmt.Errorf("store: write approvals: %w", err)
	}
	if fi, statErr := os.Stat(targetPath); statErr == nil {
		s.approvalsStamp = fileStatStamp{valid: true, exists: true, info: fi}
	} else {
		s.approvalsStamp = fileStatStamp{}
	}
	return nil
}

// GetApproval returns the stored ApprovalRecord for pkg@version, or ErrNotFound.
func (s *Store) GetApproval(pkg, version string) (*model.ApprovalRecord, error) {
	var rec model.ApprovalRecord
	var ok bool
	err := s.withApprovalsRead(func(approvals map[string]model.ApprovalRecord) {
		if found, exists := approvals[pkgVersionKey(pkg, version)]; exists {
			rec = cloneApprovalRecord(found)
			ok = true
		}
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return &rec, nil
}

// DeleteApproval removes any approval for pkg@version atomically.
func (s *Store) DeleteApproval(pkg, version string) error {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()

	targetPath := filepath.Join(s.baseDir, approvalsFile)
	unlock, err := acquireFileLock(targetPath)
	if err != nil {
		return err
	}
	defer unlock()

	approvals, err := s.ensureApprovalsLoadedLocked(targetPath)
	if err != nil {
		return err
	}
	key := pkgVersionKey(pkg, version)
	if _, ok := approvals[key]; !ok {
		return ErrNotFound
	}
	delete(approvals, key)

	encoded, err := json.Marshal(approvals)
	if err != nil {
		s.invalidateApprovalsCacheLocked()
		return fmt.Errorf("store: marshal approvals: %w", err)
	}
	if err := s.writeFileDurable(targetPath, encoded, filePerm); err != nil {
		s.invalidateApprovalsCacheLocked()
		return fmt.Errorf("store: write approvals: %w", err)
	}
	if fi, statErr := os.Stat(targetPath); statErr == nil {
		s.approvalsStamp = fileStatStamp{valid: true, exists: true, info: fi}
	} else {
		s.approvalsStamp = fileStatStamp{}
	}
	return nil
}

// ListApprovals returns all stored approval records sorted by package and version.
func (s *Store) ListApprovals() ([]model.ApprovalRecord, error) {
	var out []model.ApprovalRecord
	err := s.withApprovalsRead(func(approvals map[string]model.ApprovalRecord) {
		out = make([]model.ApprovalRecord, 0, len(approvals))
		for _, rec := range approvals {
			out = append(out, cloneApprovalRecord(rec))
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

func (s *Store) invalidateApprovalsCacheLocked() {
	s.approvalsStamp = fileStatStamp{}
	s.approvalsCache = nil
}

func (s *Store) ensureApprovalsLoadedLocked(path string) (map[string]model.ApprovalRecord, error) {
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("store: stat approvals: %w", statErr)
	}
	if s.approvalsStamp.matches(fi, statErr) {
		if s.approvalsCache == nil {
			s.approvalsCache = make(map[string]model.ApprovalRecord)
		}
		return s.approvalsCache, nil
	}
	if errors.Is(statErr, os.ErrNotExist) {
		s.approvalsCache = make(map[string]model.ApprovalRecord)
		s.approvalsStamp = fileStatStamp{valid: true, exists: false}
		return s.approvalsCache, nil
	}
	approvals, err := s.readApprovalsFromDisk(path)
	if err != nil {
		return nil, err
	}
	s.approvalsCache = approvals
	s.approvalsStamp = fileStatStamp{valid: true, exists: true, info: fi}
	return approvals, nil
}

func (s *Store) withApprovalsRead(fn func(approvals map[string]model.ApprovalRecord)) error {
	path := filepath.Join(s.baseDir, approvalsFile)
	s.approvalMu.RLock()
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		s.approvalMu.RUnlock()
		return fmt.Errorf("store: stat approvals: %w", statErr)
	}
	if s.approvalsStamp.matches(fi, statErr) {
		fn(s.approvalsCache)
		s.approvalMu.RUnlock()
		return nil
	}
	s.approvalMu.RUnlock()

	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	approvals, err := s.ensureApprovalsLoadedLocked(path)
	if err != nil {
		return err
	}
	fn(approvals)
	return nil
}

func (s *Store) readApprovalsFromDisk(path string) (map[string]model.ApprovalRecord, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]model.ApprovalRecord), nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read approvals: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]model.ApprovalRecord), nil
	}
	var approvals map[string]model.ApprovalRecord
	if err := json.Unmarshal(data, &approvals); err != nil {
		return nil, fmt.Errorf("store: decode approvals: %w", err)
	}
	if approvals == nil {
		approvals = make(map[string]model.ApprovalRecord)
	}
	return approvals, nil
}

// AuditSinkStats returns delivery statistics for the configured external audit
// sink, or zero values when no sink is attached.
func (s *Store) AuditSinkStats() AuditSinkStats {
	if s.opts.AuditSink == nil {
		return AuditSinkStats{}
	}
	return s.opts.AuditSink.Stats()
}

type pendingAuditAppend struct {
	ev   model.AuditEvent
	done chan error
}

// AppendAudit appends a single AuditEvent as a hash-chained JSON line to
// audit.jsonl, rotating the log file when MaxAuditBytes would be exceeded.
// The event's text and lists are cut first, so its line is at most
// MaxAuditLineBytes long (see encodeAuditLine).
// Concurrent callers within the same Store coalesce into a single leader-driven
// cross-process-locked batch write + fsync; no caller returns until its own
// hash-chained record is durably synced to disk.
func (s *Store) AppendAudit(ev model.AuditEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	req := &pendingAuditAppend{
		ev:   ev,
		done: make(chan error, 1),
	}
	s.auditBatchMu.Lock()
	s.auditQueue = append(s.auditQueue, req)
	if s.auditFlushing {
		s.auditBatchMu.Unlock()
		return <-req.done
	}
	s.auditFlushing = true
	s.auditBatchMu.Unlock()

	for {
		s.auditBatchMu.Lock()
		if len(s.auditQueue) == 0 {
			s.auditFlushing = false
			s.auditBatchMu.Unlock()
			break
		}
		hook := s.testBeforeAuditBatch
		s.auditBatchMu.Unlock()
		if hook != nil {
			hook()
		}
		s.auditBatchMu.Lock()
		if len(s.auditQueue) == 0 {
			s.auditFlushing = false
			s.auditBatchMu.Unlock()
			break
		}
		batch := s.auditQueue
		s.auditQueue = nil
		s.auditBatchMu.Unlock()

		errs := s.appendAuditBatch(batch)
		for i, item := range batch {
			item.done <- errs[i]
		}
	}
	return <-req.done
}

func (s *Store) appendAuditBatch(batch []*pendingAuditAppend) []error {
	errs := make([]error, len(batch))

	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	path := filepath.Join(s.baseDir, auditFile)
	unlock, err := acquireFileLock(path)
	if err != nil {
		lockErr := fmt.Errorf("store: lock audit log: %w", err)
		for i := range errs {
			errs[i] = lockErr
		}
		return errs
	}
	defer unlock()

	// Validate the cached chain head against on-disk metadata under the
	// cross-process lock so another douse sharing baseDir always invalidates
	// our head hash, while single-process bursts avoid repeated tail parses.
	fi, statErr := os.Stat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		s.auditHeadKnown = false
		s.auditHeadStamp = fileStatStamp{}
		wrapped := fmt.Errorf("store: stat audit log: %w", statErr)
		for i := range errs {
			errs[i] = wrapped
		}
		return errs
	}
	var headHash string
	var curSize int64
	var needsLineBreak bool
	if s.auditHeadKnown && s.auditHeadStamp.matches(fi, statErr) {
		headHash = s.auditHeadHash
		if statErr == nil && fi != nil {
			curSize = fi.Size()
		}
	} else {
		// CG-05: Fail closed on any audit log read/parse error instead of silently
		// resetting to genesisAuditHash.
		headHash, err = s.loadAuditHeadHashLocked()
		if err == nil {
			needsLineBreak, err = auditFileNeedsLineBreak(path)
		}
		if err != nil {
			s.auditHeadKnown = false
			s.auditHeadStamp = fileStatStamp{}
			loadErr := fmt.Errorf("store: load audit head hash: %w", err)
			for i := range errs {
				errs[i] = loadErr
			}
			return errs
		}
		if statErr == nil && fi != nil {
			curSize = fi.Size()
		}
	}

	var buf bytes.Buffer
	var pendingEvents []model.AuditEvent
	var pendingIdx []int
	if needsLineBreak {
		// The last event is complete but a write cut short before its line
		// break; end its line before the next one.
		buf.WriteByte('\n')
	}

	flushSegment := func() error {
		if buf.Len() == 0 {
			return nil
		}
		f, openErr := s.openAuditForAppend(path)
		if openErr != nil {
			s.auditHeadKnown = false
			s.auditHeadStamp = fileStatStamp{}
			return fmt.Errorf("store: open audit log: %w", openErr)
		}
		statBefore, statBeforeErr := f.Stat()
		_, writeErr := f.Write(buf.Bytes())
		var syncErr error
		if writeErr == nil {
			if hook := s.testAuditSyncHook; hook != nil {
				syncErr = hook(f)
			} else {
				syncErr = f.Sync()
			}
		}
		if (writeErr != nil || syncErr != nil) && statBeforeErr == nil {
			// Take back what this batch wrote: its callers get an error, and
			// a line cut short would otherwise stop every later append until
			// the log is repaired. If this fails too, RepairAuditTail can
			// still remove an incomplete line. A handle opened to append
			// cannot truncate on Windows, so truncate by path.
			if os.Truncate(path, statBefore.Size()) == nil {
				_ = f.Sync()
			}
		}
		statAfter, statAfterErr := f.Stat()
		closeErr := f.Close()
		if writeErr != nil {
			s.auditHeadKnown = false
			s.auditHeadStamp = fileStatStamp{}
			return fmt.Errorf("store: write audit event: %w", writeErr)
		}
		if syncErr != nil {
			s.auditHeadKnown = false
			s.auditHeadStamp = fileStatStamp{}
			return fmt.Errorf("store: sync audit log: %w", syncErr)
		}
		if closeErr != nil {
			s.auditHeadKnown = false
			s.auditHeadStamp = fileStatStamp{}
			return fmt.Errorf("store: close audit log: %w", closeErr)
		}
		curSize += int64(buf.Len())
		s.auditHeadHash = headHash
		s.auditHeadKnown = true
		if statAfterErr == nil {
			s.auditHeadStamp = fileStatStamp{valid: true, exists: true, info: statAfter}
			curSize = statAfter.Size()
		} else {
			s.auditHeadStamp = fileStatStamp{}
		}
		// Enqueue while auditMu is still held so concurrent in-process writers
		// preserve exact prev_hash -> entry_hash FIFO order. AuditSink.Enqueue is
		// strictly non-blocking (bounded channel drop-on-full), so lock hold time
		// is unaffected by remote collector latency.
		if s.opts.AuditSink != nil {
			for _, ev := range pendingEvents {
				s.opts.AuditSink.Enqueue(ev)
			}
		}
		buf.Reset()
		pendingEvents = pendingEvents[:0]
		pendingIdx = pendingIdx[:0]
		return nil
	}

	for i, item := range batch {
		ev, line, encErr := encodeAuditLine(item.ev, headHash)
		if encErr != nil {
			errs[i] = encErr
			continue
		}

		if s.opts.MaxAuditBytes > 0 && curSize+int64(buf.Len())+int64(len(line)) > s.opts.MaxAuditBytes && (curSize > 0 || buf.Len() > 0) {
			if flushErr := flushSegment(); flushErr != nil {
				for _, idx := range pendingIdx {
					errs[idx] = flushErr
				}
				for j := i; j < len(batch); j++ {
					errs[j] = flushErr
				}
				return errs
			}
			record, rotErr := s.rotateAuditLocked(path)
			if rotErr != nil {
				s.auditHeadKnown = false
				s.auditHeadStamp = fileStatStamp{}
				wrapped := fmt.Errorf("store: rotate audit log: %w", rotErr)
				for j := i; j < len(batch); j++ {
					errs[j] = wrapped
				}
				return errs
			}
			curSize = 0
			if record != nil {
				// Put the deletion on record first in the new log, chained
				// like any event, then chain this event to the record.
				recEv, recLine, recErr := encodeAuditLine(*record, headHash)
				if recErr == nil {
					ev, line, recErr = encodeAuditLine(item.ev, recEv.EntryHash)
				}
				if recErr != nil {
					s.auditHeadKnown = false
					s.auditHeadStamp = fileStatStamp{}
					for j := i; j < len(batch); j++ {
						errs[j] = recErr
					}
					return errs
				}
				buf.Write(recLine)
				headHash = recEv.EntryHash
				pendingEvents = append(pendingEvents, recEv)
			}
		}

		buf.Write(line)
		headHash = ev.EntryHash
		pendingEvents = append(pendingEvents, ev)
		pendingIdx = append(pendingIdx, i)
	}

	if flushErr := flushSegment(); flushErr != nil {
		for _, idx := range pendingIdx {
			errs[idx] = flushErr
		}
	}
	return errs
}

// encodeAuditLine cuts ev to the audit bounds, chains it to prevHash and
// returns the event as written with its line, newline included, which is at
// most MaxAuditLineBytes long. The first bounds leave the events of ordinary
// packages as they are; the final ones apply only to an event whose line is
// still too long after them.
func encodeAuditLine(ev model.AuditEvent, prevHash string) (model.AuditEvent, []byte, error) {
	for _, bounds := range []auditBounds{auditBoundsFirst, auditBoundsFinal} {
		out := boundAuditEvent(ev, bounds)
		out.PrevHash = prevHash
		entryHash, err := computeAuditEntryHash(out)
		if err != nil {
			return model.AuditEvent{}, nil, fmt.Errorf("store: hash audit event: %w", err)
		}
		out.EntryHash = entryHash
		line, err := json.Marshal(out)
		if err != nil {
			return model.AuditEvent{}, nil, fmt.Errorf("store: marshal audit event: %w", err)
		}
		if len(line) < MaxAuditLineBytes {
			return out, append(line, '\n'), nil
		}
	}
	return model.AuditEvent{}, nil, fmt.Errorf("store: audit event does not fit in %d bytes", MaxAuditLineBytes)
}

// loadAuditHeadHashLocked reads only the last non-empty JSON line from the
// active audit.jsonl (or its immediate .1 backup right after rotation) in O(1)
// time instead of parsing the entire retained audit history (CG-10), while
// failing closed on any I/O or JSON corruption error (CG-05).
func (s *Store) loadAuditHeadHashLocked() (string, error) {
	activePath := filepath.Join(s.baseDir, auditFile)
	ev, found, err := readLastAuditEventFromFile(activePath)
	if err != nil {
		return "", err
	}
	if !found && s.opts.MaxAuditBackups > 0 {
		ev, found, err = readLastAuditEventFromFile(activePath + ".1")
		if err != nil {
			return "", err
		}
	}
	if !found {
		return genesisAuditHash, nil
	}
	if ev.EntryHash != "" {
		return ev.EntryHash, nil
	}
	return genesisAuditHash, nil
}

// rotateAuditLocked moves the active log to audit.jsonl.1, shifting the
// backups up and deleting the oldest one, or deletes the active log itself
// when MaxAuditBackups is negative. It returns the record of what it deleted,
// unchained, for the caller to write first in the new active log, or nil
// when it deleted no events.
func (s *Store) rotateAuditLocked(activePath string) (*model.AuditEvent, error) {
	backups := s.opts.MaxAuditBackups
	if backups <= 0 {
		record := s.auditDropRecordLocked(activePath, activePath, time.Now().UTC())
		if err := os.Remove(activePath); err != nil {
			return nil, err
		}
		return record, nil
	}
	oldest := fmt.Sprintf("%s.%d", activePath, backups)
	record := s.auditDropRecordLocked(activePath, oldest, time.Now().UTC())
	if err := os.Remove(oldest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for i := backups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", activePath, i)
		dst := fmt.Sprintf("%s.%d", activePath, i+1)
		if err := os.Rename(src, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := os.Rename(activePath, activePath+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return record, nil
}

// QueryAudit reads audit.jsonl (and rotated backups) and returns up to limit
// most recent AuditEvent records in chronological order. If limit <= 0, all
// records across retained files are returned. Events written before records
// were bounded come back cut to the bounds AppendAudit applies, so a reader
// never holds a reason of megabytes; VerifyAuditChain checks the lines as
// they are on disk.
func (s *Store) QueryAudit(limit int) ([]model.AuditEvent, error) {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()

	return s.queryAuditLocked(limit)
}

func (s *Store) queryAuditLocked(limit int) ([]model.AuditEvent, error) {
	var events []model.AuditEvent
	err := s.walkAuditLocked(func(ev model.AuditEvent) { events = append(events, ev) })
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events, nil
}

// WalkAudit visits retained events in chronological order without retaining
// their payloads in memory, cut to the audit bounds as QueryAudit returns
// them. The visitor must not write to the audit log.
func (s *Store) WalkAudit(visit func(model.AuditEvent)) error {
	s.auditMu.RLock()
	defer s.auditMu.RUnlock()
	return s.walkAuditLocked(visit)
}

// walkAuditLocked visits the complete events, cut to the audit bounds. An
// incomplete last line of the active log, as a crash or a full disk during a
// write leaves it, holds no event and is skipped; VerifyAuditChain reports it
// (ErrAuditTornTail).
func (s *Store) walkAuditLocked(visit func(model.AuditEvent)) error {
	err := s.walkAuditRawLocked(func(ev model.AuditEvent, _ []byte) error {
		visit(boundAuditEvent(ev, auditBoundsFirst))
		return nil
	})
	var torn *tornAuditTailError
	if errors.As(err, &torn) && torn.path == filepath.Join(s.baseDir, auditFile) {
		return nil
	}
	return err
}

// walkAuditRawLocked visits every retained event with its line as it is on
// disk, oldest first, and stops at the first error the visitor returns.
func (s *Store) walkAuditRawLocked(visit func(model.AuditEvent, []byte) error) error {
	activePath := filepath.Join(s.baseDir, auditFile)
	var files []string
	if s.opts.MaxAuditBackups > 0 {
		for i := s.opts.MaxAuditBackups; i >= 1; i-- {
			files = append(files, fmt.Sprintf("%s.%d", activePath, i))
		}
	}
	files = append(files, activePath)

	for _, path := range files {
		if err := walkAuditFileRaw(path, visit); err != nil {
			return err
		}
	}
	return nil
}

// maxLegacyAuditLineBytes is the longest audit line the readers accept.
// AppendAudit writes no line longer than MaxAuditLineBytes, but versions
// before it wrote lines of any length; this cap only keeps a file with no
// line breaks from being read into memory whole.
const maxLegacyAuditLineBytes = 256 << 20

// walkAuditFileRaw visits each non-empty line of one audit file. The line
// passed to visit is only valid during the call. A last line that has no line
// break and does not decode, as a write cut short leaves it, is reported as a
// tornAuditTailError; a complete line that does not decode is an error of its
// own.
func walkAuditFileRaw(path string, visit func(model.AuditEvent, []byte) error) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: open audit log %s: %w", path, err)
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 64*1024)
	var long []byte
	// Track where each line starts, so a last line that a write cut short
	// can be located and told apart from a corrupt one.
	var offset int64
	for {
		chunk, readErr := r.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			if len(long)+len(chunk) > maxLegacyAuditLineBytes {
				return fmt.Errorf("store: audit line in %s exceeds %d bytes", path, maxLegacyAuditLineBytes)
			}
			long = append(long, chunk...)
			continue
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("store: read audit log %s: %w", path, readErr)
		}
		line := chunk
		if len(long) > 0 {
			if len(long)+len(chunk) > maxLegacyAuditLineBytes {
				return fmt.Errorf("store: audit line in %s exceeds %d bytes", path, maxLegacyAuditLineBytes)
			}
			long = append(long, chunk...)
			line = long
		}
		lineStart := offset
		offset += int64(len(line))
		// ReadSlice returns no error exactly when the line ends in a line
		// break; only the last line of the file can lack one.
		terminated := readErr == nil
		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) > 0 {
			var ev model.AuditEvent
			if err := json.Unmarshal(line, &ev); err != nil {
				if !terminated {
					return &tornAuditTailError{path: path, offset: lineStart, length: offset - lineStart}
				}
				return fmt.Errorf("store: decode audit line: %w", err)
			}
			if err := visit(ev, line); err != nil {
				return err
			}
		}
		long = long[:0]
		if readErr != nil {
			return nil
		}
	}
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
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
	if err := tmp.Sync(); err != nil {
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

// writeFileDurable is writeFileAtomic for records that must survive a power
// loss, decisions.json and approvals.json: it then syncs the directory, so
// that the rename is durable too. The caches that writeFileAtomic writes skip
// that cost, since douse can fetch and inspect again what they lose.
func (s *Store) writeFileDurable(targetPath string, data []byte, perm os.FileMode) error {
	if err := writeFileAtomic(targetPath, data, perm); err != nil {
		return err
	}
	return s.syncDir(filepath.Dir(targetPath))
}

// openAuditForAppend opens the audit log at path to append to it. When it
// creates the file, the first log or the next one after a rotation, it syncs
// the directory, so that the new log and the renames of the rotation survive
// a power loss.
func (s *Store) openAuditForAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, filePerm)
	if !errors.Is(err, os.ErrNotExist) {
		return f, err
	}
	if f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, filePerm); err != nil {
		return nil, err
	}
	if err := s.syncDir(filepath.Dir(path)); err != nil {
		// Leave no log whose directory entry may not be durable, so that the
		// next append creates it and syncs the directory again. The caller
		// holds the audit lock, so the file is still empty.
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

// syncDir syncs the directory dir with fsyncDir, or calls testSyncDirHook in
// its place when a test sets it.
func (s *Store) syncDir(dir string) error {
	if hook := s.testSyncDirHook; hook != nil {
		return hook(dir)
	}
	return fsyncDir(dir)
}

func pkgVersionKey(pkg, version string) string {
	return pkg + "@" + version
}

// compareSemver compares two version strings (major.minor.patch with optional
// prerelease), returning >0 if a > b, <0 if a < b, and 0 if equal.
func compareSemver(a, b string) int {
	aCore, aPre, _ := strings.Cut(strings.TrimPrefix(a, "v"), "-")
	bCore, bPre, _ := strings.Cut(strings.TrimPrefix(b, "v"), "-")

	aCore, _, _ = strings.Cut(aCore, "+")
	bCore, _, _ = strings.Cut(bCore, "+")

	aParts := strings.Split(aCore, ".")
	bParts := strings.Split(bCore, ".")
	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}

	for i := range maxLen {
		var av, bv int
		var aErr, bErr error
		if i < len(aParts) {
			av, aErr = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bv, bErr = strconv.Atoi(bParts[i])
		}
		if aErr != nil || bErr != nil {
			var as, bs string
			if i < len(aParts) {
				as = aParts[i]
			}
			if i < len(bParts) {
				bs = bParts[i]
			}
			if as != bs {
				if as > bs {
					return 1
				}
				return -1
			}
			continue
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}

	// Release version > prerelease version.
	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	if aPre > bPre {
		return 1
	}
	if aPre < bPre {
		return -1
	}
	return 0
}
