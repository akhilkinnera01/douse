package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/osv"
)

const (
	osvCacheDirName         = "osv-cache"
	osvCacheSchemaVersion   = 2
	maxOSVCacheFileBytes    = 8 << 20 // 8 MiB safety cap on read
	maxPersistedOSVCacheTTL = 24 * time.Hour
)

func validPersistedOSVEntry(e osv.CachedEntry, now time.Time) bool {
	if e.FetchedAt.IsZero() || e.ExpiresAt.IsZero() {
		return false
	}
	if e.FetchedAt.After(now) {
		return false
	}
	if !e.ExpiresAt.After(e.FetchedAt) || !now.Before(e.ExpiresAt) {
		return false
	}
	if e.ExpiresAt.Sub(e.FetchedAt) > maxPersistedOSVCacheTTL {
		return false
	}
	return true
}

type osvCacheFile struct {
	SchemaVersion int                        `json:"schema_version"`
	Endpoint      string                     `json:"endpoint"`
	Entries       map[string]osv.CachedEntry `json:"entries"`
}

func normalizeOSVEndpoint(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return trimmed
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func (s *Store) osvCachePath(normEndpoint string) string {
	sum := sha256.Sum256([]byte(normEndpoint))
	name := hex.EncodeToString(sum[:8]) + ".json"
	return filepath.Join(s.baseDir, osvCacheDirName, name)
}

func readOSVCacheFile(path, expectedEndpoint string) (map[string]osv.CachedEntry, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxOSVCacheFileBytes+1))
	if err != nil || int64(len(raw)) > maxOSVCacheFileBytes {
		return nil, false
	}
	var doc osvCacheFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	if doc.SchemaVersion != osvCacheSchemaVersion {
		return nil, false
	}
	if expectedEndpoint != "" && doc.Endpoint != expectedEndpoint {
		return nil, false
	}
	if doc.Entries == nil {
		return map[string]osv.CachedEntry{}, true
	}
	return doc.Entries, true
}

// LoadOSVCache loads cached OSV advisory entries persisted for endpoint.
// Missing or corrupt cache files return an empty result without error.
func (s *Store) LoadOSVCache(endpoint string) (map[string]osv.CachedEntry, error) {
	norm := normalizeOSVEndpoint(endpoint)
	if norm == "" {
		return nil, nil
	}
	path := s.osvCachePath(norm)
	s.osvCacheMu.RLock()
	entries, ok := readOSVCacheFile(path, norm)
	s.osvCacheMu.RUnlock()
	if !ok {
		return nil, nil
	}
	return entries, nil
}

// MergeOSVCache atomically merges updates and deletes into the endpoint-scoped
// OSV disk cache under an OS file lock, pruning expired entries and bounding
// total stored entries to maxEntries.
func (s *Store) MergeOSVCache(endpoint string, updates map[string]osv.CachedEntry, deletes []string, maxEntries int, now time.Time) error {
	if len(updates) == 0 && len(deletes) == 0 {
		return nil
	}
	norm := normalizeOSVEndpoint(endpoint)
	if norm == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	path := s.osvCachePath(norm)

	s.osvCacheMu.Lock()
	defer s.osvCacheMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	unlock, err := acquireFileLock(path)
	if err != nil {
		return err
	}
	defer unlock()

	existing, _ := readOSVCacheFile(path, norm)
	merged := make(map[string]osv.CachedEntry, len(existing)+len(updates))
	for k, e := range existing {
		if validPersistedOSVEntry(e, now) {
			merged[k] = e
		}
	}
	for _, k := range deletes {
		delete(merged, k)
	}
	for k, e := range updates {
		if validPersistedOSVEntry(e, now) {
			merged[k] = e
		}
	}
	if maxEntries > 0 && len(merged) > maxEntries {
		type keyExp struct {
			key string
			exp time.Time
		}
		ranked := make([]keyExp, 0, len(merged))
		for k, e := range merged {
			ranked = append(ranked, keyExp{key: k, exp: e.ExpiresAt})
		}
		sort.Slice(ranked, func(i, j int) bool {
			if !ranked[i].exp.Equal(ranked[j].exp) {
				return ranked[i].exp.Before(ranked[j].exp)
			}
			return ranked[i].key < ranked[j].key
		})
		drop := len(merged) - maxEntries
		for i := range drop {
			delete(merged, ranked[i].key)
		}
	}

	payload, err := json.Marshal(osvCacheFile{
		SchemaVersion: osvCacheSchemaVersion,
		Endpoint:      norm,
		Entries:       merged,
	})
	if err != nil {
		return err
	}
	return writeFileAtomicNoSync(path, payload, filePerm)
}

// DeleteOSVCacheKey removes key ("pkg@version") from every endpoint-scoped OSV
// disk cache file under the store (for example after an operator clears a
// recorded malware mark).
func (s *Store) DeleteOSVCacheKey(key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	dir := filepath.Join(s.baseDir, osvCacheDirName)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	s.osvCacheMu.Lock()
	defer s.osvCacheMu.Unlock()

	var firstErr error
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, de.Name())
		unlock, err := acquireFileLock(path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			unlock()
			continue
		}
		var doc osvCacheFile
		if err := json.Unmarshal(raw, &doc); err != nil || doc.SchemaVersion != osvCacheSchemaVersion || doc.Entries == nil {
			unlock()
			continue
		}
		if _, exists := doc.Entries[key]; !exists {
			unlock()
			continue
		}
		delete(doc.Entries, key)
		out, err := json.Marshal(doc)
		if err == nil {
			if writeErr := writeFileAtomicNoSync(path, out, filePerm); writeErr != nil && firstErr == nil {
				firstErr = writeErr
			}
		}
		unlock()
	}
	return firstErr
}
