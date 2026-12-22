package osv

import (
	"context"
	"errors"
	"strings"
	"time"
)

// CachedEntry is a serializable OSV cache record for one npm package version.
type CachedEntry struct {
	Advisories Advisories `json:"advisories"`
	FetchedAt  time.Time  `json:"fetched_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
}

// DiskCache persists complete OSV lookup answers across processes, scoped by
// the normalized OSV endpoint base URL. Implementations must be safe for
// concurrent use across processes and treat missing or corrupt cache files as
// an empty cache.
type DiskCache interface {
	LoadOSVCache(endpoint string) (map[string]CachedEntry, error)
	MergeOSVCache(endpoint string, updates map[string]CachedEntry, deletes []string, maxEntries int, now time.Time) error
}

// validDiskEntry verifies that a persisted OSV record has bounded, non-future
// fetch and expiration timestamps within maxTTL. Records that fail validation
// (for example, zero/future FetchedAt or a far-future ExpiresAt written by
// tampering) are rejected and purged rather than clamped in memory.
func validDiskEntry(entry CachedEntry, now time.Time, maxTTL time.Duration) bool {
	if entry.FetchedAt.IsZero() || entry.ExpiresAt.IsZero() {
		return false
	}
	if entry.FetchedAt.After(now) {
		return false
	}
	if !entry.ExpiresAt.After(entry.FetchedAt) {
		return false
	}
	if !now.Before(entry.ExpiresAt) {
		return false
	}
	if maxTTL > 0 {
		if !now.Before(entry.FetchedAt.Add(maxTTL)) {
			return false
		}
		if entry.ExpiresAt.After(entry.FetchedAt.Add(maxTTL)) {
			return false
		}
		if entry.ExpiresAt.After(now.Add(maxTTL)) {
			return false
		}
	}
	return true
}

// ensureDiskLoaded lazily populates the in-memory TTL cache from diskCache
// once per Client, rejecting and scheduling removal of expired, future-dated,
// or over-TTL records, and sanitizing advisory IDs so corrupt or tampered
// files cannot inject invalid IDs or extend TTLs past policy bounds.
func (c *Client) ensureDiskLoaded() {
	if c == nil || c.diskCache == nil {
		return
	}
	c.diskLoaded.Do(func() {
		loaded, err := c.diskCache.LoadOSVCache(c.baseURL)
		if err != nil || len(loaded) == 0 {
			return
		}
		now := c.now()

		c.mu.Lock()
		defer c.mu.Unlock()
		for k, entry := range loaded {
			if !validDiskEntry(entry, now, c.cacheTTL) {
				if _, exists := c.cache[k]; !exists {
					if c.deleted == nil {
						c.deleted = make(map[string]struct{})
					}
					c.deleted[k] = struct{}{}
				}
				continue
			}
			if len(c.cache) >= maxCacheEntries {
				break
			}
			if _, exists := c.cache[k]; exists {
				continue
			}
			if _, del := c.deleted[k]; del {
				continue
			}
			c.cache[k] = cacheEntry{
				adv:       sanitizeCachedAdvisories(entry.Advisories),
				expiresAt: entry.ExpiresAt,
			}
		}
	})
}

func sanitizeCachedAdvisories(in Advisories) Advisories {
	var out Advisories
	seen := make(map[string]struct{}, len(in.Malware)+len(in.Vulns))
	for _, raw := range in.Malware {
		id := strings.TrimSpace(raw)
		if id == "" || !ValidID(id) {
			out.MalwareOmitted++
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if len(out.Malware) >= MaxListedIDs {
			out.MalwareOmitted++
			continue
		}
		out.Malware = append(out.Malware, id)
	}
	if in.MalwareOmitted > 0 {
		out.MalwareOmitted += in.MalwareOmitted
	}
	for _, raw := range in.Vulns {
		id := strings.TrimSpace(raw)
		if id == "" || !ValidID(id) {
			out.VulnsOmitted++
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if len(out.Vulns) >= MaxListedIDs {
			out.VulnsOmitted++
			continue
		}
		out.Vulns = append(out.Vulns, id)
	}
	if in.VulnsOmitted > 0 {
		out.VulnsOmitted += in.VulnsOmitted
	}
	return out
}

// Invalidate removes pkg@version from both the in-memory cache and the pending
// disk cache flush set so subsequent lookups query OSV live.
func (c *Client) Invalidate(pkg, version string) {
	if c == nil {
		return
	}
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if pkg == "" || version == "" {
		return
	}
	key := pkg + "@" + version
	c.mu.Lock()
	delete(c.cache, key)
	if c.dirty != nil {
		delete(c.dirty, key)
	}
	if c.diskCache != nil {
		if c.deleted == nil {
			c.deleted = make(map[string]struct{})
		}
		c.deleted[key] = struct{}{}
	}
	c.mu.Unlock()
}

// Flush persists newly acquired complete OSV answers and pending invalidations
// into the configured DiskCache without holding the client cache lock during
// disk I/O. If no changes are pending or DiskCache is nil, Flush is a no-op.
func (c *Client) Flush() error {
	if c == nil || c.diskCache == nil {
		return nil
	}
	c.mu.Lock()
	if len(c.dirty) == 0 && len(c.deleted) == 0 {
		c.mu.Unlock()
		return nil
	}
	updates := c.dirty
	c.dirty = nil
	var deletes []string
	if len(c.deleted) > 0 {
		deletes = make([]string, 0, len(c.deleted))
		for k := range c.deleted {
			deletes = append(deletes, k)
		}
		c.deleted = nil
	}
	c.mu.Unlock()

	err := c.diskCache.MergeOSVCache(c.baseURL, updates, deletes, maxCacheEntries, c.now())
	if err != nil {
		// Restore unsaved changes unless superseded by newer writes.
		c.mu.Lock()
		for k, v := range updates {
			if _, exists := c.dirty[k]; !exists {
				if _, del := c.deleted[k]; !del {
					if c.dirty == nil {
						c.dirty = make(map[string]CachedEntry, len(updates))
					}
					c.dirty[k] = v
				}
			}
		}
		for _, k := range deletes {
			if _, exists := c.dirty[k]; !exists {
				if c.deleted == nil {
					c.deleted = make(map[string]struct{}, len(deletes))
				}
				c.deleted[k] = struct{}{}
			}
		}
		c.mu.Unlock()
	}
	return err
}

// LookupCached behaves like Lookup and additionally reports whether the answer
// was served from the TTL cache (in-memory or disk-loaded) without querying
// OSV over HTTP.
func (c *Client) LookupCached(ctx context.Context, pkg, version string) (Advisories, bool, error) {
	if c == nil {
		return Advisories{}, false, errors.New("osv: nil client")
	}
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if pkg == "" || version == "" {
		return Advisories{}, false, errors.New("osv: package and version are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	key := pkg + "@" + version
	if cached, ok := c.getCached(key); ok {
		c.cacheHits.Add(1)
		return cached, true, nil
	}
	if entry := c.getInflight(key); entry != nil {
		select {
		case <-entry.done:
			return entry.adv.clone(), false, entry.err
		case <-ctx.Done():
			return Advisories{}, false, ctx.Err()
		}
	}
	if !c.reserveSingle() {
		return c.lookupMicroBatched(ctx, pkg, version)
	}
	defer c.singles.Add(-1)
	adv, err := c.lookupSingle(ctx, pkg, version)
	return adv, false, err
}

// LookupFresh bypasses the in-memory and disk TTL caches and queries OSV live
// for pkg@version. Complete live answers update the cache so stale entries are
// replaced; failed lookups leave cached state untouched and return the error.
func (c *Client) LookupFresh(ctx context.Context, pkg, version string) (Advisories, error) {
	if c == nil {
		return Advisories{}, errors.New("osv: nil client")
	}
	pkg = strings.TrimSpace(pkg)
	version = strings.TrimSpace(version)
	if pkg == "" || version == "" {
		return Advisories{}, errors.New("osv: package and version are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return c.lookupSingle(ctx, pkg, version)
}

// HasMalwareAdvisoryFresh bypasses cached OSV answers and queries OSV live for
// OpenSSF Malicious Packages advisories (MAL-*) affecting pkg@version on npm.
func (c *Client) HasMalwareAdvisoryFresh(ctx context.Context, pkg, version string) (string, bool, error) {
	if c == nil {
		return "", false, nil
	}
	adv, err := c.LookupFresh(ctx, pkg, version)
	switch {
	case len(adv.Malware) > 0:
		return adv.Malware[0], true, err
	case adv.MalwareOmitted > 0:
		return InvalidIDLabel, true, err
	}
	return "", false, err
}
