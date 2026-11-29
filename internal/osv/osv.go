// Package osv provides a lightweight, bounded-timeout HTTP client with an
// in-memory TTL cache for querying the OSV.dev vulnerability API. Failed
// lookups are returned to the caller and never cached, so each caller decides
// whether to fail open or closed.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBaseURL is the production OSV.dev API root.
	DefaultBaseURL = "https://api.osv.dev"
	// DefaultTimeout bounds outbound OSV requests so the proxy never stalls.
	DefaultTimeout = 1500 * time.Millisecond
	// DefaultCacheTTL caches OSV responses in memory to avoid repeated queries.
	DefaultCacheTTL = 10 * time.Minute

	maxResponseBytes = 2 << 20 // 2 MiB bounded read
	maxCacheEntries  = 4096
)

// Options configures an OSV Client.
type Options struct {
	BaseURL    string
	Timeout    time.Duration
	CacheTTL   time.Duration
	HTTPClient *http.Client
}

// Advisories lists what OSV knows about one npm package version, split by
// kind so a malicious-package finding is never mistaken for an ordinary
// vulnerability.
type Advisories struct {
	// Malware holds OpenSSF Malicious Packages IDs (MAL-*).
	Malware []string
	// Vulns holds every other advisory, as a CVE ID where the record has one.
	Vulns []string
}

func (a Advisories) clone() Advisories {
	return Advisories{Malware: copySlice(a.Malware), Vulns: copySlice(a.Vulns)}
}

type cacheEntry struct {
	adv       Advisories
	expiresAt time.Time
}

// Client queries OSV.dev for known vulnerabilities of npm package versions.
type Client struct {
	baseURL    string
	timeout    time.Duration
	cacheTTL   time.Duration
	httpClient *http.Client
	now        func() time.Time

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

type queryRequest struct {
	Package queryPackage `json:"package"`
	Version string       `json:"version"`
}

type queryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type queryResponse struct {
	Vulns []struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	} `json:"vulns"`
}

// NewClient constructs an OSV client with bounded timeouts and TTL caching.
func NewClient(opts Options) *Client {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultCacheTTL
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}

	return &Client{
		baseURL:    baseURL,
		timeout:    timeout,
		cacheTTL:   cacheTTL,
		httpClient: httpClient,
		now:        time.Now,
		cache:      make(map[string]cacheEntry),
	}
}

// Lookup queries OSV for pkg@version on npm and returns its advisories with
// malware and vulnerability IDs kept apart. Answers, including empty ones,
// are cached for the TTL. On timeout, offline errors, non-200 responses or an
// undecodable body it returns empty Advisories and the error, caching
// nothing, so the caller decides whether to fail open or closed.
func (c *Client) Lookup(ctx context.Context, pkg, version string) (Advisories, error) {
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

	key := pkg + "@" + version
	if cached, ok := c.getCached(key); ok {
		return cached, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	payload, err := json.Marshal(queryRequest{
		Package: queryPackage{Name: pkg, Ecosystem: "npm"},
		Version: version,
	})
	if err != nil {
		return Advisories{}, fmt.Errorf("osv: marshal query: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/v1/query", bytes.NewReader(payload))
	if err != nil {
		return Advisories{}, fmt.Errorf("osv: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Advisories{}, fmt.Errorf("osv: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Advisories{}, fmt.Errorf("osv: unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Advisories{}, fmt.Errorf("osv: read response: %w", err)
	}

	var parsed queryResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Advisories{}, fmt.Errorf("osv: decode response: %w", err)
	}

	adv := splitAdvisories(parsed)
	c.putCached(key, adv)
	return adv.clone(), nil
}

// QueryNPM returns the vulnerability advisories (CVE IDs where available)
// affecting pkg@version on npm. Malware advisories are not included; Lookup
// and HasMalwareAdvisory report those. On timeout, offline errors, or non-200
// HTTP responses it fails open by returning nil alongside the error so the
// caller can continue safely.
func (c *Client) QueryNPM(ctx context.Context, pkg, version string) ([]string, error) {
	adv, err := c.Lookup(ctx, pkg, version)
	if err != nil {
		return nil, err
	}
	return adv.Vulns, nil
}

// HasMalwareAdvisory checks OSV.dev (reusing the bounded TTL cache) for known
// OpenSSF Malicious Packages advisories (MAL-*) affecting pkg@version on npm.
// Returns the first MAL-* identifier when found, or ("", false, err) otherwise.
func (c *Client) HasMalwareAdvisory(ctx context.Context, pkg, version string) (string, bool, error) {
	if c == nil {
		return "", false, nil
	}
	adv, err := c.Lookup(ctx, pkg, version)
	if err != nil {
		return "", false, err
	}
	if len(adv.Malware) == 0 {
		return "", false, nil
	}
	return adv.Malware[0], true, nil
}

// splitAdvisories sorts each record's chosen ID (see recordID) into the
// malware or vulnerability list, keeping response order within each.
func splitAdvisories(resp queryResponse) Advisories {
	var adv Advisories
	for _, id := range extractIDs(resp) {
		if hasIDPrefix(id, "MAL-") {
			adv.Malware = append(adv.Malware, id)
		} else {
			adv.Vulns = append(adv.Vulns, id)
		}
	}
	return adv
}

// extractIDs reduces an OSV response to one identifier per record (see
// recordID), in response order with duplicates dropped, so the same response
// always yields the same list.
func extractIDs(resp queryResponse) []string {
	if len(resp.Vulns) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(resp.Vulns))
	out := make([]string, 0, len(resp.Vulns))

	for _, v := range resp.Vulns {
		chosen := recordID(v.ID, v.Aliases)
		if chosen == "" {
			continue
		}
		if _, dup := seen[chosen]; dup {
			continue
		}
		seen[chosen] = struct{}{}
		out = append(out, chosen)
	}
	return out
}

// recordID picks the identifier that represents one OSV record. An OpenSSF
// Malicious Packages ID (MAL-*) wins wherever it appears: the record's own ID
// first, then the first MAL- alias in list order, even when a CVE alias is
// listed before it. Otherwise a CVE ID is preferred (own ID, then first CVE-
// alias), and failing both the record's own ID is used.
func recordID(id string, aliases []string) string {
	id = strings.TrimSpace(id)
	if hasIDPrefix(id, "MAL-") {
		return id
	}
	if alias := firstAliasWithPrefix(aliases, "MAL-"); alias != "" {
		return alias
	}
	if hasIDPrefix(id, "CVE-") {
		return id
	}
	if alias := firstAliasWithPrefix(aliases, "CVE-"); alias != "" {
		return alias
	}
	return id
}

func firstAliasWithPrefix(aliases []string, prefix string) string {
	for _, alias := range aliases {
		alias = strings.TrimSpace(alias)
		if hasIDPrefix(alias, prefix) {
			return alias
		}
	}
	return ""
}

func hasIDPrefix(id, prefix string) bool {
	return len(id) >= len(prefix) && strings.EqualFold(id[:len(prefix)], prefix)
}

func (c *Client) getCached(key string) (Advisories, bool) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.cache[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return Advisories{}, false
	}
	return entry.adv.clone(), true
}

func (c *Client) putCached(key string, adv Advisories) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.cache) >= maxCacheEntries {
		for k, entry := range c.cache {
			if !now.Before(entry.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= maxCacheEntries {
			c.cache = make(map[string]cacheEntry)
		}
	}

	c.cache[key] = cacheEntry{
		adv:       adv.clone(),
		expiresAt: now.Add(c.cacheTTL),
	}
}

func copySlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
