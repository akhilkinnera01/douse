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
	"sync/atomic"
	"time"
)

const (
	// DefaultBaseURL is the production OSV.dev API root.
	DefaultBaseURL = "https://api.osv.dev"
	// DefaultTimeout bounds outbound OSV requests so the proxy never stalls.
	DefaultTimeout = 1500 * time.Millisecond
	// DefaultCacheTTL caches OSV responses in memory to avoid repeated queries.
	DefaultCacheTTL = 10 * time.Minute
	// MaxListedIDs caps how many advisory IDs of each kind Lookup lists. The
	// rest are only counted, so one response cannot flood a quarantine reason,
	// a 403 body or an audit entry.
	MaxListedIDs = 32
	// InvalidIDLabel stands in, where prose expects an ID, for a malware
	// advisory whose ID is not a valid OSV ID and is therefore not listed.
	InvalidIDLabel = "(invalid ID)"

	maxResponseBytes  = 2 << 20 // 2 MiB bounded read
	maxQueryPages     = 16
	maxCacheEntries   = 4096
	maxIDLength       = 64
	microBatchWindow  = 6 * time.Millisecond
	microBatchMinSize = 4
	microBatchMaxSize = 64

	// maxConcurrentSingles is how many Lookup queries may be in flight on
	// their own before further Lookup calls are combined into /v1/querybatch
	// requests. A batch saves requests but is not faster: it answers only
	// with IDs, so every release it reports an advisory for takes a second
	// round trip to /v1/query for the full records. Below this limit every
	// lookup is a single round trip. One npm install stays below it: with
	// npm's default of 15 sockets it has at most 30 lookups in flight (a
	// target and a baseline per tarball request). The limit matches the idle
	// connections kept per host, so an HTTP/1.1 OSV endpoint is not sent more
	// requests at once than the client keeps connections for.
	maxConcurrentSingles = 32
)

// Options configures an OSV Client.
type Options struct {
	BaseURL              string
	Timeout              time.Duration
	CacheTTL             time.Duration
	HTTPClient           *http.Client
	DiskCache            DiskCache
	MaxConcurrentSingles int
}

// Advisories lists what OSV knows about one npm package version, split by
// kind so a malicious-package finding is never mistaken for an ordinary
// vulnerability.
type Advisories struct {
	// Malware holds OpenSSF Malicious Packages IDs (MAL-*).
	Malware []string `json:"malware,omitempty"`
	// Vulns holds every other advisory, as a CVE ID where the record has one.
	Vulns []string `json:"vulns,omitempty"`
	// MalwareOmitted and VulnsOmitted count the advisories of each kind that
	// are not listed: distinct IDs past the first MaxListedIDs, and records
	// with no valid OSV ID to list. A record whose ID or alias has the MAL-
	// prefix counts as malware even when that ID is not valid, so a response
	// that names a malware advisory is never read as clean.
	MalwareOmitted int `json:"malware_omitted,omitempty"`
	VulnsOmitted   int `json:"vulns_omitted,omitempty"`
}

func (a Advisories) clone() Advisories {
	return Advisories{
		Malware:        copySlice(a.Malware),
		Vulns:          copySlice(a.Vulns),
		MalwareOmitted: a.MalwareOmitted,
		VulnsOmitted:   a.VulnsOmitted,
	}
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

	mu         sync.RWMutex
	cache      map[string]cacheEntry
	diskCache  DiskCache
	diskLoaded sync.Once
	dirty      map[string]CachedEntry
	deleted    map[string]struct{}

	batchRetryAt   atomic.Int64 // UnixNano before which /v1/querybatch is not tried
	singles        atomic.Int64 // Lookup queries sent on their own and still in flight
	maxSingles     int64        // singles allowed before Lookup calls are batched
	batchWindow    time.Duration
	batchMu        sync.Mutex
	batchQueue     []*batchWaiter
	batchScheduled bool
	batchFull      chan struct{}
	inflight       map[string]*inflightLookup

	httpRequests atomic.Int64
	cacheHits    atomic.Int64
}

// Stats returns the cumulative number of outbound OSV HTTP page requests and
// in-memory TTL cache hits performed by this client.
func (c *Client) Stats() (httpRequests, cacheHits int64) {
	if c == nil {
		return 0, 0
	}
	return c.httpRequests.Load(), c.cacheHits.Load()
}

type queryRequest struct {
	PageToken string       `json:"page_token,omitempty"`
	Package   queryPackage `json:"package"`
	Version   string       `json:"version"`
}

type queryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type queryResponse struct {
	NextPageToken string `json:"next_page_token"`
	Vulns         []struct {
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
		var transport http.RoundTripper
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			tr := base.Clone()
			tr.MaxIdleConns = 64
			tr.MaxIdleConnsPerHost = 32
			transport = tr
		}
		httpClient = &http.Client{Timeout: timeout, Transport: transport}
	}

	// A batch waits at most a quarter of the request timeout for company.
	batchWindow := max(min(microBatchWindow, timeout/4), time.Millisecond)

	maxSingles := int64(maxConcurrentSingles)
	if opts.MaxConcurrentSingles > 0 {
		maxSingles = int64(opts.MaxConcurrentSingles)
	}

	return &Client{
		baseURL:     baseURL,
		timeout:     timeout,
		cacheTTL:    cacheTTL,
		httpClient:  httpClient,
		now:         time.Now,
		cache:       make(map[string]cacheEntry),
		diskCache:   opts.DiskCache,
		maxSingles:  maxSingles,
		batchWindow: batchWindow,
		inflight:    make(map[string]*inflightLookup),
	}
}

// Lookup queries OSV for pkg@version on npm and returns its advisories with
// malware and vulnerability IDs kept apart. Only IDs that pass ValidID are
// listed, at most MaxListedIDs of each kind, and the rest are counted, so a
// response cannot put control characters or unbounded text into a reason, a
// 403 body or the audit log. Answers, including empty ones, are cached for
// the TTL. On timeout, offline errors, non-200 responses or an undecodable
// body it returns an error and any records from completed pages. Only a
// complete answer can establish absence or enter the cache.
//
// Each call sends its own /v1/query, unless maxConcurrentSingles are already
// in flight: past that, calls are combined into /v1/querybatch requests (see
// lookupMicroBatched).
func (c *Client) Lookup(ctx context.Context, pkg, version string) (Advisories, error) {
	adv, _, err := c.LookupCached(ctx, pkg, version)
	return adv, err
}

// reserveSingle counts a Lookup query about to be sent on its own and reports
// whether it may be: while fewer than maxSingles are in flight, or while
// batches are backed off. Otherwise the lookup is to be batched.
func (c *Client) reserveSingle() bool {
	for {
		n := c.singles.Load()
		if n >= c.maxSingles && c.batchAvailable() {
			return false
		}
		if c.singles.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (c *Client) lookupSingle(ctx context.Context, pkg, version string) (Advisories, error) {
	key := pkg + "@" + version
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	query := queryRequest{Package: queryPackage{Name: pkg, Ecosystem: "npm"}, Version: version}
	var adv Advisories
	seenIDs := make(map[string]struct{})
	seenTokens := make(map[string]bool)
	for range maxQueryPages {
		page, err := c.queryPage(reqCtx, query)
		if err != nil {
			return adv, err
		}
		adv.addPage(page, seenIDs)
		if page.NextPageToken == "" {
			c.putCached(key, adv)
			return adv.clone(), nil
		}
		if seenTokens[page.NextPageToken] {
			return adv, errors.New("osv: repeated continuation token")
		}
		seenTokens[page.NextPageToken] = true
		query.PageToken = page.NextPageToken
	}
	return adv, errors.New("osv: page limit exceeded")
}

func (c *Client) queryPage(ctx context.Context, query queryRequest) (queryResponse, error) {
	payload, err := json.Marshal(query)
	if err != nil {
		return queryResponse{}, fmt.Errorf("osv: marshal query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/query", bytes.NewReader(payload))
	if err != nil {
		return queryResponse{}, fmt.Errorf("osv: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	c.httpRequests.Add(1)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return queryResponse{}, fmt.Errorf("osv: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return queryResponse{}, fmt.Errorf("osv: unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return queryResponse{}, fmt.Errorf("osv: read response: %w", err)
	}

	if len(body) > maxResponseBytes {
		return queryResponse{}, errors.New("osv: response exceeds size limit")
	}

	var parsed queryResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return queryResponse{}, fmt.Errorf("osv: decode response: %w", err)
	}

	return parsed, nil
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
// Returns the first listed MAL-* identifier when found, InvalidIDLabel when
// every malware advisory OSV gave has an ID that is not a valid OSV ID, or
// ("", false, err) otherwise. A positive result can accompany an error if
// a later page failed; the confirmed advisory still applies.
func (c *Client) HasMalwareAdvisory(ctx context.Context, pkg, version string) (string, bool, error) {
	if c == nil {
		return "", false, nil
	}
	adv, err := c.Lookup(ctx, pkg, version)
	switch {
	case len(adv.Malware) > 0:
		return adv.Malware[0], true, err
	case adv.MalwareOmitted > 0:
		return InvalidIDLabel, true, err
	}
	return "", false, err
}

// addPage sorts each record (see recordID) into the malware or
// vulnerability list, in response order with duplicate IDs dropped, so the
// same response always yields the same lists. Each list holds at most
// MaxListedIDs; records past that, and records with no valid ID to list, are
// counted instead.
func (adv *Advisories) addPage(resp queryResponse, seen map[string]struct{}) {
	for _, v := range resp.Vulns {
		id, malware, ok := recordID(v.ID, v.Aliases)
		if !ok {
			continue
		}
		if id != "" {
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
		}
		list, omitted := &adv.Vulns, &adv.VulnsOmitted
		if malware {
			list, omitted = &adv.Malware, &adv.MalwareOmitted
		}
		if id == "" || len(*list) >= MaxListedIDs {
			*omitted++
			continue
		}
		*list = append(*list, id)
	}
}

// recordID picks the identifier that represents one OSV record and reports
// whether the record is a malware advisory, which it is when its own ID or
// any alias has the OpenSSF Malicious Packages prefix (MAL-). A malware
// record is represented by its own ID, then by its first MAL- alias in list
// order, even when a CVE alias is listed before it. Any other record is
// represented by its own ID if that is a CVE ID, then by its first CVE-
// alias, and failing both by its own ID. Only IDs that pass ValidID are
// picked, so id is "" when a record has none to list; it is then counted
// rather than listed, and it is still a malware advisory when it has a MAL-
// ID, because a malformed ID must not turn a malware finding into a clean
// answer. ok is false for a record that names nothing to count (no ID of its
// own and no MAL- or CVE- alias); such a record is skipped.
func recordID(id string, aliases []string) (chosen string, malware, ok bool) {
	id = strings.TrimSpace(id)
	if mal, found := pickID(id, aliases, "MAL-"); found {
		return mal, true, true
	}
	cve, hasCVE := pickID(id, aliases, "CVE-")
	switch {
	case cve != "":
		return cve, false, true
	case ValidID(id):
		return id, false, true
	}
	return "", false, id != "" || hasCVE
}

// pickID looks through a record's own ID and then its aliases, in list order,
// for IDs with prefix. It returns the first one that passes ValidID ("" when
// none does) and whether any has the prefix at all.
func pickID(id string, aliases []string, prefix string) (string, bool) {
	found := false
	if hasIDPrefix(id, prefix) {
		if ValidID(id) {
			return id, true
		}
		found = true
	}
	for _, alias := range aliases {
		alias = strings.TrimSpace(alias)
		if !hasIDPrefix(alias, prefix) {
			continue
		}
		if ValidID(alias) {
			return alias, true
		}
		found = true
	}
	return "", found
}

// ValidID reports whether id looks like an OSV ID: 1 to 64 ASCII letters,
// digits, '-', '.', '_' or ':', as in MAL-2025-1234, GHSA-xxxx-xxxx-xxxx and
// RHSA-2024:1234. Anything else, such as control characters, spaces or
// non-ASCII text, is never listed.
func ValidID(id string) bool {
	if id == "" || len(id) > maxIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == ':':
		default:
			return false
		}
	}
	return true
}

func hasIDPrefix(id, prefix string) bool {
	return len(id) >= len(prefix) && strings.EqualFold(id[:len(prefix)], prefix)
}

func (c *Client) getCached(key string) (Advisories, bool) {
	c.ensureDiskLoaded()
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
	exp := now.Add(c.cacheTTL)
	cloned := adv.clone()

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
		adv:       cloned,
		expiresAt: exp,
	}
	if c.diskCache != nil {
		if c.dirty == nil {
			c.dirty = make(map[string]CachedEntry)
		}
		if len(c.dirty) >= maxCacheEntries {
			for k, entry := range c.dirty {
				if !now.Before(entry.ExpiresAt) {
					delete(c.dirty, k)
				}
			}
			if len(c.dirty) >= maxCacheEntries {
				c.dirty = make(map[string]CachedEntry)
			}
		}
		c.dirty[key] = CachedEntry{
			Advisories: cloned,
			FetchedAt:  now,
			ExpiresAt:  exp,
		}
		delete(c.deleted, key)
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
