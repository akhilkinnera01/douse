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

var errBatchUnsupported = errors.New("osv: querybatch endpoint unsupported")

type lookupResult struct {
	adv Advisories
	err error
}

type batchWaiter struct {
	pv  PackageVersion
	key string
	ctx context.Context
	ch  chan lookupResult
}

type inflightLookup struct {
	done chan struct{}
	adv  Advisories
	err  error
}

func (c *Client) getInflight(key string) *inflightLookup {
	c.batchMu.Lock()
	entry := c.inflight[key]
	c.batchMu.Unlock()
	return entry
}

func (c *Client) finishInflight(owned map[string]*inflightLookup, key string, adv Advisories, err error) {
	entry, ok := owned[key]
	if !ok {
		return
	}
	delete(owned, key)
	entry.adv = adv.clone()
	entry.err = err
	c.batchMu.Lock()
	if c.inflight[key] == entry {
		delete(c.inflight, key)
	}
	c.batchMu.Unlock()
	close(entry.done)
}

func (c *Client) abortRemainingInflight(owned map[string]*inflightLookup, err error) {
	if len(owned) == 0 {
		return
	}
	if err == nil {
		err = errors.New("osv: lookup aborted")
	}
	c.batchMu.Lock()
	for key, entry := range owned {
		entry.err = err
		if c.inflight[key] == entry {
			delete(c.inflight, key)
		}
		close(entry.done)
		delete(owned, key)
	}
	c.batchMu.Unlock()
}

const (
	// maxBatchQueries caps each OSV /v1/querybatch request well below OSV's
	// 1000-query ceiling so payloads and responses stay small and fast.
	maxBatchQueries = 256
	// maxBatchResponseBytes bounds memory for a single /v1/querybatch body.
	maxBatchResponseBytes = 8 << 20
	// batchHydrateWorkers bounds concurrent /v1/query hydration calls for the
	// subset of packages that returned findings in /v1/querybatch.
	batchHydrateWorkers = 8
)

// PackageVersion identifies one npm package release for batch OSV queries.
type PackageVersion struct {
	Package string
	Version string
}

// Key returns the canonical map/cache key "pkg@version".
func (pv PackageVersion) Key() string {
	return pv.Package + "@" + pv.Version
}

type batchQueryRequest struct {
	Queries []queryRequest `json:"queries"`
}

type batchQueryResponse struct {
	Results []batchResultEntry `json:"results"`
}

type batchResultEntry struct {
	NextPageToken string `json:"next_page_token"`
	Vulns         []struct {
		ID string `json:"id"`
	} `json:"vulns"`
}

type pendingHydration struct {
	pv    PackageVersion
	stubs []string
}

// LookupBatch queries OSV's /v1/querybatch endpoint for a slice of npm
// package releases and returns Advisories keyed by "pkg@version".
//
// Packages already present in the TTL cache are served immediately. Packages
// whose batch response is empty (and has no next_page_token) are cached as
// clean without extra HTTP calls. Only packages with one or more reported
// advisories or a continuation token are hydrated through /v1/query so full
// alias resolution (MAL-* / CVE-*), pagination, ValidID filtering, and
// MaxListedIDs bounds match single-package Lookup identically.
//
// If a chunk or hydration call fails, LookupBatch returns all resolved
// advisories (including stub IDs already reported by /v1/querybatch for any
// package whose hydration failed) alongside the first error so callers never
// lose a confirmed malware hit. Errors are never cached.
func (c *Client) LookupBatch(ctx context.Context, pkgs []PackageVersion) (map[string]Advisories, error) {
	if c == nil {
		return nil, errors.New("osv: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	out := make(map[string]Advisories, len(pkgs))
	seen := make(map[string]struct{}, len(pkgs))
	uncached := make([]PackageVersion, 0, len(pkgs))

	for _, raw := range pkgs {
		pv := PackageVersion{
			Package: strings.TrimSpace(raw.Package),
			Version: strings.TrimSpace(raw.Version),
		}
		if pv.Package == "" || pv.Version == "" {
			continue
		}
		key := pv.Key()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		if cached, ok := c.getCached(key); ok {
			c.cacheHits.Add(1)
			out[key] = cached
			continue
		}
		uncached = append(uncached, pv)
	}

	if len(uncached) == 0 {
		return out, nil
	}

	// Claim uncached keys in c.inflight so concurrent Lookup / LookupBatch
	// callers coalesce onto this batch instead of issuing duplicate HTTP calls.
	owned := make(map[string]*inflightLookup, len(uncached))
	waitInflight := make(map[string]*inflightLookup)
	toFetch := make([]PackageVersion, 0, len(uncached))
	c.batchMu.Lock()
	if c.inflight == nil {
		c.inflight = make(map[string]*inflightLookup)
	}
	for _, pv := range uncached {
		key := pv.Key()
		if existing, ok := c.inflight[key]; ok {
			waitInflight[key] = existing
			continue
		}
		entry := &inflightLookup{done: make(chan struct{})}
		c.inflight[key] = entry
		owned[key] = entry
		toFetch = append(toFetch, pv)
	}
	c.batchMu.Unlock()

	var (
		ownedMu   sync.Mutex
		toHydrate []pendingHydration
		firstErr  error
	)
	resolveOwned := func(key string, adv Advisories, err error) {
		ownedMu.Lock()
		c.finishInflight(owned, key, adv, err)
		ownedMu.Unlock()
	}
	defer func() {
		ownedMu.Lock()
		c.abortRemainingInflight(owned, firstErr)
		ownedMu.Unlock()
	}()

	for start := 0; start < len(toFetch); start += maxBatchQueries {
		end := start + maxBatchQueries
		if end > len(toFetch) {
			end = len(toFetch)
		}
		chunk := toFetch[start:end]

		reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
		resp, err := c.queryBatchChunk(reqCtx, chunk)
		cancel()
		if err != nil {
			if errors.Is(err, errBatchUnsupported) {
				c.batchUnsupported.Store(true)
			}
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		if len(resp.Results) != len(chunk) {
			if firstErr == nil {
				firstErr = fmt.Errorf("osv: batch result count mismatch (%d results for %d queries)", len(resp.Results), len(chunk))
			}
			break
		}

		for i, entry := range resp.Results {
			pv := chunk[i]
			key := pv.Key()
			if len(entry.Vulns) == 0 && strings.TrimSpace(entry.NextPageToken) == "" {
				var empty Advisories
				c.putCached(key, empty)
				out[key] = empty
				resolveOwned(key, empty, nil)
				continue
			}
			stubs := make([]string, 0, len(entry.Vulns))
			for _, v := range entry.Vulns {
				if id := strings.TrimSpace(v.ID); id != "" {
					stubs = append(stubs, id)
				}
			}
			toHydrate = append(toHydrate, pendingHydration{pv: pv, stubs: stubs})
		}
	}

	if len(toHydrate) > 0 {
		workers := batchHydrateWorkers
		if len(toHydrate) < workers {
			workers = len(toHydrate)
		}

		jobs := make(chan pendingHydration, len(toHydrate))
		for _, item := range toHydrate {
			jobs <- item
		}
		close(jobs)

		var (
			mu sync.Mutex
			wg sync.WaitGroup
		)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for item := range jobs {
					key := item.pv.Key()
					adv, err := c.lookupSingle(ctx, item.pv.Package, item.pv.Version)
					if err != nil {
						// Preserve any stub IDs /v1/querybatch already returned so a
						// hydration outage can never drop a reported MAL-* advisory.
						mergeBatchStubs(&adv, item.stubs)
						resolveOwned(key, adv, err)
						mu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						if len(adv.Malware) > 0 || adv.MalwareOmitted > 0 || len(adv.Vulns) > 0 || adv.VulnsOmitted > 0 {
							out[key] = adv
						}
						mu.Unlock()
						continue
					}
					resolveOwned(key, adv, nil)
					mu.Lock()
					out[key] = adv
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	// Release any remaining uncompleted owned keys (e.g. after a chunk error)
	// before waiting on external in-flight keys.
	ownedMu.Lock()
	c.abortRemainingInflight(owned, firstErr)
	ownedMu.Unlock()

	for key, entry := range waitInflight {
		select {
		case <-entry.done:
			if entry.err != nil {
				if firstErr == nil {
					firstErr = entry.err
				}
				if len(entry.adv.Malware) > 0 || entry.adv.MalwareOmitted > 0 || len(entry.adv.Vulns) > 0 || entry.adv.VulnsOmitted > 0 {
					out[key] = entry.adv.clone()
				}
			} else {
				out[key] = entry.adv.clone()
			}
		case <-ctx.Done():
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			return out, firstErr
		}
	}

	return out, firstErr
}

func (c *Client) queryBatchChunk(ctx context.Context, chunk []PackageVersion) (batchQueryResponse, error) {
	reqBody := batchQueryRequest{
		Queries: make([]queryRequest, len(chunk)),
	}
	for i, pv := range chunk {
		reqBody.Queries[i] = queryRequest{
			Package: queryPackage{Name: pv.Package, Ecosystem: "npm"},
			Version: pv.Version,
		}
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: marshal batch query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(payload))
	if err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: build batch request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	c.httpRequests.Add(1)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: batch request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return batchQueryResponse{}, fmt.Errorf("%w: HTTP %d", errBatchUnsupported, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return batchQueryResponse{}, fmt.Errorf("osv: batch unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBatchResponseBytes+1))
	if err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: read batch response: %w", err)
	}
	if len(body) > maxBatchResponseBytes {
		return batchQueryResponse{}, errors.New("osv: batch response exceeds size limit")
	}

	var parsed batchQueryResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: decode batch response: %w", err)
	}
	return parsed, nil
}

// mergeBatchStubs folds IDs returned by /v1/querybatch into adv when full
// /v1/query hydration fails, reusing addPage so MAL-* detection, ValidID
// filtering, and MaxListedIDs bounds remain identical to Lookup.
func mergeBatchStubs(adv *Advisories, stubs []string) {
	if len(stubs) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(adv.Malware)+len(adv.Vulns))
	for _, id := range adv.Malware {
		seen[id] = struct{}{}
	}
	for _, id := range adv.Vulns {
		seen[id] = struct{}{}
	}
	var fake queryResponse
	fake.Vulns = make([]struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	}, len(stubs))
	for i, id := range stubs {
		fake.Vulns[i].ID = id
	}
	adv.addPage(fake, seen)
}

func (c *Client) microBatchDelay() time.Duration {
	d := microBatchWindow
	if quarter := c.timeout / 4; quarter > 0 && quarter < d {
		d = quarter
	}
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

// lookupMicroBatched coalesces concurrent live Lookup calls over a brief window
// into a single /v1/querybatch request, hydrating every package with findings
// or a continuation token via /v1/query. Single isolated lookups (< 4 keys)
// skip /v1/querybatch and use /v1/query directly. If the endpoint does not
// implement /v1/querybatch (404/405/501 or a response without a "results"
// array), the client falls back permanently to /v1/query so fail-closed checks
// and legacy mock servers keep working. No results are persisted to disk and
// errors are never cached.
func (c *Client) lookupMicroBatched(ctx context.Context, pkg, version string) (Advisories, error) {
	if err := ctx.Err(); err != nil {
		return Advisories{}, err
	}
	pv := PackageVersion{Package: pkg, Version: version}
	w := &batchWaiter{
		pv:  pv,
		key: pv.Key(),
		ctx: ctx,
		ch:  make(chan lookupResult, 1),
	}

	c.batchMu.Lock()
	c.batchQueue = append(c.batchQueue, w)
	if !c.batchScheduled {
		c.batchScheduled = true
		fullCh := make(chan struct{})
		c.batchFull = fullCh
		go c.runMicroBatchCollector(fullCh)
	} else if len(c.batchQueue) >= microBatchMaxSize && c.batchFull != nil {
		close(c.batchFull)
		c.batchFull = nil
	}
	c.batchMu.Unlock()

	select {
	case res := <-w.ch:
		return res.adv, res.err
	case <-ctx.Done():
		return Advisories{}, ctx.Err()
	}
}

func (c *Client) runMicroBatchCollector(fullCh chan struct{}) {
	timer := time.NewTimer(c.microBatchDelay())
	select {
	case <-timer.C:
	case <-fullCh:
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}

	c.batchMu.Lock()
	batch := c.batchQueue
	c.batchQueue = nil
	c.batchScheduled = false
	c.batchFull = nil
	c.batchMu.Unlock()

	if len(batch) == 0 {
		return
	}

	waiters := make(map[string][]*batchWaiter, len(batch))
	unique := make([]PackageVersion, 0, len(batch))
	for _, w := range batch {
		// Skip callers whose context already ended during the batch window so
		// abandoned lookups never trigger unnecessary outbound OSV requests.
		if w.ctx != nil && w.ctx.Err() != nil {
			continue
		}
		if _, exists := waiters[w.key]; !exists {
			unique = append(unique, w.pv)
		}
		waiters[w.key] = append(waiters[w.key], w)
	}
	if len(unique) == 0 {
		return
	}

	uncached := make([]PackageVersion, 0, len(unique))
	for _, pv := range unique {
		key := pv.Key()
		if cached, ok := c.getCached(key); ok {
			list := waiters[key]
			c.cacheHits.Add(int64(len(list)))
			deliverBatchResult(list, cached, nil)
			continue
		}
		uncached = append(uncached, pv)
	}
	if len(uncached) == 0 {
		return
	}

	// Join any LookupBatch already in flight without holding single-Lookup keys
	// in c.inflight across separate calls.
	toFetch := make([]PackageVersion, 0, len(uncached))
	c.batchMu.Lock()
	for _, pv := range uncached {
		key := pv.Key()
		if existing, ok := c.inflight[key]; ok {
			list := waiters[key]
			go func(e *inflightLookup, ws []*batchWaiter) {
				<-e.done
				deliverBatchResult(ws, e.adv, e.err)
			}(existing, list)
			continue
		}
		toFetch = append(toFetch, pv)
	}
	c.batchMu.Unlock()

	if len(toFetch) == 0 {
		return
	}

	resolve := func(key string, adv Advisories, err error) {
		deliverBatchResult(waiters[key], adv, err)
	}

	// Small sets (1..3 packages) use parallel /v1/query directly (1 RTT, no
	// 2nd hydration round-trip if any package has CVEs). Larger sets (>= 4)
	// coalesce into /v1/querybatch to avoid upstream per-request throttling.
	if len(toFetch) < microBatchMinSize || c.batchUnsupported.Load() {
		c.deliverSingleFallback(toFetch, waiters, resolve)
		return
	}

	var toHydrate []pendingHydration
	for start := 0; start < len(toFetch); start += maxBatchQueries {
		end := start + maxBatchQueries
		if end > len(toFetch) {
			end = len(toFetch)
		}
		chunk := toFetch[start:end]

		reqCtx, cancel := context.WithTimeout(context.Background(), c.timeout)
		resp, err := c.queryBatchChunk(reqCtx, chunk)
		cancel()
		if errors.Is(err, errBatchUnsupported) || (err == nil && resp.Results == nil) {
			c.batchUnsupported.Store(true)
			c.deliverSingleFallback(toFetch[start:], waiters, resolve)
			break
		}
		if err != nil {
			for _, pv := range chunk {
				resolve(pv.Key(), Advisories{}, err)
			}
			continue
		}
		if len(resp.Results) != len(chunk) {
			mismatchErr := fmt.Errorf("osv: batch result count mismatch (%d results for %d queries)", len(resp.Results), len(chunk))
			for _, pv := range chunk {
				resolve(pv.Key(), Advisories{}, mismatchErr)
			}
			continue
		}

		for i, entry := range resp.Results {
			pv := chunk[i]
			key := pv.Key()
			if len(entry.Vulns) == 0 && strings.TrimSpace(entry.NextPageToken) == "" {
				var empty Advisories
				c.putCached(key, empty)
				resolve(key, empty, nil)
				continue
			}
			stubs := make([]string, 0, len(entry.Vulns))
			for _, v := range entry.Vulns {
				if id := strings.TrimSpace(v.ID); id != "" {
					stubs = append(stubs, id)
				}
			}
			toHydrate = append(toHydrate, pendingHydration{pv: pv, stubs: stubs})
		}
	}

	if len(toHydrate) == 0 {
		return
	}

	workers := batchHydrateWorkers
	if len(toHydrate) < workers {
		workers = len(toHydrate)
	}
	jobs := make(chan pendingHydration, len(toHydrate))
	for _, item := range toHydrate {
		jobs <- item
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				adv, err := c.lookupSingle(context.Background(), item.pv.Package, item.pv.Version)
				if err != nil {
					mergeBatchStubs(&adv, item.stubs)
				}
				resolve(item.pv.Key(), adv, err)
			}
		}()
	}
	wg.Wait()
}

func (c *Client) deliverSingleFallback(items []PackageVersion, waiters map[string][]*batchWaiter, resolve func(string, Advisories, error)) {
	if len(items) == 1 {
		pv := items[0]
		list := waiters[pv.Key()]
		reqCtx := context.Background()
		if len(list) == 1 && list[0].ctx != nil {
			reqCtx = list[0].ctx
		}
		adv, err := c.lookupSingle(reqCtx, pv.Package, pv.Version)
		resolve(pv.Key(), adv, err)
		return
	}

	workers := batchHydrateWorkers
	if len(items) < workers {
		workers = len(items)
	}
	jobs := make(chan PackageVersion, len(items))
	for _, pv := range items {
		jobs <- pv
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pv := range jobs {
				adv, err := c.lookupSingle(context.Background(), pv.Package, pv.Version)
				resolve(pv.Key(), adv, err)
			}
		}()
	}
	wg.Wait()
}

func deliverBatchResult(list []*batchWaiter, adv Advisories, err error) {
	for _, w := range list {
		w.ch <- lookupResult{adv: adv.clone(), err: err}
	}
}
