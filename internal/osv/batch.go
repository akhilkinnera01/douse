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

// resolveFunc publishes the answer for one release to whoever waits for it.
type resolveFunc func(pv PackageVersion, adv Advisories, err error)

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
	// fallbackFailureLimit is how many /v1/query calls in a row may fail
	// before the rest of a fallback is failed without being sent.
	fallbackFailureLimit = batchHydrateWorkers
	// batchUnsupportedBackoff is how long the client sends no batch after
	// the endpoint answered as if it did not implement /v1/querybatch: a
	// 404, 405 or 501, or a response without results.
	batchUnsupportedBackoff = 10 * time.Minute
	// batchFailureBackoff is how long the client sends no batch after one
	// failed in any other way, so that a struggling endpoint does not cost
	// every later batch a wasted round trip or timeout before its fallback.
	batchFailureBackoff = 30 * time.Second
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
// A chunk that fails is not an error: its packages, and those of every later
// chunk, are looked up one by one through /v1/query instead. If a single
// lookup fails, LookupBatch returns all resolved advisories (including stub
// IDs already reported by /v1/querybatch for any package whose hydration
// failed) alongside the first error so callers never lose a confirmed malware
// hit. Errors are never cached.
//
// If ctx ends first, LookupBatch returns what it has with ctx's error. The
// queries it started still run to completion, bounded by the client timeout,
// so their answers are cached and reach any Lookup that joined them.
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
	type pendingKey struct {
		key   string
		entry *inflightLookup
	}
	pending := make([]pendingKey, 0, len(uncached))
	owned := make(map[string]*inflightLookup, len(uncached))
	toFetch := make([]PackageVersion, 0, len(uncached))
	c.batchMu.Lock()
	if c.inflight == nil {
		c.inflight = make(map[string]*inflightLookup)
	}
	for _, pv := range uncached {
		key := pv.Key()
		entry, ok := c.inflight[key]
		if !ok {
			entry = &inflightLookup{done: make(chan struct{})}
			c.inflight[key] = entry
			owned[key] = entry
			toFetch = append(toFetch, pv)
		}
		pending = append(pending, pendingKey{key: key, entry: entry})
	}
	c.batchMu.Unlock()

	// The owned keys are fetched on a context the caller's cancellation does
	// not reach (each request is still bounded by the client timeout), so a
	// caller that gives up stops only its own wait and never fails a Lookup
	// or LookupBatch that joined one of its keys.
	if len(toFetch) > 0 {
		go func() {
			var mu sync.Mutex
			c.fetch(context.WithoutCancel(ctx), toFetch, 1, batchHydrateWorkers, func(pv PackageVersion, adv Advisories, err error) {
				mu.Lock()
				c.finishInflight(owned, pv.Key(), adv, err)
				mu.Unlock()
			})
			// fetch resolves every owned key; release any it somehow left
			// so that no waiter can hang.
			mu.Lock()
			c.abortRemainingInflight(owned, nil)
			mu.Unlock()
		}()
	}

	var firstErr error
	for _, p := range pending {
		select {
		case <-p.entry.done:
		case <-ctx.Done():
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			return out, firstErr
		}
		if p.entry.err != nil {
			if firstErr == nil {
				firstErr = p.entry.err
			}
			if p.entry.adv.hasFindings() {
				out[p.key] = p.entry.adv.clone()
			}
			continue
		}
		out[p.key] = p.entry.adv.clone()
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
// skip /v1/querybatch and use /v1/query directly. A batch that fails falls
// back to /v1/query for each of its packages, and the client then sends no
// batch for a while (see fetch and queryBatches), so an endpoint that does
// not implement /v1/querybatch still answers every lookup and is tried again
// later. No results are persisted to disk and errors are never cached.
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

	// The fetch ignores every caller's cancellation (each waiter stops
	// waiting on its own context instead), so a caller that gives up never
	// fails the others. Sets of fewer than microBatchMinSize releases go
	// straight to /v1/query: one round trip, and no second one to hydrate a
	// finding.
	c.fetch(context.Background(), toFetch, microBatchMinSize, microBatchMaxSize, func(pv PackageVersion, adv Advisories, err error) {
		deliverBatchResult(waiters[pv.Key()], adv, err)
	})
}

// fetch looks up every release in items and calls resolve exactly once for
// each. With at least minBatch items, and batches not backed off, it asks
// /v1/querybatch first, a chunk at a time: a release the batch reports clean
// is cached and resolved at once, and only a release with a reported advisory
// or a continuation token is hydrated through /v1/query, so that alias
// resolution, pagination, ValidID filtering and the MaxListedIDs bounds are
// exactly those of Lookup. A chunk that fails for any reason (a transport
// error, a status other than 200, an undecodable or oversized body, a response
// without results or with the wrong number of them) does not fail its
// releases: they and every release in a later chunk are queried one by one
// through /v1/query instead, so that one bad batch cannot turn into a lookup
// error, and so a skipped malware check, for every release it carried. Each
// release then succeeds or fails on its own query. At most workers single
// queries run at once.
func (c *Client) fetch(ctx context.Context, items []PackageVersion, minBatch, workers int, resolve resolveFunc) {
	var jobs []pendingHydration
	rest := items
	if len(items) >= minBatch && c.batchAvailable() {
		jobs, rest = c.queryBatches(ctx, items, resolve)
	}
	for _, pv := range rest {
		jobs = append(jobs, pendingHydration{pv: pv})
	}
	c.runSingles(ctx, jobs, workers, resolve)
}

// queryBatches sends items to /v1/querybatch, maxBatchQueries at a time. It
// caches and resolves each release the batch reports clean, and returns the
// releases to hydrate together with the releases it could not ask about: the
// items of the first chunk that failed and of every chunk after it. A
// failed chunk also stops the client from sending batches for a while (see
// backOffBatch): for batchUnsupportedBackoff when the response had no results
// or a 404, 405 or 501 status, as from an endpoint that does not implement
// /v1/querybatch, and for batchFailureBackoff otherwise.
func (c *Client) queryBatches(ctx context.Context, items []PackageVersion, resolve resolveFunc) (hydrate []pendingHydration, unasked []PackageVersion) {
	for start := 0; start < len(items); start += maxBatchQueries {
		chunk := items[start:min(start+maxBatchQueries, len(items))]
		reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
		resp, err := c.queryBatchChunk(reqCtx, chunk)
		cancel()
		switch {
		case err != nil:
		case resp.Results == nil:
			err = fmt.Errorf("%w: response has no results", errBatchUnsupported)
		case len(resp.Results) != len(chunk):
			err = fmt.Errorf("osv: batch result count mismatch (%d results for %d queries)", len(resp.Results), len(chunk))
		}
		if err != nil {
			if errors.Is(err, errBatchUnsupported) {
				c.backOffBatch(batchUnsupportedBackoff)
			} else {
				c.backOffBatch(batchFailureBackoff)
			}
			return hydrate, items[start:]
		}
		for i, entry := range resp.Results {
			pv := chunk[i]
			if len(entry.Vulns) == 0 && strings.TrimSpace(entry.NextPageToken) == "" {
				var empty Advisories
				c.putCached(pv.Key(), empty)
				resolve(pv, empty, nil)
				continue
			}
			stubs := make([]string, 0, len(entry.Vulns))
			for _, v := range entry.Vulns {
				if id := strings.TrimSpace(v.ID); id != "" {
					stubs = append(stubs, id)
				}
			}
			hydrate = append(hydrate, pendingHydration{pv: pv, stubs: stubs})
		}
	}
	return hydrate, nil
}

// runSingles queries /v1/query for each job, at most workers at a time. When
// a query fails, the IDs the batch already reported for that release are kept
// (see mergeBatchStubs), so a failed hydration never drops a reported MAL-*
// advisory. Once fallbackFailureLimit queries in a row have failed, OSV is
// taken to be unreachable and the jobs not yet started fail at once with that
// error rather than each waiting out its own timeout.
func (c *Client) runSingles(ctx context.Context, jobs []pendingHydration, workers int, resolve resolveFunc) {
	if len(jobs) == 0 {
		return
	}
	queue := make(chan pendingHydration, len(jobs))
	for _, job := range jobs {
		queue <- job
	}
	close(queue)

	var (
		mu       sync.Mutex
		failures int
		lastErr  error
		wg       sync.WaitGroup
	)
	for range min(max(workers, 1), len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range queue {
				mu.Lock()
				skip := failures >= fallbackFailureLimit
				prevErr := lastErr
				mu.Unlock()

				var (
					adv Advisories
					err error
				)
				if skip {
					err = fmt.Errorf("osv: not queried after %d failed queries: %w", fallbackFailureLimit, prevErr)
				} else {
					adv, err = c.lookupSingle(ctx, job.pv.Package, job.pv.Version)
					mu.Lock()
					if err != nil {
						failures++
						lastErr = err
					} else {
						failures = 0
					}
					mu.Unlock()
				}
				if err != nil {
					mergeBatchStubs(&adv, job.stubs)
				}
				resolve(job.pv, adv, err)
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

// hasFindings reports whether adv lists or counts any advisory.
func (a Advisories) hasFindings() bool {
	return len(a.Malware) > 0 || a.MalwareOmitted > 0 || len(a.Vulns) > 0 || a.VulnsOmitted > 0
}

// batchAvailable reports whether /v1/querybatch may be tried now.
func (c *Client) batchAvailable() bool {
	return c.now().UnixNano() >= c.batchRetryAt.Load()
}

// backOffBatch stops the client from sending batches for d. A backoff
// already running that ends later is kept.
func (c *Client) backOffBatch(d time.Duration) {
	until := c.now().Add(d).UnixNano()
	for {
		cur := c.batchRetryAt.Load()
		if cur >= until || c.batchRetryAt.CompareAndSwap(cur, until) {
			return
		}
	}
}
