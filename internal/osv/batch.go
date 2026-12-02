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
)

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
// advisories or a continuation token are hydrated through Lookup so full
// alias resolution (MAL-* / CVE-*), pagination, ValidID filtering, and
// MaxListedIDs bounds match single-package Lookup identically.
//
// If a chunk or hydration call fails, LookupBatch returns all resolved
// advisories (including stub IDs already reported by /v1/querybatch for any
// package whose hydration failed) alongside the first error so callers never
// lose a confirmed malware hit.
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
			out[key] = cached
			continue
		}
		uncached = append(uncached, pv)
	}

	if len(uncached) == 0 {
		return out, nil
	}

	var toHydrate []pendingHydration
	var firstErr error

	for start := 0; start < len(uncached); start += maxBatchQueries {
		end := start + maxBatchQueries
		if end > len(uncached) {
			end = len(uncached)
		}
		chunk := uncached[start:end]

		reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
		resp, err := c.queryBatchChunk(reqCtx, chunk)
		cancel()
		if err != nil {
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
		return out, firstErr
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

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				adv, err := c.Lookup(ctx, item.pv.Package, item.pv.Version)
				if err != nil {
					// Preserve any stub IDs /v1/querybatch already returned so a
					// hydration outage can never drop a reported MAL-* advisory.
					mergeBatchStubs(&adv, item.stubs)
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					if len(adv.Malware) > 0 || adv.MalwareOmitted > 0 || len(adv.Vulns) > 0 || adv.VulnsOmitted > 0 {
						out[item.pv.Key()] = adv
					}
					mu.Unlock()
					continue
				}
				mu.Lock()
				out[item.pv.Key()] = adv
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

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

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return batchQueryResponse{}, fmt.Errorf("osv: batch request failed: %w", err)
	}
	defer resp.Body.Close()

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
