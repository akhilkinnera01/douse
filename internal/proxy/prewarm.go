package proxy

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/akhilkinnera01/douse/internal/osv"
)

const (
	maxPrewarmLockfileBytes = 16 << 20
	maxPrewarmPackages      = 512
	prewarmPackumentWorkers = 16
)

type prewarmLockfileDoc struct {
	Packages map[string]struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		Resolved   string `json:"resolved"`
		Link       bool   `json:"link"`
		Extraneous bool   `json:"extraneous"`
	} `json:"packages"`
}

// triggerLockfilePrewarm lazily warms OSV (via one /v1/querybatch) and
// disk-cached anonymous packuments (via conditional If-None-Match 304) from a
// read-only package-lock.json when the first anonymous registry request hits
// this proxy. Runs at most once per Server and is cancelled immediately on
// Server.Shutdown.
//
// Security and privacy invariants:
//   - Never modifies package-lock.json.
//   - Never fires when npm serves everything from its own cache (0 requests).
//   - Never queries upstream or OSV for private or AuthGated packages: a
//     lockfile entry is eligible only if its resolved URL matches this server's
//     public upstream origin (or is empty after Douse lockfile normalization AND
//     the package is already present in Douse's anonymous local disk cache).
//   - Every OSV lookup is still live (fresh /v1/querybatch + full /v1/query
//     hydration) and every packument is still live-revalidated via If-None-Match.
func (s *Server) triggerLockfilePrewarm() {
	if strings.TrimSpace(s.cfg.LockfilePath) == "" || s.cfg.Store == nil {
		return
	}
	s.prewarmOnce.Do(func() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.runLockfilePrewarm()
		}()
	})
}

func (s *Server) runLockfilePrewarm() {
	ctx := s.serverCtx
	if ctx == nil || ctx.Err() != nil {
		return
	}

	entries, err := readLockfilePrewarmEntries(s.cfg.LockfilePath)
	if err != nil || len(entries) == 0 {
		return
	}

	var (
		packPkgs   []string
		osvTargets []osv.PackageVersion
		seenPack   = make(map[string]struct{}, len(entries))
		seenOSV    = make(map[string]struct{}, len(entries)*2)
	)

	addOSV := func(pkg, ver string) {
		if pkg == "" || ver == "" {
			return
		}
		k := pkg + "@" + ver
		if _, dup := seenOSV[k]; dup {
			return
		}
		seenOSV[k] = struct{}{}
		osvTargets = append(osvTargets, osv.PackageVersion{Package: pkg, Version: ver})
	}

	for _, e := range entries {
		if ctx.Err() != nil {
			return
		}
		explicitPublic := e.resolved != "" && isPrewarmPublicResolvedURL(e.resolved, s.upstreamOrigin)
		if e.resolved != "" && !explicitPublic {
			// Skip private/non-origin registries completely.
			continue
		}

		hasAnonDiskPack := s.cfg.Store.HasPackumentMeta(s.upstreamOrigin, e.pkg)
		if hasAnonDiskPack {
			if _, dup := seenPack[e.pkg]; !dup && len(packPkgs) < maxPrewarmPackages {
				seenPack[e.pkg] = struct{}{}
				packPkgs = append(packPkgs, e.pkg)
			}
		}

		// Only include in OSV pre-batch when the package is verifiably public
		// (explicit public registry resolved URL, already in anonymous disk
		// packument cache, or already cached in CAS with !AuthGated).
		osvEligible := explicitPublic || hasAnonDiskPack
		if !osvEligible {
			if sha, err := s.cfg.Store.GetVersionSHA512(e.pkg, e.ver); err == nil && sha != "" {
				if fp, err := s.cfg.Store.GetFingerprint(sha); err == nil && fp != nil && !fp.AuthGated {
					osvEligible = true
				}
			}
		}
		if !osvEligible || len(seenOSV) >= maxPrewarmPackages*2 {
			continue
		}

		addOSV(e.pkg, e.ver)
		// Also include the cached trusted predecessor (if stored and public)
		// so target + baseline OSV checks land in the exact same /v1/querybatch.
		if prevFP, err := s.cfg.Store.GetTrustedPrevFingerprint(e.pkg, e.ver, nil); err == nil && prevFP != nil && !prevFP.AuthGated {
			addOSV(e.pkg, prevFP.Version)
		}
	}

	var wg sync.WaitGroup
	if s.cfg.OSVClient != nil && len(osvTargets) >= 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.cfg.OSVClient.LookupBatch(ctx, osvTargets)
		}()
	}

	if len(packPkgs) > 1 {
		workers := prewarmPackumentWorkers
		if len(packPkgs) < workers {
			workers = len(packPkgs)
		}
		jobs := make(chan string, len(packPkgs))
		for _, pkg := range packPkgs {
			jobs <- pkg
		}
		close(jobs)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for pkg := range jobs {
					if ctx.Err() != nil {
						return
					}
					_, _ = s.getOrFetchPackument(ctx, pkg, nil)
				}
			}()
		}
	}

	wg.Wait()
}

type prewarmEntry struct {
	pkg      string
	ver      string
	resolved string
}

func readLockfilePrewarmEntries(path string) ([]prewarmEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxPrewarmLockfileBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPrewarmLockfileBytes {
		return nil, err
	}
	var doc prewarmLockfileDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Packages) == 0 {
		return nil, nil
	}
	out := make([]prewarmEntry, 0, min(len(doc.Packages), maxPrewarmPackages))
	seen := make(map[string]struct{}, min(len(doc.Packages), maxPrewarmPackages))
	for key, entry := range doc.Packages {
		if key == "" || entry.Link || entry.Extraneous {
			continue
		}
		ver := strings.TrimSpace(entry.Version)
		if ver == "" {
			continue
		}
		pkg := strings.TrimSpace(entry.Name)
		if pkg == "" {
			pkg = packageNameFromLockfileKey(key)
		}
		if pkg == "" {
			continue
		}
		dedup := pkg + "@" + ver + "|" + strings.TrimSpace(entry.Resolved)
		if _, dup := seen[dedup]; dup {
			continue
		}
		seen[dedup] = struct{}{}
		out = append(out, prewarmEntry{
			pkg:      pkg,
			ver:      ver,
			resolved: strings.TrimSpace(entry.Resolved),
		})
		if len(out) >= maxPrewarmPackages {
			break
		}
	}
	return out, nil
}

func packageNameFromLockfileKey(key string) string {
	const marker = "node_modules/"
	idx := strings.LastIndex(key, marker)
	if idx < 0 {
		return ""
	}
	name := strings.TrimSpace(key[idx+len(marker):])
	if name == "" || strings.HasPrefix(name, "/") {
		return ""
	}
	return name
}

func isPrewarmPublicResolvedURL(raw, upstreamOrigin string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if origin == strings.ToLower(strings.TrimSpace(upstreamOrigin)) {
		return true
	}
	return IsCanonicalPublicNPMRegistry(origin) && IsCanonicalPublicNPMRegistry(upstreamOrigin)
}
