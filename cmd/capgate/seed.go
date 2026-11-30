package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/store"
)

type npmLockfile struct {
	LockfileVersion int                          `json:"lockfileVersion"`
	Packages        map[string]npmLockfileEntry  `json:"packages"`
	Dependencies    map[string]npmLockfileV1Dep  `json:"dependencies"`
}

type npmLockfileEntry struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Integrity string `json:"integrity"`
	Link      bool   `json:"link"`
}

type npmLockfileV1Dep struct {
	Version      string                      `json:"version"`
	Integrity    string                      `json:"integrity"`
	Dependencies map[string]npmLockfileV1Dep `json:"dependencies"`
}

type seedSummary struct {
	Lockfile string `json:"lockfile"`
	Seeded   int    `json:"seeded"`
	Skipped  int    `json:"skipped"`
}

func runSeed(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".capgate"
	}

	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockfilePath := fs.String("lockfile", "package-lock.json", "path to npm package-lock.json (v2/v3 or v1)")
	dataDir := fs.String("data-dir", defaultDataDir, "CAS data directory")
	jsonOut := fs.Bool("json", false, "output JSON")

	if _, err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*lockfilePath) == "" {
		return errors.New("usage: capgate seed --lockfile package-lock.json [--data-dir ~/.capgate] [--json]")
	}

	raw, err := os.ReadFile(*lockfilePath)
	if err != nil {
		return fmt.Errorf("read lockfile %s: %w", *lockfilePath, err)
	}
	var lf npmLockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return fmt.Errorf("parse lockfile %s: %w", *lockfilePath, err)
	}

	st, err := store.New(*dataDir)
	if err != nil {
		return err
	}

	type seedItem struct {
		pkg    string
		ver    string
		sha512 string
	}
	seen := make(map[string]bool)
	var items []seedItem

	addItem := func(pkg, ver, integrity string) {
		pkg = strings.TrimSpace(pkg)
		ver = strings.TrimSpace(ver)
		if pkg == "" || ver == "" {
			return
		}
		shaHex := parseLockfileSHA512(integrity)
		if shaHex == "" {
			return
		}
		k := pkg + "@" + ver
		if seen[k] {
			return
		}
		seen[k] = true
		items = append(items, seedItem{pkg: pkg, ver: ver, sha512: shaHex})
	}

	if len(lf.Packages) > 0 {
		for pathKey, entry := range lf.Packages {
			if pathKey == "" || entry.Link {
				continue
			}
			pkg := entry.Name
			if pkg == "" {
				pkg = packageNameFromLockPath(pathKey)
			}
			addItem(pkg, entry.Version, entry.Integrity)
		}
	} else if len(lf.Dependencies) > 0 {
		var walk func(m map[string]npmLockfileV1Dep)
		walk = func(m map[string]npmLockfileV1Dep) {
			for name, dep := range m {
				addItem(name, dep.Version, dep.Integrity)
				if len(dep.Dependencies) > 0 {
					walk(dep.Dependencies)
				}
			}
		}
		walk(lf.Dependencies)
	}

	seeded := 0
	skipped := 0
	now := time.Now().UTC()
	for _, it := range items {
		// Never overwrite an already QUARANTINED or REVOKED record via TOFU
		// seeding, nor seed a version with an OSV malware advisory on record:
		// a lockfile does not clear the advisory.
		if existing, err := st.GetDecision(it.pkg, it.ver); err == nil && existing != nil {
			if existing.State.IsDisallowedBaseline() || existing.HasMalwareAdvisory() {
				skipped++
				continue
			}
		}
		if err := st.PutDecision(model.DecisionRecord{
			Package:        it.pkg,
			Version:        it.ver,
			SHA512:         it.sha512,
			State:          model.TrustAdmitted,
			BaselineSource: "lockfile_seed",
			Reason:         fmt.Sprintf("seeded from %s (TOFU)", *lockfilePath),
			UpdatedAt:      now,
		}); err != nil {
			return err
		}
		seeded++
	}

	summary := seedSummary{
		Lockfile: *lockfilePath,
		Seeded:   seeded,
		Skipped:  skipped,
	}
	if *jsonOut {
		return writePrettyJSON(stdout, summary)
	}
	fmt.Fprintf(stdout, "Seeded %d trusted lockfile baseline(s) from %s (%d skipped)\n", seeded, *lockfilePath, skipped)
	return nil
}

func packageNameFromLockPath(pathKey string) string {
	const marker = "node_modules/"
	idx := strings.LastIndex(pathKey, marker)
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(pathKey[idx+len(marker):])
}

func parseLockfileSHA512(integrity string) string {
	for _, tok := range strings.Fields(strings.TrimSpace(integrity)) {
		algo, b64, ok := strings.Cut(tok, "-")
		if !ok || !strings.EqualFold(algo, "sha512") || b64 == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
		}
		if len(raw) == sha512.Size {
			return hex.EncodeToString(raw)
		}
	}
	return ""
}
