//go:build phase3bench

package phase3

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

func TestMeasurePhaseThreeFingerprintTime(t *testing.T) {
	cache := os.Getenv("DOUSE_PHASE3_CACHE")
	if cache == "" {
		cache = os.Getenv("CAPGATE_PHASE3_CACHE")
	}
	if cache == "" {
		t.Fatal("set DOUSE_PHASE3_CACHE to the verified snapshot directory")
	}
	file, err := os.Open("releases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	latest := make(map[string][]string)
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		row := strings.Split(sc.Text(), "\t")
		if len(row) != 5 {
			t.Fatal("invalid manifest row")
		}
		latest[row[0]] = row
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(latest) != 102 {
		t.Fatalf("expected 102 packages, got %d", len(latest))
	}
	var names []string
	for n := range latest {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		r := latest[n]
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(r[3])))
		data, err := os.ReadFile(filepath.Join(cache, "files", key))
		if err != nil {
			t.Fatal(err)
		}
		res, err := tarball.InspectBytes(data, tarball.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		in := capability.FingerprintInput{Package: n, Version: r[1], SHA512: store.SHA512Hex(data),
			Scripts: res.PackageJSON.Scripts, HasBindingGyp: res.HasBindingGyp || res.PackageJSON.Gypfile,
			Files: res.SourceFiles, BinaryDigests: res.BinaryDigests, ReachableFiles: res.ReachableFiles,
			ExtraArtifacts: res.MCPArtifacts, NativeBinaries: res.NativeBinaries, WasmModules: res.WasmModules,
			Dependencies: res.PackageJSON.Dependencies, OptionalDependencies: res.PackageJSON.OptionalDependencies}
		if _, err := capability.BuildFingerprintFromInput(in); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		iterations := 0
		var elapsed time.Duration
		for iterations < 3 || elapsed < 25*time.Millisecond {
			if _, err := capability.BuildFingerprintFromInput(in); err != nil {
				t.Fatal(err)
			}
			iterations++
			elapsed = time.Since(started)
		}
		fmt.Printf("TIMING\t%s\t%s\t%d\t%d\n", n, r[1], elapsed.Nanoseconds(), iterations)
	}
}
