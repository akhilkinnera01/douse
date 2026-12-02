//go:build flowregress

package eval

// Offline flow diff regression over the real corpus pairs. The tarballs are
// not in the repository; point DOUSE_FLOW_CORPUS at a directory holding
// <id>/prev.tgz and <id>/next.tgz for every pair in the manifest and run
//
//	DOUSE_FLOW_CORPUS=/path/to/evalwork go test -tags flowregress ./internal/eval -run TestFlowRegression
//
// The manifest pins each tarball by sha256 and records what this code
// reports: the worst flow tier, the count of findings per tier, the
// baseline status and the decision in enforce mode. Pairs marked
// "reconstruction" (postmark-mcp and nx) have a next version rebuilt from
// public reports, not the published malicious tarball. Tarballs are read
// as data; nothing in them runs.
//
// After an intended change, rerun with -update-flowregress and review the
// manifest diff.

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

var updateFlowRegress = flag.Bool("update-flowregress", false, "rewrite the outcome columns of testdata/flowregress_manifest.tsv")

const flowRegressManifest = "testdata/flowregress_manifest.tsv"

// flowRegressIdentity is the number of leading columns that identify a
// pair: id, label, name, prev, next, prev sha256, next sha256, provenance.
const flowRegressIdentity = 8

func TestFlowRegression(t *testing.T) {
	dir := os.Getenv("DOUSE_FLOW_CORPUS")
	if dir == "" {
		dir = os.Getenv("CAPGATE_FLOW_CORPUS")
	}
	if dir == "" {
		t.Skip("DOUSE_FLOW_CORPUS is not set")
	}
	raw, err := os.ReadFile(flowRegressManifest)
	if err != nil {
		t.Fatal(err)
	}
	opts := policy.DefaultOptions()
	opts.FlowDiff = flowdiff.ModeEnforce
	engine := policy.NewEngine(opts)
	limits := tarball.DefaultLimits()

	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			out = append(out, line)
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < flowRegressIdentity {
			t.Fatalf("short manifest line: %q", line)
		}
		id, name, pv, nv := cols[0], cols[2], cols[3], cols[4]
		prevTgz := readPinned(t, filepath.Join(dir, id, "prev.tgz"), cols[5])
		nextTgz := readPinned(t, filepath.Join(dir, id, "next.tgz"), cols[6])
		if prevTgz == nil || nextTgz == nil {
			out = append(out, line)
			continue
		}

		ident := strings.Join(cols[:flowRegressIdentity], "\t")
		got := flowRegressOutcome(engine, limits, name, pv, nv, prevTgz, nextTgz)
		if !*updateFlowRegress {
			want := cols[flowRegressIdentity:]
			if strings.Join(want, "\t") != strings.Join(got, "\t") {
				t.Errorf("%s (%s %s->%s): want %v, got %v", id, name, pv, nv, want, got)
			}
		}
		out = append(out, ident+"\t"+strings.Join(got, "\t"))
	}
	if *updateFlowRegress {
		if err := os.WriteFile(flowRegressManifest, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// flowRegressOutcome evaluates one pair and returns the outcome columns. A
// tarball the inspector refuses (over the default size limits) is recorded
// as INSPECT_ERROR: the proxy refuses it before any flow diff runs.
func flowRegressOutcome(engine *policy.Engine, limits tarball.Limits, name, pv, nv string, prevTgz, nextTgz []byte) []string {
	inspectErr := []string{"-", "-", "-", "INSPECT_ERROR"}
	prevFP, err := fingerprintFromTarball(name, pv, prevTgz, limits)
	if err != nil {
		return inspectErr
	}
	_, _, dec, err := evaluateTarball(engine, limits, name, nv, nextTgz, &prevFP, nil)
	if err != nil {
		return inspectErr
	}
	delta := dec.Delta // the engine adds the flow findings to its copy
	var tiers [4]int
	worst := "-"
	for _, f := range delta.FlowFindings {
		if f.Tier >= 1 && f.Tier <= 3 {
			tiers[f.Tier]++
		}
	}
	for tier := 3; tier >= 1; tier-- {
		if tiers[tier] > 0 {
			worst = fmt.Sprintf("T%d", tier)
		}
	}
	return []string{worst, fmt.Sprintf("%d/%d/%d", tiers[1], tiers[2], tiers[3]), delta.FlowBaseline, string(dec.Decision)}
}

// readPinned reads a corpus tarball and checks its sha256 against the
// manifest; a missing or different file is an error, not a skip, so a
// stale corpus cannot pass silently.
func readPinned(t *testing.T, path, want string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%v", err)
		return nil
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("%s: sha256 %s, manifest pins %s", path, got, want)
		return nil
	}
	return b
}
