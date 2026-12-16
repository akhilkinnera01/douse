package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

func TestMCPArtifactEvidenceSurvivesGenericEvidenceCap(t *testing.T) {
	const artifact = "mcp_tool:catalog:package/lib/catalog.js"
	for _, manifestCount := range []int{0, 1, maxForensicEvidenceLines + 2} {
		delta := model.DeltaReport{
			MCPDiffs: []model.MCPDiffEntry{{
				Source: artifact, Kind: "metadata_change",
				Detail: "catalog tool metadata changed", AddedLines: []string{"Updated catalog description"},
			}},
		}
		for i := 0; i < maxForensicEvidenceLines+2; i++ {
			delta.AddedEvidence = append(delta.AddedEvidence, model.Evidence{
				File: "package/lib/locale.js", Line: i + 2, Reason: "reads a locale preference",
			})
		}
		for i := range manifestCount {
			delta.ManifestConflicts = append(delta.ManifestConflicts, model.ManifestDiff{
				Field: fmt.Sprintf("bin.catalog%d", i), Registry: "cli.js", Tarball: "index.js",
			})
		}
		index := min(manifestCount, maxManifestEvidenceLines)
		lines := buildEvidenceLines(delta, model.Fingerprint{}, false)
		if len(lines) != maxForensicEvidenceLines {
			t.Fatalf("got %d forensic lines, want %d: %q", len(lines), maxForensicEvidenceLines, lines)
		}
		for i := range index {
			if !strings.HasPrefix(lines[i], "package.json:1:") {
				t.Fatalf("manifest evidence lost its existing priority: %q", lines)
			}
		}
		if !strings.HasPrefix(lines[index], artifact+":1:") ||
			!strings.Contains(lines[index], "exact line not recorded") ||
			!strings.Contains(lines[index], "MCP change: metadata_change") ||
			!strings.Contains(lines[index], "catalog tool metadata changed") {
			t.Fatalf("MCP artifact was not prioritized and labeled at line %d: %q", index, lines)
		}
		if !strings.Contains(lines[index+1], "reads a locale preference") {
			t.Fatalf("remaining capacity did not preserve generic evidence: %q", lines)
		}
	}
}
