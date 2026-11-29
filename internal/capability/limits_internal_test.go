package capability

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// TestFingerprintKeepsAtMostMaxEvidence checks that a fingerprint stops
// keeping evidence at maxEvidence while still recording every capability,
// including those of files whose evidence no longer fits.
func TestFingerprintKeepsAtMostMaxEvidence(t *testing.T) {
	t.Parallel()
	perFile := []byte(strings.Repeat(`require("http");`, maxEvidencePerFile))
	files := make(map[string][]byte)
	nFiles := maxEvidence/maxEvidencePerFile + 20
	for i := range nFiles {
		files[fmt.Sprintf("package/lib/f%04d.js", i)] = perFile
	}
	// Sorts after every file above, so none of its evidence fits.
	files["package/z.js"] = []byte(`const t = process.env.TOKEN;`)

	build := func() model.Fingerprint {
		t.Helper()
		fp, err := BuildFingerprintFromInput(FingerprintInput{Package: "noisy", Version: "1.0.0", Files: files})
		if err != nil {
			t.Fatalf("BuildFingerprintFromInput: %v", err)
		}
		return fp
	}
	fp := build()
	if len(fp.Evidence) != maxEvidence {
		t.Fatalf("kept %d evidence items, want %d", len(fp.Evidence), maxEvidence)
	}
	if !fp.Capabilities.Has(model.CapEnvAccess) || !fp.FileCaps["package/z.js"].Has(model.CapEnvAccess) {
		t.Fatalf("capability of a file past the evidence cap was lost: caps %s, file caps %s", fp.Capabilities, fp.FileCaps["package/z.js"])
	}
	if last := fp.Evidence[len(fp.Evidence)-1].File; last != fmt.Sprintf("package/lib/f%04d.js", maxEvidence/maxEvidencePerFile-1) {
		t.Fatalf("last kept evidence is from %s, want the last file that fits", last)
	}
	again := build()
	again.AnalyzedAt = fp.AnalyzedAt
	if !reflect.DeepEqual(fp, again) {
		t.Fatal("fingerprints of the same files differ")
	}
}

// TestEvidenceReasonIsTruncated checks that a reason quoting source text
// is bounded like a snippet.
func TestEvidenceReasonIsTruncated(t *testing.T) {
	t.Parallel()
	// A Unicode escape opens the identifier.
	ident := "\\" + "u0061" + strings.Repeat("b", 64<<10)
	ev, caps, _ := AnalyzeSource("index.js", []byte("var "+ident+" = 1;\n"))
	if !caps.Has(model.CapObfuscation) || len(ev) == 0 {
		t.Fatalf("escaped identifier not reported: caps %s, %d evidence items", caps, len(ev))
	}
	for _, e := range ev {
		if len(e.Reason) > maxSnippetLen {
			t.Fatalf("reason is %d bytes, want at most %d", len(e.Reason), maxSnippetLen)
		}
	}
}
