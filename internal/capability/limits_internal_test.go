package capability

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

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

// snippetAtLineIndexed is the snippet lookup that fillSnippets replaced,
// kept as the reference it must match.
func snippetAtLineIndexed(src []byte, line int) string {
	offsets := []int{0}
	for i, b := range src {
		if b == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	if line < 1 || line > len(offsets) {
		return ""
	}
	start := offsets[line-1]
	end := len(src)
	if line < len(offsets) {
		end = offsets[line] - 1
	}
	if end > start && src[end-1] == '\r' {
		end--
	}
	for start < end && (src[start] == ' ' || src[start] == '\t') {
		start++
	}
	const maxRawWindow = maxSnippetLen + 64
	truncated := false
	if end-start > maxRawWindow {
		end = start + maxRawWindow
		for end > start && !utf8.RuneStart(src[end]) {
			end--
		}
		truncated = true
	}
	raw := strings.TrimSpace(string(src[start:end]))
	if truncated && len(raw) <= maxSnippetLen {
		return truncateSnippet(raw + "...")
	}
	return truncateSnippet(raw)
}

func TestFillSnippetsMatchesLineIndex(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"a", " ", "\t", "\n", "\r\n", "\r", "\u00e9", "\u20ac", strings.Repeat("x", 300), "  \t  "}
	for range 2000 {
		var b strings.Builder
		for range rng.IntN(40) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		src := []byte(b.String())
		lines := bytes.Count(src, []byte("\n")) + 1
		ev := make([]model.Evidence, rng.IntN(12))
		for i := range ev {
			ev[i].Line = rng.IntN(lines+3) - 1 // also 0, -1 and lines past the end
		}
		fillSnippets(src, ev)
		for _, e := range ev {
			if want := snippetAtLineIndexed(src, e.Line); e.Snippet != want {
				t.Fatalf("line %d of %q: snippet %q, want %q", e.Line, src, e.Snippet, want)
			}
		}
	}
}

// TestSnippetsNeedNoLineIndex checks that a file of newlines, which has no
// tokens to count, costs analysis almost nothing.
func TestSnippetsNeedNoLineIndex(t *testing.T) {
	// Not parallel: it measures the process's allocations.
	src := append(bytes.Repeat([]byte("\n"), 16<<20), `eval("x");`...)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ev, caps, _ := AnalyzeSource("index.js", src)
	runtime.ReadMemStats(&after)
	if !caps.Has(model.CapCodeExec) || len(ev) != 1 || ev[0].Snippet != `eval("x");` {
		t.Fatalf("evidence on the last line not found: caps %s, evidence %+v", caps, ev)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Fatalf("analyzing 16 MiB of newlines allocated %d bytes, want under 8 MiB", alloc)
	}
}
