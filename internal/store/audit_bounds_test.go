package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
)

func auditLines(t *testing.T, dir string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, auditFile))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var lines [][]byte
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		if len(line) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

func manyNames(n, size int, fill string) []string {
	out := make([]string, n)
	for i := range out {
		name := fmt.Sprintf("dep-%d-", i)
		out[i] = name + strings.Repeat(fill, max(size-len(name), 0)/len(fill))
	}
	return out
}

func TestBoundTextMarksTheCutWithLengthAndDigest(t *testing.T) {
	short := "fits"
	if got, cut := boundText(short, 16); got != short || cut {
		t.Fatalf("boundText(%q) = %q, %v; want it unchanged", short, got, cut)
	}

	full := strings.Repeat("é", 3000) // two bytes each, so a byte limit can fall inside a rune
	got, cut := boundText(full, 1001)
	if !cut || len(got) > 1001 {
		t.Fatalf("boundText cut=%v len=%d, want a cut text of at most 1001 bytes", cut, len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("boundText cut inside a rune: %q", got[len(got)-120:])
	}
	sum := sha256.Sum256([]byte(full))
	wantMarker := fmt.Sprintf(" [truncated: %d bytes, sha256 %s]", len(full), hex.EncodeToString(sum[:]))
	if !strings.HasSuffix(got, wantMarker) || !strings.HasPrefix(full, strings.TrimSuffix(got, wantMarker)) {
		t.Fatalf("boundText = ...%q, want a prefix of the text and the marker %q", got[max(len(got)-160, 0):], wantMarker)
	}
	if !isTruncatedText(got) || isTruncatedText(full) {
		t.Fatalf("isTruncatedText does not tell the cut text from the full one")
	}
	if again, cut := boundText(got, 1001); again != got || cut {
		t.Fatalf("bounding a bounded text again changed it")
	}
}

func TestAppendAuditBoundsOversizedEventsAndKeepsTheChain(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// What a package shipping 12000 native binaries made the policy engine
	// produce before reasons were bounded: one reason of megabytes.
	reason := "native or WebAssembly binary introduced or modified (" + strings.Join(manyNames(12000, 200, "x"), ", ") + ")"
	malware := append(manyNames(40, 20, "M"), "not an id!")
	ev := model.AuditEvent{
		Package:                   "bomb",
		NewVersion:                "1.0.0",
		SHA512:                    strings.Repeat("ab", 64),
		Decision:                  model.DecisionQuarantine,
		Reason:                    reason,
		AddedRegistryDependencies: manyNames(5000, 300, "r"),
		YoungDependencies:         manyNames(5000, 300, "y"),
		UnimportedDependencies:    manyNames(5000, 300, "u"),
		UnverifiedDependencies:    manyNames(5000, 300, "v"),
		FlowFindings:              manyNames(33, 4000, "f"),
		MalwareAdvisories:         malware,
	}
	if err := st.AppendAudit(model.AuditEvent{Package: "before", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(ev); err != nil {
		t.Fatalf("AppendAudit(oversized event) = %v", err)
	}

	lines := auditLines(t, dir)
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d, want 2", len(lines))
	}
	if n := len(lines[1]); n > MaxAuditLineBytes {
		t.Fatalf("oversized event wrote a %d-byte line, want at most %d", n, MaxAuditLineBytes)
	}
	var got model.AuditEvent
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	if !got.Truncated {
		t.Fatal("a cut event must say so")
	}
	sum := sha256.Sum256([]byte(reason))
	if !strings.HasSuffix(got.Reason, fmt.Sprintf(" [truncated: %d bytes, sha256 %s]", len(reason), hex.EncodeToString(sum[:]))) {
		t.Fatalf("cut reason does not name the full reason's length and digest: ...%q", got.Reason[max(len(got.Reason)-160, 0):])
	}
	if !strings.HasPrefix(got.Reason, "native or WebAssembly binary introduced or modified (dep-0-") {
		t.Fatalf("cut reason lost its start: %q", got.Reason[:80])
	}
	if last := got.YoungDependencies[len(got.YoungDependencies)-1]; !strings.HasPrefix(last, "+") || !strings.HasSuffix(last, " more") {
		t.Fatalf("cut list does not count what it dropped: last entry %q", last)
	}
	// Advisories are never dropped from the count that marks malware.
	if len(got.MalwareAdvisories)+got.MalwareOmitted != len(malware) {
		t.Fatalf("malware advisories listed %d + omitted %d, want %d in all", len(got.MalwareAdvisories), got.MalwareOmitted, len(malware))
	}
	for _, id := range got.MalwareAdvisories {
		if !osv.ValidID(id) {
			t.Fatalf("invalid advisory ID %q listed", id)
		}
	}

	res, err := st.VerifyAuditChain()
	if err != nil || !res.Valid || res.ChainedEvents != 2 {
		t.Fatalf("VerifyAuditChain = %+v, %v; want 2 valid chained events", res, err)
	}

	// The next process on the data directory reads the head back and keeps
	// appending: the oversized event used to brick every later run.
	reopened, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.AppendAudit(model.AuditEvent{Package: "after", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); err != nil {
		t.Fatalf("AppendAudit after reopening = %v", err)
	}
	if res, err := reopened.VerifyAuditChain(); err != nil || res.ChainedEvents != 3 {
		t.Fatalf("VerifyAuditChain after reopening = %+v, %v", res, err)
	}
}

func TestAppendAuditKeepsEveryEventWithinTheLineLimit(t *testing.T) {
	// The longest line the final bounds let through: every text exactly as
	// long as they keep, and every byte of it needing a six-byte JSON escape.
	b := auditBoundsFinal
	worst := func(n int) string { return strings.Repeat("<", n) }
	worstList := func() []string {
		out := make([]string, 1000)
		for i := range out {
			out[i] = worst(b.listEntry)
		}
		return out
	}
	ev := model.AuditEvent{
		Package:                   worst(b.field),
		PrevVersion:               worst(b.field),
		BaselineSHA512:            worst(b.field),
		BaselineSource:            worst(b.field),
		NewVersion:                worst(b.field),
		SHA512:                    worst(b.field),
		FlowBaseline:              worst(b.field),
		Decision:                  model.DecisionKind(worst(b.field)),
		OSVStatus:                 model.OSVStatus(worst(b.field)),
		BaselineOSVStatus:         model.OSVStatus(worst(b.field)),
		Reason:                    worst(b.reason),
		AddedRegistryDependencies: worstList(),
		YoungDependencies:         worstList(),
		UnimportedDependencies:    worstList(),
		UnverifiedDependencies:    worstList(),
		AddedCaps:                 worstList(),
		FlowFindings:              worstList(),
		Evidence:                  worstList(),
		MalwareAdvisories:         manyNames(100, 64, "m"),
		MalwareOnRecord:           manyNames(100, 64, "o"),
		NewVersionCVEs:            manyNames(100, 64, "c"),
	}
	written, line, err := encodeAuditLine(ev, genesisAuditHash)
	if err != nil {
		t.Fatalf("encodeAuditLine(worst case) = %v", err)
	}
	if len(line) > MaxAuditLineBytes {
		t.Fatalf("worst-case line is %d bytes, want at most %d", len(line), MaxAuditLineBytes)
	}
	t.Logf("worst-case line: %d bytes of %d", len(line), MaxAuditLineBytes)
	if !written.Truncated || written.MalwareOmitted != 100-osv.MaxListedIDs {
		t.Fatalf("worst-case event: truncated=%v malware omitted=%d", written.Truncated, written.MalwareOmitted)
	}
	if hash, ok := computeRawAuditEntryHash(bytes.TrimSuffix(line, []byte("\n")), written.PrevHash, written.EntryHash); !ok || hash != written.EntryHash {
		t.Fatal("worst-case line does not verify against its own entry hash")
	}
}

func TestAppendAuditCutsLongEventsToTheFirstBounds(t *testing.T) {
	ev := model.AuditEvent{
		Package:           "long",
		NewVersion:        "1.0.0",
		Decision:          model.DecisionQuarantine,
		Reason:            strings.Repeat("r", 1<<20),
		YoungDependencies: manyNames(250, 30, "y"),
	}
	written, _, err := encodeAuditLine(ev, genesisAuditHash)
	if err != nil {
		t.Fatal(err)
	}
	if !written.Truncated || len(written.Reason) > MaxReasonBytes || len(written.Reason) < MaxReasonBytes-200 {
		t.Fatalf("reason kept %d bytes, want close to %d", len(written.Reason), MaxReasonBytes)
	}
	young := written.YoungDependencies
	if len(young) != auditBoundsFirst.listEntries+1 || young[0] != ev.YoungDependencies[0] || young[len(young)-1] != "+150 more" {
		t.Fatalf("young dependencies kept %d entries ending in %q, want %d names and \"+150 more\"", len(young), young[len(young)-1], auditBoundsFirst.listEntries)
	}
}

func TestAppendAuditLeavesOrdinaryEventsAsTheyAre(t *testing.T) {
	ev := model.AuditEvent{
		Package:                   "@scope/ordinary",
		NewVersion:                "2.3.4",
		SHA512:                    strings.Repeat("cd", 64),
		Decision:                  model.DecisionAllowWarn,
		Reason:                    "adds 3 registry dependencies",
		AddedRegistryDependencies: []string{"a", "b", "c"},
		FlowFindings:              []string{"T1 rule key file.js:3"},
		MalwareAdvisories:         []string{"MAL-2025-1"},
	}
	written, _, err := encodeAuditLine(ev, genesisAuditHash)
	if err != nil {
		t.Fatal(err)
	}
	written.PrevHash, written.EntryHash = "", ""
	if written.Truncated {
		t.Fatal("an ordinary event was marked as cut")
	}
	want, _ := json.Marshal(ev)
	gotJSON, _ := json.Marshal(written)
	if !bytes.Equal(want, gotJSON) {
		t.Fatalf("an ordinary event changed:\n got %s\nwant %s", gotJSON, want)
	}
}

func TestDecisionReasonsAreBounded(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	long := "intra-file capability shadowing coupling introduced (" + strings.Join(manyNames(12000, 100, "c"), ", ") + ")"
	if err := st.PutDecision(model.DecisionRecord{Package: "bomb", Version: "1.0.0", State: model.TrustQuarantined, Quarantined: true, Reason: long}); err != nil {
		t.Fatal(err)
	}
	rec, err := st.GetDecision("bomb", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Reason) > MaxReasonBytes || !isTruncatedText(rec.Reason) {
		t.Fatalf("decision reason is %d bytes (cut marker %v), want at most %d", len(rec.Reason), isTruncatedText(rec.Reason), MaxReasonBytes)
	}
	// The same verdict again is not a change, so decisions.json is not rewritten.
	before, _ := os.Stat(filepath.Join(dir, decisionsFile))
	if err := st.PutDecision(model.DecisionRecord{Package: "bomb", Version: "1.0.0", State: model.TrustQuarantined, Quarantined: true, Reason: long, UpdatedAt: rec.UpdatedAt}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(dir, decisionsFile))
	if !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatal("the same long verdict rewrote decisions.json")
	}
	if after.Size() > 2*MaxReasonBytes {
		t.Fatalf("decisions.json is %d bytes for one record", after.Size())
	}
}

func TestDecisionReasonsWrittenBeforeTheBoundAreCutOnLoad(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("r", 1<<20)
	predecessor := legacyRejectedPrefix + "contains suspicious static egress sink " + strings.Repeat("p", 1<<20)
	legacy := map[string]model.DecisionRecord{
		"big@1.0.0":  {Package: "big", Version: "1.0.0", State: model.TrustQuarantined, Quarantined: true, Reason: long},
		"pred@1.0.0": {Package: "pred", Version: "1.0.0", State: model.TrustQuarantined, Quarantined: true, Reason: predecessor},
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, decisionsFile), data, filePerm); err != nil {
		t.Fatal(err)
	}
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	big, err := st.GetDecision("big", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(big.Reason) > MaxReasonBytes {
		t.Fatalf("legacy reason kept %d bytes on load", len(big.Reason))
	}
	// PurgeBootstrapQuarantines decides on a legacy predecessor's reason, so
	// it stays whole until a write replaces it.
	pred, err := st.GetDecision("pred", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if pred.Reason != predecessor {
		t.Fatal("a legacy predecessor reason was cut on load")
	}
	if err := st.PutDecision(model.DecisionRecord{Package: "other", Version: "1.0.0", State: model.TrustAdmitted}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, decisionsFile)); fi.Size() > 1<<20+4*MaxReasonBytes {
		t.Fatalf("decisions.json still holds the legacy reason after a write: %d bytes", fi.Size())
	}
}

func TestPurgeBootstrapQuarantinesKeepsCutReasons(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The words that make the rejection stand come after a long list, so
	// the bound cuts them off.
	reason := legacyRejectedPrefix + "predecessor 1.0.0 would get QUARANTINE against anchor 0.9.0 (intra-file capability shadowing coupling introduced (" +
		strings.Join(manyNames(500, 60, "c"), ", ") + "); suspicious static egress destination introduced (evil.example))"
	if err := st.PutDecision(model.DecisionRecord{Package: "walked", Version: "1.0.0", State: model.TrustQuarantined, Quarantined: true, Reason: reason}); err != nil {
		t.Fatal(err)
	}
	purged, err := st.PurgeBootstrapQuarantines()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.GetDecision("walked", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if purged != 0 || rec.State != model.TrustQuarantined {
		t.Fatalf("purge downgraded a rejection whose reason was cut: purged=%d state=%s", purged, rec.State)
	}
}

// writeUnboundedAuditLines writes events chained from genesis the way
// AppendAudit did before records were bounded: whole, however long.
func writeUnboundedAuditLines(t *testing.T, path string, events ...model.AuditEvent) {
	t.Helper()
	var buf bytes.Buffer
	prev := genesisAuditHash
	for _, ev := range events {
		ev.PrevHash = prev
		hash, err := computeAuditEntryHash(ev)
		if err != nil {
			t.Fatal(err)
		}
		ev.EntryHash = hash
		line, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		prev = hash
	}
	if err := os.WriteFile(path, buf.Bytes(), filePerm); err != nil {
		t.Fatal(err)
	}
}

func TestReadersAcceptLinesWrittenBeforeTheBound(t *testing.T) {
	for _, tc := range []struct {
		name     string
		size     int
		position string
	}{
		// Over the old tail limit: the next AppendAudit failed.
		{"last line of 1.2 MB", 1200 << 10, "last"},
		// Over the old scanner limit: verification and every reader failed.
		{"last line of 4.6 MB", 4600 << 10, "last"},
		{"line of 4.6 MB in the middle", 4600 << 10, "middle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			big := model.AuditEvent{Package: "bomb", NewVersion: "1.0.0", Decision: model.DecisionQuarantine, Reason: strings.Repeat("b", tc.size)}
			events := []model.AuditEvent{{Package: "first", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}, big}
			if tc.position == "middle" {
				events = append(events, model.AuditEvent{Package: "later", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane})
			}
			writeUnboundedAuditLines(t, filepath.Join(dir, auditFile), events...)

			st, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := st.VerifyAuditChain(); err != nil || !res.Valid || res.ChainedEvents != len(events) {
				t.Fatalf("VerifyAuditChain = %+v, %v", res, err)
			}
			if err := st.AppendAudit(model.AuditEvent{Package: "next", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); err != nil {
				t.Fatalf("AppendAudit after an unbounded line = %v", err)
			}
			if res, err := st.VerifyAuditChain(); err != nil || res.ChainedEvents != len(events)+1 {
				t.Fatalf("VerifyAuditChain after appending = %+v, %v", res, err)
			}
			got, err := st.QueryAudit(0)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(events)+1 {
				t.Fatalf("QueryAudit returned %d events, want %d", len(got), len(events)+1)
			}
			read := got[1]
			if !read.Truncated || len(read.Reason) > MaxReasonBytes || !isTruncatedText(read.Reason) {
				t.Fatalf("an unbounded event is read back with a %d-byte reason (truncated=%v)", len(read.Reason), read.Truncated)
			}
		})
	}
}

func TestAuditReaderHandlesLineEndingsLikeTheScannerDid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, auditFile)
	writeUnboundedAuditLines(t, path,
		model.AuditEvent{Package: "a", NewVersion: "1.0.0"},
		model.AuditEvent{Package: "b", NewVersion: "1.0.0"},
		model.AuditEvent{Package: "c", NewVersion: "1.0.0"},
	)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// CRLF line endings, a blank line, and no line break after the last line.
	data = bytes.Replace(data, []byte("\n"), []byte("\r\n\n"), 1)
	data = bytes.TrimSuffix(data, []byte("\n"))
	if err := os.WriteFile(path, data, filePerm); err != nil {
		t.Fatal(err)
	}
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := st.VerifyAuditChain(); err != nil || res.ChainedEvents != 3 {
		t.Fatalf("VerifyAuditChain = %+v, %v", res, err)
	}
	events, err := st.QueryAudit(0)
	if err != nil || len(events) != 3 || events[2].Package != "c" {
		t.Fatalf("QueryAudit = %d events, %v", len(events), err)
	}
}
