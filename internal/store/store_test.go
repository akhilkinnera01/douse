package store

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

func TestVerifySRIAndHexHelpers(t *testing.T) {
	t.Parallel()

	payload := []byte("tarball-payload-bytes")
	sum512 := sha512.Sum512(payload)
	wantHex512 := hex.EncodeToString(sum512[:])
	sri512 := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])

	gotHex, err := VerifySRI(payload, sri512)
	if err != nil {
		t.Fatalf("VerifySRI sha512 failed: %v", err)
	}
	if gotHex != wantHex512 {
		t.Fatalf("got hex %s, want %s", gotHex, wantHex512)
	}

	// Multi-token SRI (prefers strongest hash sha512).
	sum1 := sha1.Sum(payload)
	sriMulti := "sha1-" + base64.StdEncoding.EncodeToString(sum1[:]) + " " + sri512
	gotHex, err = VerifySRI(payload, sriMulti)
	if err != nil || gotHex != wantHex512 {
		t.Fatalf("VerifySRI multi-token failed: got=%s err=%v", gotHex, err)
	}

	// Mismatch error on tampered payload.
	if _, err := VerifySRI([]byte("tampered"), sri512); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on tampered payload, got %v", err)
	}

	// Invalid/empty SRI.
	if _, err := VerifySRI(payload, ""); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on empty SRI, got %v", err)
	}
	if _, err := VerifySRI(payload, "md5-1234"); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on unsupported algo, got %v", err)
	}

	// Hex helpers.
	if err := VerifySHA512Hex(payload, wantHex512); err != nil {
		t.Fatalf("VerifySHA512Hex failed: %v", err)
	}
	if err := VerifySHA512Hex([]byte("bad"), wantHex512); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch from VerifySHA512Hex, got %v", err)
	}

	wantHex1 := hex.EncodeToString(sum1[:])
	if err := VerifySHA1Hex(payload, wantHex1); err != nil {
		t.Fatalf("VerifySHA1Hex failed: %v", err)
	}
	if err := VerifySHA1Hex([]byte("bad"), wantHex1); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch from VerifySHA1Hex, got %v", err)
	}
}

func TestStoreTarballFingerprintAndPrevLookup(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New store: %v", err)
	}

	tgz := []byte("fake-tgz-content-1")
	hash1 := SHA512Hex(tgz)
	storedPath, err := s.PutTarball(hash1, tgz)
	if err != nil {
		t.Fatalf("PutTarball: %v", err)
	}
	wantPath := filepath.Join(dir, "tarballs", "sha512", hash1[:2], hash1+".tgz")
	if storedPath != wantPath {
		t.Fatalf("tarball path = %s, want %s", storedPath, wantPath)
	}

	gotBytes, err := s.GetTarball(hash1)
	if err != nil {
		t.Fatalf("GetTarball: %v", err)
	}
	if string(gotBytes) != string(tgz) {
		t.Fatalf("tarball content mismatch")
	}

	// Reject mismatched hash on PutTarball.
	if _, err := s.PutTarball(hash1, []byte("wrong-bytes")); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on CAS hash mismatch, got %v", err)
	}

	// Store two versions of a scoped package and verify GetPrevFingerprint.
	fp1 := model.Fingerprint{
		Package:      "@scope/pkg",
		Version:      "1.0.0",
		SHA512:       hash1,
		Capabilities: model.CapEnvAccess,
		FileCount:    3,
		TotalBytes:   120,
	}
	if err := s.PutFingerprint(fp1); err != nil {
		t.Fatalf("PutFingerprint v1: %v", err)
	}

	tgz2 := []byte("fake-tgz-content-2")
	hash2 := SHA512Hex(tgz2)
	fp2 := model.Fingerprint{
		Package:      "@scope/pkg",
		Version:      "1.1.0",
		SHA512:       hash2,
		Capabilities: model.CapEnvAccess | model.CapNetEgress,
		FileCount:    4,
		TotalBytes:   200,
	}
	if err := s.PutFingerprint(fp2); err != nil {
		t.Fatalf("PutFingerprint v2: %v", err)
	}

	gotHash, err := s.GetVersionSHA512("@scope/pkg", "1.0.0")
	if err != nil || gotHash != hash1 {
		t.Fatalf("GetVersionSHA512 got=%s err=%v, want=%s", gotHash, err, hash1)
	}

	prev, err := s.GetPrevFingerprint("@scope/pkg", "1.2.0")
	if err != nil {
		t.Fatalf("GetPrevFingerprint: %v", err)
	}
	if prev.Version != "1.1.0" || prev.SHA512 != hash2 {
		t.Fatalf("expected prev v1.1.0, got %+v", prev)
	}

	prevFrom110, err := s.GetPrevFingerprint("@scope/pkg", "1.1.0")
	if err != nil {
		t.Fatalf("GetPrevFingerprint excluding 1.1.0: %v", err)
	}
	if prevFrom110.Version != "1.0.0" || prevFrom110.SHA512 != hash1 {
		t.Fatalf("expected prev v1.0.0, got %+v", prevFrom110)
	}

	if _, err := s.GetPrevFingerprint("unknown-pkg", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown pkg, got %v", err)
	}
}

func TestStoreAtomicApprovalsAndAudit(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New store: %v", err)
	}

	hash := SHA512Hex([]byte("approved-pkg"))
	rec := model.ApprovalRecord{
		Package:    "evil-helper",
		Version:    "2.0.1",
		SHA512:     hash,
		ApprovedBy: "alice",
		Reason:     "reviewed diff",
	}
	if err := s.PutApproval(rec); err != nil {
		t.Fatalf("PutApproval: %v", err)
	}

	// Ensure no leftover temp files remain in baseDir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == "" && len(e.Name()) > 4 && e.Name()[:5] == ".tmp-" {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}

	// Re-open store from disk to verify persistence.
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("re-open store: %v", err)
	}
	got, err := s2.GetApproval("evil-helper", "2.0.1")
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if got.SHA512 != hash || got.ApprovedBy != "alice" || got.ApprovedAt.IsZero() {
		t.Fatalf("unexpected approval record: %+v", got)
	}

	list, err := s2.ListApprovals()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListApprovals got=%v err=%v", list, err)
	}

	// Append and query audit events.
	for i := range 5 {
		err := s2.AppendAudit(model.AuditEvent{
			Timestamp:  time.Now().UTC().Add(time.Duration(i) * time.Second),
			Package:    "pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			SHA512:     hash,
			Decision:   model.DecisionAllowFastLane,
			Reason:     "clean",
			LatencyMs:  1.5,
		})
		if err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}

	lastTwo, err := s2.QueryAudit(2)
	if err != nil {
		t.Fatalf("QueryAudit(2): %v", err)
	}
	if len(lastTwo) != 2 || lastTwo[0].NewVersion != "1.0.3" || lastTwo[1].NewVersion != "1.0.4" {
		t.Fatalf("unexpected QueryAudit(2): %+v", lastTwo)
	}

	allEvents, err := s2.QueryAudit(0)
	if err != nil || len(allEvents) != 5 {
		t.Fatalf("QueryAudit(0) got len=%d err=%v", len(allEvents), err)
	}
}

func TestStoreConcurrentReadsAndWrites(t *testing.T) {
	t.Parallel()

	s, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New store: %v", err)
	}

	const workers = 24
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := range workers {
		go func(id int) {
			defer wg.Done()
			payload := []byte(fmt.Sprintf("tarball-%d", id))
			hash := SHA512Hex(payload)

			if _, err := s.PutTarball(hash, payload); err != nil {
				t.Errorf("PutTarball %d: %v", id, err)
			}
			if _, err := s.GetTarball(hash); err != nil {
				t.Errorf("GetTarball %d: %v", id, err)
			}
			if err := s.PutFingerprint(model.Fingerprint{
				Package: fmt.Sprintf("pkg-%d", id%4),
				Version: fmt.Sprintf("1.0.%d", id),
				SHA512:  hash,
			}); err != nil {
				t.Errorf("PutFingerprint %d: %v", id, err)
			}
			if err := s.PutApproval(model.ApprovalRecord{
				Package:    fmt.Sprintf("pkg-%d", id%4),
				Version:    fmt.Sprintf("1.0.%d", id),
				SHA512:     hash,
				ApprovedBy: "tester",
				Reason:     "concurrent test",
			}); err != nil {
				t.Errorf("PutApproval %d: %v", id, err)
			}
			if _, err := s.ListApprovals(); err != nil {
				t.Errorf("ListApprovals %d: %v", id, err)
			}
			if err := s.AppendAudit(model.AuditEvent{
				Package:    fmt.Sprintf("pkg-%d", id%4),
				NewVersion: fmt.Sprintf("1.0.%d", id),
				SHA512:     hash,
				Decision:   model.DecisionAllowFastLane,
				Reason:     "ok",
			}); err != nil {
				t.Errorf("AppendAudit %d: %v", id, err)
			}
			if _, err := s.QueryAudit(5); err != nil {
				t.Errorf("QueryAudit %d: %v", id, err)
			}
		}(i)
	}

	wg.Wait()

	approvals, err := s.ListApprovals()
	if err != nil {
		t.Fatalf("final ListApprovals: %v", err)
	}
	if len(approvals) != workers {
		t.Fatalf("expected %d approvals, got %d", workers, len(approvals))
	}

	audit, err := s.QueryAudit(0)
	if err != nil {
		t.Fatalf("final QueryAudit: %v", err)
	}
	if len(audit) != workers {
		t.Fatalf("expected %d audit events, got %d", workers, len(audit))
	}
}

func TestStoreTarballLRUEviction(t *testing.T) {
	t.Parallel()

	p1 := bytes.Repeat([]byte("a"), 128)
	p2 := bytes.Repeat([]byte("b"), 128)
	p3 := bytes.Repeat([]byte("c"), 128)
	h1, h2, h3 := SHA512Hex(p1), SHA512Hex(p2), SHA512Hex(p3)

	// Allow up to 2 tarballs (256 bytes) before LRU eviction kicks in.
	s, err := NewWithOptions(t.TempDir(), Options{
		MaxTarballCacheBytes: 260,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	if _, err := s.PutTarball(h1, p1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := s.PutTarball(h2, p2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	// Touch p1 via GetTarball so p2 becomes the oldest (LRU) entry.
	if _, err := s.GetTarball(h1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	if _, err := s.PutTarball(h3, p3); err != nil {
		t.Fatal(err)
	}

	has1, _ := s.HasTarball(h1)
	has2, _ := s.HasTarball(h2)
	has3, _ := s.HasTarball(h3)
	if !has1 || has2 || !has3 {
		t.Fatalf("LRU eviction mismatch: has1=%v has2=%v has3=%v (want true, false, true)", has1, has2, has3)
	}

	stats, err := s.CacheStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.FileCount != 2 || stats.TotalBytes != 256 {
		t.Fatalf("CacheStats = %+v, want FileCount=2 TotalBytes=256", stats)
	}
}

func TestStoreAuditRotationAndQueryAcrossBackups(t *testing.T) {
	t.Parallel()

	s, err := NewWithOptions(t.TempDir(), Options{
		MaxAuditBytes:   280,
		MaxAuditBackups: 2,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	hash := SHA512Hex([]byte("sample"))
	for i := range 12 {
		err := s.AppendAudit(model.AuditEvent{
			Timestamp:  time.Now().UTC().Add(time.Duration(i) * time.Second),
			Package:    "rot-pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			SHA512:     hash,
			Decision:   model.DecisionAllowFastLane,
			Reason:     "zero-delta fast lane verification event",
			LatencyMs:  0.5,
		})
		if err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}

	// Expect audit.jsonl, audit.jsonl.1, audit.jsonl.2 (and no .3).
	if _, err := os.Stat(filepath.Join(s.BaseDir(), "audit.jsonl.1")); err != nil {
		t.Fatalf("expected rotated audit.jsonl.1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.BaseDir(), "audit.jsonl.2")); err != nil {
		t.Fatalf("expected rotated audit.jsonl.2: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.BaseDir(), "audit.jsonl.3")); !os.IsNotExist(err) {
		t.Fatalf("did not expect audit.jsonl.3 beyond MaxAuditBackups=2")
	}

	events, err := s.QueryAudit(0)
	if err != nil {
		t.Fatalf("QueryAudit(0): %v", err)
	}
	if len(events) < 3 {
		t.Fatalf("expected events across rotated files, got %d", len(events))
	}
	if events[len(events)-1].NewVersion != "1.0.11" {
		t.Fatalf("latest event = %s, want 1.0.11", events[len(events)-1].NewVersion)
	}
	vr, err := s.VerifyAuditChain()
	if err != nil || !vr.Valid || vr.ChainedEvents != len(events) {
		t.Fatalf("VerifyAuditChain across rotated files failed: res=%+v err=%v", vr, err)
	}
}

func TestStoreReadIntegrityVerificationAndAuditTamperDetection(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Corrupting a cached tarball on disk must be caught on GetTarball.
	payload := []byte("verified-tarball-content")
	hash := SHA512Hex(payload)
	path, err := s.PutTarball(hash, payload)
	if err != nil {
		t.Fatalf("PutTarball: %v", err)
	}
	if err := os.WriteFile(path, []byte("tampered-on-disk"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	if _, err := s.GetTarball(hash); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on disk-tampered tarball, got %v", err)
	}

	// 2. Hash-chained audit log passes verification when intact and fails if tampered.
	for i := range 3 {
		if err := s.AppendAudit(model.AuditEvent{
			Package:    "audit-pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			SHA512:     hash,
			Decision:   model.DecisionAllowFastLane,
			Reason:     "clean",
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}

	vr, err := s.VerifyAuditChain()
	if err != nil || !vr.Valid || vr.ChainedEvents != 3 {
		t.Fatalf("expected valid chain of 3 events, got res=%+v err=%v", vr, err)
	}

	// Tamper with audit.jsonl by rewriting ALLOW_FAST_LANE -> QUARANTINE.
	auditPath := filepath.Join(dir, auditFile)
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte("ALLOW_FAST_LANE"), []byte("QUARANTINE"), 1)
	if err := os.WriteFile(auditPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("expected ErrAuditTampered after editing audit.jsonl, got %v", err)
	}
}

// An audit log written before the OSV fields existed must keep verifying.
// VerifyAuditChain hashes each entry again as the current AuditEvent
// marshals it, so a field added without omitempty would change the hash of
// every older entry and report the log as tampered. The entries in
// testdata/audit_before_osv.jsonl were written by AppendAudit at 9a6f817,
// the commit before the OSV fields were added.
func TestVerifyAuditChain_EntriesFromBeforeTheOSVFields(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	old, err := os.ReadFile(filepath.Join("testdata", "audit_before_osv.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, auditFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	vr, err := s.VerifyAuditChain()
	if err != nil || !vr.Valid || vr.ChainedEvents != 3 {
		t.Fatalf("expected the 3 older entries to verify, got res=%+v err=%v", vr, err)
	}

	// An entry with every OSV field set chains onto them.
	if err := s.AppendAudit(model.AuditEvent{
		Package:           "left-pad",
		PrevVersion:       "1.3.1",
		NewVersion:        "1.3.3",
		SHA512:            SHA512Hex([]byte("left-pad-1.3.3")),
		Decision:          model.DecisionQuarantine,
		Reason:            "OSV malware advisory MAL-2026-1 and 2 more flags this exact version as malicious",
		MalwareAdvisories: []string{"MAL-2026-1"},
		MalwareOmitted:    2,
		NewVersionCVEs:    []string{"CVE-2026-1"},
		NewCVEsOmitted:    1,
		OSVStatus:         model.OSVAnswered,
		BaselineOSVStatus: model.OSVUnavailable,
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	vr, err = s.VerifyAuditChain()
	if err != nil || !vr.Valid || vr.ChainedEvents != 4 {
		t.Fatalf("expected a valid chain of 4 events, got res=%+v err=%v", vr, err)
	}
}

func TestStoreAuditPrefixTruncationAndMultiStoreConcurrency(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	s1, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	hash := SHA512Hex([]byte("multi-store"))

	// Two independent Store instances sharing the same directory (simulating two
	// concurrent douse processes) must NOT fork the audit hash chain.
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			if err := s1.AppendAudit(model.AuditEvent{
				Package:    "proc-a",
				NewVersion: fmt.Sprintf("1.0.%d", n),
				SHA512:     hash,
				Decision:   model.DecisionAllowFastLane,
				Reason:     "a",
			}); err != nil {
				t.Errorf("s1 AppendAudit %d: %v", n, err)
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			if err := s2.AppendAudit(model.AuditEvent{
				Package:    "proc-b",
				NewVersion: fmt.Sprintf("1.0.%d", n),
				SHA512:     hash,
				Decision:   model.DecisionAllowFastLane,
				Reason:     "b",
			}); err != nil {
				t.Errorf("s2 AppendAudit %d: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	vr, err := s1.VerifyAuditChain()
	if err != nil || !vr.Valid || vr.ChainedEvents != 20 {
		t.Fatalf("multi-store VerifyAuditChain failed: res=%+v err=%v", vr, err)
	}

	// Deleting the first line from audit.jsonl (with no rotated backups) must fail
	// genesis verification instead of silently passing.
	auditPath := filepath.Join(dir, auditFile)
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	nl := bytes.IndexByte(raw, '\n')
	if nl < 0 {
		t.Fatal("expected newline in audit.jsonl")
	}
	if err := os.WriteFile(auditPath, raw[nl+1:], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("expected ErrAuditTampered after deleting prefix line, got %v", err)
	}
}

// A record without a malware advisory that was written before the audit log
// recorded a mark predates a verdict that decisions.json did not take, and
// the mark takes its place. A record written after the mark, and a record
// that holds an advisory, stay.
func TestRestoreMissingMalwareDecisionsReplacesRecordThatPredatesMark(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	written := map[string]time.Time{}
	for _, rec := range []model.DecisionRecord{
		{Package: "sample", Version: "1", State: model.TrustAdmitted},
		{Package: "sample", Version: "2", State: model.TrustAdmitted},
		{Package: "sample", Version: "3", State: model.TrustQuarantined, Quarantined: true, MalwareAdvisories: []string{"MAL-2025-3"}},
	} {
		if err := s.PutDecisionAfterOSVAnswer(rec); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetDecision(rec.Package, rec.Version)
		if err != nil {
			t.Fatal(err)
		}
		written[rec.Version] = got.UpdatedAt
	}
	mark := func(version string, at time.Time) model.DecisionRecord {
		return model.DecisionRecord{Package: "sample", Version: version, State: model.TrustQuarantined, Quarantined: true, MalwareAdvisories: []string{"MAL-2025-1"}, UpdatedAt: at}
	}
	current, err := s.RestoreMissingMalwareDecisions(map[string]model.DecisionRecord{
		"sample@1": mark("1", written["1"].Add(time.Second)),
		"sample@2": mark("2", written["2"].Add(-time.Second)),
		"sample@3": mark("3", written["3"].Add(time.Second)),
	})
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, rec := range current {
		kept[rec.Version] = true
	}
	if len(current) != 2 || !kept["2"] || !kept["3"] {
		t.Fatalf("kept records = %+v, want versions 2 and 3", current)
	}

	reopened, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := reopened.GetDecision("sample", "1")
	if err != nil || first.State != model.TrustQuarantined || !slices.Equal(first.MalwareAdvisories, []string{"MAL-2025-1"}) || !first.UpdatedAt.After(written["1"]) {
		t.Fatalf("record that predates the mark = %+v, %v; want the mark in its place", first, err)
	}
	second, err := reopened.GetDecision("sample", "2")
	if err != nil || second.State != model.TrustAdmitted || second.HasMalwareAdvisory() {
		t.Fatalf("record written after the mark = %+v, %v; want it kept", second, err)
	}
	third, err := reopened.GetDecision("sample", "3")
	if err != nil || !slices.Equal(third.MalwareAdvisories, []string{"MAL-2025-3"}) {
		t.Fatalf("record with an advisory = %+v, %v; want it kept", third, err)
	}
}

func TestRestoreMissingMalwareDecisionsPreservesConcurrentClear(t *testing.T) {
	dir := t.TempDir()
	recovery, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	flag := model.DecisionRecord{Package: "sample", Version: "1", State: model.TrustQuarantined, Quarantined: true, MalwareAdvisories: []string{"MAL-2025-1"}}
	if err := writer.PutDecisionAfterOSVAnswer(flag); err != nil {
		t.Fatal(err)
	}
	// The startup audit snapshot predates this clear on a separate store.
	_, err = writer.ClearMalwareAdvisories("sample", "1", func(rec model.DecisionRecord) model.AuditEvent {
		return model.AuditEvent{Package: rec.Package, NewVersion: rec.Version, Decision: model.DecisionMalwareMarkCleared, Reason: "review complete"}
	})
	if err != nil {
		t.Fatal(err)
	}
	missing := flag
	missing.Version = "2"
	current, err := recovery.RestoreMissingMalwareDecisions(map[string]model.DecisionRecord{"sample@1": flag, "sample@2": missing})
	if err != nil || len(current) != 1 || current[0].Version != "1" || current[0].HasMalwareAdvisory() {
		t.Fatalf("current records = %+v, %v", current, err)
	}
	first, err := writer.GetDecision("sample", "1")
	if err != nil || first.HasMalwareAdvisory() || first.Reason != "review complete" {
		t.Fatalf("cleared decision = %+v, %v", first, err)
	}
	second, err := writer.GetDecision("sample", "2")
	if err != nil || !second.HasMalwareAdvisory() || second.UpdatedAt.IsZero() {
		t.Fatalf("restored decision = %+v, %v", second, err)
	}
}
