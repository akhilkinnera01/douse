package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// TestStatValidatedCachesSeeCrossProcessWrites verifies that two Store
// instances sharing the same data directory immediately observe each other's
// atomic updates across decisions.json, latest_index.json, and approvals.json,
// and that mutating returned slices never corrupts cached state.
func TestStatValidatedCachesSeeCrossProcessWrites(t *testing.T) {
	dir := t.TempDir()
	stA, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Prime negative (ErrNotExist) caches on stB.
	if _, err := stB.GetDecision("foo", "1.0.0"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := stB.GetApproval("foo", "1.0.0"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := stB.GetVersionSHA512("foo", "1.0.0"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	sha1 := strings.Repeat("a", 128)
	sha2 := strings.Repeat("b", 128)

	// Writer A populates all three ledgers.
	if err := stA.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           "foo",
		Version:           "1.0.0",
		SHA512:            sha1,
		State:             model.TrustQuarantined,
		Reason:            "OSV malware advisory MAL-2025-1 flags this exact version as malicious",
		MalwareAdvisories: []string{"MAL-2025-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := stA.PutApproval(model.ApprovalRecord{
		Package:    "bar",
		Version:    "2.0.0",
		SHA512:     sha2,
		ApprovedBy: "sec",
		Reason:     "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := stA.PutFingerprint(model.Fingerprint{
		Package: "foo",
		Version: "1.0.0",
		SHA512:  sha1,
	}); err != nil {
		t.Fatal(err)
	}

	// Reader B must observe every write immediately.
	rec, err := stB.GetDecision("foo", "1.0.0")
	if err != nil || rec.State != model.TrustQuarantined || !slices.Equal(rec.MalwareAdvisories, []string{"MAL-2025-1"}) {
		t.Fatalf("stB.GetDecision = %+v, %v", rec, err)
	}
	// Mutating returned slice must not corrupt stB's cache.
	rec.MalwareAdvisories[0] = "MUTATED"
	rec2, err := stB.GetDecision("foo", "1.0.0")
	if err != nil || !slices.Equal(rec2.MalwareAdvisories, []string{"MAL-2025-1"}) {
		t.Fatalf("cache mutated through returned DecisionRecord: %+v", rec2)
	}

	malVers, err := stB.MalwareAdvisoryVersions("foo")
	if err != nil || !slices.Equal(malVers, []string{"1.0.0"}) {
		t.Fatalf("stB.MalwareAdvisoryVersions = %v, %v", malVers, err)
	}
	malVers[0] = "9.9.9"
	malVers2, err := stB.MalwareAdvisoryVersions("foo")
	if err != nil || !slices.Equal(malVers2, []string{"1.0.0"}) {
		t.Fatalf("cache mutated through MalwareAdvisoryVersions: %v", malVers2)
	}

	app, err := stB.GetApproval("bar", "2.0.0")
	if err != nil || app.SHA512 != sha2 {
		t.Fatalf("stB.GetApproval = %+v, %v", app, err)
	}
	gotSHA, err := stB.GetVersionSHA512("foo", "1.0.0")
	if err != nil || gotSHA != sha1 {
		t.Fatalf("stB.GetVersionSHA512 = %q, %v", gotSHA, err)
	}

	// Second update from stA (atomic rename changes inode even for same-sized updates).
	if err := stA.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package: "foo",
		Version: "1.0.0",
		SHA512:  sha1,
		State:   model.TrustAdmitted,
		Reason:  "advisory withdrawn",
	}); err != nil {
		t.Fatal(err)
	}
	rec3, err := stB.GetDecision("foo", "1.0.0")
	if err != nil || rec3.State != model.TrustAdmitted || rec3.HasMalwareAdvisory() {
		t.Fatalf("stB missed atomic update from stA: %+v, %v", rec3, err)
	}
	if vers, err := stB.MalwareAdvisoryVersions("foo"); err != nil || len(vers) != 0 {
		t.Fatalf("stB stale malware index after clearance: %v, %v", vers, err)
	}

	// DeleteApproval from stA is observed by stB.
	if err := stA.DeleteApproval("bar", "2.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := stB.GetApproval("bar", "2.0.0"); err != ErrNotFound {
		t.Fatalf("stB missed DeleteApproval: %v", err)
	}
}

func TestStatValidatedCachesConcurrentAccess(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("c", 128)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				pkg := fmt.Sprintf("pkg-%d", id)
				ver := fmt.Sprintf("1.0.%d", i)
				if err := st.PutDecision(model.DecisionRecord{
					Package: pkg,
					Version: ver,
					SHA512:  sha,
					State:   model.TrustAdmitted,
					Reason:  "ok",
				}); err != nil {
					t.Errorf("PutDecision: %v", err)
					return
				}
				if _, err := st.GetDecision(pkg, ver); err != nil {
					t.Errorf("GetDecision: %v", err)
					return
				}
				if _, err := st.MalwareAdvisoryVersions(pkg); err != nil {
					t.Errorf("MalwareAdvisoryVersions: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func seedStore3K(b *testing.B) *Store {
	b.Helper()
	st, err := New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	sha := strings.Repeat("a", 128)
	decs := make(map[string]model.DecisionRecord, 3000)
	idx := make(map[string]string, 3000)
	now := time.Now().UTC()
	for i := 0; i < 3000; i++ {
		pkg := fmt.Sprintf("pkg-%04d", i/3)
		ver := fmt.Sprintf("1.0.%d", i%3)
		k := pkgVersionKey(pkg, ver)
		rec := model.DecisionRecord{
			Package:        pkg,
			Version:        ver,
			SHA512:         sha,
			State:          model.TrustAdmitted,
			Reason:         "fast lane admitted via aged continuity baseline",
			BaselineSource: "aged_anchor_verified",
			TrustRules:     2,
			UpdatedAt:      now,
		}
		if i == 1500 {
			rec.State = model.TrustQuarantined
			rec.Quarantined = true
			rec.MalwareAdvisories = []string{"MAL-2025-9999"}
		}
		decs[k] = rec
		idx[k] = sha
	}
	d, err := json.Marshal(decs)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.baseDir, decisionsFile), d, filePerm); err != nil {
		b.Fatal(err)
	}
	x, err := json.Marshal(idx)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.baseDir, latestIndexFile), x, filePerm); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := st.PutApproval(model.ApprovalRecord{
			Package:    fmt.Sprintf("approved-%02d", i),
			Version:    "1.0.0",
			SHA512:     sha,
			ApprovedBy: "sec-team",
			Reason:     "reviewed",
		}); err != nil {
			b.Fatal(err)
		}
	}
	return st
}

func BenchmarkStore3K_GetDecision(b *testing.B) {
	st := seedStore3K(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.GetDecision("pkg-0500", "1.0.1"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStore3K_MalwareAdvisoryVersions(b *testing.B) {
	st := seedStore3K(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.MalwareAdvisoryVersions("pkg-0500"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStore3K_GetVersionSHA512(b *testing.B) {
	st := seedStore3K(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.GetVersionSHA512("pkg-0500", "1.0.1"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStore3K_GetApproval(b *testing.B) {
	st := seedStore3K(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.GetApproval("approved-25", "1.0.0"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStore3K_PutDecision(b *testing.B) {
	st := seedStore3K(b)
	rec := model.DecisionRecord{
		Package:        "pkg-0501",
		Version:        "1.0.2",
		SHA512:         strings.Repeat("b", 128),
		State:          model.TrustAdmitted,
		Reason:         "fast lane admitted",
		BaselineSource: "aged_anchor_verified",
		TrustRules:     2,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := st.PutDecision(rec); err != nil {
			b.Fatal(err)
		}
	}
}

func TestApprovalCacheDoesNotShareMutableExpiresAt(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	origExp := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	expCopy := origExp
	sha := strings.Repeat("a", 128)

	if err := st.PutApproval(model.ApprovalRecord{
		Package:    "exp-pkg",
		Version:    "1.0.0",
		SHA512:     sha,
		ApprovedBy: "reviewer",
		ExpiresAt:  &expCopy,
	}); err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's pointer after PutApproval must not alter cached expiry.
	expCopy = origExp.Add(-24 * time.Hour)

	got1, err := st.GetApproval("exp-pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got1.ExpiresAt == nil || !got1.ExpiresAt.Equal(origExp) {
		t.Fatalf("GetApproval ExpiresAt mutated by caller after PutApproval: got %v want %v", got1.ExpiresAt, origExp)
	}
	// Mutating the returned pointer must not alter the cache for subsequent callers.
	*got1.ExpiresAt = origExp.Add(-48 * time.Hour)

	got2, err := st.GetApproval("exp-pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got2.ExpiresAt == nil || !got2.ExpiresAt.Equal(origExp) {
		t.Fatalf("GetApproval shared mutable ExpiresAt pointer: got %v want %v", got2.ExpiresAt, origExp)
	}

	listed, err := st.ListApprovals()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ExpiresAt == nil || !listed[0].ExpiresAt.Equal(origExp) {
		t.Fatalf("ListApprovals ExpiresAt = %+v, want %v", listed, origExp)
	}
	*listed[0].ExpiresAt = origExp.Add(-72 * time.Hour)

	got3, err := st.GetApproval("exp-pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got3.ExpiresAt == nil || !got3.ExpiresAt.Equal(origExp) {
		t.Fatalf("ListApprovals shared mutable ExpiresAt pointer: got %v want %v", got3.ExpiresAt, origExp)
	}
}

func TestVerifyAuditChainAcceptsFutureFieldsAndDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an entry written by a future capgate binary that added an unknown
	// field ("future_v12_signal") before "entry_hash".
	if err := st.AppendAudit(model.AuditEvent{
		Package:    "pkg-a",
		NewVersion: "1.0.0",
		SHA512:     strings.Repeat("a", 128),
		Decision:   model.DecisionAllowFastLane,
		Reason:     "clean",
	}); err != nil {
		t.Fatal(err)
	}
	res1, err := st.VerifyAuditChain()
	if err != nil || !res1.Valid {
		t.Fatalf("baseline verify failed: %+v %v", res1, err)
	}

	// Construct a valid future-schema JSON line chained to res1.HeadHash.
	canonicalFuture := fmt.Sprintf(
		`{"timestamp":"2026-12-01T12:00:00Z","package":"pkg-b","new_version":"2.0.0","sha512":"%s","decision":"ALLOW_FAST_LANE","reason":"future","cache_hit":false,"latency_ms":1.5,"future_v12_signal":"enabled","prev_hash":"%s"}`,
		strings.Repeat("b", 128), res1.HeadHash,
	)
	sum := sha256.Sum256([]byte(res1.HeadHash + "|" + canonicalFuture))
	futureHash := hex.EncodeToString(sum[:])
	futureLine := canonicalFuture[:len(canonicalFuture)-1] + `,"entry_hash":"` + futureHash + `"}` + "\n"

	auditPath := filepath.Join(dir, auditFile)
	f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_APPEND, filePerm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(futureLine); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	// Append a third event using the current binary chained to the future entry.
	if err := st.AppendAudit(model.AuditEvent{
		Package:    "pkg-c",
		NewVersion: "3.0.0",
		SHA512:     strings.Repeat("c", 128),
		Decision:   model.DecisionAllowFastLane,
		Reason:     "after-rollback",
	}); err != nil {
		t.Fatal(err)
	}
	res2, err := st.VerifyAuditChain()
	if err != nil || !res2.Valid || res2.ChainedEvents != 3 {
		t.Fatalf("VerifyAuditChain rejected valid future-field chain: %+v err=%v", res2, err)
	}

	// Tampering a single character inside the unknown future field must still fail.
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"future_v12_signal":"enabled"`, `"future_v12_signal":"disable"`, 1)
	if err := os.WriteFile(auditPath, []byte(tampered), filePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("tampering unknown future field did not trigger ErrAuditTampered: got %v", err)
	}
}

func TestVerifyAuditChainRejectsInjectedUnknownFieldAndWhitespace(t *testing.T) {
	newSeededStore := func(t *testing.T) (*Store, string, []byte) {
		t.Helper()
		dir := t.TempDir()
		st, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.AppendAudit(model.AuditEvent{
			Package:    "pkg-a",
			NewVersion: "1.0.0",
			SHA512:     strings.Repeat("a", 128),
			Decision:   model.DecisionAllowFastLane,
			Reason:     "clean",
		}); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(dir, auditFile)
		orig, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		return st, auditPath, orig
	}

	cases := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name: "injected_unknown_field",
			mutate: func(s string) string {
				return strings.Replace(s, `"reason":"clean"`, `"reason":"clean","injected":"evil"`, 1)
			},
		},
		{
			name: "internal_whitespace_modification",
			mutate: func(s string) string {
				return strings.Replace(s, `"package":"pkg-a"`, `"package": "pkg-a"`, 1)
			},
		},
		{
			name: "leading_whitespace_modification",
			mutate: func(s string) string {
				return " " + s
			},
		},
		{
			name: "trailing_whitespace_modification",
			mutate: func(s string) string {
				return strings.TrimSuffix(s, "\n") + " \n"
			},
		},
		{
			name: "entry_hash_whitespace_before_value",
			mutate: func(s string) string {
				return strings.Replace(s, `,"entry_hash":"`, `,"entry_hash": "`, 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, auditPath, orig := newSeededStore(t)
			mutated := tc.mutate(string(orig))
			if mutated == string(orig) {
				t.Fatalf("mutation %s did not alter audit line", tc.name)
			}
			if err := os.WriteFile(auditPath, []byte(mutated), filePerm); err != nil {
				t.Fatal(err)
			}
			if _, err := st.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
				t.Fatalf("%s: expected ErrAuditTampered, got %v", tc.name, err)
			}
		})
	}
}

func TestVerifyAuditChainAllowsEntryHashStringValueAndRejectsDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Legitimate audit records whose string values equal or contain "entry_hash" MUST verify.
	for _, ev := range []model.AuditEvent{
		{
			Package:    "entry_hash",
			NewVersion: "1.0.0",
			SHA512:     strings.Repeat("a", 128),
			Decision:   model.DecisionAllowFastLane,
			Reason:     "entry_hash",
		},
		{
			Package:    "pkg-quote",
			NewVersion: "1.0.1",
			SHA512:     strings.Repeat("b", 128),
			Decision:   model.DecisionQuarantine,
			Reason:     `suspicious field "entry_hash" inside payload`,
		},
	} {
		if err := st.AppendAudit(ev); err != nil {
			t.Fatal(err)
		}
	}
	res, err := st.VerifyAuditChain()
	if err != nil || !res.Valid || res.ChainedEvents != 2 {
		t.Fatalf("expected legitimate entry_hash string values to verify: res=%+v err=%v", res, err)
	}

	// Duplicate top-level "entry_hash" or "decision" keys with forged matching hash MUST fail.
	auditPath := filepath.Join(dir, auditFile)
	for _, tc := range []struct {
		name      string
		canonical string
	}{
		{
			name: "duplicate_top_level_entry_hash",
			canonical: fmt.Sprintf(
				`{"timestamp":"2026-12-01T12:00:00Z","package":"pkg-dup","new_version":"1.0.0","sha512":"%s","decision":"ALLOW_FAST_LANE","reason":"x","entry_hash":"forged","prev_hash":"%s"}`,
				strings.Repeat("c", 128), res.HeadHash,
			),
		},
		{
			name: "duplicate_top_level_decision",
			canonical: fmt.Sprintf(
				`{"timestamp":"2026-12-01T12:00:00Z","package":"pkg-dup","new_version":"1.0.0","sha512":"%s","decision":"QUARANTINE","decision":"ALLOW_FAST_LANE","reason":"x","prev_hash":"%s"}`,
				strings.Repeat("c", 128), res.HeadHash,
			),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.WriteFile(auditPath, orig, filePerm) }()

			sum := sha256.Sum256([]byte(res.HeadHash + "|" + tc.canonical))
			h := hex.EncodeToString(sum[:])
			badLine := tc.canonical[:len(tc.canonical)-1] + `,"entry_hash":"` + h + `"}` + "\n"
			if err := os.WriteFile(auditPath, append(orig, []byte(badLine)...), filePerm); err != nil {
				t.Fatal(err)
			}
			if _, err := st.VerifyAuditChain(); !errors.Is(err, ErrAuditTampered) {
				t.Fatalf("%s: expected ErrAuditTampered, got %v", tc.name, err)
			}
		})
	}
}
