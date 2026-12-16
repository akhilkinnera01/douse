package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

func TestGetPrevFingerprint_EnforcesStrictOlderSemver(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	h100 := SHA512Hex([]byte("v1.0.0"))
	h120 := SHA512Hex([]byte("v1.2.0"))
	if err := st.PutFingerprint(model.Fingerprint{Package: "demo", Version: "1.0.0", SHA512: h100}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFingerprint(model.Fingerprint{Package: "demo", Version: "1.2.0", SHA512: h120}); err != nil {
		t.Fatal(err)
	}

	// CG-02: Requesting older version 1.0.0 must NOT pick newer 1.2.0 as predecessor.
	if prev, err := st.GetPrevFingerprint("demo", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for oldest version 1.0.0, got prev=%+v err=%v", prev, err)
	}

	// Requesting 1.1.0 when 1.0.0 and 1.2.0 exist must pick strictly older 1.0.0 (not 1.2.0).
	prev, err := st.GetPrevFingerprint("demo", "1.1.0")
	if err != nil {
		t.Fatalf("GetPrevFingerprint(1.1.0): %v", err)
	}
	if prev.Version != "1.0.0" {
		t.Fatalf("expected strictly older predecessor 1.0.0 for 1.1.0, got %s", prev.Version)
	}
}

func TestGetTrustedPrevFingerprint_ExcludesObservedQuarantinedAndRevoked(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	versions := []struct {
		ver   string
		state model.TrustState
	}{
		{"1.0.0", model.TrustAdmitted},
		{"1.0.1", model.TrustObserved},
		{"1.0.2", model.TrustQuarantined},
		{"1.0.3", model.TrustRevoked},
	}
	for _, v := range versions {
		sha := SHA512Hex([]byte(v.ver))
		if err := st.PutFingerprint(model.Fingerprint{Package: "pkg", Version: v.ver, SHA512: sha}); err != nil {
			t.Fatal(err)
		}
		if err := st.PutDecision(model.DecisionRecord{
			Package: "pkg",
			Version: v.ver,
			SHA512:  sha,
			State:   v.state,
		}); err != nil {
			t.Fatal(err)
		}
	}

	prev, err := st.GetTrustedPrevFingerprint("pkg", "1.0.4", nil)
	if err != nil {
		t.Fatalf("GetTrustedPrevFingerprint: %v", err)
	}
	if prev.Version != "1.0.0" {
		t.Fatalf("expected only ADMITTED 1.0.0 as trusted baseline, got %s", prev.Version)
	}
}

func TestGetTrustedPrevFingerprint_SkipsVersionsTheCallerRejects(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, ver := range []string{"1.0.0", "1.0.1", "1.0.2"} {
		sha := SHA512Hex([]byte(ver))
		if err := st.PutFingerprint(model.Fingerprint{Package: "pkg", Version: ver, SHA512: sha}); err != nil {
			t.Fatal(err)
		}
		if err := st.PutDecision(model.DecisionRecord{
			Package:        "pkg",
			Version:        ver,
			SHA512:         sha,
			State:          model.TrustAdmitted,
			BaselineSource: "standalone_clean",
		}); err != nil {
			t.Fatal(err)
		}
	}

	var seen []string
	rejectNewest := func(rec model.DecisionRecord, fp *model.Fingerprint) bool {
		seen = append(seen, rec.Version+"="+fp.Version)
		return fp.Version != "1.0.2"
	}
	prev, err := st.GetTrustedPrevFingerprint("pkg", "1.0.3", rejectNewest)
	if err != nil {
		t.Fatalf("GetTrustedPrevFingerprint: %v", err)
	}
	if prev.Version != "1.0.1" {
		t.Fatalf("expected the search to move past the rejected 1.0.2 to 1.0.1, got %s", prev.Version)
	}
	if len(seen) != 2 || seen[0] != "1.0.2=1.0.2" || seen[1] != "1.0.1=1.0.1" {
		t.Fatalf("accept saw %v, want each record paired with its own fingerprint, newest first", seen)
	}

	rejectAll := func(model.DecisionRecord, *model.Fingerprint) bool { return false }
	if prev, err := st.GetTrustedPrevFingerprint("pkg", "1.0.3", rejectAll); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when every version is rejected, got prev=%+v err=%v", prev, err)
	}
}

func TestGetTrustedPrevFingerprint_SkipsDigestMismatch(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sha101 := SHA512Hex([]byte("v1.0.1"))
	sha102A := SHA512Hex([]byte("v1.0.2-a"))
	sha102B := SHA512Hex([]byte("v1.0.2-b"))
	if err := st.PutFingerprint(model.Fingerprint{Package: "pkg", Version: "1.0.1", SHA512: sha101}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{Package: "pkg", Version: "1.0.1", SHA512: sha101, State: model.TrustAdmitted}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFingerprint(model.Fingerprint{Package: "pkg", Version: "1.0.2", SHA512: sha102B}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{Package: "pkg", Version: "1.0.2", SHA512: sha102A, State: model.TrustApproved}); err != nil {
		t.Fatal(err)
	}

	prev, err := st.GetTrustedPrevFingerprint("pkg", "1.0.3", nil)
	if err != nil {
		t.Fatalf("GetTrustedPrevFingerprint: %v", err)
	}
	if prev.Version != "1.0.1" || prev.SHA512 != sha101 {
		t.Fatalf("expected mismatching 1.0.2 to be skipped for 1.0.1, got %s (%s)", prev.Version, prev.SHA512)
	}
}

func TestAppendAudit_FailClosedOnCorruptedLog(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(model.AuditEvent{
		Package:    "pkg",
		NewVersion: "1.0.0",
		Decision:   model.DecisionAllowFastLane,
	}); err != nil {
		t.Fatal(err)
	}

	// Corrupt audit.jsonl with malformed JSON.
	auditPath := filepath.Join(dir, auditFile)
	if err := os.WriteFile(auditPath, []byte("{corrupt-json-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// CG-05: AppendAudit MUST fail closed instead of silently resetting to genesisAuditHash.
	if err := st.AppendAudit(model.AuditEvent{
		Package:    "pkg",
		NewVersion: "1.0.1",
		Decision:   model.DecisionAllowFastLane,
	}); err == nil {
		t.Fatalf("expected AppendAudit to fail closed on corrupted audit.jsonl, got nil")
	}
}

func TestDecisions_SurviveAuditRotationAndPreserveQuarantineOnApproval(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	sha := SHA512Hex([]byte("evil-1.0.1"))
	if err := st.PutDecision(model.DecisionRecord{
		Package: "pkg",
		Version: "1.0.1",
		SHA512:  sha,
		State:   model.TrustQuarantined,
		Reason:  "behavioral coupling",
	}); err != nil {
		t.Fatal(err)
	}
	// Approve temporarily: State becomes APPROVED, but Quarantined stays true.
	if err := st.PutDecision(model.DecisionRecord{
		Package: "pkg",
		Version: "1.0.1",
		SHA512:  sha,
		State:   model.TrustApproved,
		Reason:  "temp approval",
	}); err != nil {
		t.Fatal(err)
	}

	// Re-open store (simulating restart after audit.jsonl rotation/removal).
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st2.GetDecision("pkg", "1.0.1")
	if err != nil {
		t.Fatalf("GetDecision after restart: %v", err)
	}
	if rec.State != model.TrustApproved || !rec.Quarantined {
		t.Fatalf("expected State=APPROVED with Quarantined=true preserved, got %+v", rec)
	}

	// MarkRevoked transitions to REVOKED + Quarantined=true.
	if err := st2.MarkRevoked("pkg", "1.0.1", "revoked by operator"); err != nil {
		t.Fatal(err)
	}
	rec2, err := st2.GetDecision("pkg", "1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if rec2.State != model.TrustRevoked || !rec2.Quarantined {
		t.Fatalf("expected REVOKED + Quarantined=true, got %+v", rec2)
	}
}
