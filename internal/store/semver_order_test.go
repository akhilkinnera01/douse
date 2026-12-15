package store

import (
	"slices"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

// TestTrustedPredecessorOrdersPrereleasesByNumber covers the fallback baseline
// in a release train. Comparing the whole prerelease as one string returned
// rc.1 for rc.10, and rc.11, a newer release, for rc.2.
func TestTrustedPredecessorOrdersPrereleasesByNumber(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, ver := range []string{"2.0.0-rc.1", "2.0.0-rc.2", "2.0.0-rc.9", "2.0.0-rc.10", "2.0.0-rc.11"} {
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
	for target, want := range map[string]string{
		"2.0.0-rc.10": "2.0.0-rc.9",
		"2.0.0-rc.2":  "2.0.0-rc.1",
		"2.0.0":       "2.0.0-rc.11",
	} {
		prev, err := st.GetTrustedPrevFingerprint("pkg", target, nil)
		if err != nil {
			t.Fatalf("GetTrustedPrevFingerprint(%s): %v", target, err)
		}
		if prev.Version != want {
			t.Errorf("GetTrustedPrevFingerprint(%s) = %s, want %s", target, prev.Version, want)
		}
	}

	var seen []string
	rejectAll := func(rec model.DecisionRecord, _ *model.Fingerprint) bool {
		seen = append(seen, rec.Version)
		return false
	}
	if _, err := st.GetTrustedPrevFingerprint("pkg", "2.0.0-rc.11", rejectAll); err == nil {
		t.Fatal("expected ErrNotFound when every version is rejected")
	}
	if want := []string{"2.0.0-rc.10", "2.0.0-rc.9", "2.0.0-rc.2", "2.0.0-rc.1"}; !slices.Equal(seen, want) {
		t.Fatalf("candidates were tried in the order %v, want %v", seen, want)
	}
}

// TestVersionListsAreInPrecedenceOrder checks that decisions, approvals and
// the versions with a malware advisory are listed by precedence, not by
// bytes, whether the list is updated in place or rebuilt from disk.
func TestVersionListsAreInPrecedenceOrder(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	versions := []string{"1.10.0", "2.0.0-rc.10", "1.9.0", "2.0.0-rc.2", "2.0.0-rc.9"}
	want := []string{"1.9.0", "1.10.0", "2.0.0-rc.2", "2.0.0-rc.9", "2.0.0-rc.10"}
	for _, ver := range versions {
		sha := SHA512Hex([]byte(ver))
		if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
			Package:           "pkg",
			Version:           ver,
			SHA512:            sha,
			State:             model.TrustQuarantined,
			MalwareAdvisories: []string{"MAL-2026-1"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.PutApproval(model.ApprovalRecord{
			Package:    "pkg",
			Version:    ver,
			SHA512:     sha,
			ApprovedBy: "tester",
			Reason:     "order test",
		}); err != nil {
			t.Fatal(err)
		}
	}

	reopened, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*Store{"updated": st, "reloaded": reopened} {
		decisions, err := s.ListDecisions()
		if err != nil {
			t.Fatal(err)
		}
		var listed []string
		for _, rec := range decisions {
			listed = append(listed, rec.Version)
		}
		if !slices.Equal(listed, want) {
			t.Errorf("%s: ListDecisions order %v, want %v", name, listed, want)
		}
		malware, err := s.MalwareAdvisoryVersions("pkg")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(malware, want) {
			t.Errorf("%s: MalwareAdvisoryVersions = %v, want %v", name, malware, want)
		}
		approvals, err := s.ListApprovals()
		if err != nil {
			t.Fatal(err)
		}
		listed = listed[:0]
		for _, rec := range approvals {
			listed = append(listed, rec.Version)
		}
		if !slices.Equal(listed, want) {
			t.Errorf("%s: ListApprovals order %v, want %v", name, listed, want)
		}
	}
}
