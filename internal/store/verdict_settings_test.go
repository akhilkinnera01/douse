package store

import (
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// A verdict reached again under the same settings skips the ledger rewrite,
// and one reached under other settings replaces the record, so the record
// always names the settings of the latest verdict.
func TestDecisionRecordTracksVerdictSettings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	base := model.DecisionRecord{
		Package:         "settings-pkg",
		Version:         "1.0.0",
		SHA512:          strings.Repeat("ab", 64),
		State:           model.TrustAdmitted,
		TrustRules:      4,
		PolicyDigest:    "digest-a",
		AnalyzerVersion: 21,
		OSVStatus:       model.OSVAnswered,
		UpdatedAt:       t0,
	}
	if err := st.PutDecision(base); err != nil {
		t.Fatal(err)
	}

	same := base
	same.UpdatedAt = t0.Add(time.Hour)
	if err := st.PutDecision(same); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetDecision(base.Package, base.Version)
	if err != nil {
		t.Fatal(err)
	}
	if !got.UpdatedAt.Equal(t0) {
		t.Fatalf("an identical verdict rewrote the record (updated_at %s, want %s)", got.UpdatedAt, t0)
	}

	changes := []struct {
		name   string
		mutate func(*model.DecisionRecord)
		check  func(model.DecisionRecord) bool
	}{
		{"policy digest", func(r *model.DecisionRecord) { r.PolicyDigest = "digest-b" }, func(r model.DecisionRecord) bool { return r.PolicyDigest == "digest-b" }},
		{"analyzer revision", func(r *model.DecisionRecord) { r.AnalyzerVersion = 22 }, func(r model.DecisionRecord) bool { return r.AnalyzerVersion == 22 }},
		{"OSV status", func(r *model.DecisionRecord) { r.OSVStatus = model.OSVUnavailable }, func(r model.DecisionRecord) bool { return r.OSVStatus == model.OSVUnavailable }},
	}
	last := base
	for i, c := range changes {
		next := last
		c.mutate(&next)
		next.UpdatedAt = t0.Add(time.Duration(i+2) * time.Hour)
		if err := st.PutDecision(next); err != nil {
			t.Fatal(err)
		}
		got, err := st.GetDecision(base.Package, base.Version)
		if err != nil {
			t.Fatal(err)
		}
		if !c.check(*got) || !got.UpdatedAt.Equal(next.UpdatedAt) {
			t.Fatalf("a verdict with a new %s did not replace the record: %+v", c.name, *got)
		}
		last = next
	}

	reopened, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = reopened.GetDecision(base.Package, base.Version)
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyDigest != last.PolicyDigest || got.AnalyzerVersion != last.AnalyzerVersion || got.OSVStatus != last.OSVStatus {
		t.Fatalf("settings did not survive a reload: %+v", *got)
	}
}
