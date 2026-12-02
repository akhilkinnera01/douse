package model

import (
	"strings"
	"testing"
)

func TestReviewIDAndLegacyCompatibility(t *testing.T) {
	rid := ReviewID("axios", "1.7.9", "abcdef123456")
	if !strings.HasPrefix(rid, "ds-") || len(rid) != 15 {
		t.Fatalf("expected canonical ds-<12hex>, got %q", rid)
	}
	if !IsReviewID(rid) {
		t.Fatalf("IsReviewID(%q) = false", rid)
	}

	legacy := "cg-" + rid[3:]
	if !IsReviewID(legacy) {
		t.Fatalf("expected IsReviewID to accept legacy cg- prefix %q", legacy)
	}
	if !MatchReviewID("axios", "1.7.9", "abcdef123456", rid) {
		t.Fatal("expected MatchReviewID to match canonical ds- ID")
	}
	if !MatchReviewID("axios", "1.7.9", "abcdef123456", legacy) {
		t.Fatal("expected MatchReviewID to match legacy cg- ID")
	}
	if MatchReviewID("axios", "1.7.9", "other", legacy) {
		t.Fatal("expected MatchReviewID to reject mismatched digest")
	}
	if IsReviewID("xx-" + rid[3:]) {
		t.Fatal("expected IsReviewID to reject unknown prefix")
	}
}
