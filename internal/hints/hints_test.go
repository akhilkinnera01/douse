package hints

import (
	"runtime"
	"testing"
)

func TestApproveQuotesLiteralStore(t *testing.T) {
	const dir = "team's $HOME & tools"
	want := "douse approve demo@1.2.3 --data-dir 'team'\\''s $HOME & tools'"
	if runtime.GOOS == "windows" {
		want = "douse approve demo@1.2.3 --data-dir 'team''s $HOME & tools'"
	}
	if got := Approve("demo@1.2.3", "", dir); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, unsafe := range []string{"", "a\nb", "a\x1bb", "a\u202eb", "\xff"} {
		if got := Approve("demo@1.2.3", "abc", unsafe); got != "" {
			t.Errorf("rendered an unsafe command for %q: %q", unsafe, got)
		}
	}
}
