package flowdiff

import "testing"

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeShadow, "off": ModeOff, " Shadow ": ModeShadow, "WARN": ModeWarn, "enforce": ModeEnforce} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Fatalf("ParseMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseMode("block"); err == nil {
		t.Fatal("ParseMode accepted an unknown mode")
	}
}
