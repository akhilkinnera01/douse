package tarball

import (
	"bytes"
	"testing"
)

// cutOffLineSeparator returns prefix padded with spaces so that the 512-byte
// head read from an oversized file ends with the first byte of U+2028, which
// the rest of the file completes before line.
func cutOffLineSeparator(prefix, line string) []byte {
	out := []byte(prefix)
	out = append(out, bytes.Repeat([]byte(" "), 511-len(prefix))...)
	out = append(out, "\xe2\x80\xa8"...)
	return append(out, line...)
}

func TestFatalPrefixTreatsHTMLCommentsAsOpeners(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		head string
		want bool
	}{
		{"close comment at start", "-->\x00", false},
		{"close comment after whitespace", " \t\v\f-->\x00", false},
		{"close comment after byte order mark", "\xef\xbb\xbf-->\x00", false},
		{"minus at start", "-\x00", false},
		{"open comment", "<!--\x00", false},
		{"open comment after identifier", "GIF89a<!--\x00", false},
		{"decrement after identifier", "GIF89a-->\x00", true},
		{"decrement after statement", "a=0;-->\x00", true},
		{"control byte after identifier", "GIF89a\x00", true},
	} {
		if got := hasFatalJSSyntaxPrefix([]byte(tc.head)); got != tc.want {
			t.Errorf("%s: hasFatalJSSyntaxPrefix(%q) = %v, want %v", tc.name, tc.head, got, tc.want)
		}
	}
}

func TestFatalPrefixLeavesCutOffSequencesUndecided(t *testing.T) {
	t.Parallel()
	gif := cutOffLineSeparator("GIF89a:", "module.exports = 42;\n")
	for _, tc := range []struct {
		name string
		head []byte
		want bool
	}{
		{"first byte of three at the end", gif[:512], false},
		{"two bytes of three at the end", append(bytes.Repeat([]byte(" "), 510), 0xe2, 0x80), false},
		{"complete line separator", []byte("GIF89a\xe2\x80\xa8\x00"), false},
		{"lead byte without continuation", []byte("GIF89a\xe2A"), true},
		{"lone continuation byte", []byte("GIF89a\x80"), true},
	} {
		if got := hasFatalJSSyntaxPrefix(tc.head); got != tc.want {
			t.Errorf("%s: hasFatalJSSyntaxPrefix = %v, want %v", tc.name, got, tc.want)
		}
	}
	if isOversizedSafeAsset("package/poly.gif", ".gif", gif[:512], int64(len(gif))) {
		t.Fatal("a GIF head cut off inside U+2028 must not be accepted as a safe asset")
	}
}
