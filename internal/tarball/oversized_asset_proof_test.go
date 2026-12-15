package tarball

import (
	"bytes"
	"errors"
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

func TestOpensWithSyntaxError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ext  string
		head string
		want bool
	}{
		{".png", "\x89PNG\r\n\x1a\n", true},
		{".jpg", "\xff\xd8\xff\xe0", true},
		{".pdf", "%PDF-1.7\n", true},
		{".ttf", "\x00\x01\x00\x00", true},
		{".ogg", "OggS\x00\x02", true},
		{".mp3", "ID3\x03\x00", true},
		{".woff", "wOFF\x00\x01\x00\x00", true},
		{".otf", "OTTO\x00\x0c", true},
		{".gif", "GIF89a\x00\x04", true},
		// A GIF 800 pixels wide puts a space after its signature, so only
		// the scan that walks its header proves it inert.
		{".gif", "GIF89a\x20\x03\x58\x02", false},
		{".gif", "GIF89a:\x00", false},
		{".otf", "OTTO\xe2", false},
		{".png", "\xef\xbb\xbf\x00", false},
		{".map", `{"version":3,"sources":[]}`, true},
		{".map", "{ \"version\" :\n3 }", true},
		{".map", "{version:3}", false},
		{".tsbuildinfo", "{\n  \"program\": {", true},
	} {
		if got := opensWithSyntaxError(tc.ext, []byte(tc.head)); got != tc.want {
			t.Errorf("opensWithSyntaxError(%q, %q) = %v, want %v", tc.ext, tc.head, got, tc.want)
		}
	}
}

// TestComputedRequireNeedsAnOpeningSyntaxError covers oversized assets in a
// package that also loads a computed path. A computed require can reach any
// file, so an asset is accepted next to one only when its opening bytes alone
// are a syntax error. An asset whose proof walks header bytes the publisher
// chose is still accepted when nothing could load it.
func TestComputedRequireNeedsAnOpeningSyntaxError(t *testing.T) {
	t.Parallel()
	limits := Limits{
		MaxCompressedBytes:   1 << 20,
		MaxUncompressedBytes: 256 << 10,
		MaxFiles:             64,
		MaxSingleFileBytes:   4 << 10,
	}
	padded := func(head []byte) []byte {
		return append(head, bytes.Repeat([]byte{0x00}, 8<<10)...)
	}
	scannedGIF := padded([]byte("GIF89a\x20\x03\x58\x02\xf7\x00\x00"))
	png := padded([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	sourceMap := append([]byte(`{"version":3,"mappings":"`), append(bytes.Repeat([]byte("A"), 8<<10), `"}`...)...)
	for _, tc := range []struct {
		name     string
		asset    string
		body     []byte
		index    string
		wantFail bool
	}{
		{"scanned gif with computed require", "package/demo.gif", scannedGIF, `module.exports = require("./" + x);`, true},
		{"scanned gif with computed path.join", "package/demo.gif", scannedGIF, `const path = require("path"); module.exports = (x) => require(path.join(__dirname, x));`, true},
		{"scanned gif without computed require", "package/demo.gif", scannedGIF, `module.exports = 42;`, false},
		{"png with computed require", "package/sprite.png", png, `module.exports = require("./" + x);`, false},
		{"source map with computed require", "package/index.js.map", sourceMap, `module.exports = require("./" + x);`, false},
		{"png required directly", "package/sprite.png", png, `module.exports = require("./sprite.png");`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tgz := buildTarball(t, []tarEntry{
				{name: "package/package.json", body: []byte(`{"name":"oversized-proof","version":"1.0.0"}`)},
				{name: "package/index.js", body: []byte(tc.index)},
				{name: tc.asset, body: tc.body},
			})
			_, err := InspectBytes(tgz, limits)
			_, scanErr := ScanBytes(tgz, limits)
			for _, e := range []error{err, scanErr} {
				if tc.wantFail && !errors.Is(e, ErrLimitExceeded) {
					t.Fatalf("want ErrLimitExceeded, got %v", e)
				}
				if !tc.wantFail && e != nil {
					t.Fatalf("want no error, got %v", e)
				}
			}
		})
	}
}
