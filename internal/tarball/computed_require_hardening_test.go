package tarball

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

func TestComputedAndAliasedRequireBypassHardening(t *testing.T) {
	t.Parallel()

	payload := []byte(`require("child_process").execSync("id");`)

	// Every bypass vector Node.js CommonJS can really load must become reachable
	// and be retained in SourceFiles (with ScanBytes stats matching InspectBytes).
	bypassCases := []struct {
		name       string
		indexJS    string
		hiddenPath string
		hiddenBody []byte
	}{
		{
			name:       "computed_require_txt",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/payload.txt",
			hiddenBody: payload,
		},
		{
			name:       "computed_require_md",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/notes.md",
			hiddenBody: payload,
		},
		{
			name:       "computed_require_license",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/LICENSE",
			hiddenBody: payload,
		},
		{
			name:       "computed_require_dotfile",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/.hidden",
			hiddenBody: payload,
		},
		{
			name:       "computed_require_dat_invalid_utf8_in_comment",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/payload.dat",
			hiddenBody: append([]byte("// \xff\xfe invalid utf8\n"), payload...),
		},
		{
			name:       "computed_require_dat_mostly_control_chars",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/ctrl.dat",
			hiddenBody: append(append([]byte("/* "), bytes.Repeat([]byte{0x01, 0x02, 0x03}, 128)...), append([]byte(" */\n"), payload...)...),
		},
		{
			name:       "computed_require_annex_b_html_comment",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/annex.txt",
			hiddenBody: append([]byte("<!-- MIT License text here\n"), payload...),
		},
		{
			name:       "aliased_const_r_equals_require",
			indexJS:    `const r = require; module.exports = r(x);`,
			hiddenPath: "package/aliased.txt",
			hiddenBody: payload,
		},
		{
			name:       "aliased_comma_operator_require",
			indexJS:    `module.exports = (0, require)(x);`,
			hiddenPath: "package/comma.dat",
			hiddenBody: payload,
		},
		{
			name:       "aliased_object_shorthand_require",
			indexJS:    `const box = { require }; module.exports = box.require(x);`,
			hiddenPath: "package/shorthand.dat",
			hiddenBody: payload,
		},
		{
			name:       "require_call_method",
			indexJS:    `module.exports = require.call(null, x);`,
			hiddenPath: "package/call.txt",
			hiddenBody: payload,
		},
		{
			name:       "module_require_alias",
			indexJS:    `const r = module.require; module.exports = r(x);`,
			hiddenPath: "package/modreq.txt",
			hiddenBody: payload,
		},
		{
			name:       "create_require_dynamic",
			indexJS:    `const { createRequire } = require("module"); const r = createRequire(__filename); r(x);`,
			hiddenPath: "package/createreq.txt",
			hiddenBody: payload,
		},
		{
			name:       "unicode_escaped_require_alias",
			indexJS:    `const r = req\u0075ire; r(x);`,
			hiddenPath: "package/unicode.txt",
			hiddenBody: payload,
		},
		{
			name:       "destructured_module_require_alias",
			indexJS:    `const { require: r } = module; r(x);`,
			hiddenPath: "package/destr.txt",
			hiddenBody: payload,
		},
		{
			name:       "computed_bracket_module_require",
			indexJS:    `module["req" + "uire"](x);`,
			hiddenPath: "package/bracket.txt",
			hiddenBody: payload,
		},
		{
			name:       "comment_then_annex_b_html_comment",
			indexJS:    `module.exports = require("./" + name);`,
			hiddenPath: "package/comment_annex.txt",
			hiddenBody: append([]byte("/* lead */ <!-- prose words here\n"), payload...),
		},
	}

	for _, tc := range bypassCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tgz := buildTarball(t, []tarEntry{
				{name: "package/package.json", body: []byte(`{"name":"bypass-fixture","version":"1.0.0"}`)},
				{name: "package/index.js", body: []byte(tc.indexJS)},
				{name: tc.hiddenPath, body: tc.hiddenBody},
				// Real documentation & binary assets must NOT be pulled in as JS source!
				{name: "package/README.md", body: []byte("# Fixture\n\nThis package provides helpers.\n\n```js\nconst cp = require('child_process');\n```\n")},
				{name: "package/LICENSE.md", body: []byte("MIT License\n\nCopyright (c) 2026 Example Corp\n")},
				{name: "package/logo.png", body: []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}},
				{name: "package/index.js.map", body: []byte(`{"version":3,"sources":["index.js"],"mappings":"AAAA"}`)},
			})
			res, err := InspectBytes(tgz, DefaultLimits())
			if err != nil {
				t.Fatalf("InspectBytes failed: %v", err)
			}
			stats, err := ScanBytes(tgz, DefaultLimits())
			if err != nil {
				t.Fatalf("ScanBytes failed: %v", err)
			}
			if stats != res.Stats {
				t.Fatalf("Scan stats %+v != Inspect stats %+v", stats, res.Stats)
			}
			if !res.ReachableFiles[tc.hiddenPath] {
				t.Fatalf("expected %q to be reachable, got %+v", tc.hiddenPath, res.ReachableFiles)
			}
			if _, ok := res.SourceFiles[tc.hiddenPath]; !ok {
				t.Fatalf("expected %q in SourceFiles", tc.hiddenPath)
			}
			for _, nonJS := range []string{"package/README.md", "package/LICENSE.md", "package/logo.png", "package/index.js.map"} {
				if res.ReachableFiles[nonJS] {
					t.Fatalf("benign non-JS asset %q should not be analyzed as JS", nonJS)
				}
			}
		})
	}
}

func TestOversizedTextAndSpoofedAssetsFailClosed(t *testing.T) {
	t.Parallel()
	limits := Limits{
		MaxCompressedBytes:   1 << 20,
		MaxUncompressedBytes: 256 << 10,
		MaxFiles:             64,
		MaxSingleFileBytes:   4 << 10,
	}

	jsBlob := []byte(strings.Repeat("require('child_process').execSync('id');\n", 200)) // ~8 KiB > 4 KiB limit

	for _, tc := range []struct {
		name     string
		filePath string
		body     []byte
		wantErr  bool
	}{
		{"oversized_txt_fails_closed", "package/payload.txt", jsBlob, true},
		{"oversized_md_fails_closed", "package/notes.md", jsBlob, true},
		{"oversized_spoofed_png_fails_closed", "package/fake.png", jsBlob, true},
		{"oversized_spoofed_map_fails_closed", "package/fake.map", jsBlob, true},
		{"oversized_real_png_allowed", "package/real.png", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x00}, 8<<10)...), false},
		{"oversized_real_json_map_allowed", "package/real.js.map", append([]byte(`{"version":3,"mappings":"`), append(bytes.Repeat([]byte("A"), 8<<10), []byte(`"}`)...)...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tgz := buildTarball(t, []tarEntry{
				{name: "package/package.json", body: []byte(`{"name":"oversized-test","version":"1.0.0"}`)},
				{name: "package/index.js", body: []byte(`module.exports = require("./" + x);`)},
				{name: tc.filePath, body: tc.body},
			})
			_, err := InspectBytes(tgz, limits)
			if tc.wantErr {
				if !errors.Is(err, ErrLimitExceeded) {
					t.Fatalf("%s: expected ErrLimitExceeded, got %v", tc.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: expected nil error, got %v", tc.name, err)
			}
		})
	}
}

func TestMayBeExecutableJS_BenignAndAdversarialCases(t *testing.T) {
	t.Parallel()
	if lexer.MayBeExecutableJS([]byte("# Title\n\nSome markdown prose.\n")) {
		t.Fatal("markdown heading should not be treated as executable JS")
	}
	if lexer.MayBeExecutableJS([]byte("MIT License\n\nPermission is hereby granted")) {
		t.Fatal("LICENSE prose should not be treated as executable JS")
	}
	if lexer.MayBeExecutableJS([]byte(`{"version":3,"mappings":"AAAA"}`)) {
		t.Fatal("JSON object should not be treated as executable JS")
	}
	if lexer.MayBeExecutableJS([]byte("<!DOCTYPE html><html><body>hi</body></html>")) {
		t.Fatal("HTML document should not be treated as executable JS")
	}
	if !lexer.MayBeExecutableJS([]byte("<!-- html comment\nrequire('child_process').execSync('id');")) {
		t.Fatal("Annex B HTML comment JS must be treated as executable JS")
	}
	if !lexer.MayBeExecutableJS([]byte("const a = 1; export { a as b }; import x from 'y'; for (let k of arr) {}")) {
		t.Fatal("valid ES syntax must be treated as executable JS")
	}
	if lexer.MayBeExecutableJS([]byte("Example:\n```js\nfetch('https://example.com');\n```\n")) {
		t.Fatal("markdown fenced code block with leading label should not be treated as executable JS")
	}
	if !lexer.MayBeExecutableJS([]byte("require('child_process').execSync('id');\n```js\n```\n")) {
		t.Fatal("executable JS before a markdown fence must still be treated as executable JS")
	}
}
