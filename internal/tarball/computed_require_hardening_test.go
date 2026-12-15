package tarball

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/lexer"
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
			name:       "module_constructor_underscore_load",
			indexJS:    `module.constructor._load("./payload.dat", module);`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "require_module_underscore_load",
			indexJS:    `require("module")._load("./payload.dat", module);`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "require_main_require_call",
			indexJS:    `require.main.require.call(module, "./payload.dat");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "Module_prototype_require_call",
			indexJS:    `const Module = require("module"); Module.prototype.require.call(module, "./payload.dat");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "module_parent_require",
			indexJS:    `module.parent.require("./payload.dat");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "require_module_bracket_underscore_load",
			indexJS:    `require("module")["_load"]("./payload.dat", module);`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "module_constructor_bracket_load",
			indexJS:    `module.constructor["_load"]("./payload.dat", module);`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "module_underscore_compile",
			indexJS:    `module._compile(src, "./payload.dat");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "require_extensions_registration",
			indexJS:    `require.extensions[".dat"] = require.extensions[".js"]; module.exports = require("./payload");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "module_underscore_extensions_registration",
			indexJS:    `const Module = require("module"); Module._extensions[".dat"] = Module._extensions[".js"]; module.exports = require("./payload");`,
			hiddenPath: "package/payload.dat",
			hiddenBody: payload,
		},
		{
			name:       "module_bracket_extensions_registration",
			indexJS:    `require("module")["_extensions"][".dat"] = require("module")["_extensions"][".js"]; module.exports = require("./payload");`,
			hiddenPath: "package/payload.dat",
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
	pad := func(prefix []byte) []byte {
		out := make([]byte, 0, len(prefix)+8192)
		out = append(out, prefix...)
		out = append(out, bytes.Repeat([]byte(" "), 8192)...)
		return out
	}
	realWebp := make([]byte, 8200)
	copy(realWebp[0:4], "RIFF")
	realWebp[4] = byte((len(realWebp) - 8) & 0xff)
	realWebp[5] = byte(((len(realWebp) - 8) >> 8) & 0xff)
	realWebp[6] = byte(((len(realWebp) - 8) >> 16) & 0xff)
	realWebp[7] = byte(((len(realWebp) - 8) >> 24) & 0xff)
	copy(realWebp[8:12], "WEBP")

	realBmp := make([]byte, 8200)
	copy(realBmp[0:2], "BM")
	realBmp[2] = byte(len(realBmp) & 0xff)
	realBmp[3] = byte((len(realBmp) >> 8) & 0xff)
	realBmp[4] = byte((len(realBmp) >> 16) & 0xff)
	realBmp[5] = byte((len(realBmp) >> 24) & 0xff)

	realGif := append([]byte{'G', 'I', 'F', '8', '9', 'a', 0x00, 0x04, 0x00, 0x03, 0xf7, 0x00, 0x00}, bytes.Repeat([]byte{0x00}, 8192)...)
	realWoff := append([]byte{'w', 'O', 'F', 'F', 0x00, 0x01, 0x00, 0x00}, bytes.Repeat([]byte{0x00}, 8192)...)
	realOtf := append([]byte{'O', 'T', 'T', 'O', 0x00, 0x0c}, bytes.Repeat([]byte{0x00}, 8192)...)
	realOgg := append([]byte{'O', 'g', 'g', 'S', 0x00, 0x02}, bytes.Repeat([]byte{0x00}, 8192)...)
	realID3 := append([]byte{'I', 'D', '3', 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, bytes.Repeat([]byte{0x00}, 8192)...)
	realMP4 := append([]byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'}, bytes.Repeat([]byte{0x00}, 8192)...)
	realAVIF := append([]byte{0x00, 0x00, 0x00, 0x1c, 'f', 't', 'y', 'p', 'a', 'v', 'i', 'f'}, bytes.Repeat([]byte{0x00}, 8192)...)
	realPDF := append([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), bytes.Repeat([]byte("0"), 8192)...)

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
		// Executable JS polyglots that Node.js require() would execute MUST fail closed.
		{"oversized_js_block_map_polyglot_fails_closed", "package/poly.js.map", pad([]byte("{ module.exports = 42; }\n")), true},
		{"oversized_js_block_tsbuildinfo_polyglot_fails_closed", "package/poly.tsbuildinfo", pad([]byte("{ require('child_process').execSync('id'); }\n")), true},
		{"oversized_js_label_gif_polyglot_fails_closed", "package/poly.gif", pad([]byte("GIF87a: module.exports = 42;\n")), true},
		{"oversized_js_comment_gif_polyglot_fails_closed", "package/poly2.gif", pad([]byte("GIF89a:/*\x00\x00*/ module.exports = 42;\n")), true},
		{"oversized_js_woff_polyglot_fails_closed", "package/poly.woff", pad([]byte("wOFF: module.exports = 42;\n")), true},
		{"oversized_js_woff2_polyglot_fails_closed", "package/poly.woff2", pad([]byte("wOF2: module.exports = 42;\n")), true},
		{"oversized_js_otf_polyglot_fails_closed", "package/poly.otf", pad([]byte("OTTO: module.exports = 42;\n")), true},
		{"oversized_js_ogg_polyglot_fails_closed", "package/poly.ogg", pad([]byte("OggS: module.exports = 42;\n")), true},
		{"oversized_js_id3_mp3_polyglot_fails_closed", "package/poly.mp3", pad([]byte("ID3: module.exports = 42;\n")), true},
		{"oversized_js_mp4_polyglot_fails_closed", "package/poly.mp4", pad([]byte("a=0;ftyp: module.exports = 42;\n")), true},
		{"oversized_js_webp_polyglot_fails_closed", "package/poly.webp", pad([]byte("RIFF=0/*WEBP*/; module.exports = 42;\n")), true},
		{"oversized_js_bmp_polyglot_fails_closed", "package/poly.bmp", pad([]byte("BM:/*\x00\x00\x00\x00\x00\x00*/; module.exports = 42;\n")), true},
		{"oversized_js_mz_dat_polyglot_fails_closed", "package/poly.dat", pad([]byte("MZ: module.exports = 42;\n")), true},
		// Annex B `-->` opens a comment at the start of a line, so Node.js skips
		// the box header and runs the next line.
		{"oversized_html_close_comment_mp4_polyglot_fails_closed", "package/poly2.mp4", pad([]byte("--> ftypisom\x00\x00\x02\x00\nmodule.exports = 42;\n")), true},
		{"oversized_html_close_comment_avif_polyglot_fails_closed", "package/poly.avif", pad([]byte("--> ftypavif\x00\x00\x00\x00\nmodule.exports = 42;\n")), true},
		// The first 512 bytes end inside U+2028, which ends the line once the
		// bytes after the head complete it.
		{"oversized_cut_off_line_separator_gif_polyglot_fails_closed", "package/poly3.gif", pad(cutOffLineSeparator("GIF89a:", "module.exports = 42;\n")), true},
		{"oversized_cut_off_line_separator_otf_polyglot_fails_closed", "package/poly2.otf", pad(cutOffLineSeparator("OTTO:", "module.exports = 42;\n")), true},
		// Genuine provably V8-unparseable oversized assets must still stream cleanly.
		{"oversized_real_png_allowed", "package/real.png", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x00}, 8<<10)...), false},
		{"oversized_real_json_map_allowed", "package/real.js.map", append([]byte(`{"version":3,"mappings":"`), append(bytes.Repeat([]byte("A"), 8<<10), []byte(`"}`)...)...), false},
		{"oversized_real_tsbuildinfo_allowed", "package/tsconfig.tsbuildinfo", append([]byte("{\n  \"program\": {\"fileNames\":[\""), append(bytes.Repeat([]byte("a"), 8<<10), []byte("\"]}}")...)...), false},
		{"oversized_real_gif_allowed", "package/real.gif", realGif, false},
		{"oversized_real_webp_allowed", "package/real.webp", realWebp, false},
		{"oversized_real_bmp_allowed", "package/real.bmp", realBmp, false},
		{"oversized_real_woff_allowed", "package/real.woff", realWoff, false},
		{"oversized_real_otf_allowed", "package/real.otf", realOtf, false},
		{"oversized_real_ogg_allowed", "package/real.ogg", realOgg, false},
		{"oversized_real_mp3_allowed", "package/real.mp3", realID3, false},
		// MP4 and AVIF start with a box size the publisher chooses freely, so
		// no oversized one is accepted.
		{"oversized_real_mp4_fails_closed", "package/real.mp4", realMP4, true},
		{"oversized_real_avif_fails_closed", "package/real.avif", realAVIF, true},
		{"oversized_real_pdf_allowed", "package/real.pdf", realPDF, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tgz := buildTarball(t, []tarEntry{
				{name: "package/package.json", body: []byte(`{"name":"oversized-test","version":"1.0.0"}`)},
				{name: "package/index.js", body: []byte(`module.exports = require("./" + x);`)},
				{name: tc.filePath, body: tc.body},
			})
			_, err := InspectBytes(tgz, limits)
			_, scanErr := ScanBytes(tgz, limits)
			if tc.wantErr {
				if !errors.Is(err, ErrLimitExceeded) {
					t.Fatalf("%s: InspectBytes expected ErrLimitExceeded, got %v", tc.name, err)
				}
				if !errors.Is(scanErr, ErrLimitExceeded) {
					t.Fatalf("%s: ScanBytes expected ErrLimitExceeded, got %v", tc.name, scanErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: InspectBytes expected nil error, got %v", tc.name, err)
			}
			if scanErr != nil {
				t.Fatalf("%s: ScanBytes expected nil error, got %v", tc.name, scanErr)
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
