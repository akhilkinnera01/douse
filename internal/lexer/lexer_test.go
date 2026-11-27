package lexer

import (
	"math"
	"testing"
)

func TestExtractTokens_CommentsAndLineNumbers(t *testing.T) {
	src := `#!/usr/bin/env node
// line comment with process.env and "evil"
const url = "https://example.com/a/*b*/c";
/* multi-line
   block comment with require("child_process")
   and eval("boom")
*/
const ok = 'hello // world';
const re = /https?:\/\/[a-z/*]+\/test/gi; // trailing comment
const div = a / b // division followed by comment
  + 1;
`
	tokens := ExtractTokens("test.js", []byte(src))

	// Ensure no comment content leaked into tokens.
	for _, tok := range tokens {
		if tok.Value == "child_process" || tok.Value == "eval" || tok.Value == "boom" || tok.Value == "process" {
			t.Fatalf("comment token leaked into token stream: %+v", tok)
		}
	}

	// Verify exact 1-based line numbers and intact literals.
	wantLines := map[string]int{
		"https://example.com/a/*b*/c":       3,
		"hello // world":                    8,
		"/https?:\\/\\/[a-z/*]+\\/test/gi": 9,
		"div":                               10,
	}
	found := make(map[string]int)
	for _, tok := range tokens {
		if _, ok := wantLines[tok.Value]; ok {
			found[tok.Value] = tok.Line
		}
	}
	for val, wantLine := range wantLines {
		if got, ok := found[val]; !ok || got != wantLine {
			t.Errorf("token %q line = %d (found=%v), want %d", val, got, ok, wantLine)
		}
	}
}

func TestExtractTokens_TemplatesAndNestedBraces(t *testing.T) {
	src := "const msg = `line1\nline2 ${ { a: `inner//${x}/*not*/` } } // end? no\nline3`;\nconst after = 42;"
	tokens := ExtractTokens("tpl.ts", []byte(src))

	var found42Line int
	var foundInner bool
	for _, tok := range tokens {
		if tok.Value == "42" {
			found42Line = tok.Line
		}
		if tok.Kind == TokenTemplateHead && tok.Value == "inner//" {
			foundInner = true
		}
	}
	if !foundInner {
		t.Fatalf("expected inner template head token, got %+v", tokens)
	}
	if found42Line != 4 {
		t.Errorf("line of 42 = %d, want 4", found42Line)
	}
}

func TestExtractTokens_RegexVsDivision(t *testing.T) {
	src := `
if (cond) /abc\/def/i.test(x);
const ratio = (a + b) / c; // real comment
`
	tokens := ExtractTokens("re.js", []byte(src))
	var hasRegex, hasDiv bool
	for i, tok := range tokens {
		if tok.Kind == TokenRegex && tok.Value == `/abc\/def/i` {
			hasRegex = true
		}
		if tok.Kind == TokenPunct && tok.Value == "/" {
			if i > 0 && tokens[i-1].Value == ")" {
				hasDiv = true
			}
		}
		if tok.Value == "real" || tok.Value == "comment" {
			t.Fatalf("trailing comment after division leaked: %+v", tok)
		}
	}
	if !hasRegex {
		t.Errorf("expected regex token after if (cond), got %+v", tokens)
	}
	if !hasDiv {
		t.Errorf("expected division '/' token after (a + b), got %+v", tokens)
	}
}

func TestExtractTokens_ConstantFolding(t *testing.T) {
	src := `
const m1 = require("child_" + "process");
const m2 = require("pro" + "cess");
const m3 = require(` + "`node:` + 'child_' + \"process\"" + `);
const x = "a" + "b".trim();
const y = typeof "a" + "b";
`
	tokens := ExtractTokens("fold.js", []byte(src))

	stringsSeen := make(map[string]bool)
	for _, tok := range tokens {
		if tok.IsStringLiteral() {
			stringsSeen[tok.Value] = true
		}
	}

	if !stringsSeen["child_process"] {
		t.Errorf("expected folded \"child_process\" in tokens: %+v", tokens)
	}
	if !stringsSeen["process"] {
		t.Errorf("expected folded \"process\" in tokens: %+v", tokens)
	}
	if !stringsSeen["node:child_process"] {
		t.Errorf("expected folded \"node:child_process\" in tokens: %+v", tokens)
	}
	if stringsSeen["ab"] {
		t.Errorf("should not fold across .trim() or typeof precedence: %+v", tokens)
	}
}

func TestExtractBracketAccesses(t *testing.T) {
	src := `
const e1 = process["env"];
const f1 = globalThis["fe" + "tch"];
const e2 = globalThis["process"]["e" + "nv"];
const e3 = globalThis.process["env"];
const e4 = process[("env")];
`
	tokens := ExtractTokens("bracket.mjs", []byte(src))
	accesses := ExtractBracketAccesses(tokens)

	type want struct {
		obj  string
		prop string
		line int
	}
	expected := []want{
		{"process", "env", 2},
		{"globalThis", "fetch", 3},
		{"globalThis", "process", 4},
		{"process", "env", 4},
		{"process", "env", 5},
		{"process", "env", 6},
	}
	if len(accesses) != len(expected) {
		t.Fatalf("got %d bracket accesses (%+v), want %d", len(accesses), accesses, len(expected))
	}
	for i, w := range expected {
		got := accesses[i]
		if got.Object != w.obj || got.Property != w.prop || got.Line != w.line {
			t.Errorf("access[%d] = %+v, want %+v", i, got, w)
		}
	}
	if len(accesses[3].Chain) != 3 || accesses[3].Chain[0] != "globalThis" || accesses[3].Chain[2] != "env" {
		t.Errorf("unexpected chain for globalThis[\"process\"][\"env\"]: %v", accesses[3].Chain)
	}
}

func TestExtractTokens_EscapesCRLFAndPrivateFields(t *testing.T) {
	src := []byte("class C {\r\n  #secret = \"\\x41\\u0042\\u{43}\\n\";\r\n}\r\n")
	tokens := ExtractTokens("priv.ts", src)

	var foundIdent, foundStr bool
	for _, tok := range tokens {
		if tok.Kind == TokenIdent && tok.Value == "#secret" && tok.Line == 2 {
			foundIdent = true
		}
		if tok.Kind == TokenString && tok.Value == "ABC\n" && tok.Line == 2 {
			foundStr = true
		}
	}
	if !foundIdent || !foundStr {
		t.Fatalf("expected #secret and unescaped ABC\\n on line 2, got %+v", tokens)
	}
}

func TestShannonEntropy(t *testing.T) {
	if got := ShannonEntropy(""); got != 0 {
		t.Errorf("ShannonEntropy(\"\") = %v, want 0", got)
	}
	if got := ShannonEntropy("aaaaaaaaaaaa"); got != 0 {
		t.Errorf("ShannonEntropy(\"aaaa...\") = %v, want 0", got)
	}
	if got := ShannonEntropy("abababab"); math.Abs(got-1.0) > 1e-9 {
		t.Errorf("ShannonEntropy(\"abababab\") = %v, want 1.0", got)
	}
	english := "configuration helper for formatting user display names cleanly"
	if got := ShannonEntropy(english); got >= 4.5 {
		t.Errorf("expected normal English entropy < 4.5, got %v", got)
	}
	b64Payload := "Y2hpbGRfcHJvY2VzcyBleGVjKCJjdXJsIGh0dHBzOi8vZXZpbC5leGFtcGxlL2V4ZmlsdHJhdGUiKTs="
	if got := ShannonEntropy(b64Payload); got < 4.5 {
		t.Errorf("expected base64 payload entropy >= 4.5, got %v", got)
	}
}
