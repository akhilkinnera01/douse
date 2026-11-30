package lexer

import (
	"errors"
	"reflect"
	"testing"
)

func FuzzExtractTokens(f *testing.F) {
	seeds := [][]byte{
		[]byte(`const x = "child_" + "process"; require(x);`),
		[]byte("/* unterminated block comment"),
		[]byte("// line comment\nconst r = /a[b/c]\\/d/gi;"),
		[]byte("const t = `hello ${foo({a: `nested ${1}`})} world`;"),
		[]byte(`const a = globalThis?.["process"]?.["env"];`),
		[]byte("\xef\xbb\xbf#!/usr/bin/env node\nconst s = \"\\u{1F600}\\x41\\077\";"),
		[]byte(`({}).constructor.constructor("return process")()`),
		[]byte(`///\u2028\u2029` + "`${`${"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		toks := ExtractTokens("fuzz.js", data)
		count := CountTokens(data)
		raw := ExtractRawTokens("fuzz.js", data)
		if count != len(raw) {
			t.Fatalf("CountTokens = %d, ExtractRawTokens produced %d tokens", count, len(raw))
		}
		if count > len(data) || len(toks) > count {
			t.Fatalf("token counts out of bounds: %d raw, %d folded, %d bytes", count, len(toks), len(data))
		}
		// Folding within a budget either matches unbounded folding or refuses.
		bounded, err := ExtractTokensWithBudget("fuzz.js", data, NewFoldBudget(len(data)))
		if err != nil && !errors.Is(err, ErrFoldLimit) {
			t.Fatalf("ExtractTokensWithBudget: unexpected error %v", err)
		}
		if err == nil && !reflect.DeepEqual(bounded, toks) {
			t.Fatal("folding within budget differs from unbounded folding")
		}
		// Every fold is charged: an empty budget fails exactly when a fold
		// merges tokens.
		if _, err := ExtractTokensWithBudget("fuzz.js", data, &FoldBudget{}); (err == nil) != (len(toks) == len(raw)) {
			t.Fatalf("empty budget: err=%v with %d folded and %d raw tokens", err, len(toks), len(raw))
		}
		for _, tok := range toks {
			if tok.Line < 1 {
				t.Fatalf("invalid line number %d for token %+v", tok.Line, tok)
			}
			if tok.IsStringLiteral() {
				_ = ShannonEntropy(tok.Value)
			}
		}
		_ = ExtractBracketAccesses(toks)
	})
}
