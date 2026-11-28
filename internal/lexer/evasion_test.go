package lexer

import "testing"

func TestUnicodeIdentifierEscapes(t *testing.T) {
	src := []byte(`ev\u0061l("x"); \u{72}equire("child_process"); pr\u006fcess.env;`)
	toks := ExtractTokens("evil.js", src)

	found := map[string]bool{}
	escaped := map[string]bool{}
	for _, tok := range toks {
		if tok.Kind == TokenIdent {
			found[tok.Value] = true
			if tok.EscapedIdent {
				escaped[tok.Value] = true
			}
		}
	}
	for _, want := range []string{"eval", "require", "process"} {
		if !found[want] {
			t.Fatalf("expected decoded identifier %q in tokens: %+v", want, toks)
		}
		if !escaped[want] {
			t.Fatalf("expected EscapedIdent=true for %q", want)
		}
	}
}

func TestFoldArrayJoins(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "underscore_join",
			src:  `require(["child", "process"].join("_"))`,
			want: "child_process",
		},
		{
			name: "reverse_join",
			src:  `require(["s","s","e","c","o","r","p","_","d","l","i","h","c"].reverse().join(""))`,
			want: "child_process",
		},
		{
			name: "bracket_join_plus_concat",
			src:  `require(["ch", "ild"]["join"]("") + "_process")`,
			want: "child_process",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			toks := ExtractTokens("test.js", []byte(tc.src))
			found := false
			for _, tok := range toks {
				if tok.Kind == TokenString && tok.Value == tc.want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected folded string %q in tokens: %+v", tc.want, toks)
			}
		})
	}
}

func TestBracketSubscriptNotFoldedAsArrayJoin(t *testing.T) {
	// obj["a"].join("") must NOT be treated as an array literal.
	toks := ExtractTokens("safe.js", []byte(`obj["a"].join("")`))
	for _, tok := range toks {
		if tok.Kind == TokenString && tok.Value == "a" {
			// Still present as the subscript key, and `.join` stays intact.
			continue
		}
	}
	hasJoinIdent := false
	for _, tok := range toks {
		if tok.Kind == TokenIdent && tok.Value == "join" {
			hasJoinIdent = true
		}
	}
	if !hasJoinIdent {
		t.Fatalf("subscripted .join() was erroneously folded: %+v", toks)
	}
}
