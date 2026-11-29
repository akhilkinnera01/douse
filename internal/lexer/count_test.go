package lexer

import (
	"strings"
	"testing"
)

func TestCountTokensMatchesExtractRawTokens(t *testing.T) {
	cases := []string{
		"",
		"a;",
		strings.Repeat("a;", 1000),
		"if (x) /re/.test(y); else z = a / b / c;",
		"while (i) /x/g.exec(s)",
		"for (;;) {} /y/",
		"x = (1) / 2 / 3",
		"return /a[/]b/i",
		"const t = `a ${b + `c ${d}`} e`;",
		"`${`${`${x}`}`}`",
		"const s = \"\\x41\\u0042\\u{1F600}\\077\\\nline\"",
		"\xef\xbb\xbf#!/usr/bin/env node\nlet ev\\u0061l = 1;",
		"#priv = 1; this.#priv++",
		"a b c",
		"x ?.5 : 1; y?.z",
		"'unterminated\nnext",
		"/* unterminated",
		"€ ∑ x",
		"typeof /x/ === 'object' && void /y/",
	}
	for _, c := range cases {
		got := CountTokens([]byte(c))
		want := len(ExtractRawTokens("count.js", []byte(c)))
		if got != want {
			t.Errorf("CountTokens(%q) = %d, want %d", c, got, want)
		}
		if got > len(c) {
			t.Errorf("CountTokens(%q) = %d exceeds the input length %d", c, got, len(c))
		}
	}
}

// Counting runs before the expensive passes so it can refuse an archive, which
// only helps if counting itself stays cheap: its allocations must not grow
// with the number of tokens.
func TestCountTokensDoesNotAllocatePerToken(t *testing.T) {
	unit := `const name = "child_process"; if (a) { b(c, 'd', 1.5, /re/g, ` + "`t ${e}`" + `); } `
	small := []byte(strings.Repeat(unit, 100))
	large := []byte(strings.Repeat(unit, 10000))
	smallAllocs := testing.AllocsPerRun(5, func() { _ = CountTokens(small) })
	largeAllocs := testing.AllocsPerRun(5, func() { _ = CountTokens(large) })
	if largeAllocs > smallAllocs+2 || largeAllocs > 16 {
		t.Fatalf("CountTokens allocated %.0f times for %d tokens and %.0f times for %d tokens; want a small constant",
			smallAllocs, CountTokens(small), largeAllocs, CountTokens(large))
	}
}
