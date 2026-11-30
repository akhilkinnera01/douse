package lexer

import (
	"runtime"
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

// The lexer tracks every open brace and paren while it counts. Holding that
// state in less than the input keeps Scan, which counts the tokens of every
// source file before analysis, close to the size of the file it reads.
func TestCountTokensNestingStateIsSmall(t *testing.T) {
	// Not parallel: it measures the process's allocations.
	for _, open := range []string{"`${", "(", "{"} {
		src := []byte(strings.Repeat(open, 1<<20))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		n := CountTokens(src)
		runtime.ReadMemStats(&after)
		if n != 1<<20 {
			t.Fatalf("CountTokens(%q x %d) = %d", open, 1<<20, n)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc >= uint64(len(src)) {
			t.Fatalf("counting %d nested %q allocated %d bytes, want less than the %d-byte input", n, open, alloc, len(src))
		}
	}
}
