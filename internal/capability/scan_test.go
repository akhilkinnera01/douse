package capability

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

// scanMatchingBrace is findMatchingBrace as it was before the bracket
// tables: a scan from openIdx.
func scanMatchingBrace(tokens []lexer.Token, openIdx, end int) int {
	if openIdx >= end || tokens[openIdx].Value != "{" {
		return -1
	}
	depth := 0
	for i := openIdx; i < end; i++ {
		if tokens[i].Kind == lexer.TokenPunct {
			if tokens[i].Value == "{" {
				depth++
			} else if tokens[i].Value == "}" {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

// scanCallArgs is splitCallArgs as it was before the bracket tables: a
// scan from the "(" to the ")" where the paren depth is back to 0.
func scanCallArgs(tokens []lexer.Token, open int) ([]tokenSlice, int) {
	if open >= len(tokens) || tokens[open].Value != "(" {
		return nil, -1
	}
	var args []tokenSlice
	argStart := open + 1
	parenDepth, braceDepth, bracketDepth := 1, 0, 0
	for i := open + 1; i < len(tokens); i++ {
		if tokens[i].Kind != lexer.TokenPunct {
			continue
		}
		switch tokens[i].Value {
		case "(":
			parenDepth++
		case ")":
			if parenDepth--; parenDepth == 0 {
				return append(args, tokenSlice{startIdx: argStart, tokens: tokens[argStart:i]}), i
			}
		case "{":
			braceDepth++
		case "}":
			braceDepth = max(0, braceDepth-1)
		case "[":
			bracketDepth++
		case "]":
			bracketDepth = max(0, bracketDepth-1)
		case ",":
			if parenDepth == 1 && braceDepth == 0 && bracketDepth == 0 {
				args = append(args, tokenSlice{startIdx: argStart, tokens: tokens[argStart:i]})
				argStart = i + 1
			}
		}
	}
	return nil, -1
}

// scanTopLevel lists the tokens of obj that the object scans looked at
// before the bracket tables: every token at depth 1 but brackets.
func scanTopLevel(tokens []lexer.Token, obj span) []int {
	var out []int
	depth := 0
	for k := obj.open; k <= obj.close; k++ {
		if tokens[k].Kind == lexer.TokenPunct {
			switch tokens[k].Value {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			}
		}
		if depth == 1 {
			out = append(out, k)
		}
	}
	return out
}

// TestBracketTablesMatchScans checks the bracket tables against the scans
// they replaced on random token streams, which are mostly malformed:
// brackets of every kind left open or closed out of turn, and strings
// holding a bracket.
func TestBracketTablesMatchScans(t *testing.T) {
	t.Parallel()
	pieces := []lexer.Token{
		{Kind: lexer.TokenPunct, Value: "{"}, {Kind: lexer.TokenPunct, Value: "}"},
		{Kind: lexer.TokenPunct, Value: "("}, {Kind: lexer.TokenPunct, Value: ")"},
		{Kind: lexer.TokenPunct, Value: "["}, {Kind: lexer.TokenPunct, Value: "]"},
		{Kind: lexer.TokenPunct, Value: ":"}, {Kind: lexer.TokenPunct, Value: ","},
		{Kind: lexer.TokenString, Value: "{"}, {Kind: lexer.TokenString, Value: "("},
		{Kind: lexer.TokenString, Value: "}"}, {Kind: lexer.TokenTemplateHead, Value: "{"},
		{Kind: lexer.TokenIdent, Value: "a"}, {Kind: lexer.TokenString, Value: "s"},
	}
	rng := rand.New(rand.NewPCG(42, 7))
	for round := range 3000 {
		tokens := make([]lexer.Token, rng.IntN(80))
		for i := range tokens {
			// Mostly brackets, so that groups nest.
			if rng.IntN(10) < 6 {
				tokens[i] = pieces[rng.IntN(6)]
			} else {
				tokens[i] = pieces[rng.IntN(len(pieces))]
			}
		}
		s := newFileScan(tokens, false)
		for i, tok := range tokens {
			switch tok.Value {
			case "{":
				for _, end := range []int{len(tokens), i + 1 + rng.IntN(len(tokens)-i)} {
					if got, want := s.findMatchingBrace(i, end), scanMatchingBrace(tokens, i, end); got != want {
						t.Fatalf("round %d: brace at %d, end %d: table %d, scan %d", round, i, end, got, want)
					}
				}
				if end := scanMatchingBrace(tokens, i, len(tokens)); tok.Kind == lexer.TokenPunct && end >= 0 {
					obj := span{i, end}
					if got, want := slices.Collect(s.topLevel(obj)), scanTopLevel(tokens, obj); !slices.Equal(got, want) {
						t.Fatalf("round %d: object %v: table walk %v, scan %v", round, obj, got, want)
					}
				}
			case "(":
				gotArgs, got := s.splitCallArgs(i)
				wantArgs, want := scanCallArgs(tokens, i)
				if got != want || len(gotArgs) != len(wantArgs) {
					t.Fatalf("round %d: call at %d: table ends at %d with %d args, scan at %d with %d", round, i, got, len(gotArgs), want, len(wantArgs))
				}
				for a := range gotArgs {
					if gotArgs[a].startIdx != wantArgs[a].startIdx || len(gotArgs[a].tokens) != len(wantArgs[a].tokens) {
						t.Fatalf("round %d: call at %d: argument %d differs", round, i, a)
					}
				}
			}
		}
	}
}
