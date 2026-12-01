package capability

import (
	"iter"
	"math/bits"
	"slices"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

// fileScan holds the tokens of the file being analyzed, tables matching its
// brackets, and a count of the steps of the scans that can run past the
// token they start from, such as splitting a call's arguments, and of the
// text those scans hash or sort. Everything else looks at a window of a few
// tokens around each token or up the tables, so the steps measure how far
// analysis grows past linear in the file's tokens. A scan starting past the
// limit finds nothing, and analyzeSourceDetailed then refuses the file.
type fileScan struct {
	tokens []lexer.Token
	// pairs holds, at each "{", the index of the "}" that findMatchingBrace
	// returns for it, and at each "(", that of the ")" ending the call that
	// splitCallArgs splits, or -1 for none. groups holds, at each "{", "["
	// or "(" that is punctuation, the index of the first closing bracket of
	// any kind that brings the bracket depth back to what it was before it,
	// or -1. Together they cost 8 bytes a token; scanning from each bracket
	// instead took time quadratic in the tokens. A file holds fewer tokens
	// than bytes, so the indexes fit.
	pairs  []int32
	groups []int32
	steps  int64
	limit  int64 // 0 is unlimited
}

// newFileScan returns a scan of tokens, limited to analysisWorkBase steps
// and analysisWorkPerToken steps per token if bounded.
func newFileScan(tokens []lexer.Token, bounded bool) *fileScan {
	s := initFileScan(tokens, bounded, nil, nil)
	return &s
}

func initFileScan(tokens []lexer.Token, bounded bool, pairsBuf, groupsBuf []int32) fileScan {
	s := fileScan{tokens: tokens}
	if bounded {
		s.limit = analysisWorkBase + analysisWorkPerToken*int64(len(tokens))
	}
	s.matchBrackets(pairsBuf, groupsBuf)
	return s
}

// spend counts n steps.
func (s *fileScan) spend(n int) {
	s.steps += int64(n)
}

// spendText counts the steps of hashing n bytes of the tokens' text, one for
// each 64 bytes: a string can be as long as its file, and a scan that comes
// back to it again and again would otherwise count it as one step.
func (s *fileScan) spendText(n int) {
	s.steps += int64(n >> 6)
}

// sortText sorts strs, counting the steps of comparing their text, each
// about log2(len(strs)) times.
func (s *fileScan) sortText(strs []string) {
	n := 0
	for _, v := range strs {
		n += len(v)
	}
	s.steps += int64(n) * int64(bits.Len(uint(len(strs)))) >> 6
	slices.Sort(strs)
}

// over reports whether the scans have taken more steps than the limit.
func (s *fileScan) over() bool {
	return s.limit > 0 && s.steps > s.limit
}

// matchBrackets fills s.pairs and s.groups. One pass matches the brackets
// that are punctuation, keeping the open ones of each table chained through
// their own slots, each holding the index of the one opened before it,
// until the bracket closing it overwrites the link. A "{" or "(" that is
// not punctuation, such as a string holding one, needs another pass.
func (s *fileScan) matchBrackets(pairsBuf, groupsBuf []int32) {
	tokens := s.tokens
	n := len(tokens)
	var pairs, groups []int32
	if cap(pairsBuf) >= n {
		pairs = pairsBuf[:n]
	} else {
		pairs = make([]int32, n)
	}
	if cap(groupsBuf) >= n {
		groups = groupsBuf[:n]
	} else {
		groups = make([]int32, n)
	}
	braces, parens, open := int32(-1), int32(-1), int32(-1)
	var braceLevel, parenLevel levelRange
	others := false
	for i := range tokens {
		pairs[i], groups[i] = -1, -1
		tok := &tokens[i]
		if tok.Kind != lexer.TokenPunct {
			if !others && tok.Kind >= lexer.TokenString && tok.Kind <= lexer.TokenTemplateTail &&
				len(tok.Value) == 1 && (tok.Value[0] == '{' || tok.Value[0] == '(') {
				others = true
			}
			continue
		}
		if len(tok.Value) != 1 {
			continue
		}
		at := int32(i)
		switch tok.Value[0] {
		case '{':
			pairs[i], braces = braces, at
			braceLevel.step(1)
			groups[i], open = open, at
		case '(':
			pairs[i], parens = parens, at
			parenLevel.step(1)
			groups[i], open = open, at
		case '[':
			groups[i], open = open, at
		case '}':
			if top := braces; top >= 0 {
				braces = pairs[top]
				pairs[top] = at
			}
			braceLevel.step(-1)
			if top := open; top >= 0 {
				open = groups[top]
				groups[top] = at
			}
		case ')':
			if top := parens; top >= 0 {
				parens = pairs[top]
				pairs[top] = at
			}
			parenLevel.step(-1)
			if top := open; top >= 0 {
				open = groups[top]
				groups[top] = at
			}
		case ']':
			if top := open; top >= 0 {
				open = groups[top]
				groups[top] = at
			}
		}
	}
	// What is still chained is never closed.
	for _, top := range [...]int32{braces, parens} {
		for top >= 0 {
			next := pairs[top]
			pairs[top] = -1
			top = next
		}
	}
	for top := open; top >= 0; {
		next := groups[top]
		groups[top] = -1
		top = next
	}
	if others {
		matchOtherBrackets(tokens, pairs, braceLevel, parenLevel)
	}
	s.pairs, s.groups = pairs, groups
}

// levelRange follows the depth of one kind of bracket through the tokens,
// which goes below 0 at a closing bracket that nothing opened.
type levelRange struct {
	level, min, max int
}

func (r *levelRange) step(d int) {
	r.level += d
	r.min = min(r.min, r.level)
	r.max = max(r.max, r.level)
}

// matchOtherBrackets fills pairs at each "{" and "(" that is not
// punctuation, as findMatchingBrace and splitCallArgs see one. Scanning from
// a "{" whose depth before it is d, findMatchingBrace returns the "}" closing
// the first "{" after it at depth d. Scanning from a "(" at depth d,
// splitCallArgs counts it as open and stops at the first ")" after it at
// depth d. Walking back from the end, the depth before each token follows
// from the depth at the end, and the nearest such "{" and ")" at each depth
// are known. braces and parens are the ranges of the depths.
func matchOtherBrackets(tokens []lexer.Token, pairs []int32, braces, parens levelRange) {
	nextOpen := make([]int32, braces.max-braces.min+1)
	nextClose := make([]int32, parens.max-parens.min+1)
	for i := range nextOpen {
		nextOpen[i] = -1
	}
	for i := range nextClose {
		nextClose[i] = -1
	}
	brace, paren := braces.level-braces.min, parens.level-parens.min
	for i := len(tokens) - 1; i >= 0; i-- {
		tok := &tokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{":
				brace--
				nextOpen[brace] = int32(i)
			case "}":
				brace++
			case "(":
				paren--
			case ")":
				paren++
				nextClose[paren] = int32(i)
			}
			continue
		}
		switch tok.Value {
		case "{":
			if m := nextOpen[brace]; m >= 0 {
				pairs[i] = pairs[m]
			}
		case "(":
			pairs[i] = nextClose[paren]
		}
	}
}

// span is the tokens of an object literal from its "{" to its "}", both
// included.
type span struct {
	open, close int
}

// topLevel yields the index of each token directly inside obj other than
// brackets: those at depth 1, counting every kind of bracket alike, so a
// stray closing bracket lowers the depth. It skips a group of brackets at
// depth 1 through s.groups, so a well-formed object costs a step for each
// of its own tokens, not for those of the objects inside it.
func (s *fileScan) topLevel(obj span) iter.Seq[int] {
	return func(yield func(int) bool) {
		if s.over() {
			return
		}
		tokens := s.tokens
		depth := 1
		for k := obj.open + 1; k <= obj.close; k++ {
			s.steps++
			if tokens[k].Kind == lexer.TokenPunct {
				switch tokens[k].Value {
				case "{", "[", "(":
					if depth < 1 {
						depth++
						continue
					}
					// Nothing in the group is at depth 1, nor anything
					// after it if it does not close before obj does.
					end := int(s.groups[k])
					if end < 0 || end >= obj.close {
						return
					}
					k = end
					continue
				case "}", "]", ")":
					depth--
					continue
				}
			}
			if depth == 1 && !yield(k) {
				return
			}
		}
	}
}
