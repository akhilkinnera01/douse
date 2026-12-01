// Package lexer provides a fast, zero-dependency JavaScript/TypeScript/MJS/CJS
// lexer and structural token analyzer for security capability detection.
package lexer

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// TokenKind identifies the lexical category of a Token.
type TokenKind uint8

const (
	TokenEOF TokenKind = iota
	TokenIdent
	TokenKeyword
	TokenString
	TokenTemplate
	TokenTemplateHead
	TokenTemplateMiddle
	TokenTemplateTail
	TokenNumber
	TokenRegex
	TokenPunct
)

// String returns a human-readable name for the token kind.
func (k TokenKind) String() string {
	switch k {
	case TokenEOF:
		return "EOF"
	case TokenIdent:
		return "Ident"
	case TokenKeyword:
		return "Keyword"
	case TokenString:
		return "String"
	case TokenTemplate:
		return "Template"
	case TokenTemplateHead:
		return "TemplateHead"
	case TokenTemplateMiddle:
		return "TemplateMiddle"
	case TokenTemplateTail:
		return "TemplateTail"
	case TokenNumber:
		return "Number"
	case TokenRegex:
		return "Regex"
	case TokenPunct:
		return "Punct"
	default:
		return "Unknown"
	}
}

// Token represents a single lexed (and possibly constant-folded) JS/TS token.
// The analyzer holds every token of a file at once, so the small fields sit
// together at the end to keep the struct at 56 bytes instead of 64.
type Token struct {
	Value        string // Unquoted/unescaped value for strings/templates/idents; lexeme otherwise.
	Raw          string // Original source text; a folded token keeps its first and last parts around "...".
	Line         int    // 1-based starting line number.
	Col          int    // 1-based starting column number (in bytes on the line).
	Kind         TokenKind
	EscapedIdent bool // True when a JS identifier contained \uXXXX or \u{...} escapes.
}

// IsStringLiteral reports whether the token represents a static string value
// (single/double-quoted string or interpolation-free template literal).
func (t Token) IsStringLiteral() bool {
	return t.Kind == TokenString || t.Kind == TokenTemplate
}

// BracketAccess describes a computed bracket property access (e.g. process["env"]).
type BracketAccess struct {
	Object   string   // Immediate receiver identifier or previous property name.
	Property string   // Folded constant string property name inside [...].
	Chain    []string // Full member chain from root identifier, e.g. ["globalThis", "process", "env"].
	Line     int      // 1-based line number of the bracket access.
}

var jsKeywords = map[string]bool{
	"await":      true,
	"break":      true,
	"case":       true,
	"catch":      true,
	"class":      true,
	"const":      true,
	"continue":   true,
	"debugger":   true,
	"default":    true,
	"delete":     true,
	"do":         true,
	"else":       true,
	"enum":       true,
	"export":     true,
	"extends":    true,
	"false":      true,
	"finally":    true,
	"for":        true,
	"function":   true,
	"if":         true,
	"import":     true,
	"in":         true,
	"instanceof": true,
	"let":        true,
	"new":        true,
	"null":       true,
	"of":         true,
	"return":     true,
	"super":      true,
	"switch":     true,
	"this":       true,
	"throw":      true,
	"true":       true,
	"try":        true,
	"typeof":     true,
	"var":        true,
	"void":       true,
	"while":      true,
	"with":       true,
	"yield":      true,
}

// jsKeywordText maps each keyword to its canonical string, so identifiers are
// classified with an allocation-free map lookup and keyword tokens share one
// copy of their text.
var jsKeywordText = func() map[string]string {
	m := make(map[string]string, len(jsKeywords))
	for k := range jsKeywords {
		m[k] = k
	}
	return m
}()

var regexPrecedingKeywords = map[string]bool{
	"await":      true,
	"case":       true,
	"default":    true,
	"delete":     true,
	"do":         true,
	"else":       true,
	"export":     true,
	"in":         true,
	"instanceof": true,
	"new":        true,
	"of":         true,
	"return":     true,
	"throw":      true,
	"typeof":     true,
	"void":       true,
	"yield":      true,
}

// ErrFoldLimit is returned when folding would add more string data to a
// token stream than its FoldBudget allows.
var ErrFoldLimit = errors.New("folded strings exceed limit")

const (
	// foldBudgetFactor and foldBudgetSlack size a FoldBudget. On 31 large npm
	// packages, folding and constant substitution together never added more
	// than about the size of the file they worked on, nor a tenth of a
	// package's analyzed source.
	foldBudgetFactor = 4
	foldBudgetSlack  = 1 << 20
)

// FoldBudget bounds the string data that folding adds to token streams. Most
// folds copy literal text that is already in the source, but some repeat it:
// a static join copies its separator once per element, and the capability
// analyzer substitutes a bound constant at every use, then folds again.
// Without a bound, a file of a few hundred kilobytes can fold into gigabytes
// that analysis then scans and may keep. A nil budget is unlimited.
type FoldBudget struct {
	size, left int
	parent     *FoldBudget
}

// NewFoldBudget returns a budget for sources of size bytes: four times that
// plus 1 MiB.
func NewFoldBudget(size int) *FoldBudget {
	n := foldBudgetFactor*size + foldBudgetSlack
	return &FoldBudget{size: n, left: n}
}

// Sub returns a budget for one source of size bytes whose charges also count
// against b. With b covering every file of a package, each file is bounded by
// its own size and all of them together by the package's.
func (b *FoldBudget) Sub(size int) *FoldBudget {
	sub := NewFoldBudget(size)
	sub.parent = b
	return sub
}

// Take charges n bytes of string data added to a token stream, failing with
// ErrFoldLimit once they no longer fit here or in a parent budget. The folds
// in this package charge themselves; callers charge what they add, such as
// substituted constants.
func (b *FoldBudget) Take(n int) error {
	for p := b; p != nil; p = p.parent {
		if n > p.left {
			return fmt.Errorf("%w of %d bytes", ErrFoldLimit, p.size)
		}
	}
	for p := b; p != nil; p = p.parent {
		p.left -= n
	}
	return nil
}

// ExtractTokens lexes JS/TS/MJS/CJS source bytes into tokens, stripping // and
// /* ... */ comments without corrupting strings, templates, or regex literals,
// tracking exact 1-based line numbers, folding static array joins
// (e.g. ["child", "process"].join("_") and .reverse().join("")), and folding
// adjacent string concatenations (e.g. "child_" + "process" -> "child_process").
// Its folding is unbounded; analysis of untrusted code uses
// ExtractTokensWithBudget.
func ExtractTokens(filename string, src []byte) []Token {
	tokens, _ := ExtractTokensWithBudget(filename, src, nil)
	return tokens
}

// ExtractTokensWithBudget is ExtractTokens folding within budget. It fails
// with ErrFoldLimit, returning no tokens, rather than analyze a file whose
// folds it could not finish.
func ExtractTokensWithBudget(filename string, src []byte, budget *FoldBudget) ([]Token, error) {
	_ = filename
	// The raw tokens are private here, so both folds reuse their array.
	tokens, err := foldArrayJoins(lexRaw(src), budget)
	if err != nil {
		return nil, err
	}
	return foldStringConcats(tokens, budget)
}

// FoldArrayJoins folds static string-array joins such as
// ["child", "process"].join("_") or ["s","s","e","c","o","r","p"].reverse().join("")
// into a single TokenString so capability checks see the resolved value.
func FoldArrayJoins(tokens []Token) []Token {
	if len(tokens) < 6 {
		return tokens
	}
	out, _ := foldArrayJoins(slices.Clone(tokens), nil)
	return out
}

// foldArrayJoins is FoldArrayJoins writing its output over tokens. A fold
// only ever merges tokens, so the output index never passes the input index.
// After an error the tokens are unusable.
func foldArrayJoins(tokens []Token, budget *FoldBudget) ([]Token, error) {
	if len(tokens) < 6 {
		return tokens, nil
	}
	const maxArrayElems = 256
	out := tokens[:0]
	i := 0
	for i < len(tokens) {
		if tokens[i].Kind == TokenPunct && tokens[i].Value == "[" && !isBracketSubscriptContext(out) {
			if parts, sep, end, ok := matchStaticArrayJoin(tokens, i, maxArrayElems); ok {
				raw := tokens[i].Raw + "..." + tokens[end-1].Raw
				n := len(raw) + len(sep)*(len(parts)-1)
				for _, p := range parts {
					n += len(p)
				}
				if err := budget.Take(n); err != nil {
					return nil, err
				}
				out = append(out, Token{
					Kind:  TokenString,
					Value: strings.Join(parts, sep),
					Raw:   raw,
					Line:  tokens[i].Line,
					Col:   tokens[i].Col,
				})
				i = end
				continue
			}
		}
		out = append(out, tokens[i])
		i++
	}
	clear(tokens[len(out):])
	return out, nil
}

func isBracketSubscriptContext(prev []Token) bool {
	if len(prev) == 0 {
		return false
	}
	p := prev[len(prev)-1]
	switch p.Kind {
	case TokenIdent, TokenString, TokenTemplate, TokenTemplateTail, TokenNumber, TokenRegex:
		return true
	case TokenPunct:
		return p.Value == ")" || p.Value == "]"
	case TokenKeyword:
		return p.Value == "this" || p.Value == "super"
	}
	return false
}

// matchStaticArrayJoin matches a static string-array join starting at the
// "[" at tokens[start], returning its elements (in join order) and
// separator, and the index just past the closing ")" of the join call.
func matchStaticArrayJoin(tokens []Token, start int, maxElems int) (parts []string, sep string, end int, ok bool) {
	parts = make([]string, 0, 8)
	j := start + 1
	for j < len(tokens) {
		if tokens[j].Kind == TokenPunct && tokens[j].Value == "]" {
			j++
			break
		}
		if !tokens[j].IsStringLiteral() {
			return nil, "", 0, false
		}
		parts = append(parts, tokens[j].Value)
		if len(parts) > maxElems {
			return nil, "", 0, false
		}
		j++
		if j < len(tokens) && tokens[j].Kind == TokenPunct && tokens[j].Value == "," {
			j++
			continue
		}
		if j < len(tokens) && tokens[j].Kind == TokenPunct && tokens[j].Value == "]" {
			j++
			break
		}
		return nil, "", 0, false
	}
	if len(parts) == 0 || j >= len(tokens) {
		return nil, "", 0, false
	}

	// Optional `.reverse()` before `.join(...)`.
	reversed := false
	if j+3 < len(tokens) &&
		tokens[j].Kind == TokenPunct && tokens[j].Value == "." &&
		tokens[j+1].Kind == TokenIdent && tokens[j+1].Value == "reverse" &&
		tokens[j+2].Kind == TokenPunct && tokens[j+2].Value == "(" &&
		tokens[j+3].Kind == TokenPunct && tokens[j+3].Value == ")" {
		reversed = true
		j += 4
	}

	// Match `.join(...)` or `["join"](...)`.
	openParen := -1
	if j+2 < len(tokens) &&
		tokens[j].Kind == TokenPunct && tokens[j].Value == "." &&
		tokens[j+1].Kind == TokenIdent && tokens[j+1].Value == "join" &&
		tokens[j+2].Kind == TokenPunct && tokens[j+2].Value == "(" {
		openParen = j + 2
	} else if j+3 < len(tokens) &&
		tokens[j].Kind == TokenPunct && tokens[j].Value == "[" &&
		tokens[j+1].IsStringLiteral() && tokens[j+1].Value == "join" &&
		tokens[j+2].Kind == TokenPunct && tokens[j+2].Value == "]" &&
		tokens[j+3].Kind == TokenPunct && tokens[j+3].Value == "(" {
		openParen = j + 3
	}
	if openParen < 0 {
		return nil, "", 0, false
	}

	sep = ","
	if openParen+1 < len(tokens) && tokens[openParen+1].Kind == TokenPunct && tokens[openParen+1].Value == ")" {
		end = openParen + 2
	} else if openParen+2 < len(tokens) &&
		tokens[openParen+1].IsStringLiteral() &&
		tokens[openParen+2].Kind == TokenPunct && tokens[openParen+2].Value == ")" {
		sep = tokens[openParen+1].Value
		end = openParen + 3
	} else {
		return nil, "", 0, false
	}

	if reversed {
		slices.Reverse(parts)
	}
	return parts, sep, end, true
}

// ExtractRawTokens lexes JS/TS/MJS/CJS source bytes into tokens without
// constant-folding adjacent string concatenations.
func ExtractRawTokens(filename string, src []byte) []Token {
	_ = filename
	return lexRaw(src)
}

// FoldStringConcats folds adjacent static string literal concatenations using
// '+' (such as "child_" + "process" or "a" + "b" + "c") into a single TokenString.
func FoldStringConcats(tokens []Token) []Token {
	if len(tokens) < 3 {
		return tokens
	}
	out, _ := foldStringConcats(slices.Clone(tokens), nil)
	return out
}

// FoldStringConcatsInPlace is FoldStringConcats folding within budget and
// writing its output over the array of tokens, for callers that own the
// slice and no longer need it. It saves a copy of the whole token stream.
// On error, which wraps ErrFoldLimit, the tokens are unusable.
func FoldStringConcatsInPlace(tokens []Token, budget *FoldBudget) ([]Token, error) {
	return foldStringConcats(tokens, budget)
}

func foldStringConcats(tokens []Token, budget *FoldBudget) ([]Token, error) {
	if len(tokens) < 3 {
		return tokens, nil
	}
	out := tokens[:0]
	i := 0
	for i < len(tokens) {
		if tokens[i].IsStringLiteral() && i+2 < len(tokens) &&
			tokens[i+1].Kind == TokenPunct && tokens[i+1].Value == "+" &&
			tokens[i+2].IsStringLiteral() &&
			!hasTightLeftBinding(out) {

			// Find the end of the contiguous string + string chain.
			end := i
			for end+2 < len(tokens) &&
				tokens[end+1].Kind == TokenPunct && tokens[end+1].Value == "+" &&
				tokens[end+2].IsStringLiteral() {
				end += 2
			}

			// Do not fold if the trailing string binds tightly to a member/call/multiplicative op.
			if hasTightRightBinding(tokens, end) {
				if end == i+2 {
					out = append(out, tokens[i])
					i++
					continue
				}
				// Fold all up to end-2 so the final string keeps its tight right binding.
				end -= 2
			}

			// Raw abbreviates the chain like a folded join: nothing reads the
			// text in between, and copying it would double the fold's cost.
			raw := tokens[i].Raw + "..." + tokens[end].Raw
			n := 0
			for j := i; j <= end; j += 2 {
				n += len(tokens[j].Value)
			}
			if err := budget.Take(n + len(raw)); err != nil {
				return nil, err
			}
			var b strings.Builder
			b.Grow(n)
			for j := i; j <= end; j += 2 {
				b.WriteString(tokens[j].Value)
			}
			out = append(out, Token{
				Kind:  TokenString,
				Value: b.String(),
				Raw:   raw,
				Line:  tokens[i].Line,
				Col:   tokens[i].Col,
			})
			i = end + 1
			continue
		}
		out = append(out, tokens[i])
		i++
	}
	clear(tokens[len(out):])
	return out, nil
}

func hasTightLeftBinding(prev []Token) bool {
	if len(prev) == 0 {
		return false
	}
	p := prev[len(prev)-1]
	if p.Kind == TokenPunct {
		switch p.Value {
		case ".", "?.", "*", "/", "%", "**", "+", "-", "!", "~", "++", "--":
			return true
		}
	}
	if p.Kind == TokenKeyword {
		switch p.Value {
		case "typeof", "void", "delete", "await", "new":
			return true
		}
	}
	return false
}

func hasTightRightBinding(tokens []Token, idx int) bool {
	if idx+1 >= len(tokens) {
		return false
	}
	next := tokens[idx+1]
	if next.Kind == TokenPunct {
		switch next.Value {
		case ".", "?.", "[", "(", "*", "/", "%", "**", "++", "--":
			return true
		}
	}
	return false
}

// ExtractBracketAccesses scans tokens for computed property accesses where the
// bracket index is a constant string (or parenthesized constant string), such
// as process["env"], globalThis["fetch"], or globalThis.process["env"].
func ExtractBracketAccesses(tokens []Token) []BracketAccess {
	var accesses []BracketAccess
	var chain []string

	i := 0
	for i < len(tokens) {
		tok := tokens[i]

		// Start a new chain on identifier or 'this'.
		if tok.Kind == TokenIdent || (tok.Kind == TokenKeyword && tok.Value == "this") {
			chain = []string{tok.Value}
			i++
			for i < len(tokens) {
				// Dot property access: .ident or ?.ident
				if tokens[i].Kind == TokenPunct && (tokens[i].Value == "." || tokens[i].Value == "?.") &&
					i+1 < len(tokens) && (tokens[i+1].Kind == TokenIdent || tokens[i+1].Kind == TokenKeyword) {
					chain = append(chain, tokens[i+1].Value)
					i += 2
					continue
				}
				// Optional chaining bracket: ?.["prop"]
				bracketIdx := i
				if tokens[i].Kind == TokenPunct && tokens[i].Value == "?." &&
					i+1 < len(tokens) && tokens[i+1].Kind == TokenPunct && tokens[i+1].Value == "[" {
					bracketIdx = i + 1
				}
				if tokens[bracketIdx].Kind == TokenPunct && tokens[bracketIdx].Value == "[" {
					if prop, nextIdx, ok := matchConstBracketProp(tokens, bracketIdx); ok {
						recv := chain[len(chain)-1]
						chain = append(chain, prop)
						chainCopy := make([]string, len(chain))
						copy(chainCopy, chain)
						accesses = append(accesses, BracketAccess{
							Object:   recv,
							Property: prop,
							Chain:    chainCopy,
							Line:     tokens[bracketIdx].Line,
						})
						i = nextIdx
						continue
					}
				}
				break
			}
			continue
		}
		i++
	}
	return accesses
}

// matchConstBracketProp checks if tokens[openBracketIdx:] matches `["prop"]`
// or `[("prop")]` and returns the property string and index after `]`.
func matchConstBracketProp(tokens []Token, openBracketIdx int) (string, int, bool) {
	j := openBracketIdx + 1
	parenDepth := 0
	for j < len(tokens) && tokens[j].Kind == TokenPunct && tokens[j].Value == "(" {
		parenDepth++
		j++
	}
	if j >= len(tokens) || !tokens[j].IsStringLiteral() {
		return "", 0, false
	}
	prop := tokens[j].Value
	j++
	for parenDepth > 0 {
		if j >= len(tokens) || tokens[j].Kind != TokenPunct || tokens[j].Value != ")" {
			return "", 0, false
		}
		parenDepth--
		j++
	}
	if j >= len(tokens) || tokens[j].Kind != TokenPunct || tokens[j].Value != "]" {
		return "", 0, false
	}
	return prop, j + 1, true
}

// ShannonEntropy computes the Shannon entropy of s in bits per character (rune).
// Returns 0 for an empty string.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	if total == 0 {
		return 0
	}
	invTotal := 1.0 / float64(total)
	var entropy float64
	for _, c := range counts {
		p := float64(c) * invTotal
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// bitStack is a stack of bits. The scanner keeps one per open brace and one
// per open paren rather than a word each, so even a file that is nothing but
// nested templates or parens needs state of under a quarter of its size.
type bitStack struct {
	words []uint64
	n     int
}

func (b *bitStack) push(bit bool) {
	if b.n == len(b.words)*64 {
		b.words = append(b.words, 0)
	}
	mask := uint64(1) << (b.n % 64)
	if bit {
		b.words[b.n/64] |= mask
	} else {
		b.words[b.n/64] &^= mask
	}
	b.n++
}

// top reports the innermost bit, and whether the stack holds any.
func (b *bitStack) top() (bit, ok bool) {
	if b.n == 0 {
		return false, false
	}
	i := b.n - 1
	return b.words[i/64]&(uint64(1)<<(i%64)) != 0, true
}

// pop removes the innermost bit, if any, and returns it.
func (b *bitStack) pop() bool {
	bit, ok := b.top()
	if ok {
		b.n--
	}
	return bit
}

type scanner struct {
	src       []byte
	pos       int
	line      int
	lineStart int
	tokens    []Token
	// count is the number of tokens emitted so far. In countOnly mode the
	// scanner runs the same state machine but keeps no tokens and skips
	// building their text, so counting allocates almost nothing.
	count              int
	countOnly          bool
	visitModule        func(string)
	previousModuleWord string
	expectModule       bool
	tokenStart         int
	prevControlKw      bool // last emitted token was if, while, for or with
	// braces holds a bit per open brace, set when it opened a template
	// substitution, so the brace that closes it resumes the template.
	braces bitStack
	// parens holds a bit per open paren, set when it follows if, while,
	// for or with, after which a slash starts a regex.
	parens       bitStack
	lastAllowReg bool
}

func lexRaw(src []byte) []Token {
	s := newScanner(src, false)
	// Counting first sizes the slice exactly. Growing it by appends would
	// leave a trail of discarded copies about as large again as the result.
	s.tokens = make([]Token, 0, CountTokens(src))
	s.run()
	return s.tokens
}

// CountTokens returns the number of tokens ExtractRawTokens would produce for
// src, without materializing them. Every token consumes at least one byte of
// input, so the count never exceeds len(src). Folding in ExtractTokens only
// merges tokens, so the count also bounds the folded token stream.
func CountTokens(src []byte) int {
	s := newScanner(src, true)
	s.run()
	return s.count
}

// CountModuleTokens uses the counting scanner and decodes only literals in
// module positions, without retaining the full token stream.
func CountModuleTokens(src []byte, visit func(string)) int {
	s := newScanner(src, true)
	s.visitModule = visit
	s.run()
	return s.count
}

func newScanner(src []byte, countOnly bool) *scanner {
	s := &scanner{
		src:          src,
		line:         1,
		countOnly:    countOnly,
		lastAllowReg: true,
	}

	// Skip UTF-8 BOM if present.
	if len(src) >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF {
		s.pos = 3
		s.lineStart = 3
	}

	// Skip leading Unix shebang (#!/usr/bin/env node).
	if s.pos+1 < len(src) && src[s.pos] == '#' && src[s.pos+1] == '!' {
		s.skipLineComment()
	}
	return s
}

func (s *scanner) run() {
	for s.pos < len(s.src) {
		s.skipWhitespace()
		if s.pos >= len(s.src) {
			break
		}

		s.tokenStart = s.pos
		ch := s.src[s.pos]

		// Comments or regex or division.
		if ch == '/' {
			if s.pos+1 < len(s.src) {
				next := s.src[s.pos+1]
				if next == '/' {
					s.skipLineComment()
					continue
				}
				if next == '*' {
					s.skipBlockComment()
					continue
				}
			}
			if s.lastAllowReg {
				if tok, ok := s.scanRegex(); ok {
					s.emit(tok)
					continue
				}
			}
		}

		// String literals.
		if ch == '\'' || ch == '"' {
			s.emit(s.scanString(ch))
			continue
		}

		// Template literal start.
		if ch == '`' {
			s.scanTemplate(true)
			continue
		}

		// Template expression closing brace resumes template scanning.
		if inTemplate, _ := s.braces.top(); ch == '}' && inTemplate {
			s.braces.pop()
			s.scanTemplate(false)
			continue
		}

		// Numbers (including .5 leading dot).
		if (ch >= '0' && ch <= '9') || (ch == '.' && s.pos+1 < len(s.src) && s.src[s.pos+1] >= '0' && s.src[s.pos+1] <= '9') {
			s.emit(s.scanNumber())
			continue
		}

		// Identifiers and keywords.
		if isIdentStart(s.src, s.pos) {
			s.emit(s.scanIdent())
			continue
		}

		// Punctuation & operators.
		s.emit(s.scanPunct())
	}
}

func (s *scanner) colAt(offset int) int {
	return offset - s.lineStart + 1
}

func (s *scanner) advanceNewline() {
	// Assumes s.src[s.pos] is '\n' or '\r'.
	if s.src[s.pos] == '\r' {
		s.pos++
		if s.pos < len(s.src) && s.src[s.pos] == '\n' {
			s.pos++
		}
	} else {
		s.pos++
	}
	s.line++
	s.lineStart = s.pos
}

func (s *scanner) skipWhitespace() {
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		switch ch {
		case ' ', '\t', '\v', '\f':
			s.pos++
		case '\n', '\r':
			s.advanceNewline()
		default:
			if ch >= utf8.RuneSelf {
				r, size := utf8.DecodeRune(s.src[s.pos:])
				if r == '\u2028' || r == '\u2029' {
					s.pos += size
					s.line++
					s.lineStart = s.pos
					continue
				}
				if unicode.IsSpace(r) {
					s.pos += size
					continue
				}
			}
			return
		}
	}
}

func (s *scanner) skipLineComment() {
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\n' || ch == '\r' {
			return
		}
		if ch >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[s.pos:])
			if r == '\u2028' || r == '\u2029' {
				return
			}
			s.pos += size
			continue
		}
		s.pos++
	}
}

func (s *scanner) skipBlockComment() {
	s.pos += 2 // skip /*
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '*' && s.pos+1 < len(s.src) && s.src[s.pos+1] == '/' {
			s.pos += 2
			return
		}
		if ch == '\n' || ch == '\r' {
			s.advanceNewline()
			continue
		}
		if ch >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[s.pos:])
			s.pos += size
			if r == '\u2028' || r == '\u2029' {
				s.line++
				s.lineStart = s.pos
			}
			continue
		}
		s.pos++
	}
}

func (s *scanner) emit(tok Token) {
	if s.visitModule != nil {
		if s.expectModule && tok.IsStringLiteral() {
			// Decode escaped paths with the same scanner as normal analysis.
			raw := s.src[s.tokenStart:s.pos]
			if len(raw) >= 2 {
				value := string(raw[1 : len(raw)-1])
				if bytes.IndexByte(raw, '\\') >= 0 {
					d := newScanner(raw, false)
					if raw[0] == 96 {
						d.scanTemplate(true)
						if len(d.tokens) == 1 {
							value = d.tokens[0].Value
						}
					} else {
						value = d.scanString(raw[0]).Value
					}
				}
				s.visitModule(value)
			}
		}
		word := tok.Value
		if tok.Kind == TokenIdent {
			raw := s.src[s.tokenStart:s.pos]
			switch string(raw) {
			case "require":
				word = "require"
			case "from":
				word = "from"
			}
		}
		s.expectModule = word == "import" || word == "from" || (word == "(" && (s.previousModuleWord == "import" || s.previousModuleWord == "require"))
		s.previousModuleWord = word
	}
	// Update paren/brace state and regex allowance based on emitted token.
	switch tok.Kind {
	case TokenIdent, TokenNumber, TokenString, TokenTemplate, TokenTemplateTail, TokenRegex:
		s.lastAllowReg = false
	case TokenKeyword:
		if tok.Value == "this" || tok.Value == "super" || tok.Value == "true" || tok.Value == "false" || tok.Value == "null" {
			s.lastAllowReg = false
		} else {
			s.lastAllowReg = regexPrecedingKeywords[tok.Value]
		}
	case TokenTemplateHead, TokenTemplateMiddle:
		s.lastAllowReg = true
	case TokenPunct:
		switch tok.Value {
		case "{":
			s.braces.push(false)
			s.lastAllowReg = true
		case "}":
			s.braces.pop()
			s.lastAllowReg = true
		case "(":
			s.parens.push(s.prevControlKw)
			s.lastAllowReg = true
		case ")":
			s.lastAllowReg = s.parens.pop()
		case "]", "++", "--":
			s.lastAllowReg = false
		default:
			s.lastAllowReg = true
		}
	}
	s.prevControlKw = tok.Kind == TokenKeyword && (tok.Value == "if" || tok.Value == "while" || tok.Value == "for" || tok.Value == "with")
	s.count++
	if !s.countOnly {
		s.tokens = append(s.tokens, tok)
	}
}

// textBuilder returns the builder for a token's decoded text, or nil when the
// scanner only counts tokens.
func (s *scanner) textBuilder(sb *strings.Builder) *strings.Builder {
	if s.countOnly {
		return nil
	}
	return sb
}

func putByte(b *strings.Builder, c byte) {
	if b != nil {
		b.WriteByte(c)
	}
}

func putRune(b *strings.Builder, r rune) {
	if b != nil {
		b.WriteRune(r)
	}
}

// rawText returns the source text of a token, or "" when the scanner only
// counts tokens and nothing reads the text.
func (s *scanner) rawText(start int) string {
	if s.countOnly {
		return ""
	}
	return string(s.src[start:s.pos])
}

func (s *scanner) scanString(quote byte) Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)
	s.pos++ // skip opening quote

	var sb strings.Builder
	b := s.textBuilder(&sb)
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == quote {
			s.pos++
			break
		}
		if ch == '\\' {
			s.pos++
			if s.pos >= len(s.src) {
				break
			}
			s.writeEscape(b)
			continue
		}
		if ch == '\n' || ch == '\r' {
			// Unterminated string literal at newline.
			break
		}
		putByte(b, ch)
		s.pos++
	}
	return Token{
		Kind:  TokenString,
		Value: sb.String(),
		Raw:   s.rawText(start),
		Line:  startLine,
		Col:   startCol,
	}
}

func (s *scanner) scanTemplate(opening bool) {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)
	s.pos++ // skip '`' or '}'

	var sb strings.Builder
	b := s.textBuilder(&sb)
	hasInterp := false

	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '`' {
			s.pos++
			break
		}
		if ch == '$' && s.pos+1 < len(s.src) && s.src[s.pos+1] == '{' {
			hasInterp = true
			s.pos += 2
			break
		}
		if ch == '\\' {
			s.pos++
			if s.pos >= len(s.src) {
				break
			}
			s.writeEscape(b)
			continue
		}
		if ch == '\n' || ch == '\r' {
			putByte(b, '\n')
			s.advanceNewline()
			continue
		}
		if ch >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[s.pos:])
			putRune(b, r)
			s.pos += size
			if r == '\u2028' || r == '\u2029' {
				s.line++
				s.lineStart = s.pos
			}
			continue
		}
		putByte(b, ch)
		s.pos++
	}

	var kind TokenKind
	switch {
	case opening && !hasInterp:
		kind = TokenTemplate
	case opening && hasInterp:
		kind = TokenTemplateHead
		s.braces.push(true)
	case !opening && hasInterp:
		kind = TokenTemplateMiddle
		s.braces.push(true)
	default:
		kind = TokenTemplateTail
	}

	s.emit(Token{
		Kind:  kind,
		Value: sb.String(),
		Raw:   s.rawText(start),
		Line:  startLine,
		Col:   startCol,
	})
}

func (s *scanner) writeEscape(b *strings.Builder) {
	esc := s.src[s.pos]
	switch esc {
	case 'n':
		putByte(b, '\n')
		s.pos++
	case 'r':
		putByte(b, '\r')
		s.pos++
	case 't':
		putByte(b, '\t')
		s.pos++
	case 'b':
		putByte(b, '\b')
		s.pos++
	case 'f':
		putByte(b, '\f')
		s.pos++
	case 'v':
		putByte(b, '\v')
		s.pos++
	case '0':
		if s.pos+1 < len(s.src) && s.src[s.pos+1] >= '0' && s.src[s.pos+1] <= '7' {
			val := 0
			for k := 0; k < 3 && s.pos < len(s.src) && s.src[s.pos] >= '0' && s.src[s.pos] <= '7'; k++ {
				val = val*8 + int(s.src[s.pos]-'0')
				s.pos++
			}
			putByte(b, byte(val))
		} else {
			putByte(b, 0)
			s.pos++
		}
	case 'x':
		if s.pos+2 < len(s.src) {
			if v, err := strconv.ParseUint(string(s.src[s.pos+1:s.pos+3]), 16, 8); err == nil {
				putByte(b, byte(v))
				s.pos += 3
				return
			}
		}
		putByte(b, esc)
		s.pos++
	case 'u':
		if s.pos+1 < len(s.src) && s.src[s.pos+1] == '{' {
			end := s.pos + 2
			for end < len(s.src) && s.src[end] != '}' && end-(s.pos+2) <= 8 {
				end++
			}
			if end < len(s.src) && s.src[end] == '}' {
				if v, err := strconv.ParseUint(string(s.src[s.pos+2:end]), 16, 32); err == nil && v <= 0x10FFFF {
					putRune(b, rune(v))
					s.pos = end + 1
					return
				}
			}
		} else if s.pos+4 < len(s.src) {
			if v, err := strconv.ParseUint(string(s.src[s.pos+1:s.pos+5]), 16, 16); err == nil {
				putRune(b, rune(v))
				s.pos += 5
				return
			}
		}
		putByte(b, esc)
		s.pos++
	case '\n', '\r':
		s.advanceNewline()
	default:
		if esc >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[s.pos:])
			if r == '\u2028' || r == '\u2029' {
				s.pos += size
				s.line++
				s.lineStart = s.pos
				return
			}
			putRune(b, r)
			s.pos += size
			return
		}
		putByte(b, esc)
		s.pos++
	}
}

func (s *scanner) scanRegex() (Token, bool) {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)

	p := s.pos + 1 // past opening '/'
	inClass := false
	closed := false

	for p < len(s.src) {
		ch := s.src[p]
		if ch == '\n' || ch == '\r' {
			return Token{}, false
		}
		if ch >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[p:])
			if r == '\u2028' || r == '\u2029' {
				return Token{}, false
			}
			p += size
			continue
		}
		if ch == '\\' {
			p++
			if p >= len(s.src) || s.src[p] == '\n' || s.src[p] == '\r' {
				return Token{}, false
			}
			_, size := utf8.DecodeRune(s.src[p:])
			p += size
			continue
		}
		if ch == '[' {
			inClass = true
			p++
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			p++
			continue
		}
		if ch == '/' && !inClass {
			p++
			closed = true
			break
		}
		p++
	}

	if !closed {
		return Token{}, false
	}

	// Consume regex flags (e.g., g, i, m, s, u, v, y, d).
	for p < len(s.src) && isIdentPartByte(s.src[p]) {
		p++
	}

	s.pos = p
	raw := s.rawText(start)
	return Token{
		Kind:  TokenRegex,
		Value: raw,
		Raw:   raw,
		Line:  startLine,
		Col:   startCol,
	}, true
}

func (s *scanner) scanNumber() Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)

	if s.src[s.pos] == '0' && s.pos+1 < len(s.src) {
		next := s.src[s.pos+1]
		switch next {
		case 'x', 'X':
			s.pos += 2
			for s.pos < len(s.src) && (isHexDigit(s.src[s.pos]) || s.src[s.pos] == '_') {
				s.pos++
			}
			goto done
		case 'b', 'B':
			s.pos += 2
			for s.pos < len(s.src) && (s.src[s.pos] == '0' || s.src[s.pos] == '1' || s.src[s.pos] == '_') {
				s.pos++
			}
			goto done
		case 'o', 'O':
			s.pos += 2
			for s.pos < len(s.src) && ((s.src[s.pos] >= '0' && s.src[s.pos] <= '7') || s.src[s.pos] == '_') {
				s.pos++
			}
			goto done
		}
	}

	for s.pos < len(s.src) && ((s.src[s.pos] >= '0' && s.src[s.pos] <= '9') || s.src[s.pos] == '_') {
		s.pos++
	}
	if s.pos < len(s.src) && s.src[s.pos] == '.' {
		if s.pos+1 >= len(s.src) || s.src[s.pos+1] != '.' {
			s.pos++
			for s.pos < len(s.src) && ((s.src[s.pos] >= '0' && s.src[s.pos] <= '9') || s.src[s.pos] == '_') {
				s.pos++
			}
		}
	}
	if s.pos < len(s.src) && (s.src[s.pos] == 'e' || s.src[s.pos] == 'E') {
		s.pos++
		if s.pos < len(s.src) && (s.src[s.pos] == '+' || s.src[s.pos] == '-') {
			s.pos++
		}
		for s.pos < len(s.src) && ((s.src[s.pos] >= '0' && s.src[s.pos] <= '9') || s.src[s.pos] == '_') {
			s.pos++
		}
	}

done:
	if s.pos < len(s.src) && s.src[s.pos] == 'n' {
		s.pos++ // BigInt suffix
	}
	raw := s.rawText(start)
	return Token{
		Kind:  TokenNumber,
		Value: raw,
		Raw:   raw,
		Line:  startLine,
		Col:   startCol,
	}
}

func (s *scanner) scanIdent() Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)

	if s.pos < len(s.src) && s.src[s.pos] == '#' {
		s.pos++
	}

	var sb strings.Builder
	decoded := s.textBuilder(&sb)
	escaped := false

	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\\' {
			if r, adv, ok := decodeIdentUnicodeEscape(s.src, s.pos); ok {
				if !escaped {
					if decoded != nil {
						decoded.Write(s.src[start:s.pos])
					}
					escaped = true
				}
				putRune(decoded, r)
				s.pos += adv
				continue
			}
			break
		}
		if ch < utf8.RuneSelf {
			if isIdentPartByte(ch) {
				if escaped {
					putByte(decoded, ch)
				}
				s.pos++
				continue
			}
			break
		}
		r, size := utf8.DecodeRune(s.src[s.pos:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$' {
			if escaped {
				putRune(decoded, r)
			}
			s.pos += size
			continue
		}
		break
	}

	if n := s.pos - start; !escaped && n >= 2 && n <= 10 && s.src[start] >= 'a' && s.src[start] <= 'y' {
		// Keywords are 2 to 10 lowercase letters starting with a to y.
		if kw, ok := jsKeywordText[string(s.src[start:s.pos])]; ok {
			return Token{
				Kind:  TokenKeyword,
				Value: kw,
				Raw:   kw,
				Line:  startLine,
				Col:   startCol,
			}
		}
	}
	raw := s.rawText(start)
	val := raw
	if escaped {
		val = sb.String()
	}
	return Token{
		Kind:         TokenIdent,
		Value:        val,
		Raw:          raw,
		Line:         startLine,
		Col:          startCol,
		EscapedIdent: escaped,
	}
}

// decodeIdentUnicodeEscape parses ECMAScript identifier Unicode escape sequences
// (\uXXXX or \u{XXXXX}) starting at src[pos] == '\\'.
func decodeIdentUnicodeEscape(src []byte, pos int) (rune, int, bool) {
	if pos+1 >= len(src) || src[pos] != '\\' || src[pos+1] != 'u' {
		return 0, 0, false
	}
	if pos+2 < len(src) && src[pos+2] == '{' {
		end := pos + 3
		for end < len(src) && src[end] != '}' && end-(pos+3) <= 8 {
			end++
		}
		if end > pos+3 && end < len(src) && src[end] == '}' {
			v, err := strconv.ParseUint(string(src[pos+3:end]), 16, 32)
			if err == nil && v <= 0x10FFFF {
				r := rune(v)
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$' {
					return r, (end + 1) - pos, true
				}
			}
		}
		return 0, 0, false
	}
	if pos+5 < len(src) {
		v, err := strconv.ParseUint(string(src[pos+2:pos+6]), 16, 16)
		if err == nil {
			r := rune(v)
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$' {
				return r, 6, true
			}
		}
	}
	return 0, 0, false
}

var multiCharPuncts = []string{
	">>>=",
	"===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "??=", "...",
	"==", "!=", "<=", ">=", "=>", "++", "--", "&&", "||", "??", "?.", "**", "<<", ">>",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
}

// multiCharPunctsByFirst indexes multiCharPuncts by their first byte, keeping
// the list order so the first match is the one a scan of the whole list finds.
var multiCharPunctsByFirst = func() (byFirst [256][]string) {
	for _, op := range multiCharPuncts {
		byFirst[op[0]] = append(byFirst[op[0]], op)
	}
	return byFirst
}()

func (s *scanner) scanPunct() Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)

	rem := s.src[s.pos:]
	for _, op := range multiCharPunctsByFirst[rem[0]] {
		if len(rem) >= len(op) && string(rem[:len(op)]) == op {
			// Ensure '?.' followed by digit (ternary `x ?.5 : 1` vs `x?.y`) is treated as '?'.
			if op == "?." && len(rem) > 2 && rem[2] >= '0' && rem[2] <= '9' {
				break
			}
			s.pos += len(op)
			return Token{
				Kind:  TokenPunct,
				Value: op,
				Raw:   op,
				Line:  startLine,
				Col:   startCol,
			}
		}
	}

	_, size := utf8.DecodeRune(rem)
	if size == 0 {
		size = 1
	}
	s.pos += size
	// A one-byte conversion is allocation-free and emit reads ASCII
	// punctuation, so counting keeps only that.
	raw := string(s.src[start:s.pos])
	if size > 1 {
		raw = s.rawText(start)
	}
	return Token{
		Kind:  TokenPunct,
		Value: raw,
		Raw:   raw,
		Line:  startLine,
		Col:   startCol,
	}
}

func isIdentStart(src []byte, pos int) bool {
	ch := src[pos]
	if ch == '\\' {
		r, _, ok := decodeIdentUnicodeEscape(src, pos)
		return ok && (unicode.IsLetter(r) || r == '_' || r == '$')
	}
	if ch < utf8.RuneSelf {
		if ch == '#' {
			return pos+1 < len(src) && isIdentStart(src, pos+1)
		}
		return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$'
	}
	r, _ := utf8.DecodeRune(src[pos:])
	return unicode.IsLetter(r) || r == '_' || r == '$'
}

func isIdentPartByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '$'
}

func isHexDigit(ch byte) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}
