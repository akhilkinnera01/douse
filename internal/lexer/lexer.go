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
	"unsafe"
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

// ASCII character class bitmask and static 1-byte string table so hot scanner
// loops avoid repeated range checks and 1-byte string allocations.
const (
	chIdentStart uint8 = 1 << iota
	chIdentPart
	chHex
	chDigit
)

var (
	asciiClass   [256]uint8
	asciiStrings [128]string
)

func init() {
	for i := 0; i < 128; i++ {
		asciiStrings[i] = string([]byte{byte(i)})
	}
	for c := 'a'; c <= 'z'; c++ {
		asciiClass[c] |= chIdentStart | chIdentPart
		if c <= 'f' {
			asciiClass[c] |= chHex
		}
	}
	for c := 'A'; c <= 'Z'; c++ {
		asciiClass[c] |= chIdentStart | chIdentPart
		if c <= 'F' {
			asciiClass[c] |= chHex
		}
	}
	for c := '0'; c <= '9'; c++ {
		asciiClass[c] |= chIdentPart | chHex | chDigit
	}
	asciiClass['_'] |= chIdentStart | chIdentPart
	asciiClass['$'] |= chIdentStart | chIdentPart
}

// jsKeywordFirstMask is a bitmask of lowercase ASCII letters ('a'..'z') that
// can start a JavaScript keyword, letting scanIdent reject non-matching first
// letters in a single shift+mask before entering lookupJSKeyword.
const jsKeywordFirstMask uint32 = (1 << 0) |
	(1 << ('b' - 'a')) |
	(1 << ('c' - 'a')) |
	(1 << ('d' - 'a')) |
	(1 << ('e' - 'a')) |
	(1 << ('f' - 'a')) |
	(1 << ('i' - 'a')) |
	(1 << ('l' - 'a')) |
	(1 << ('n' - 'a')) |
	(1 << ('o' - 'a')) |
	(1 << ('r' - 'a')) |
	(1 << ('s' - 'a')) |
	(1 << ('t' - 'a')) |
	(1 << ('v' - 'a')) |
	(1 << ('w' - 'a')) |
	(1 << ('y' - 'a'))

// lookupJSKeyword returns the canonical string for a JavaScript keyword
// without hashing or allocating. All JS keywords are 2 to 10 lowercase ASCII
// letters.
func lookupJSKeyword(b []byte) (string, bool) {
	switch len(b) {
	case 2:
		switch string(b) {
		case "do":
			return "do", true
		case "if":
			return "if", true
		case "in":
			return "in", true
		case "of":
			return "of", true
		}
	case 3:
		switch string(b) {
		case "for":
			return "for", true
		case "let":
			return "let", true
		case "new":
			return "new", true
		case "try":
			return "try", true
		case "var":
			return "var", true
		}
	case 4:
		switch string(b) {
		case "case":
			return "case", true
		case "else":
			return "else", true
		case "enum":
			return "enum", true
		case "null":
			return "null", true
		case "this":
			return "this", true
		case "true":
			return "true", true
		case "void":
			return "void", true
		case "with":
			return "with", true
		}
	case 5:
		switch string(b) {
		case "await":
			return "await", true
		case "break":
			return "break", true
		case "catch":
			return "catch", true
		case "class":
			return "class", true
		case "const":
			return "const", true
		case "false":
			return "false", true
		case "super":
			return "super", true
		case "throw":
			return "throw", true
		case "while":
			return "while", true
		case "yield":
			return "yield", true
		}
	case 6:
		switch string(b) {
		case "delete":
			return "delete", true
		case "export":
			return "export", true
		case "import":
			return "import", true
		case "return":
			return "return", true
		case "switch":
			return "switch", true
		case "typeof":
			return "typeof", true
		}
	case 7:
		switch string(b) {
		case "default":
			return "default", true
		case "extends":
			return "extends", true
		case "finally":
			return "finally", true
		}
	case 8:
		switch string(b) {
		case "continue":
			return "continue", true
		case "debugger":
			return "debugger", true
		case "function":
			return "function", true
		}
	case 10:
		if string(b) == "instanceof" {
			return "instanceof", true
		}
	}
	return "", false
}

func isRegexPrecedingKeyword(s string) bool {
	switch s {
	case "await", "case", "default", "delete", "do", "else", "export",
		"in", "instanceof", "new", "of", "return", "throw", "typeof", "void", "yield":
		return true
	}
	return false
}

const (
	slabInitCap = 4 << 10
	slabMaxCap  = 64 << 10
)

// stringSlab packs lexed token strings into write-once heap chunks so scanning
// a file does O(bytes/64KiB) allocations instead of one per token. Each slice
// carved from a chunk is never overwritten, keeping unsafe.String values
// immutable and GC-safe without pinning the caller's src buffer.
type stringSlab struct {
	buf     []byte
	off     int
	nextCap int
}

func (a *stringSlab) alloc(b []byte) string {
	n := len(b)
	if n == 0 {
		return ""
	}
	if n == 1 && b[0] < utf8.RuneSelf {
		return asciiStrings[b[0]]
	}
	if n > slabMaxCap/2 {
		return string(b)
	}
	if len(a.buf)-a.off < n {
		capSize := a.nextCap
		if capSize == 0 {
			capSize = slabInitCap
		}
		if capSize < n {
			capSize = n
		}
		a.buf = make([]byte, capSize)
		a.off = 0
		next := capSize * 2
		if next > slabMaxCap {
			next = slabMaxCap
		}
		a.nextCap = next
	}
	off := a.off
	copy(a.buf[off:off+n], b)
	a.off = off + n
	return unsafe.String(&a.buf[off], n)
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
	return ExtractTokensWithBudgetInto(filename, src, budget, nil)
}

// ExtractTokensWithBudgetInto is ExtractTokensWithBudget writing the lexed
// tokens into dst (reusing its backing array when non-nil) to avoid repeated
// token-slice allocations when scanning multiple files in sequence.
func ExtractTokensWithBudgetInto(filename string, src []byte, budget *FoldBudget, dst []Token) ([]Token, error) {
	return extractTokensInto(filename, src, budget, dst, 0, false)
}

// ExtractTokensZeroCopyInto is ExtractTokensWithBudgetInto borrowing immutable
// string views directly from src instead of copying token text into a slab.
// When tokenHint > 0 (e.g. from tarball.Inspect's CountModuleTokens pass),
// the token slice is sized exactly without a second counting pass or slice
// growth spike. Callers MUST NOT mutate src while the returned tokens are in
// use and MUST clone any token strings retained beyond the lifetime of src.
func ExtractTokensZeroCopyInto(filename string, src []byte, budget *FoldBudget, dst []Token, tokenHint int) ([]Token, error) {
	return extractTokensInto(filename, src, budget, dst, tokenHint, true)
}

func extractTokensInto(filename string, src []byte, budget *FoldBudget, dst []Token, tokenHint int, zeroCopy bool) ([]Token, error) {
	_ = filename
	tokens, hasJoin, hasStrPlus := lexRawInto(src, dst, tokenHint, zeroCopy)
	var err error
	if hasJoin {
		origLen := len(tokens)
		tokens, err = foldArrayJoins(tokens, budget)
		if err != nil {
			return nil, err
		}
		if len(tokens) < origLen {
			// A folded array join creates a TokenString that may precede '+'.
			hasStrPlus = true
		}
	}
	if hasStrPlus {
		return foldStringConcats(tokens, budget)
	}
	return tokens, nil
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
	// Fast-skip prefix up to the first foldable string + string pair so we
	// avoid writing tokens back onto themselves when nothing folds early.
	first := -1
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].IsStringLiteral() &&
			tokens[i+1].Kind == TokenPunct && tokens[i+1].Value == "+" &&
			tokens[i+2].IsStringLiteral() {
			first = i
			break
		}
	}
	if first < 0 {
		return tokens, nil
	}
	out := tokens[:first]
	i := first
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
	var ascii [128]int
	nonASCII := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			nonASCII = true
			break
		}
		ascii[c]++
	}
	if !nonASCII {
		invTotal := 1.0 / float64(len(s))
		var entropy float64
		for _, c := range ascii {
			if c > 0 {
				p := float64(c) * invTotal
				entropy -= p * math.Log2(p)
			}
		}
		return entropy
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

// bitStack is a stack of bits. The first 64 bits live inline (zero heap
// allocations for ordinary nesting depths); deeper nesting spills into words
// at 1 bit per level so even 1 MiB of open braces stays well below input size.
type bitStack struct {
	inline uint64
	words  []uint64
	n      int
}

func (b *bitStack) push(bit bool) {
	if b.n < 64 {
		mask := uint64(1) << b.n
		if bit {
			b.inline |= mask
		} else {
			b.inline &^= mask
		}
		b.n++
		return
	}
	idx := b.n - 64
	w := idx / 64
	if w == len(b.words) {
		b.words = append(b.words, 0)
	}
	mask := uint64(1) << (idx % 64)
	if bit {
		b.words[w] |= mask
	} else {
		b.words[w] &^= mask
	}
	b.n++
}

// top reports the innermost bit, and whether the stack holds any.
func (b *bitStack) top() (bit, ok bool) {
	if b.n == 0 {
		return false, false
	}
	i := b.n - 1
	if i < 64 {
		return b.inline&(uint64(1)<<i) != 0, true
	}
	idx := i - 64
	return b.words[idx/64]&(uint64(1)<<(idx%64)) != 0, true
}

// pop removes the innermost bit, if any, and returns it.
func (b *bitStack) pop() bool {
	if b.n == 0 {
		return false
	}
	b.n--
	i := b.n
	if i < 64 {
		return b.inline&(uint64(1)<<i) != 0
	}
	idx := i - 64
	return b.words[idx/64]&(uint64(1)<<(idx%64)) != 0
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
	onDynamicModule    func()
	jsCheck            *jsSyntaxChecker
	previousModuleWord string
	prevWasModuleDot   bool
	requirePending     bool
	requireDotPending  bool
	expectModule       bool
	inCallModule       bool
	moduleFromCall     bool
	moduleBuf          string
	modulePending      bool
	moduleWantNext     bool
	tokenStart         int
	prevControlKw      bool // last emitted token was if, while, for or with
	// braces holds a bit per open brace, set when it opened a template
	// substitution, so the brace that closes it resumes the template.
	braces bitStack
	// parens holds a bit per open paren, set when it follows if, while,
	// for or with, after which a slash starts a regex.
	parens       bitStack
	lastAllowReg bool
	// Fast-skip hints for ExtractTokensWithBudget: avoid full-slice folding
	// passes when no candidate tokens were emitted.
	// strPlusState tracks 3-token String + String sequences:
	//   0 = idle, 1 = prev was String/Template, 2 = prev two were String/Template then "+".
	hasJoinWord  bool
	strPlusState uint8
	hasStrPlus   bool
	zeroCopy     bool
	srcStr       string
	slab         stringSlab
}

func lexRaw(src []byte) []Token {
	tokens, _, _ := lexRawInto(src, nil, 0, false)
	return tokens
}

// exactCountThreshold bounds the file size where single-pass dynamic slice
// growth is used without an explicit tokenHint. Larger files without a hint
// pre-count tokens so growing the slice cannot transiently double live heap.
const exactCountThreshold = 128 << 10

func lexRawInto(src []byte, dst []Token, tokenHint int, zeroCopy bool) ([]Token, bool, bool) {
	s := initScanner(src, false)
	s.zeroCopy = zeroCopy
	if zeroCopy && len(src) > 0 {
		s.srcStr = unsafe.String(unsafe.SliceData(src), len(src))
	} else {
		// Size initial slab chunk proportionally to src (capped at 16 KiB) so
		// typical 10-30 KiB JS files allocate 1 slab chunk instead of 3 growing ones,
		// while pathological whitespace files stay tiny.
		initSlab := len(src)/2 + 256
		if initSlab < slabInitCap {
			initSlab = slabInitCap
		} else if initSlab > 16<<10 {
			initSlab = 16 << 10
		}
		s.slab.nextCap = initSlab
	}
	switch {
	case tokenHint > 0:
		if cap(dst) >= tokenHint {
			s.tokens = dst[:0]
		} else {
			s.tokens = make([]Token, 0, tokenHint)
		}
	case len(src) > exactCountThreshold && cap(dst) < len(src)/2:
		n := CountTokens(src)
		if cap(dst) >= n {
			s.tokens = dst[:0]
		} else {
			s.tokens = make([]Token, 0, n)
		}
	case dst != nil:
		s.tokens = dst[:0]
	default:
		initCap := len(src)/5 + 16
		if initCap > 8192 {
			initCap = 8192
		}
		s.tokens = make([]Token, 0, initCap)
	}
	s.run()
	return s.tokens, s.hasJoinWord, s.hasStrPlus
}

// CountTokens returns the number of tokens ExtractRawTokens would produce for
// src, without materializing them. Every token consumes at least one byte of
// input, so the count never exceeds len(src). Folding in ExtractTokens only
// merges tokens, so the count also bounds the folded token stream.
func CountTokens(src []byte) int {
	s := initScanner(src, true)
	s.run()
	return s.count
}

// CountModuleTokens uses the counting scanner and decodes only literals in
// module positions, without retaining the full token stream.
func CountModuleTokens(src []byte, visit func(string)) int {
	return CountModuleTokensWithDynamic(src, visit, nil)
}

// CountModuleTokensWithDynamic is like CountModuleTokens and also invokes
// onDynamic whenever a require(...) or import(...) call receives a non-literal
// or computed module specifier (e.g. require("./" + name), require(p), or
// require(`./${x}`)).
func CountModuleTokensWithDynamic(src []byte, visit func(string), onDynamic func()) int {
	s := initScanner(src, true)
	s.visitModule = visit
	s.onDynamicModule = onDynamic
	s.run()
	s.flushModule()
	return s.count
}

type jsSyntaxChecker struct {
	tokenIdx       int
	topBraceState  uint8
	annexState     uint8
	skipLine       int
	fenceStartIdx  int
	fenceStartLine int
	prevKind       TokenKind
	prevLine       int
	prevWord       string
	invalid        bool
}

// MayBeExecutableJS reports whether src could plausibly be loaded and executed
// as JavaScript by Node.js CommonJS Module._extensions['.js']. It rejects only
// inputs containing constructs that are unconditional V8 SyntaxErrors (raw
// control/invalid non-ASCII bytes outside strings/comments, top-level `#`
// headings, leading `<` markup other than Annex B `<!--`, top-level JSON
// objects `{"k":...}`, and two consecutive non-keyword identifiers on the same
// line such as English prose in README/LICENSE). Any valid JS payload—even
// inside .txt, .md, LICENSE, dotfiles, or .dat files containing invalid UTF-8
// or control bytes inside comments/strings—returns true.
func MayBeExecutableJS(src []byte) bool {
	if len(src) == 0 {
		return false
	}
	chk := &jsSyntaxChecker{}
	s := initScanner(src, true)
	s.jsCheck = chk
	s.run()
	return !chk.invalid && chk.tokenIdx > 0
}

func isFirstContextualIdent(w string) bool {
	switch w {
	case "async", "get", "set", "of", "from", "as", "static", "let",
		"using", "accessor", "source", "defer", "yield", "await":
		return true
	}
	return false
}

func isSecondContextualIdent(w string) bool {
	switch w {
	case "from", "as", "of", "in", "instanceof", "extends",
		"implements", "satisfies", "with", "assert":
		return true
	}
	return false
}

func (c *jsSyntaxChecker) observe(tok Token, raw, rest []byte, braceDepth int) bool {
	if c.skipLine != 0 && tok.Line == c.skipLine {
		return true
	}
	if tok.Line != c.prevLine {
		c.annexState = 0
	}
	// Detect Annex B HTML comment tokens (`<!--` anywhere, `-->` at start of line)
	// which Node.js CommonJS treats as single-line comments.
	if tok.Kind == TokenPunct {
		switch c.annexState {
		case 0:
			if tok.Value == "<" {
				c.annexState = 1
			} else if tok.Value == "--" && tok.Line != c.prevLine {
				c.annexState = 3
			}
		case 1:
			if tok.Value == "!" {
				c.annexState = 2
			} else {
				c.annexState = 0
			}
		case 2:
			if tok.Value == "--" {
				c.skipLine = tok.Line
				c.annexState = 0
				return true
			}
			c.annexState = 0
		case 3:
			if tok.Value == ">" {
				c.skipLine = tok.Line
				c.annexState = 0
				return true
			}
			c.annexState = 0
		}
	} else {
		c.annexState = 0
	}

	// Rule A: Illegal raw bytes outside strings/comments and top-level `#`.
	if tok.Kind == TokenPunct {
		if len(raw) == 1 {
			b := raw[0]
			if b < 0x20 || b == 0x7f || b >= utf8.RuneSelf || b == '#' {
				return false
			}
		}
		// Rule B: Leading '<' cannot begin valid JS (except Annex B `<!--`, even after leading comments).
		if c.tokenIdx == 0 && tok.Value == "<" && !bytes.HasPrefix(rest, []byte("<!--")) {
			return false
		}
	}
	if tok.Kind == TokenIdent && braceDepth == 0 && len(raw) > 0 && raw[0] == '#' {
		// Private identifiers (#foo) are SyntaxErrors outside a class body.
		return false
	}

	// Rule C: Top-level JSON object `{"key": ...}` is a V8 BlockStatement SyntaxError.
	switch c.tokenIdx {
	case 0:
		if tok.Kind == TokenPunct && tok.Value == "{" {
			c.topBraceState = 1
		}
	case 1:
		if c.topBraceState == 1 && tok.Kind == TokenString {
			c.topBraceState = 2
		}
	case 2:
		if c.topBraceState == 2 && tok.Kind == TokenPunct && tok.Value == ":" {
			return false
		}
	}

	// Rule C2: Leading Markdown fenced code block (` ``` `) with zero preceding
	// executable statements (at most a single `Heading:` label before it). V8
	// tokenizes ` ```lang\n...\n``` ` as empty template literal `` invoking a
	// non-interpolated template literal as a tag function, which synchronously
	// throws `TypeError: "" is not a function` before any other code runs.
	if braceDepth == 0 && tok.Kind == TokenTemplate {
		if len(raw) == 2 && raw[0] == '`' && raw[1] == '`' &&
			(c.tokenIdx == 0 || (c.tokenIdx == 2 && c.prevKind == TokenPunct && c.prevWord == ":")) {
			c.fenceStartIdx = c.tokenIdx + 1
			c.fenceStartLine = tok.Line
		} else if c.fenceStartIdx > 0 && c.tokenIdx == c.fenceStartIdx && tok.Line == c.fenceStartLine {
			return false
		}
	}

	// Rule D: Two adjacent non-keyword identifiers on the same line (e.g.
	// "MIT License", "This package provides") are a V8 SyntaxError.
	var curWord string
	if tok.Kind == TokenIdent {
		curWord = decodeIdentRaw(raw, tok.EscapedIdent)
		if c.prevKind == TokenIdent && c.prevLine == tok.Line &&
			!isFirstContextualIdent(c.prevWord) && !isSecondContextualIdent(curWord) {
			return false
		}
	} else if tok.Kind == TokenPunct && tok.Value == ":" {
		curWord = ":"
	}

	c.tokenIdx++
	c.prevKind = tok.Kind
	c.prevLine = tok.Line
	c.prevWord = curWord
	return true
}

func initScanner(src []byte, countOnly bool) scanner {
	s := scanner{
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
	src := s.src
	n := len(src)
	fastEmit := !s.countOnly && s.visitModule == nil
	for s.pos < n {
		// Inline fast skip for common ASCII whitespace (' ', '\t', '\n').
		pos := s.pos
		for pos < n {
			c := src[pos]
			if c == ' ' || c == '\t' {
				pos++
				continue
			}
			if c == '\n' {
				pos++
				s.line++
				s.lineStart = pos
				continue
			}
			if c == '\r' || c == '\v' || c == '\f' || c >= utf8.RuneSelf {
				s.pos = pos
				s.skipWhitespace()
				pos = s.pos
			}
			break
		}
		s.pos = pos
		if pos >= n {
			break
		}

		s.tokenStart = pos
		ch := src[pos]

		// Identifiers and keywords (hottest token class in JS).
		if asciiClass[ch]&chIdentStart != 0 {
			if fastEmit {
				s.scanAndEmitIdentFast(pos)
			} else {
				s.emit(s.scanIdent())
			}
			continue
		}

		// Fast path for common single-byte punctuation that never starts a
		// multi-character operator and is not '}' (which may close a template).
		switch ch {
		case '(', ')', '{', '[', ']', ',', ';', ':':
			s.pos = pos + 1
			raw := asciiStrings[ch]
			if fastEmit {
				switch ch {
				case '{':
					s.braces.push(false)
					s.lastAllowReg = true
				case '(':
					s.parens.push(s.prevControlKw)
					s.lastAllowReg = true
				case ')':
					s.lastAllowReg = s.parens.pop()
				case ']':
					s.lastAllowReg = false
				default:
					s.lastAllowReg = true
				}
				s.prevControlKw = false
				s.strPlusState = 0
				s.count++
				s.tokens = append(s.tokens, Token{
					Kind:  TokenPunct,
					Value: raw,
					Raw:   raw,
					Line:  s.line,
					Col:   pos - s.lineStart + 1,
				})
			} else {
				s.emit(Token{
					Kind:  TokenPunct,
					Value: raw,
					Raw:   raw,
					Line:  s.line,
					Col:   pos - s.lineStart + 1,
				})
			}
			continue
		case '}':
			if inTemplate, _ := s.braces.top(); inTemplate {
				s.braces.pop()
				s.scanTemplate(false)
				continue
			}
			s.pos = pos + 1
			if fastEmit {
				s.braces.pop()
				s.lastAllowReg = true
				s.prevControlKw = false
				s.strPlusState = 0
				s.count++
				s.tokens = append(s.tokens, Token{
					Kind:  TokenPunct,
					Value: "}",
					Raw:   "}",
					Line:  s.line,
					Col:   pos - s.lineStart + 1,
				})
			} else {
				s.emit(Token{
					Kind:  TokenPunct,
					Value: "}",
					Raw:   "}",
					Line:  s.line,
					Col:   pos - s.lineStart + 1,
				})
			}
			continue
		case '\'', '"':
			s.emit(s.scanString(ch))
			continue
		case '`':
			s.scanTemplate(true)
			continue
		case '/':
			if pos+1 < n {
				next := src[pos+1]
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
			s.emit(s.scanPunct())
			continue
		}

		// Numbers (including .5 leading dot).
		if (ch >= '0' && ch <= '9') || (ch == '.' && pos+1 < n && src[pos+1] >= '0' && src[pos+1] <= '9') {
			s.emit(s.scanNumber())
			continue
		}

		// Non-ASCII, '#' private, or Unicode-escaped identifiers.
		if (ch == '#' || ch == '\\' || ch >= utf8.RuneSelf) && isIdentStart(src, pos) {
			s.emit(s.scanIdent())
			continue
		}

		// Remaining punctuation & multi-char operators.
		s.emit(s.scanPunct())
	}
}

func (s *scanner) scanAndEmitIdentFast(start int) {
	src := s.src
	n := len(src)
	pos := start + 1
	for pos < n && asciiClass[src[pos]]&chIdentPart != 0 {
		pos++
	}
	s.pos = pos
	if pos < n && (src[pos] == '\\' || src[pos] >= utf8.RuneSelf) {
		s.emit(s.scanIdentSlow(start, s.line, start-s.lineStart+1))
		return
	}
	col := start - s.lineStart + 1
	s.strPlusState = 0
	s.count++
	if m := pos - start; m >= 2 && m <= 10 {
		first := src[start]
		if first >= 'a' && first <= 'y' && jsKeywordFirstMask&(1<<(first-'a')) != 0 {
			if kw, ok := lookupJSKeyword(src[start:pos]); ok {
				if kw == "this" || kw == "super" || kw == "true" || kw == "false" || kw == "null" {
					s.lastAllowReg = false
				} else {
					s.lastAllowReg = isRegexPrecedingKeyword(kw)
				}
				s.prevControlKw = kw == "if" || kw == "while" || kw == "for" || kw == "with"
				s.tokens = append(s.tokens, Token{
					Kind:  TokenKeyword,
					Value: kw,
					Raw:   kw,
					Line:  s.line,
					Col:   col,
				})
				return
			}
		}
	}
	var raw string
	if s.zeroCopy {
		raw = s.srcStr[start:pos]
	} else {
		raw = s.slab.alloc(src[start:pos])
	}
	s.lastAllowReg = false
	s.prevControlKw = false
	if !s.hasJoinWord && len(raw) == 4 && raw == "join" {
		s.hasJoinWord = true
	}
	s.tokens = append(s.tokens, Token{
		Kind:  TokenIdent,
		Value: raw,
		Raw:   raw,
		Line:  s.line,
		Col:   col,
	})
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

func decodeRawStringLiteral(raw []byte) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	value := string(raw[1 : len(raw)-1])
	if bytes.IndexByte(raw, '\\') >= 0 {
		d := initScanner(raw, false)
		if raw[0] == '`' {
			d.scanTemplate(true)
			if len(d.tokens) == 1 {
				value = d.tokens[0].Value
			}
		} else {
			value = d.scanString(raw[0]).Value
		}
	}
	return value, true
}

func (s *scanner) flushModule() {
	if s.modulePending && !s.moduleWantNext && s.moduleBuf != "" {
		s.visitModule(s.moduleBuf)
	}
	if s.requirePending && s.onDynamicModule != nil {
		// Bare `require` at EOF (e.g. `export default require`) is a value reference/alias.
		s.onDynamicModule()
	}
	s.modulePending = false
	s.moduleWantNext = false
	s.moduleFromCall = false
	s.moduleBuf = ""
	s.requirePending = false
	s.requireDotPending = false
}

func decodeIdentRaw(raw []byte, escaped bool) string {
	if !escaped {
		return string(raw)
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '\\' {
			if r, adv, ok := decodeIdentUnicodeEscape(raw, i); ok {
				sb.WriteRune(r)
				i += adv
				continue
			}
		}
		sb.WriteByte(raw[i])
		i++
	}
	return sb.String()
}

func (s *scanner) emitModule(tok Token) {
	const maxModuleLiteralBytes = 2048

	// Resolve deferred `require` / `require.` checks before advancing state so
	// aliased or reflective invocations (`const r = require; r(x)`,
	// `(0, require)(x)`, `fn(require)`, `{ require }`, `require.call(...)`,
	// `require.apply(...)`, `require.bind(...)`, `require?.(x)`) all mark the
	// package as using dynamic module loading.
	if s.requirePending {
		s.requirePending = false
		if tok.Kind == TokenPunct && tok.Value == "(" {
			// Direct call `require(...)` — handled below by isCallOpen.
		} else if tok.Kind == TokenPunct && tok.Value == "." {
			// Property access `require.resolve` / `require.call` — inspect property next.
			s.requireDotPending = true
		} else if s.onDynamicModule != nil {
			// Catches `const r = require`, `const { require: r } = module`,
			// `{ require }`, `(0, require)(x)`, `require["call"](...)`, `require?.(x)`.
			s.onDynamicModule()
		}
	} else if s.requireDotPending {
		s.requireDotPending = false
		if tok.Kind == TokenIdent && s.onDynamicModule != nil {
			prop := decodeIdentRaw(s.src[s.tokenStart:s.pos], tok.EscapedIdent)
			// `require.extensions` can register a loader for any extension, after
			// which `require("./payload")` runs payload.dat.
			if prop == "call" || prop == "apply" || prop == "bind" || prop == "extensions" {
				s.onDynamicModule()
			}
		}
	}

	if s.modulePending {
		if !s.moduleWantNext && tok.Kind == TokenPunct && tok.Value == "+" {
			s.moduleWantNext = true
			s.expectModule = false
			s.inCallModule = false
			s.previousModuleWord = "+"
			s.prevWasModuleDot = false
			return
		}
		if s.moduleWantNext && tok.IsStringLiteral() {
			if part, ok := decodeRawStringLiteral(s.src[s.tokenStart:s.pos]); ok && len(s.moduleBuf)+len(part) <= maxModuleLiteralBytes {
				s.moduleBuf += part
				s.moduleWantNext = false
				s.expectModule = false
				s.inCallModule = false
				s.previousModuleWord = ""
				s.prevWasModuleDot = false
				return
			}
		}
		if s.moduleFromCall && s.onDynamicModule != nil {
			// require("a" + expr) or require("a".concat(...)) — computed specifier.
			if s.moduleWantNext || !(tok.Kind == TokenPunct && (tok.Value == ")" || tok.Value == ",")) {
				s.onDynamicModule()
			}
		}
		s.flushModule()
	}
	if s.expectModule {
		if tok.Kind == TokenPunct && tok.Value == "(" {
			s.previousModuleWord = "("
			s.prevWasModuleDot = false
			s.inCallModule = true
			return
		}
		if tok.IsStringLiteral() {
			if val, ok := decodeRawStringLiteral(s.src[s.tokenStart:s.pos]); ok && len(val) <= maxModuleLiteralBytes {
				s.moduleBuf = val
				s.modulePending = true
				s.moduleWantNext = false
				s.moduleFromCall = s.inCallModule
				s.expectModule = false
				s.inCallModule = false
				s.previousModuleWord = ""
				s.prevWasModuleDot = false
				return
			}
		}
		if s.inCallModule && s.onDynamicModule != nil && !(tok.Kind == TokenPunct && tok.Value == ")") {
			s.onDynamicModule()
		}
		s.inCallModule = false
	}

	word := tok.Value
	isRequireRef := false
	if tok.Kind == TokenIdent {
		ident := decodeIdentRaw(s.src[s.tokenStart:s.pos], tok.EscapedIdent)
		switch ident {
		case "require":
			word = "require"
			// Match bare `require` (not method declarations `function/get/set require`
			// or arbitrary property access `opts.require`) as well as
			// `module.require`, `mainModule.require`, `require.main.require`,
			// `Module.prototype.require`, `module.parent.require`, `global.require`,
			// `globalThis.require`.
			if s.previousModuleWord == "." {
				isRequireRef = s.prevWasModuleDot
			} else if s.previousModuleWord != "function" && s.previousModuleWord != "get" && s.previousModuleWord != "set" && s.previousModuleWord != "class" {
				isRequireRef = true
			}
		case "createRequire", "_load", "_compile", "_extensions":
			word = ident
			if s.previousModuleWord != "function" && s.previousModuleWord != "get" && s.previousModuleWord != "set" && s.onDynamicModule != nil {
				s.onDynamicModule()
			}
		case "from":
			word = "from"
		case "module", "Module", "mainModule", "main", "prototype", "parent", "constructor", "global", "globalThis", "get", "set":
			word = ident
		}
	} else if tok.IsStringLiteral() && s.previousModuleWord == "[" && s.onDynamicModule != nil {
		// Catches bracket loader lookups on arbitrary expressions such as
		// `require("module")["_load"](x)`, `module["constructor"]["_load"](x)`,
		// `Module["prototype"]["require"](x)`.
		if key, ok := decodeRawStringLiteral(s.src[s.tokenStart:s.pos]); ok {
			switch key {
			case "require", "createRequire", "_load", "_compile", "_extensions":
				s.onDynamicModule()
			}
		}
	}

	if isRequireRef {
		s.requirePending = true
	}
	if word == "[" && (s.previousModuleWord == "module" ||
		s.previousModuleWord == "Module" ||
		s.previousModuleWord == "mainModule" ||
		s.previousModuleWord == "main" ||
		s.previousModuleWord == "prototype" ||
		s.previousModuleWord == "parent" ||
		s.previousModuleWord == "constructor") && s.onDynamicModule != nil {
		// Catches `module["require"](x)`, `process.mainModule["req"+"uire"](x)`,
		// `module.constructor["_load"](x)`, `require.main["require"](x)`,
		// `Module.prototype["require"](x)`.
		s.onDynamicModule()
	}
	isCallOpen := word == "(" && (s.previousModuleWord == "import" || s.previousModuleWord == "require")
	s.expectModule = word == "import" || word == "from" || isCallOpen
	s.inCallModule = isCallOpen
	s.prevWasModuleDot = word == "." && (s.previousModuleWord == "module" ||
		s.previousModuleWord == "Module" ||
		s.previousModuleWord == "mainModule" ||
		s.previousModuleWord == "main" ||
		s.previousModuleWord == "prototype" ||
		s.previousModuleWord == "parent" ||
		s.previousModuleWord == "constructor" ||
		s.previousModuleWord == "global" ||
		s.previousModuleWord == "globalThis")
	s.previousModuleWord = word
}

func (s *scanner) emit(tok Token) {
	if s.visitModule != nil {
		s.emitModule(tok)
	}
	if s.jsCheck != nil {
		if !s.jsCheck.observe(tok, s.src[s.tokenStart:s.pos], s.src[s.tokenStart:], s.braces.n) {
			s.jsCheck.invalid = true
			s.pos = len(s.src)
			return
		}
	}
	// Update paren/brace state and regex allowance based on emitted token.
	switch tok.Kind {
	case TokenIdent, TokenNumber, TokenString, TokenTemplate, TokenTemplateTail, TokenRegex:
		s.lastAllowReg = false
	case TokenKeyword:
		if tok.Value == "this" || tok.Value == "super" || tok.Value == "true" || tok.Value == "false" || tok.Value == "null" {
			s.lastAllowReg = false
		} else {
			s.lastAllowReg = isRegexPrecedingKeyword(tok.Value)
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
		isStr := tok.Kind == TokenString || tok.Kind == TokenTemplate
		if !s.hasStrPlus {
			if isStr {
				if s.strPlusState == 2 {
					s.hasStrPlus = true
				}
				s.strPlusState = 1
			} else if s.strPlusState == 1 && tok.Kind == TokenPunct && tok.Value == "+" {
				s.strPlusState = 2
			} else {
				s.strPlusState = 0
			}
		}
		if !s.hasJoinWord && (tok.Kind == TokenIdent || isStr) && len(tok.Value) == 4 && tok.Value == "join" {
			s.hasJoinWord = true
		}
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
	if s.zeroCopy {
		return s.srcStr[start:s.pos]
	}
	return s.slab.alloc(s.src[start:s.pos])
}

func (s *scanner) scanString(quote byte) Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)
	s.pos++ // skip opening quote

	// Fast path: unescaped string literal needs no strings.Builder.
	src := s.src
	pos := s.pos
	n := len(src)
	for pos < n {
		ch := src[pos]
		if ch == quote {
			valEnd := pos
			s.pos = pos + 1
			if s.countOnly {
				return Token{Kind: TokenString, Line: startLine, Col: startCol}
			}
			var raw string
			if s.zeroCopy {
				raw = s.srcStr[start : pos+1]
			} else {
				raw = s.slab.alloc(src[start : pos+1])
			}
			return Token{
				Kind:  TokenString,
				Value: raw[1 : valEnd-start],
				Raw:   raw,
				Line:  startLine,
				Col:   startCol,
			}
		}
		if ch == '\\' {
			s.pos = pos
			break
		}
		if ch == '\n' || ch == '\r' {
			// Unterminated string literal at newline.
			s.pos = pos
			if s.countOnly {
				return Token{Kind: TokenString, Line: startLine, Col: startCol}
			}
			raw := s.rawText(start)
			return Token{
				Kind:  TokenString,
				Value: raw[1:],
				Raw:   raw,
				Line:  startLine,
				Col:   startCol,
			}
		}
		pos++
	}
	if pos >= n {
		// Unterminated string literal at EOF.
		s.pos = pos
		if s.countOnly {
			return Token{Kind: TokenString, Line: startLine, Col: startCol}
		}
		raw := s.rawText(start)
		return Token{
			Kind:  TokenString,
			Value: raw[1:],
			Raw:   raw,
			Line:  startLine,
			Col:   startCol,
		}
	}

	var sb strings.Builder
	b := s.textBuilder(&sb)
	if b != nil {
		b.Write(s.src[start+1 : s.pos])
	}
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

	hasInterp := false
	fastOK := true
	valEnd := -1

	// Fast path: pure ASCII template chunks without '\' or '\r' need no Builder.
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '`' {
			valEnd = s.pos
			s.pos++
			break
		}
		if ch == '$' && s.pos+1 < len(s.src) && s.src[s.pos+1] == '{' {
			hasInterp = true
			valEnd = s.pos
			s.pos += 2
			break
		}
		if ch == '\\' || ch == '\r' || ch >= utf8.RuneSelf {
			fastOK = false
			break
		}
		if ch == '\n' {
			s.pos++
			s.line++
			s.lineStart = s.pos
			continue
		}
		s.pos++
	}

	var val, raw string
	if fastOK {
		if valEnd < 0 {
			valEnd = s.pos
		}
		if !s.countOnly {
			raw = s.rawText(start)
			val = raw[1 : valEnd-start]
		}
	} else {
		var sb strings.Builder
		b := s.textBuilder(&sb)
		if b != nil {
			b.Write(s.src[start+1 : s.pos])
		}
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
		val = sb.String()
		raw = s.rawText(start)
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
		Value: val,
		Raw:   raw,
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

	// Fast path: almost all identifiers are pure ASCII without Unicode escapes.
	src := s.src
	pos := s.pos
	n := len(src)
	for pos < n && asciiClass[src[pos]]&chIdentPart != 0 {
		pos++
	}
	s.pos = pos
	if pos < n && (src[pos] == '\\' || src[pos] >= utf8.RuneSelf) {
		return s.scanIdentSlow(start, startLine, startCol)
	}

	if n := s.pos - start; n >= 2 && n <= 10 && s.src[start] >= 'a' && s.src[start] <= 'y' && jsKeywordFirstMask&(1<<(s.src[start]-'a')) != 0 {
		// Keywords are 2 to 10 lowercase letters starting with a to y.
		if kw, ok := lookupJSKeyword(s.src[start:s.pos]); ok {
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
	return Token{
		Kind:  TokenIdent,
		Value: raw,
		Raw:   raw,
		Line:  startLine,
		Col:   startCol,
	}
}

func (s *scanner) scanIdentSlow(start, startLine, startCol int) Token {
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
		if kw, ok := lookupJSKeyword(s.src[start:s.pos]); ok {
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

	ch := rem[0]
	if ch < utf8.RuneSelf {
		s.pos++
		raw := asciiStrings[ch]
		return Token{
			Kind:  TokenPunct,
			Value: raw,
			Raw:   raw,
			Line:  startLine,
			Col:   startCol,
		}
	}

	_, size := utf8.DecodeRune(rem)
	if size == 0 {
		size = 1
	}
	s.pos += size
	raw := s.rawText(start)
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
	if asciiClass[ch]&chIdentStart != 0 {
		return true
	}
	if ch == '\\' {
		r, _, ok := decodeIdentUnicodeEscape(src, pos)
		return ok && (unicode.IsLetter(r) || r == '_' || r == '$')
	}
	if ch < utf8.RuneSelf {
		if ch == '#' {
			return pos+1 < len(src) && isIdentStart(src, pos+1)
		}
		return false
	}
	r, _ := utf8.DecodeRune(src[pos:])
	return unicode.IsLetter(r) || r == '_' || r == '$'
}

func isIdentPartByte(ch byte) bool {
	return asciiClass[ch]&chIdentPart != 0
}

func isHexDigit(ch byte) bool {
	return asciiClass[ch]&chHex != 0
}
