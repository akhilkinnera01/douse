// Package lexer provides a fast, zero-dependency JavaScript/TypeScript/MJS/CJS
// lexer and structural token analyzer for security capability detection.
package lexer

import (
	"math"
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
type Token struct {
	Kind         TokenKind
	Value        string // Unquoted/unescaped value for strings/templates/idents; lexeme otherwise.
	Raw          string // Original source text slice (or joined span when folded).
	Line         int    // 1-based starting line number.
	Col          int    // 1-based starting column number (in bytes on the line).
	EscapedIdent bool   // True when a JS identifier contained \uXXXX or \u{...} escapes.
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

// ExtractTokens lexes JS/TS/MJS/CJS source bytes into tokens, stripping // and
// /* ... */ comments without corrupting strings, templates, or regex literals,
// tracking exact 1-based line numbers, folding static array joins
// (e.g. ["child", "process"].join("_") and .reverse().join("")), and folding
// adjacent string concatenations (e.g. "child_" + "process" -> "child_process").
func ExtractTokens(filename string, src []byte) []Token {
	_ = filename
	raw := lexRaw(src)
	folded := FoldArrayJoins(raw)
	return FoldStringConcats(folded)
}

// FoldArrayJoins folds static string-array joins such as
// ["child", "process"].join("_") or ["s","s","e","c","o","r","p"].reverse().join("")
// into a single TokenString so capability checks see the resolved value.
func FoldArrayJoins(tokens []Token) []Token {
	if len(tokens) < 6 {
		return tokens
	}
	const maxArrayElems = 256
	out := make([]Token, 0, len(tokens))
	i := 0
	for i < len(tokens) {
		if tokens[i].Kind == TokenPunct && tokens[i].Value == "[" && !isBracketSubscriptContext(out) {
			if tok, nextIdx, ok := matchStaticArrayJoin(tokens, i, maxArrayElems); ok {
				out = append(out, tok)
				i = nextIdx
				continue
			}
		}
		out = append(out, tokens[i])
		i++
	}
	return out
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

func matchStaticArrayJoin(tokens []Token, start int, maxElems int) (Token, int, bool) {
	parts := make([]string, 0, 8)
	j := start + 1
	for j < len(tokens) {
		if tokens[j].Kind == TokenPunct && tokens[j].Value == "]" {
			j++
			break
		}
		if !tokens[j].IsStringLiteral() {
			return Token{}, 0, false
		}
		parts = append(parts, tokens[j].Value)
		if len(parts) > maxElems {
			return Token{}, 0, false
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
		return Token{}, 0, false
	}
	if len(parts) == 0 || j >= len(tokens) {
		return Token{}, 0, false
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
		return Token{}, 0, false
	}

	sep := ","
	endIdx := -1
	if openParen+1 < len(tokens) && tokens[openParen+1].Kind == TokenPunct && tokens[openParen+1].Value == ")" {
		endIdx = openParen + 2
	} else if openParen+2 < len(tokens) &&
		tokens[openParen+1].IsStringLiteral() &&
		tokens[openParen+2].Kind == TokenPunct && tokens[openParen+2].Value == ")" {
		sep = tokens[openParen+1].Value
		endIdx = openParen + 3
	} else {
		return Token{}, 0, false
	}

	if reversed {
		for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
			parts[l], parts[r] = parts[r], parts[l]
		}
	}
	joined := strings.Join(parts, sep)
	return Token{
		Kind:  TokenString,
		Value: joined,
		Raw:   tokens[start].Raw + "..." + tokens[endIdx-1].Raw,
		Line:  tokens[start].Line,
		Col:   tokens[start].Col,
	}, endIdx, true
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
	out := make([]Token, 0, len(tokens))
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

			var b strings.Builder
			var rawB strings.Builder
			for j := i; j <= end; j += 2 {
				b.WriteString(tokens[j].Value)
				if j > i {
					rawB.WriteString(" + ")
				}
				rawB.WriteString(tokens[j].Raw)
			}
			out = append(out, Token{
				Kind:  TokenString,
				Value: b.String(),
				Raw:   rawB.String(),
				Line:  tokens[i].Line,
				Col:   tokens[i].Col,
			})
			i = end + 1
			continue
		}
		out = append(out, tokens[i])
		i++
	}
	return out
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

type parenKind uint8

const (
	parenExpr parenKind = iota
	parenControl
)

type scanner struct {
	src           []byte
	pos           int
	line          int
	lineStart     int
	tokens        []Token
	braceDepth    int
	templateStack []int
	parenStack    []parenKind
	lastAllowReg  bool
}

func lexRaw(src []byte) []Token {
	s := &scanner{
		src:          src,
		pos:          0,
		line:         1,
		lineStart:    0,
		tokens:       make([]Token, 0, max(16, len(src)/8)),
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

	for s.pos < len(s.src) {
		s.skipWhitespace()
		if s.pos >= len(s.src) {
			break
		}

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
		if ch == '}' && len(s.templateStack) > 0 && s.braceDepth == s.templateStack[len(s.templateStack)-1]+1 {
			s.templateStack = s.templateStack[:len(s.templateStack)-1]
			s.braceDepth--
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

	return s.tokens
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
			s.braceDepth++
			s.lastAllowReg = true
		case "}":
			if s.braceDepth > 0 {
				s.braceDepth--
			}
			s.lastAllowReg = true
		case "(":
			pk := parenExpr
			if len(s.tokens) > 0 {
				prev := s.tokens[len(s.tokens)-1]
				if prev.Kind == TokenKeyword && (prev.Value == "if" || prev.Value == "while" || prev.Value == "for" || prev.Value == "with") {
					pk = parenControl
				}
			}
			s.parenStack = append(s.parenStack, pk)
			s.lastAllowReg = true
		case ")":
			pk := parenExpr
			if len(s.parenStack) > 0 {
				pk = s.parenStack[len(s.parenStack)-1]
				s.parenStack = s.parenStack[:len(s.parenStack)-1]
			}
			s.lastAllowReg = pk == parenControl
		case "]", "++", "--":
			s.lastAllowReg = false
		default:
			s.lastAllowReg = true
		}
	}
	s.tokens = append(s.tokens, tok)
}

func (s *scanner) scanString(quote byte) Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)
	s.pos++ // skip opening quote

	var b strings.Builder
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
			s.writeEscape(&b)
			continue
		}
		if ch == '\n' || ch == '\r' {
			// Unterminated string literal at newline.
			break
		}
		b.WriteByte(ch)
		s.pos++
	}
	return Token{
		Kind:  TokenString,
		Value: b.String(),
		Raw:   string(s.src[start:s.pos]),
		Line:  startLine,
		Col:   startCol,
	}
}

func (s *scanner) scanTemplate(opening bool) {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)
	s.pos++ // skip '`' or '}'

	var b strings.Builder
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
			s.writeEscape(&b)
			continue
		}
		if ch == '\n' || ch == '\r' {
			b.WriteByte('\n')
			s.advanceNewline()
			continue
		}
		if ch >= utf8.RuneSelf {
			r, size := utf8.DecodeRune(s.src[s.pos:])
			b.WriteRune(r)
			s.pos += size
			if r == '\u2028' || r == '\u2029' {
				s.line++
				s.lineStart = s.pos
			}
			continue
		}
		b.WriteByte(ch)
		s.pos++
	}

	var kind TokenKind
	switch {
	case opening && !hasInterp:
		kind = TokenTemplate
	case opening && hasInterp:
		kind = TokenTemplateHead
		s.templateStack = append(s.templateStack, s.braceDepth)
		s.braceDepth++
	case !opening && hasInterp:
		kind = TokenTemplateMiddle
		s.templateStack = append(s.templateStack, s.braceDepth)
		s.braceDepth++
	default:
		kind = TokenTemplateTail
	}

	s.emit(Token{
		Kind:  kind,
		Value: b.String(),
		Raw:   string(s.src[start:s.pos]),
		Line:  startLine,
		Col:   startCol,
	})
}

func (s *scanner) writeEscape(b *strings.Builder) {
	esc := s.src[s.pos]
	switch esc {
	case 'n':
		b.WriteByte('\n')
		s.pos++
	case 'r':
		b.WriteByte('\r')
		s.pos++
	case 't':
		b.WriteByte('\t')
		s.pos++
	case 'b':
		b.WriteByte('\b')
		s.pos++
	case 'f':
		b.WriteByte('\f')
		s.pos++
	case 'v':
		b.WriteByte('\v')
		s.pos++
	case '0':
		if s.pos+1 < len(s.src) && s.src[s.pos+1] >= '0' && s.src[s.pos+1] <= '7' {
			val := 0
			for k := 0; k < 3 && s.pos < len(s.src) && s.src[s.pos] >= '0' && s.src[s.pos] <= '7'; k++ {
				val = val*8 + int(s.src[s.pos]-'0')
				s.pos++
			}
			b.WriteByte(byte(val))
		} else {
			b.WriteByte(0)
			s.pos++
		}
	case 'x':
		if s.pos+2 < len(s.src) {
			if v, err := strconv.ParseUint(string(s.src[s.pos+1:s.pos+3]), 16, 8); err == nil {
				b.WriteByte(byte(v))
				s.pos += 3
				return
			}
		}
		b.WriteByte(esc)
		s.pos++
	case 'u':
		if s.pos+1 < len(s.src) && s.src[s.pos+1] == '{' {
			end := s.pos + 2
			for end < len(s.src) && s.src[end] != '}' && end-(s.pos+2) <= 8 {
				end++
			}
			if end < len(s.src) && s.src[end] == '}' {
				if v, err := strconv.ParseUint(string(s.src[s.pos+2:end]), 16, 32); err == nil && v <= 0x10FFFF {
					b.WriteRune(rune(v))
					s.pos = end + 1
					return
				}
			}
		} else if s.pos+4 < len(s.src) {
			if v, err := strconv.ParseUint(string(s.src[s.pos+1:s.pos+5]), 16, 16); err == nil {
				b.WriteRune(rune(v))
				s.pos += 5
				return
			}
		}
		b.WriteByte(esc)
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
			b.WriteRune(r)
			s.pos += size
			return
		}
		b.WriteByte(esc)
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
	raw := string(s.src[start:p])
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
	raw := string(s.src[start:s.pos])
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

	var decoded strings.Builder
	escaped := false

	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\\' {
			if r, adv, ok := decodeIdentUnicodeEscape(s.src, s.pos); ok {
				if !escaped {
					decoded.Write(s.src[start:s.pos])
					escaped = true
				}
				decoded.WriteRune(r)
				s.pos += adv
				continue
			}
			break
		}
		if ch < utf8.RuneSelf {
			if isIdentPartByte(ch) {
				if escaped {
					decoded.WriteByte(ch)
				}
				s.pos++
				continue
			}
			break
		}
		r, size := utf8.DecodeRune(s.src[s.pos:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$' {
			if escaped {
				decoded.WriteRune(r)
			}
			s.pos += size
			continue
		}
		break
	}

	raw := string(s.src[start:s.pos])
	val := raw
	if escaped {
		val = decoded.String()
	}
	kind := TokenIdent
	if !escaped && jsKeywords[val] {
		kind = TokenKeyword
	}
	return Token{
		Kind:         kind,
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

func (s *scanner) scanPunct() Token {
	start := s.pos
	startLine := s.line
	startCol := s.colAt(start)

	rem := s.src[s.pos:]
	for _, op := range multiCharPuncts {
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
	raw := string(s.src[start:s.pos])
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
