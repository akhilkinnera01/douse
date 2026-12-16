package capability

import (
	"strconv"

	"github.com/akhilkinnera01/douse/internal/lexer"
)

// isProvenStringDataUse recognizes a fixed byte tag used only for a
// literal table comparison in a local helper. Unproven uses are unchanged.
func (s *fileScan) isProvenStringDataUse(idx int) bool {
	t := s.tokens
	if idx < 5 || len(t) > 32768 || s.over() ||
		!dataTokensMatch(t, idx-2, "String", ".", "fromCharCode", "(") {
		return false
	}
	if close := int(s.pairs[idx+1]); close <= idx+1 || close-idx > 32 {
		return false
	}
	args, end := s.splitCallArgs(idx + 1)
	if len(args) != 4 || !s.isLiteralTagComparison(idx, end, args) || !s.hasOnlyDirectStringUses() {
		return false
	}
	name, decl, ok := s.enclosingLocalFunctionName(idx)
	return ok && s.localStringHelperIsSafeInFile(name, decl)
}

func (s *fileScan) isLiteralTagComparison(idx, end int, args []tokenSlice) bool {
	t := s.tokens
	bind := idx - 4
	if !dataIdent(t[bind]) || !dataTokensMatch(t, bind-1, "const", t[bind].Value, "=") ||
		end+15 >= len(t) || !dataIdent(t[end+4]) {
		return false
	}
	name, table := t[bind].Value, t[end+4].Value
	if name == table || !dataTokensMatch(t, end+1, ";", "if", "(", table, ".", "includes", "(", name, ")", ")", "{", "return") ||
		t[end+13].Kind != lexer.TokenString || !dataTokensMatch(t, end+14, ";", "}") {
		return false
	}

	first := args[0].tokens
	if len(first) != 4 || !dataIdent(first[0]) || !dataIdent(first[2]) ||
		!dataTokensMatch(first, 0, first[0].Value, "[", first[2].Value, "]") {
		return false
	}
	for i := 1; i < len(args); i++ {
		arg := args[i].tokens
		if len(arg) != 6 || !dataTokensMatch(arg, 0, first[0].Value, "[", first[2].Value, "+", strconv.Itoa(i), "]") {
			return false
		}
	}

	// The comparison operand cannot escape, and the table must be a local
	// literal that is never assigned to, passed around, or otherwise used.
	s.spend(len(t))
	tableDecl := -1
	for i, tok := range t {
		if tok.IsStringLiteral() && (tok.Value == table || tok.Value == name) {
			return false
		}
		if tok.Kind != lexer.TokenIdent {
			continue
		}
		if tok.Value == name && (tok.EscapedIdent || (i != bind && i != end+8)) {
			return false
		}
		if tok.Value != table {
			continue
		}
		if tok.EscapedIdent {
			return false
		}
		if i < idx && dataTokensMatch(t, i-1, "const", table, "=", "[") {
			if tableDecl >= 0 || !s.isLiteralTagTable(i+2) {
				return false
			}
			tableDecl = i
			continue
		}
		if i+5 >= len(t) || !dataIdent(t[i+4]) || !dataTokensMatch(t, i, table, ".", "includes", "(", t[i+4].Value, ")") {
			return false
		}
	}
	return tableDecl >= 0 && s.dataDeclarationReaches(tableDecl, end+4)
}

func (s *fileScan) isLiteralTagTable(open int) bool {
	t := s.tokens
	end := int(s.groups[open])
	if end <= open+1 || end-open > 64 || !dataTokensMatch(t, end, "]", ";") {
		return false
	}
	for i := open + 1; i < end; i++ {
		if (i-open)%2 == 1 {
			if t[i].Kind != lexer.TokenString || len(t[i].Value) != 4 {
				return false
			}
		} else if !dataTokensMatch(t, i, ",") {
			return false
		}
	}
	return true
}

// dataDeclarationReaches rejects references outside the const declaration's
// lexical block.
func (s *fileScan) dataDeclarationReaches(decl, use int) bool {
	s.spend(decl)
	for i := decl - 1; i >= 0; i-- {
		if !dataTokensMatch(s.tokens, i, "{") {
			continue
		}
		end := int(s.groups[i])
		if end < 0 {
			return false
		}
		if end > decl {
			return use < end
		}
	}
	return true
}

func (s *fileScan) hasOnlyDirectStringUses() bool {
	t := s.tokens
	s.spend(len(t))
	for i, tok := range t {
		if tok.Value != "String" {
			continue
		}
		if tok.IsStringLiteral() || tok.EscapedIdent ||
			(tok.Kind == lexer.TokenIdent &&
				!dataTokensMatch(t, i, "String", ".", "fromCharCode", "(") &&
				!dataTokensMatch(t, i, "String", ".", "fromCodePoint", "(")) {
			return false
		}
	}
	return true
}

func dataIdent(t lexer.Token) bool {
	return t.Kind == lexer.TokenIdent && !t.EscapedIdent
}

func dataTokensMatch(t []lexer.Token, start int, expected ...string) bool {
	if start < 0 || start+len(expected) > len(t) {
		return false
	}
	for i, v := range expected {
		got := t[start+i]
		if len(v) == 0 || got.Value != v || got.EscapedIdent {
			return false
		}
		switch b := v[0]; {
		case b >= '0' && b <= '9':
			if got.Kind != lexer.TokenNumber {
				return false
			}
		case b == '$' || b == '_' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= 128:
			if got.Kind != lexer.TokenIdent && got.Kind != lexer.TokenKeyword {
				return false
			}
		default:
			if got.Kind != lexer.TokenPunct {
				return false
			}
		}
	}
	return true
}
