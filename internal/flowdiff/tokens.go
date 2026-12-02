package flowdiff

import "github.com/akhilkinnera01/capgate/internal/lexer"

// maxChainLen bounds how far calleeChain walks back through a member chain.
const maxChainLen = 6

func isPunct(t lexer.Token, v string) bool { return t.Kind == lexer.TokenPunct && t.Value == v }

func isKeyword(t lexer.Token, v string) bool { return t.Kind == lexer.TokenKeyword && t.Value == v }

// isIdentLike reports identifiers and "this", the tokens a member chain is
// made of.
func isIdentLike(t lexer.Token) bool {
	return t.Kind == lexer.TokenIdent || isKeyword(t, "this")
}

func isMemberDot(t lexer.Token) bool { return isPunct(t, ".") || isPunct(t, "?.") }

// call is a call expression found at an opening parenthesis.
type call struct {
	// chain is the callee's member chain, such as ["client", "sendEmail"].
	// A chain whose receiver is not a plain name (foo().exec, /re/.exec)
	// starts with "", so it can never be mistaken for a bare call.
	chain []string
	// module is set when the chain is rooted at require("m"); chain[0] is
	// then the module specifier.
	module string
	isNew  bool
	start  int    // index of the first callee token
	open   int    // index of "("
	close  int    // index of the matching ")"
	args   []span // top-level arguments
}

// last returns the called name.
func (c call) last() string { return c.chain[len(c.chain)-1] }

// receiver returns the name just before the called one, or "".
func (c call) receiver() string {
	if len(c.chain) < 2 {
		return ""
	}
	return c.chain[len(c.chain)-2]
}

// span is a run of tokens and the index of its first token.
type span struct {
	start int
	toks  []lexer.Token
}

// callAt reads the call whose "(" is at toks[open]. It rejects definitions:
// "function f(", and method shorthand "f(a) {" whose parameter list is
// followed by a body.
func callAt(toks []lexer.Token, open int) (call, bool) {
	c, ok := calleeChain(toks, open)
	if !ok {
		return call{}, false
	}
	c, _, ok = completeCall(c, toks, open)
	return c, ok
}

func completeCall(c call, toks []lexer.Token, open int) (call, int, bool) {
	return completeCallInto(c, toks, open, nil)
}

func completeCallInto(c call, toks []lexer.Token, open int, dst []span) (call, int, bool) {
	args, closeIdx := splitArgsInto(toks, open, dst)
	scanned := len(toks) - open
	if closeIdx >= 0 {
		scanned = closeIdx - open
	}
	if closeIdx < 0 || (closeIdx+1 < len(toks) && isPunct(toks[closeIdx+1], "{")) {
		return call{}, scanned, false
	}
	c.open, c.close, c.args = open, closeIdx, args
	return c, scanned, true
}

// computeBracketPairs precomputes matching closing indices for "(", "[", and
// "{" in a single O(N) pass using one shared depth stack (matching splitArgs).
// Unmatched openers map to -1.
func computeBracketPairs(toks []lexer.Token, dst []int32, stack []int32) ([]int32, []int32) {
	n := len(toks)
	if cap(dst) < n {
		dst = make([]int32, n)
	} else {
		dst = dst[:n]
	}
	for i := range dst {
		dst[i] = -1
	}
	stack = stack[:0]
	for i := 0; i < n; i++ {
		t := &toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			stack = append(stack, int32(i))
		case ")", "]", "}":
			if len(stack) > 0 {
				open := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				dst[open] = int32(i)
			}
		}
	}
	return dst, stack
}

// completeCallPairedInto uses precomputed bracket pairs so nested calls split
// their arguments in O(top-level tokens) time and steps rather than O(depth^2).
func completeCallPairedInto(c call, toks []lexer.Token, pairs []int32, open int, dst []span) (call, int, bool) {
	args, closeIdx, scanned := splitArgsPairedInto(toks, pairs, open, dst)
	if closeIdx < 0 || (closeIdx+1 < len(toks) && isPunct(toks[closeIdx+1], "{")) {
		return call{}, scanned, false
	}
	c.open, c.close, c.args = open, closeIdx, args
	return c, scanned, true
}

func splitArgsPairedInto(toks []lexer.Token, pairs []int32, open int, dst []span) ([]span, int, int) {
	if open < 0 || open >= len(toks) || !isPunct(toks[open], "(") {
		return nil, -1, 0
	}
	if open >= len(pairs) {
		args, closeIdx := splitArgsInto(toks, open, dst)
		scanned := len(toks) - open
		if closeIdx >= 0 {
			scanned = closeIdx - open
		}
		return args, closeIdx, scanned
	}
	closeIdx := int(pairs[open])
	if closeIdx < 0 || closeIdx >= len(toks) || !isPunct(toks[closeIdx], ")") {
		return nil, -1, 1
	}
	args := dst[:0]
	argStart := open + 1
	steps := 1
	for i := open + 1; i < closeIdx; i++ {
		steps++
		t := &toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			if match := int(pairs[i]); match > i && match < closeIdx {
				i = match
			}
		case ",":
			args = append(args, span{start: argStart, toks: toks[argStart:i]})
			argStart = i + 1
		}
	}
	if argStart < closeIdx {
		args = append(args, span{start: argStart, toks: toks[argStart:closeIdx]})
	}
	return args, closeIdx, steps
}

// calleeChain walks back from the "(" at toks[open] over the callee. It
// understands member chains with "." and "?.", string subscripts
// (window["fetch"]), optional calls (f?.()), "new", import(), require("m")
// roots and the TypeScript CommonJS form (0, mod_1.fn)(...).
func calleeChain(toks []lexer.Token, open int) (call, bool) {
	var buf [maxChainLen + 1]string
	c, ok := calleeChainBuf(toks, open, &buf)
	if !ok {
		return call{}, false
	}
	owned := make([]string, len(c.chain))
	copy(owned, c.chain)
	c.chain = owned
	return c, true
}

// calleeChainBuf is like calleeChain, storing the chain in buf to avoid heap
// allocations on non-sink calls.
func calleeChainBuf(toks []lexer.Token, open int, buf *[maxChainLen + 1]string) (call, bool) {
	j := open - 1
	if j >= 0 && isPunct(toks[j], "?.") {
		j--
	}
	if j < 0 {
		return call{}, false
	}
	if isKeyword(toks[j], "import") {
		buf[0] = "import"
		return call{chain: buf[:1], start: j}, true
	}
	if isPunct(toks[j], ")") {
		if m, rs, ok := requireRoot(toks, j); ok {
			buf[0] = m
			return finishChainSlice(toks, buf[:1], rs, m), true
		}
		return commaCallBuf(toks, j, buf)
	}
	pos := len(buf)
	n := 0
	first := j // first token of the outermost element read so far
	for k := j; ; {
		name, f, ok := chainElement(toks, k)
		if !ok {
			if n == 0 {
				return call{}, false
			}
			// The receiver is a call result or another expression.
			pos--
			buf[pos] = ""
			break
		}
		pos--
		buf[pos] = name
		n++
		first = f
		if n == maxChainLen {
			if first > 0 && (isMemberDot(toks[first-1]) || isPunct(toks[first], "[")) {
				pos--
				buf[pos] = ""
			}
			break
		}
		switch {
		case isPunct(toks[first], "["):
			k = first - 1 // obj["name"]: the receiver ends right before "["
		case first > 0 && isMemberDot(toks[first-1]):
			k = first - 2
		default:
			k = -1
		}
		if k < 0 {
			break
		}
		if m, rs, ok := requireRoot(toks, k); ok {
			pos--
			buf[pos] = m
			return finishChainSlice(toks, buf[pos:], rs, m), true
		}
	}
	if first > 0 && isKeyword(toks[first-1], "function") {
		return call{}, false
	}
	return finishChainSlice(toks, buf[pos:], first, ""), true
}

// chainElement reads one member name ending at toks[k]: an identifier, a
// keyword used as a property name (.default, .delete) or a string subscript
// ["name"]. It returns the name and its first token index.
func chainElement(toks []lexer.Token, k int) (string, int, bool) {
	if k < 0 {
		return "", 0, false
	}
	t := toks[k]
	if isIdentLike(t) || (t.Kind == lexer.TokenKeyword && k > 0 && isMemberDot(toks[k-1])) {
		return t.Value, k, true
	}
	if isPunct(t, "]") && k >= 2 && toks[k-1].IsStringLiteral() && isPunct(toks[k-2], "[") {
		return toks[k-1].Value, k - 2, true
	}
	return "", 0, false
}

// requireRoot recognizes require("m") ending at the ")" at toks[k].
func requireRoot(toks []lexer.Token, k int) (string, int, bool) {
	if k >= 3 && toks[k-1].IsStringLiteral() && isPunct(toks[k-2], "(") && toks[k-3].Kind == lexer.TokenIdent && toks[k-3].Value == "require" {
		return toks[k-1].Value, k - 3, true
	}
	return "", 0, false
}

func finishChainSlice(toks []lexer.Token, chain []string, start int, module string) call {
	isNew := start > 0 && isKeyword(toks[start-1], "new")
	return call{chain: chain, module: module, isNew: isNew, start: start}
}

// commaCallBuf recognizes (0, a.b)(...) and (0, b)(...), which TypeScript emits
// for calls to imported functions in CommonJS output.
func commaCallBuf(toks []lexer.Token, closeIdx int, buf *[maxChainLen + 1]string) (call, bool) {
	k := closeIdx - 1
	pos := len(buf)
	n := 0
	for k >= 0 && n < maxChainLen {
		if !isIdentLike(toks[k]) && !(toks[k].Kind == lexer.TokenKeyword && k > 0 && isMemberDot(toks[k-1])) {
			break
		}
		pos--
		buf[pos] = toks[k].Value
		n++
		if k-2 < 0 || !isMemberDot(toks[k-1]) {
			k--
			break
		}
		k -= 2
	}
	if n == 0 || k < 2 || !isPunct(toks[k], ",") || toks[k-1].Kind != lexer.TokenNumber || !isPunct(toks[k-2], "(") {
		return call{}, false
	}
	return finishChainSlice(toks, buf[pos:], k-2, ""), true
}

// splitArgs splits the arguments of the call whose "(" is at toks[open] at
// top-level commas. It returns the arguments and the index of the matching
// ")", or -1 when the parenthesis is never closed. An empty trailing
// argument (f(a,)) is dropped.
func splitArgs(toks []lexer.Token, open int) ([]span, int) {
	return splitArgsInto(toks, open, nil)
}

func splitArgsInto(toks []lexer.Token, open int, dst []span) ([]span, int) {
	if open >= len(toks) || !isPunct(toks[open], "(") {
		return nil, -1
	}
	args := dst[:0]
	depth := 0
	argStart := open + 1
	for i := open + 1; i < len(toks); i++ {
		t := &toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				if t.Value != ")" {
					return nil, -1
				}
				if argStart < i {
					args = append(args, span{start: argStart, toks: toks[argStart:i]})
				}
				return args, i
			}
			depth--
		case ",":
			if depth == 0 {
				args = append(args, span{start: argStart, toks: toks[argStart:i]})
				argStart = i + 1
			}
		}
	}
	return nil, -1
}

var closerOf = map[string]string{"(": ")", "[": "]", "{": "}"}

// matchBrace returns the index of the bracket that closes the one at
// toks[open], counting only brackets of the same kind, or -1.
func matchBrace(toks []lexer.Token, open int) int {
	if open < 0 || open >= len(toks) || toks[open].Kind != lexer.TokenPunct {
		return -1
	}
	opener := toks[open].Value
	closer, ok := closerOf[opener]
	if !ok {
		return -1
	}
	depth := 0
	for i := open; i < len(toks); i++ {
		t := toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case opener:
			depth++
		case closer:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// valueEnd returns the index just past an expression starting at from: the
// first top-level ";" or ",", or an unbalanced closing bracket. It looks at
// no more than max tokens.
func valueEnd(toks []lexer.Token, from, max int) int {
	depth := 0
	i := from
	for ; i < len(toks) && i-from < max; i++ {
		t := toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return i
			}
			depth--
		case ";", ",":
			if depth == 0 {
				return i
			}
		}
	}
	return i
}

// entry is one top-level entry of an object literal.
type entry struct {
	key      string // property name; "" for computed keys and spreads
	val      []lexer.Token
	computed bool // [expr]: value
	spread   bool // ...expr
}

// objectEntries reads the top-level entries of an object literal, given as
// its tokens including both braces: key: value pairs (identifier, string or
// number keys), shorthand names, ...spreads and [computed] keys. Methods,
// getters and setters carry no value and are skipped.
func objectEntries(obj []lexer.Token) []entry {
	if len(obj) < 2 || !isPunct(obj[0], "{") {
		return nil
	}
	var out []entry
	depth, start := 0, 1
	for i := 1; i < len(obj); i++ {
		t := obj[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			depth++
			continue
		case ")", "]", "}":
			if depth > 0 {
				depth--
				continue
			}
		case ",":
			if depth > 0 {
				continue
			}
		default:
			continue
		}
		if e, ok := readEntry(obj[start:i]); ok {
			out = append(out, e)
		}
		start = i + 1
		if t.Value == "}" {
			break
		}
	}
	return out
}

func readEntry(e []lexer.Token) (entry, bool) {
	switch {
	case len(e) == 0:
		return entry{}, false
	case isPunct(e[0], "..."):
		return entry{spread: true, val: e[1:]}, true
	case isPunct(e[0], "["):
		end := matchBrace(e, 0)
		if end < 0 || end+1 >= len(e) || !isPunct(e[end+1], ":") {
			return entry{}, false
		}
		if end == 2 && e[1].IsStringLiteral() {
			return entry{key: e[1].Value, val: e[end+2:]}, true
		}
		return entry{computed: true, val: e[end+2:]}, true
	case len(e) >= 2 && isPunct(e[1], ":") && (e[0].Kind == lexer.TokenIdent || e[0].Kind == lexer.TokenKeyword ||
		e[0].IsStringLiteral() || e[0].Kind == lexer.TokenNumber):
		return entry{key: e[0].Value, val: e[2:]}, true
	case len(e) == 1 && e[0].Kind == lexer.TokenIdent:
		return entry{key: e[0].Value, val: e}, true
	}
	return entry{}, false
}

// braceDepths returns, for each token, the curly-brace nesting depth after
// that token. It is computed once per file so that scope checks cost no more
// than a scan of the tokens between a declaration and its use.
func braceDepths(toks []lexer.Token) []int32 {
	d := make([]int32, len(toks))
	var cur int32
	for i, t := range toks {
		if t.Kind == lexer.TokenPunct {
			switch t.Value {
			case "{":
				cur++
			case "}":
				cur--
			}
		}
		d[i] = cur
	}
	return d
}

// inScope reports whether a declaration at token decl is still in scope at
// token use: the brace depth never drops below the declaration's own depth
// in between. It treats var like let, which errs toward resolving less.
// Without this check, minified bundles resolve a short name such as "r" to
// an unrelated object declared in another function.
func inScope(depths []int32, decl, use int) bool {
	if decl < 0 || use >= len(depths) || decl > use {
		return false
	}
	base := depths[decl]
	for i := decl; i < use; i++ {
		if depths[i] < base {
			return false
		}
	}
	return true
}
