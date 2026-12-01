package flowdiff

import (
	"strings"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

// Global API hooks. A release that starts replacing fetch, XMLHttpRequest,
// a wallet provider or the module loader can read or redirect everything
// the host application sends through it, without adding a capability of
// its own. The summary records each hooked API by name; Diff reports a hook
// the predecessor did not have.
//
// The pass recognizes writes to a hookable name through a global root
// (window, globalThis, self, global, top, or a local alias of one):
//
//	window.fetch = wrap;                  // assignment
//	XMLHttpRequest.prototype.open = wrap; // prototype patch
//	Object.defineProperty(globalThis, "fetch", { value: wrap });
//	Reflect.set(globalThis, "fetch", wrap);
//	Object.assign(window, { fetch: wrap });
//
// It leaves out writes that cannot replace a named API or that only fill a
// gap: Symbol-keyed slots (_global[Symbol.for("k")] = api), self, global and
// top when the code binds that name itself (var self = this), and polyfills
// guarded by an absence test (if (typeof fetch === "undefined") ...).
// Guarded polyfills are kept in the summary with a "?" suffix so a later
// release that drops the guard is compared against them, but never
// reported.

const (
	maxHookFacts = 32
	// hookLookback bounds how many tokens before a write a guard may sit.
	hookLookback = 40
	// aliasSpan bounds the tokens of a root alias initializer.
	aliasSpan = 32
)

// globalRoots name the global object.
var globalRoots = map[string]bool{"window": true, "globalThis": true, "self": true, "global": true, "top": true}

// shadowedRoots are root names that libraries commonly bind themselves
// (var self = this); they count as the global only when no binding of
// the name is in scope.
var shadowedRoots = map[string]bool{"self": true, "global": true, "top": true}

// hookProps are globals whose replacement intercepts traffic or signing.
var hookProps = map[string]bool{
	"fetch": true, "XMLHttpRequest": true, "WebSocket": true, "ethereum": true, "solana": true,
	"phantom": true, "open": true, "Request": true,
}

// hookChains are member chains whose replacement is a hook wherever the
// root object came from.
var hookChains = map[string]bool{
	"XMLHttpRequest.prototype.open": true, "XMLHttpRequest.prototype.send": true,
	"XMLHttpRequest.prototype.setRequestHeader": true, "WebSocket.prototype.send": true,
	"ethereum.request": true, "ethereum.send": true, "ethereum.sendAsync": true, "ethereum.enable": true,
	"Module.prototype.require": true, "Module._load": true, "Module._resolveFilename": true,
	"http.request": true, "https.request": true, "http.get": true, "https.get": true,
	"navigator.sendBeacon": true, "solana.signTransaction": true, "solana.signAndSendTransaction": true,
}

// rootMark replaces a resolved global root at the head of a chain.
const rootMark = "\x00global"

// hookTarget names the API a write to chain replaces, or "". A chain that
// starts at the global root is reduced to the rest of it.
func hookTarget(chain []string) string {
	if len(chain) == 0 {
		return ""
	}
	c := chain
	if c[0] == rootMark {
		if len(c) < 2 {
			return ""
		}
		c = c[1:]
		if len(c) == 1 {
			switch {
			case c[0] == "[computed]" || c[0] == "[computed-call]":
				return "global" + c[0]
			case hookProps[c[0]]:
				return "global." + c[0]
			}
			return ""
		}
	}
	if s := strings.Join(c, "."); hookChains[s] {
		return s
	}
	return ""
}

// hookChainRoots are the leading names of hookChains.
var hookChainRoots = func() map[string]bool {
	m := make(map[string]bool, len(hookChains))
	for k := range hookChains {
		root, _, _ := strings.Cut(k, ".")
		m[root] = true
	}
	return m
}()

// hookAssignLeaves are member or identifier names that can end a hooked LHS
// assignment chain. Any assignment whose token before "=" is an ident/keyword
// outside this set cannot match hookTarget.
var hookAssignLeaves = func() map[string]bool {
	m := make(map[string]bool, len(hookProps)+len(hookChains))
	for k := range hookProps {
		m[k] = true
	}
	for k := range hookChains {
		if idx := strings.LastIndexByte(k, '.'); idx >= 0 {
			m[k[idx+1:]] = true
		} else {
			m[k] = true
		}
	}
	return m
}()

// hookScanner holds the per-file state of the hook pass.
type hookScanner struct {
	b                *builder
	f                *file
	toks             []lexer.Token
	depths           []int32          // computed lazily on first scope check
	hasShadowOrFetch bool
	bound            map[string][]int // bindings of shadowed roots and fetch
	aliases          map[string][]int // declarations initialized to nothing but global roots
	rebound          map[string][]int // later bindings of alias names: parameters, reassignments
	symbols          map[string]bool  // names initialized to Symbol(...) or Symbol.for(...)
}

func (b *builder) scanHooksDetected(f *file, hasShadowOrFetch bool) {
	h := &hookScanner{
		b: b, f: f, toks: f.toks, hasShadowOrFetch: hasShadowOrFetch,
	}
	if !h.collect() {
		return
	}
	for i, t := range h.toks {
		if !b.tick() {
			return
		}
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "=":
			h.assignment(i)
		case "(":
			h.call(i)
		}
	}
}

func (h *hookScanner) braceDepths() []int32 {
	if h.depths == nil {
		h.depths = braceDepths(h.toks)
	}
	return h.depths
}

func (h *hookScanner) addBound(name string, at int) {
	if h.bound == nil {
		h.bound = make(map[string][]int, 4)
	}
	h.bound[name] = append(h.bound[name], at)
}

func (h *hookScanner) addAlias(name string, at int) {
	if h.aliases == nil {
		h.aliases = make(map[string][]int, 4)
	}
	h.aliases[name] = append(h.aliases[name], at)
}

func (h *hookScanner) addRebound(name string, at int) {
	if h.rebound == nil {
		h.rebound = make(map[string][]int, 4)
	}
	h.rebound[name] = append(h.rebound[name], at)
}

func (h *hookScanner) addSymbol(name string) {
	if h.symbols == nil {
		h.symbols = make(map[string]bool, 4)
	}
	h.symbols[name] = true
}

// collect records the bindings the main pass resolves names through, in two
// passes: declarations first, then the parameters and reassignments that
// shadow a root name or an alias declared in the first. It returns false
// when the time valve stopped it.
func (h *hookScanner) collect() bool {
	if !h.collectDecls() {
		return false
	}
	if len(h.aliases) == 0 && !h.hasShadowOrFetch {
		return true
	}
	return h.collectRebinds()
}

func (h *hookScanner) collectDecls() bool {
	toks := h.toks
	for i, t := range toks {
		if !h.b.tick() {
			return false
		}
		if t.Kind != lexer.TokenKeyword {
			continue
		}
		switch t.Value {
		case "var", "let", "const":
			if i+1 >= len(toks) || toks[i+1].Kind != lexer.TokenIdent {
				continue
			}
			name := toks[i+1].Value
			if shadowedRoots[name] || name == "fetch" {
				h.addBound(name, i+1)
			}
			if i+3 < len(toks) && isPunct(toks[i+2], "=") {
				switch {
				case isSymbolInit(toks, i+3):
					h.addSymbol(name)
				case h.rootInit(i + 3):
					h.addAlias(name, i+1)
				}
			}
		case "function":
			if i+1 < len(toks) && toks[i+1].Kind == lexer.TokenIdent && toks[i+1].Value == "fetch" {
				h.addBound("fetch", i+1)
			}
		}
	}
	return true
}

// collectRebinds records parameters and plain assignments (self = this,
// a later r = {} of a minified alias name) of the names the hook pass
// resolves. A parameter is bound at its function body's "{", so its scope
// ends with the body.
func (h *hookScanner) collectRebinds() bool {
	toks := h.toks
	bind := func(name string, at int) {
		switch {
		case shadowedRoots[name] || name == "fetch":
			h.addBound(name, at)
		case len(h.aliases[name]) > 0:
			h.addRebound(name, at)
		}
	}
	params := func(open, close int) {
		body := close + 1
		if body+1 < len(toks) && isPunct(toks[body], "=>") {
			body++
		}
		if body >= len(toks) || !isPunct(toks[body], "{") {
			return
		}
		for q := open + 1; q < close; q++ {
			if toks[q].Kind == lexer.TokenIdent && (isPunct(toks[q-1], "(") || isPunct(toks[q-1], ",") || isPunct(toks[q-1], "...")) {
				bind(toks[q].Value, body)
			}
		}
	}
	// Match "(" with ")" in one linear pass rather than calling matchBrace per "(".
	var parenStack []int
	for i, t := range toks {
		if !h.b.tick() {
			return false
		}
		switch t.Kind {
		case lexer.TokenIdent:
			if i+1 < len(toks) && isPunct(toks[i+1], "=") && (i == 0 || !isMemberDot(toks[i-1])) {
				if i > 0 && toks[i-1].Kind == lexer.TokenKeyword && (toks[i-1].Value == "var" || toks[i-1].Value == "let" || toks[i-1].Value == "const") {
					continue // a declaration, recorded by collectDecls
				}
				if t.Value != "fetch" { // a bare fetch = ... is the hook itself
					bind(t.Value, i)
				}
			}
		case lexer.TokenPunct:
			switch t.Value {
			case "(":
				// function f(a) {, method(a) {, catch (e) {; not if (x) {.
				openIdx := i
				if i > 0 && toks[i-1].Kind == lexer.TokenKeyword {
					switch toks[i-1].Value {
					case "if", "for", "while", "switch", "with":
						openIdx = -1
					}
				}
				parenStack = append(parenStack, openIdx)
			case ")":
				if len(parenStack) > 0 {
					openIdx := parenStack[len(parenStack)-1]
					parenStack = parenStack[:len(parenStack)-1]
					if openIdx >= 0 {
						params(openIdx, i)
					}
				}
			case "=>":
				if i > 0 && i+1 < len(toks) && isPunct(toks[i+1], "{") && toks[i-1].Kind == lexer.TokenIdent {
					bind(toks[i-1].Value, i+1)
				}
			}
		}
	}
	return true
}

// isSymbolInit reports whether toks[j] starts Symbol( or Symbol.for(.
func isSymbolInit(toks []lexer.Token, j int) bool {
	if j >= len(toks) || toks[j].Kind != lexer.TokenIdent || toks[j].Value != "Symbol" {
		return false
	}
	if j+1 < len(toks) && isPunct(toks[j+1], "(") {
		return true
	}
	return j+3 < len(toks) && isPunct(toks[j+1], ".") && toks[j+2].Value == "for" && isPunct(toks[j+3], "(")
}

// rootInit reports whether the initializer starting at toks[j] names
// nothing but global roots, aliases and undefined, with no member access or
// call: typeof window !== "undefined" ? window : global.
func (h *hookScanner) rootInit(j int) bool {
	toks := h.toks
	hasRoot := false
	for k := j; k < len(toks) && k < j+aliasSpan; k++ {
		v := toks[k]
		if isPunct(v, ";") || isPunct(v, ",") {
			break
		}
		if isPunct(v, ".") || isPunct(v, "?.") || isPunct(v, "[") || isPunct(v, "(") {
			return false
		}
		if v.Kind == lexer.TokenIdent {
			switch {
			case h.isRoot(v.Value, k):
				hasRoot = true
			case v.Value != "undefined":
				return false
			}
		}
	}
	return hasRoot
}

// isRoot reports whether name at token idx is the global object: a root
// name not shadowed by a binding in scope, or an alias of one.
func (h *hookScanner) isRoot(name string, idx int) bool {
	if globalRoots[name] {
		return !shadowedRoots[name] || !h.boundAt(h.bound[name], idx)
	}
	// An alias holds until a closer binding of the same name.
	a := h.nearest(h.aliases[name], idx)
	return a >= 0 && h.nearest(h.rebound[name], idx) < a
}

// nearest returns the last of the bindings that precedes idx and is in
// scope there, or -1.
func (h *hookScanner) nearest(decls []int, idx int) int {
	if len(decls) == 0 {
		return -1
	}
	depths := h.braceDepths()
	best := -1
	for _, d := range decls {
		if d > best && inScope(depths, d, idx) {
			best = d
		}
	}
	return best
}

// boundAt reports whether any of the declarations is in scope at idx.
func (h *hookScanner) boundAt(decls []int, idx int) bool {
	if len(decls) == 0 {
		return false
	}
	depths := h.braceDepths()
	for _, d := range decls {
		if inScope(depths, d, idx) {
			return true
		}
	}
	return false
}

// record adds a hook to the summary.
func (h *hookScanner) record(target string, guarded bool, at lexer.Token, how string) {
	key := "hook|" + target
	if guarded {
		key += "?"
	}
	h.b.hooks.add(key, h.f.name, func() model.FlowFact {
		return model.FlowFact{Key: key, Slot: how, Line: at.Line}
	})
}

// assignment handles a write whose "=" is at toks[i].
func (h *hookScanner) assignment(i int) {
	if i == 0 {
		return
	}
	toks := h.toks
	prev := toks[i-1]
	if prev.Kind == lexer.TokenIdent || prev.Kind == lexer.TokenKeyword {
		if !hookAssignLeaves[prev.Value] {
			return
		}
	} else if !isPunct(prev, "]") {
		return
	}
	var chainBuf [maxChainLen]string
	chain, first := h.lhsChainBuf(i, &chainBuf)
	if len(chain) == 0 {
		return
	}
	if len(chain) == 1 {
		// A bare fetch = ... replaces the global unless it is a declaration,
		// a parameter default or a local binding.
		if chain[0] != "fetch" || h.boundAt(h.bound["fetch"], i) {
			return
		}
		if first > 0 {
			p := toks[first-1]
			if p.Kind == lexer.TokenKeyword || isPunct(p, ",") || isPunct(p, "(") || isPunct(p, "{") {
				return
			}
		}
		chainBuf[0], chainBuf[1] = rootMark, "fetch"
		chain = chainBuf[:2]
	}
	target := hookTarget(chain)
	if target == "" {
		return
	}
	h.record(target, h.guarded(chain, first, i), toks[first], "assign")
}

// lhsChainBuf reads the member chain written by the "=" at toks[i] into buf
// and returns the slice and the index of its first token.
func (h *hookScanner) lhsChainBuf(i int, buf *[maxChainLen]string) ([]string, int) {
	toks := h.toks
	pos := len(buf)
	n := 0
	first := i
	for k := i - 1; k >= 0 && n < maxChainLen; {
		t := toks[k]
		switch {
		case isIdentLike(t) || (t.Kind == lexer.TokenKeyword && k > 0 && isMemberDot(toks[k-1])):
			pos--
			buf[pos] = t.Value
			n++
			first, k = k, k-1
			if k >= 0 && isMemberDot(toks[k]) {
				k--
				continue
			}
		case isPunct(t, "]"):
			open := h.openBracket(k)
			if open <= 0 {
				return nil, 0
			}
			pos--
			buf[pos] = h.computedKey(open, k)
			n++
			first, k = open, open-1
			// obj[key] and a[b][c]: the receiver ends right before "[".
			if isIdentLike(toks[k]) || isPunct(toks[k], "]") {
				continue
			}
		}
		break
	}
	if n == 0 {
		return nil, 0
	}
	chain := buf[pos:]
	if len(chain) >= 2 && h.isRoot(chain[0], first) {
		chain[0] = rootMark
	}
	return chain, first
}

// openBracket returns the index of the "[" that the "]" at toks[k] closes,
// or -1.
func (h *hookScanner) openBracket(k int) int {
	d := 0
	for m := k; m >= 0 && m > k-maxObjectSpan; m-- {
		switch {
		case isPunct(h.toks[m], "]"):
			d++
		case isPunct(h.toks[m], "["):
			d--
			if d == 0 {
				return m
			}
		}
	}
	return -1
}

// computedKey names the subscript between toks[open] and toks[close].
func (h *hookScanner) computedKey(open, close int) string {
	in := h.toks[open+1 : close]
	switch {
	case len(in) == 1 && in[0].IsStringLiteral():
		return in[0].Value
	case len(in) == 1 && in[0].Kind == lexer.TokenIdent && h.symbols[in[0].Value]:
		return "[symbol]"
	case len(in) > 0 && in[0].Kind == lexer.TokenIdent && in[0].Value == "Symbol":
		return "[symbol]" // a Symbol-keyed slot can never replace a named API
	}
	for _, t := range in {
		if isPunct(t, "(") {
			return "[computed-call]"
		}
	}
	return "[computed]"
}

// guarded reports whether a write to chain, spanning toks[first:eq], only
// fills a gap: an absence test of the same API shortly before it, or a
// fallback to the API's current value on the right-hand side.
func (h *hookScanner) guarded(chain []string, first, eq int) bool {
	toks := h.toks
	for j := eq - 1; j >= 0 && j > eq-hookLookback; j-- {
		switch {
		case isPunct(toks[j], "!") && h.refersTo(chain, first, eq, j+1) > 0:
			return true // if (!window.fetch) window.fetch = ...
		case isKeyword(toks[j], "typeof"):
			if n := h.refersTo(chain, first, eq, j+1); n > 0 && absenceTest(toks, j, j+1+n) {
				return true
			}
		}
	}
	// window.fetch = window.fetch || polyfill, or ?? polyfill.
	if n := h.refersTo(chain, first, eq, eq+1); n > 0 && eq+1+n < len(toks) {
		if op := toks[eq+1+n]; isPunct(op, "||") || isPunct(op, "??") {
			return true
		}
	}
	return false
}

// refersTo returns the number of tokens at toks[j] that name the same API
// as the written chain, or 0: the written tokens themselves, and for a
// global property (window.fetch) also the bare name or the property on any
// global root. A reference must end there, not continue into a member.
func (h *hookScanner) refersTo(chain []string, first, eq, j int) int {
	toks := h.toks
	ends := func(n int) bool {
		a := j + n
		return a >= len(toks) || !(isMemberDot(toks[a]) || isPunct(toks[a], "[") || isPunct(toks[a], "("))
	}
	lhs := toks[first:eq]
	if j+len(lhs) <= len(toks) {
		same := true
		for q := range lhs {
			if toks[j+q].Value != lhs[q].Value || toks[j+q].Kind != lhs[q].Kind {
				same = false
				break
			}
		}
		if same && ends(len(lhs)) {
			return len(lhs)
		}
	}
	if len(chain) != 2 || chain[0] != rootMark || j >= len(toks) {
		return 0
	}
	prop := chain[1]
	if toks[j].Kind == lexer.TokenIdent && toks[j].Value == prop && ends(1) {
		return 1
	}
	if j+2 < len(toks) && toks[j].Kind == lexer.TokenIdent && h.isRoot(toks[j].Value, j) &&
		isMemberDot(toks[j+1]) && toks[j+2].Value == prop && ends(3) {
		return 3
	}
	return 0
}

// absenceTest reports whether the typeof at toks[t], whose operand ends
// before toks[end], is compared so that the test holds when the API is
// missing: === or == "undefined", or !== or != "function". A test that
// holds when the API exists (!== "undefined", === "function") guards a
// wrapper, the usual shape of a real hook, so it is not a guard. The
// literal may also come first: "undefined" === typeof fetch.
func absenceTest(toks []lexer.Token, t, end int) bool {
	cmp := func(op lexer.Token, lit lexer.Token) bool {
		if !lit.IsStringLiteral() || op.Kind != lexer.TokenPunct {
			return false
		}
		switch op.Value {
		case "===", "==":
			return lit.Value == "undefined"
		case "!==", "!=":
			return lit.Value == "function"
		}
		return false
	}
	if end+1 < len(toks) && cmp(toks[end], toks[end+1]) {
		return true
	}
	return t >= 2 && cmp(toks[t-1], toks[t-2])
}

// call handles defineProperty, Reflect.set, Object.assign and new Proxy at
// the "(" at toks[open].
func (h *hookScanner) call(open int) {
	j := open - 1
	if j >= 0 && isPunct(h.toks[j], "?.") {
		j--
	}
	if j < 0 {
		return
	}
	// Fast pre-filter before calleeChain + splitArgs: only five callees match.
	prev := h.toks[j]
	if prev.Kind == lexer.TokenIdent {
		switch prev.Value {
		case "defineProperty", "set", "assign", "Proxy":
		default:
			return
		}
	} else if !isPunct(prev, "]") && !isPunct(prev, ")") {
		return
	}
	var chainBuf [maxChainLen + 1]string
	c, ok := calleeChainBuf(h.toks, open, &chainBuf)
	if !ok {
		return
	}
	var kind uint8 // 1=defineProperty/Reflect.set, 2=Object.assign, 3=new Proxy
	switch len(c.chain) {
	case 1:
		if c.isNew && c.chain[0] == "Proxy" {
			kind = 3
		}
	case 2:
		switch {
		case (c.chain[0] == "Object" || c.chain[0] == "Reflect") && c.chain[1] == "defineProperty":
			kind = 1
		case c.chain[0] == "Reflect" && c.chain[1] == "set":
			kind = 1
		case c.chain[0] == "Object" && c.chain[1] == "assign":
			kind = 2
		}
	}
	if kind == 0 {
		return
	}
	c, ok = completeCall(c, h.toks, open)
	if !ok || len(c.args) == 0 {
		return
	}
	at := h.toks[c.start]
	switch kind {
	case 1:
		if len(c.args) < 2 {
			return
		}
		chain := h.argChain(c.args[0])
		key := c.args[1].toks
		switch {
		case len(key) == 1 && key[0].IsStringLiteral():
			chain = append(chain, key[0].Value)
		case len(chain) == 1 && chain[0] == rootMark:
			chain = append(chain, h.computedKey(c.args[1].start-1, c.args[1].start+len(key)))
		default:
			return
		}
		if target := hookTarget(chain); target != "" {
			h.record(target, false, at, c.chain[0]+"."+c.chain[1])
		}
	case 2:
		if len(c.args) < 2 {
			return
		}
		chain := h.argChain(c.args[0])
		if len(chain) == 0 {
			return
		}
		for _, a := range c.args[1:] {
			if len(a.toks) == 0 || !isPunct(a.toks[0], "{") {
				continue
			}
			for _, e := range objectEntries(a.toks) {
				if target := hookTarget(append(chain[:len(chain):len(chain)], e.key)); target != "" {
					h.record(target, false, at, "Object.assign")
				}
			}
		}
	case 3:
		if target := hookTarget(h.argChain(c.args[0])); target != "" {
			h.record(target, false, at, "new Proxy")
		}
	}
}

// argChain reads an argument that is a plain member chain, such as
// globalThis or XMLHttpRequest.prototype, with a leading global root as
// rootMark. Anything else yields nil.
func (h *hookScanner) argChain(a span) []string {
	var chain []string
	for q, t := range a.toks {
		if q%2 == 1 {
			if !isMemberDot(t) {
				return nil
			}
			continue
		}
		if !isIdentLike(t) && !(t.Kind == lexer.TokenKeyword && q > 0) {
			return nil
		}
		chain = append(chain, t.Value)
	}
	if len(a.toks)%2 == 0 || len(chain) == 0 {
		return nil
	}
	if h.isRoot(chain[0], a.start) {
		chain[0] = rootMark
	}
	return chain
}
