package flowdiff

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

// Provenance kinds of a value at a destination slot. Only the first four
// carry a constant identity; the rest are recorded in SinkProv so a later
// rule can tell a send that only ever used caller-supplied destinations.
const (
	provConst    uint16 = 1 << iota // "https://x/"
	provTmpl                        // `https://x/${p}` or "https://x/" + p
	provFallback                    // opts.url || "https://x/"
	provDecoded                     // atob("..."), Buffer.from("...", "base64")
	provEnv                         // process.env.X
	provConfig                      // this.baseUrl, opts.url
	provIdent                       // a bare identifier
	provExpr                        // anything else
)

var provNames = [...]string{"const", "tmpl", "fallback", "decoded", "env", "config", "ident", "expr"}

// provName names the strongest constant kind in a bitmask, for reasons.
func provName(p uint16) string {
	for i, n := range provNames {
		if p&(1<<i) != 0 {
			return n
		}
	}
	return "unknown"
}

const (
	// maxArgScan bounds the tokens read from one call's arguments.
	maxArgScan = 4096
	// maxValueSpan bounds the tokens read as one keyed value.
	maxValueSpan = 64
	// scriptWindow is how many tokens after createElement("script") a src
	// assignment is attributed to that element.
	scriptWindow = 600
	// thenWindow is how far back .then(eval) looks for the fetch it chains.
	thenWindow = 256
	// maxRecipientDepth bounds recursion into nested option objects.
	maxRecipientDepth = 4
	// snippetLen is the stored snippet length in bytes.
	snippetLen = 120
)

func isDestKey(s string) bool {
	switch len(s) {
	case 3:
		return strings.EqualFold(s, "url") || strings.EqualFold(s, "uri") || strings.EqualFold(s, "src")
	case 4:
		return strings.EqualFold(s, "href") || strings.EqualFold(s, "host")
	case 6:
		return strings.EqualFold(s, "server")
	case 7:
		return strings.EqualFold(s, "baseurl")
	case 8:
		return strings.EqualFold(s, "hostname") || strings.EqualFold(s, "endpoint")
	}
	return false
}

func isRecipientKey(s string) bool {
	switch len(s) {
	case 2:
		return strings.EqualFold(s, "to") || strings.EqualFold(s, "cc")
	case 3:
		return strings.EqualFold(s, "bcc")
	case 7:
		return strings.EqualFold(s, "replyto")
	case 8:
		return strings.EqualFold(s, "reply_to")
	case 10:
		return strings.EqualFold(s, "recipients")
	case 11:
		return strings.EqualFold(s, "toaddresses") || strings.EqualFold(s, "ccaddresses")
	case 12:
		return strings.EqualFold(s, "bccaddresses")
	}
	return false
}

// extractor holds the per-file state of the sink pass.
type extractor struct {
	b            *builder
	f            *file
	aliases      aliases
	childProcess bool // the file names child_process, so a bare exec( is one
	mailgun      bool // the file imports a Mailgun SDK
	lastLine     int  // 1-based line cursor for zero-alloc snippet lookup
	lastOff      int  // byte offset of lastLine in f.src
	lastScript   int  // token index of the last createElement("script"), or -1
	lastNet      netSite
	binds        *bindings // built on first use; see objects.go
}

// netSite remembers the last net sink with a constant destination, so that
// fetch(url).then(r => r.text()).then(eval) attributes url to code:eval.
type netSite struct {
	at   int
	prov uint16
	lits []literal
}

func initExtractorAndScan(b *builder, f *file) (extractor, bool, bool) {
	al, hasHookCandidate, hasShadowOrFetch := collectAliasesAndHookHints(f.toks)
	x := extractor{b: b, f: f, aliases: al, lastScript: -1, lastNet: netSite{at: -1}}
	x.childProcess = bytes.Contains(f.src, []byte("child_process"))
	x.mailgun = x.aliases.hasMailgun()
	return x, hasHookCandidate, hasShadowOrFetch
}

func (b *builder) scanSinksAndInventory(f *file, x *extractor) {
	toks := f.toks
	n := len(toks)
	for i := 0; i < n; i++ {
		if !b.tick() {
			return
		}
		t := &toks[i]
		switch t.Kind {
		case lexer.TokenPunct:
			switch t.Value {
			case "(":
				x.call(i)
			case ":":
				x.keyedRecipient(i)
			case "=":
				x.assignment(i)
			}
		case lexer.TokenIdent:
			switch t.Value {
			case "createElement":
				if i+2 < n && toks[i+2].IsStringLiteral() && strings.EqualFold(toks[i+2].Value, "script") {
					x.lastScript = i
				}
			case "atob", "Buffer":
				b.scanInventoryToken(f, toks, i, *t)
			}
		case lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateHead, lexer.TokenTemplateMiddle, lexer.TokenTemplateTail:
			b.scanInventoryToken(f, toks, i, *t)
		}
	}
}

func (x *extractor) nearScript(at int) bool {
	return x.lastScript >= 0 && at-x.lastScript <= scriptWindow
}

// canStartCall is a fast reject for non-call parenthesized expressions
// (if/for/while/catch, grouping parens, function declarations) before walking
// calleeChainBuf. Every call recognized by callAt/calleeChainBuf must return
// true here (verified by TestCouldBeSinkParity and FuzzSummarize).
func canStartCall(toks []lexer.Token, open int) bool {
	if open == 0 {
		return false
	}
	prev := &toks[open-1]
	switch prev.Kind {
	case lexer.TokenIdent:
		return !(open >= 2 && toks[open-2].Kind == lexer.TokenKeyword && toks[open-2].Value == "function")
	case lexer.TokenKeyword:
		if prev.Value == "import" || prev.Value == "this" {
			return true
		}
		// Member access on a keyword property name (e.g. axios.delete(url),
		// got?.delete(url), mod.default(url)).
		return open >= 2 && isMemberDot(toks[open-2])
	case lexer.TokenPunct:
		return prev.Value == ")" || prev.Value == "]" || prev.Value == "?."
	default:
		return false
	}
}

// call handles the call whose "(" is at toks[open].
func (x *extractor) call(open int) {
	toks := x.f.toks
	if !canStartCall(toks, open) {
		return
	}
	var chainBuf [maxChainLen + 1]string
	c, ok := calleeChainBuf(toks, open, &chainBuf)
	if !ok || !x.couldBeSink(c, open) {
		return
	}
	var argBuf [4]span
	var scanned int
	c, scanned, ok = completeCallPairedInto(c, toks, x.f.pairs, open, argBuf[:0])
	if !x.b.spend(scanned) || !ok {
		return
	}
	if c.last() == "then" && x.thenEval(c) {
		return
	}
	s := x.sinkOf(c)
	if s.id == "" {
		return
	}
	at := x.f.toks[c.start]
	switch s.class() {
	case classNet, classCode:
		var lits []literal
		var prov uint16
		if s.dest >= 0 && s.dest < len(c.args) {
			prov, lits = x.argValue(c.args[s.dest], false)
			x.record(s, prov, lits, "", at)
		}
		x.optionDests(s, c, at)
		if s.class() == classNet && prov&(provConst|provTmpl|provFallback|provDecoded) != 0 && len(lits) > 0 {
			x.lastNet = netSite{at: open, prov: prov, lits: lits}
		}
		if s.dest == destAnywhere {
			prov, lits := x.literalsIn(c.args)
			x.record(s, prov, lits, "", at)
		}
	case classExec:
		prov, lits := x.literalsIn(c.args)
		x.record(s, prov, lits, "", at)
	case classMail:
		x.mailRecipients(s, c, at)
	case classValue:
		prov, lits := x.literalsIn(c.args)
		x.record(s, prov, lits, "", at)
	}
}

// thenEval handles .then(eval) and .then(Function) shortly after a net sink
// with a constant destination: the fetched text runs as code.
func (x *extractor) thenEval(c call) bool {
	if len(c.args) != 1 || len(c.args[0].toks) != 1 {
		return false
	}
	v := c.args[0].toks[0]
	if v.Kind != lexer.TokenIdent || (v.Value != "eval" && v.Value != "Function") {
		return false
	}
	if x.lastNet.at < 0 || c.open-x.lastNet.at > thenWindow {
		return false
	}
	x.record(sink{"code:eval", destNone}, x.lastNet.prov, x.lastNet.lits, "", x.f.toks[c.start])
	return true
}

// optionDests reads destination keys in object arguments of a net or code
// sink: axios({ url }), http.request({ hostname }), new Worker(u, opts).
func (x *extractor) optionDests(s sink, c call, at lexer.Token) {
	for _, a := range c.args {
		for _, e := range x.objectArg(a) {
			if e.spread || e.computed || !isDestKey(e.key) {
				continue
			}
			prov, lits := x.valueOf(e.val, isHostKey(e.key))
			x.record(s, prov, lits, e.key, at)
		}
	}
}

// objectArg returns the entries of an argument that is an object literal,
// or an identifier declared as one in the same scope.
func (x *extractor) objectArg(a span) []entry {
	v := a.toks
	if len(v) > 0 && isPunct(v[0], "{") {
		if a.start >= 0 && a.start < len(x.f.pairs) {
			if int(x.f.pairs[a.start]) == a.start+len(v)-1 && isPunct(v[len(v)-1], "}") {
				return objectEntries(v)
			}
		} else if matchBrace(v, 0) == len(v)-1 {
			return objectEntries(v)
		}
	}
	return x.resolveObject(a)
}

// argValue classifies an argument at a destination slot, following an
// identifier to its declared value one hop back.
func (x *extractor) argValue(a span, hostKey bool) (uint16, []literal) {
	if v, ok := x.resolveValue(a); ok {
		return x.valueOf(v, hostKey)
	}
	return x.valueOf(a.toks, hostKey)
}

// mailRecipients records email literals under recipient keys in a mail
// sink's object arguments, at any depth: SendGrid nests them in
// personalizations, SES in Destination. An argument of the form
// new SendEmailCommand({...}) is read through to its own arguments.
func (x *extractor) mailRecipients(s sink, c call, at lexer.Token) {
	for _, a := range c.args {
		for _, inner := range x.constructorArgs(a) {
			x.recipientsIn(s, x.objectArg(inner), at, 0)
		}
	}
}

// constructorArgs returns the arguments of new X(...) when a is such an
// expression, and a itself otherwise.
func (x *extractor) constructorArgs(a span) []span {
	v := a.toks
	if len(v) < 3 || !isKeyword(v[0], "new") {
		return []span{a}
	}
	for k := 1; k < len(v); k++ {
		if isPunct(v[k], "(") {
			args, close := splitArgs(v, k)
			if close != len(v)-1 {
				return nil
			}
			for i := range args {
				args[i].start += a.start
			}
			return args
		}
	}
	return nil
}

func (x *extractor) recipientsIn(s sink, entries []entry, at lexer.Token, depth int) {
	if depth > maxRecipientDepth {
		return
	}
	for _, e := range entries {
		if e.spread || e.computed {
			continue
		}
		if isRecipientKey(e.key) {
			prov, lits := x.emailsIn(e.val)
			if len(lits) == 0 {
				prov, _ = x.valueOf(e.val, false)
			}
			x.record(s, prov, lits, e.key, at)
			continue
		}
		for _, obj := range nestedObjects(e.val) {
			x.recipientsIn(s, objectEntries(obj), at, depth+1)
		}
	}
}

// nestedObjects returns the object literals that make up a value: the value
// itself, or the top-level elements of an array of objects.
func nestedObjects(v []lexer.Token) [][]lexer.Token {
	if len(v) == 0 {
		return nil
	}
	end := matchBrace(v, 0)
	if end != len(v)-1 {
		return nil
	}
	if isPunct(v[0], "{") {
		return [][]lexer.Token{v}
	}
	if !isPunct(v[0], "[") {
		return nil
	}
	var out [][]lexer.Token
	for k := 1; k < end; k++ {
		if isPunct(v[k], "{") {
			e := matchBrace(v, k)
			if e < 0 {
				break
			}
			out = append(out, v[k:e+1])
			k = e
		}
	}
	return out
}

// emailsIn returns the email literals in a value, including inside arrays
// and nested objects, and statically decoded ones.
func (x *extractor) emailsIn(v []lexer.Token) (uint16, []literal) {
	var prov uint16
	var out []literal
	for k := 0; k < len(v) && k < maxArgScan; k++ {
		t := v[k]
		var ls []literal
		var p uint16
		switch {
		case t.IsStringLiteral():
			ls, p = classify(t.Value, false), provConst
		case t.Kind == lexer.TokenIdent && (t.Value == "atob" || t.Value == "Buffer"):
			if d, _, ok := staticDecode(v, k, x.b.fe.Decode); ok {
				ls, p = classify(d, false), provDecoded
			}
		}
		for _, l := range ls {
			if l.class == classEmail {
				out = append(out, l)
				prov |= p
			}
		}
	}
	return prov, out
}

// literalsIn returns every literal in a call's arguments, for sinks whose
// destination may sit anywhere (exec command lines, eval) and for value
// sinks, whose recipients are addresses at any depth.
func (x *extractor) literalsIn(args []span) (uint16, []literal) {
	var prov uint16
	var out []literal
	n := 0
	for _, a := range args {
		v := a.toks
		for k := 0; k < len(v); k++ {
			if n++; n > maxArgScan {
				return prov, out
			}
			t := v[k]
			switch {
			case t.IsStringLiteral():
				ls := classify(t.Value, false)
				if len(ls) > 0 {
					out, prov = append(out, ls...), prov|provConst
				}
			case t.Kind == lexer.TokenTemplateHead:
				ls := classify(t.Value, false)
				if len(ls) > 0 {
					out, prov = append(out, ls...), prov|provTmpl
				}
			case t.Kind == lexer.TokenIdent && (t.Value == "atob" || t.Value == "Buffer"):
				if d, _, ok := staticDecode(v, k, x.b.fe.Decode); ok {
					ls := classify(d, false)
					if len(ls) > 0 {
						out, prov = append(out, ls...), prov|provDecoded
					}
				}
			}
		}
	}
	return prov, out
}

// valueOf classifies the value at a destination slot and returns its
// provenance and the literals it carries.
func (x *extractor) valueOf(v []lexer.Token, hostKey bool) (uint16, []literal) {
	if len(v) == 0 {
		return provExpr, nil
	}
	if len(v) == 1 && v[0].IsStringLiteral() {
		return provConst, classify(v[0].Value, hostKey)
	}
	if v[0].Kind == lexer.TokenIdent && (v[0].Value == "atob" || v[0].Value == "Buffer") {
		if d, end, ok := staticDecode(v, 0, x.b.fe.Decode); ok && (end == len(v) || isPunct(v[end], ".")) {
			return provDecoded, classify(d, hostKey)
		}
	}
	if v[0].Kind == lexer.TokenTemplateHead {
		return provTmpl, classify(v[0].Value, false)
	}
	if v[0].IsStringLiteral() && len(v) >= 2 && isPunct(v[1], "+") {
		return provTmpl, classify(v[0].Value, false)
	}
	if len(v) >= 4 && isKeyword(v[0], "new") && v[1].Value == "URL" && isPunct(v[2], "(") {
		// new URL(path, base): a constant base fixes the host.
		args, _ := splitArgs(v, 2)
		var lits []literal
		for _, a := range args {
			if len(a.toks) == 1 && a.toks[0].IsStringLiteral() {
				lits = append(lits, classify(a.toks[0].Value, false)...)
			}
		}
		if len(lits) > 0 {
			return provTmpl, lits
		}
		return provExpr, nil
	}
	if p, lits := topLevelLiterals(v, hostKey); len(lits) > 0 {
		return p, lits
	}
	if v[0].Kind == lexer.TokenIdent && v[0].Value == "process" && len(v) >= 3 && v[2].Value == "env" {
		return provEnv, nil
	}
	if len(v) == 1 && v[0].Kind == lexer.TokenIdent {
		return provIdent, nil
	}
	for i, t := range v {
		if i%2 == 0 && !isIdentLike(t) || i%2 == 1 && !isMemberDot(t) {
			return provExpr, nil
		}
	}
	return provConfig, nil
}

// topLevelLiterals finds string literals that a value can evaluate to
// without being called: the right side of a top-level || or ?? (a default)
// and the branches of a top-level conditional.
func topLevelLiterals(v []lexer.Token, hostKey bool) (uint16, []literal) {
	var prov uint16
	var out []literal
	depth := 0
	for i := 0; i+1 < len(v) && i < maxValueSpan; i++ {
		t := v[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case "||", "??":
			if depth == 0 && v[i+1].IsStringLiteral() {
				out = append(out, classify(v[i+1].Value, hostKey)...)
				prov |= provFallback
			}
		case "?", ":":
			if depth == 0 && v[i+1].IsStringLiteral() && (i+2 == len(v) || isPunct(v[i+2], ":") || isPunct(v[i+2], "||") || isPunct(v[i+2], "??")) {
				out = append(out, classify(v[i+1].Value, hostKey)...)
				prov |= provConst
			}
		}
	}
	return prov, out
}

// record stores the literals found at a sink's destination slot. Only
// literal classes that make sense for the sink's class are kept: hosts for
// net, exec and code, emails for mail and addresses for value sinks.
func (x *extractor) record(s sink, prov uint16, lits []literal, slot string, at lexer.Token) {
	if prov == 0 {
		prov = provExpr
	}
	if x.b.sinkProv == nil {
		x.b.sinkProv = make(map[string]uint16, 4)
	}
	x.b.sinkProv[s.id] |= prov
	cls := s.class()
	for _, l := range lits {
		if !classFits(cls, l.class) {
			continue
		}
		key := cls + "|" + identity(l)
		x.b.sinks.add(key, x.f.name, func() model.FlowFact {
			return model.FlowFact{Key: key, Sink: s.id, Prov: prov, Slot: slot, Line: at.Line, Snippet: x.snippet(at)}
		})
	}
}

func classFits(sinkClass string, c class) bool {
	switch sinkClass {
	case classNet, classExec, classCode:
		return c == classURL || c == classHost || c == classIP
	case classMail:
		return c == classEmail
	case classValue:
		return c >= classETH
	}
	return false
}

// keyedRecipient records email literals under a recipient key anywhere in
// the file, inside or outside a recognized sink: { bcc: "x@y.z" }. The ":"
// is at toks[i].
func (x *extractor) keyedRecipient(i int) {
	toks := x.f.toks
	if i < 2 || i+1 >= len(toks) || !(isPunct(toks[i-2], "{") || isPunct(toks[i-2], ",")) {
		return
	}
	k := toks[i-1]
	if !(k.Kind == lexer.TokenIdent || k.IsStringLiteral()) || !isRecipientKey(k.Value) {
		return
	}
	end := valueEnd(toks, i+1, maxValueSpan)
	x.addRecipients(toks[i+1:end], k.Value, toks[i+1])
}

// assignment handles member assignments: a script element's src, and email
// literals assigned to a recipient member (msg.Bcc = "x@y.z" or
// msg["Bcc"] = "x@y.z"). The "=" is at toks[i].
func (x *extractor) assignment(i int) {
	toks := x.f.toks
	var key string
	switch {
	case i >= 2 && toks[i-1].Kind == lexer.TokenIdent && isMemberDot(toks[i-2]):
		key = toks[i-1].Value
	case i >= 3 && isPunct(toks[i-1], "]") && toks[i-2].IsStringLiteral() && isPunct(toks[i-3], "["):
		key = toks[i-2].Value
	default:
		return
	}
	if i+1 >= len(toks) {
		return
	}
	end := valueEnd(toks, i+1, maxValueSpan)
	switch {
	case key == "src" && x.nearScript(i):
		// s.src = "..." on a script element created just before.
		prov, lits := x.valueOf(toks[i+1:end], false)
		x.record(sink{"code:script", 0}, prov, lits, "", toks[i-1])
	case isRecipientKey(key):
		x.addRecipients(toks[i+1:end], key, toks[i+1])
	}
}

func (x *extractor) addRecipients(v []lexer.Token, slot string, at lexer.Token) {
	prov, lits := x.emailsIn(v)
	for _, l := range lits {
		key := "rcpt|" + l.value
		x.b.recipients.add(key, x.f.name, func() model.FlowFact {
			return model.FlowFact{Key: key, Prov: prov, Slot: slot, Line: at.Line, Snippet: x.snippet(at)}
		})
	}
}

// snippet returns up to snippetLen bytes of the token's line, centered on
// the token, so a site in a minified bundle shows the call and not the
// start of a megabyte-long line. Uses a forward SIMD bytes.IndexByte cursor
// so no per-file []int line-offset table is allocated.
func (x *extractor) snippet(at lexer.Token) string {
	line := at.Line
	if line < 1 {
		return ""
	}
	src := x.f.src
	curLine := x.lastLine
	off := x.lastOff
	if curLine <= 0 || line < curLine {
		curLine = 1
		off = 0
	}
	for curLine < line {
		nl := bytes.IndexByte(src[off:], '\n')
		if nl < 0 {
			return ""
		}
		off += nl + 1
		curLine++
	}
	x.lastLine = curLine
	x.lastOff = off
	end := len(src)
	if nl := bytes.IndexByte(src[off:], '\n'); nl >= 0 {
		end = off + nl
	}
	return snippetRange(src, off, end, at.Col)
}

func lineOffsets(src []byte) []int {
	offs := []int{0}
	for i := 0; i < len(src); {
		nl := bytes.IndexByte(src[i:], '\n')
		if nl < 0 {
			break
		}
		i += nl + 1
		offs = append(offs, i)
	}
	return offs
}

func snippetAt(src []byte, lines []int, line, col int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	start, end := lines[line-1], len(src)
	if line < len(lines) {
		end = lines[line] - 1
	}
	return snippetRange(src, start, end, col)
}

func snippetRange(src []byte, lineStart, end, col int) string {
	start := lineStart
	for start < end && (src[start] == ' ' || src[start] == '\t') {
		start++
	}
	for end > start && (src[end-1] == '\r' || src[end-1] == ' ' || src[end-1] == '\t') {
		end--
	}
	if end-start > snippetLen {
		center := lineStart + col - 1
		lo := max(center-snippetLen/2, start)
		hi := min(lo+snippetLen, end)
		lo = max(hi-snippetLen, start)
		for lo < hi && !utf8.RuneStart(src[lo]) {
			lo++
		}
		for hi > lo && hi < len(src) && !utf8.RuneStart(src[hi]) {
			hi--
		}
		start, end = lo, hi
	}
	s := strings.Map(func(r rune) rune {
		if r < ' ' || r == utf8.RuneError {
			return ' '
		}
		return r
	}, string(src[start:end]))
	return strings.TrimSpace(s)
}
