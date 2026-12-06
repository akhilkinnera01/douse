package capability

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akhilkinnera01/douse/internal/lexer"
)

// Download-and-execute detection (DOWNLOAD_EXEC).
//
// A download-and-execute pattern is code that fetches content over the
// network and runs it as code: a response handed to eval, Function, vm,
// Module._compile or a shell, or a command line that pipes a downloader into
// an interpreter. It is the second stage of a dropper: it lets a small,
// innocent-looking release turn into anything once it runs. Network access
// and code execution are each common in real packages; the flow from one into
// the other is not, so it is reported as a capability of its own. These
// shapes stay quiet:
//
//   - a binary that is downloaded, written and run (esbuild, prisma,
//     puppeteer): it runs a program, not fetched script text;
//   - a fetched value used inside a larger command, such as a version in an
//     npm install command or the path of a downloaded tool: only a command
//     that is fetched text as a whole, or the inline code of an interpreter,
//     counts;
//   - eval of a literal next to a fetch: the fetched data has to reach the
//     sink;
//   - install instructions that print a curl | sh line: the text never runs.
//
// The flow analysis is intraprocedural and name based. It follows values
// through variables in scope, callback parameters of network calls and of
// promise chains on fetched values, promise executors, and the return values
// of named functions. It does not follow object properties. Its work is
// bounded per file, and a file whose analysis runs out of budget counts as a
// pattern (see untracedReason). Static command lines are read by the shell
// matcher in downloadshell.go.

type downloadExecFinding struct {
	line   int
	reason string
}

const maxDownloadExecFindings = 16

const (
	taintNone   uint8 = iota
	taintWeak         // derived from fetched content through an opaque call
	taintStrong       // fetched content itself, or a decoding of it
)

// downloadModules are HTTP client modules whose request methods return a
// response.
var downloadModules = map[string]bool{
	"undici": true, "axios": true, "node-fetch": true, "got": true, "superagent": true,
	"ky": true, "request": true, "needle": true, "cross-fetch": true, "isomorphic-fetch": true,
	"make-fetch-happen": true, "minipass-fetch": true, "phin": true, "ofetch": true,
}

// callableDownloadModules are download modules whose default export is itself
// a request function: axios(url), got(url), request(url, cb).
var callableDownloadModules = map[string]bool{
	"axios": true, "node-fetch": true, "got": true, "superagent": true, "ky": true,
	"request": true, "needle": true, "cross-fetch": true, "isomorphic-fetch": true,
	"make-fetch-happen": true, "minipass-fetch": true, "phin": true, "ofetch": true,
}

var downloadMethods = map[string]bool{
	"get": true, "request": true, "post": true, "put": true, "patch": true,
	"head": true, "delete": true, "del": true, "fetch": true, "stream": true,
}

// isDownloadMethod reports whether calling method on module mod returns, or
// calls back with, content received over the network.
func isDownloadMethod(mod, method string) bool {
	switch strings.TrimPrefix(mod, "node:") {
	case "http", "https":
		return method == "get" || method == "request"
	case "net", "tls":
		return method == "connect" || method == "createConnection"
	case "dns":
		return method == "resolveTxt"
	}
	return downloadModules[mod] && downloadMethods[method]
}

func isDownloadModuleName(mod string) bool {
	switch strings.TrimPrefix(mod, "node:") {
	case "http", "https", "net", "tls", "dns":
		return true
	}
	return downloadModules[mod]
}

var vmCodeExports = map[string]bool{
	"runInThisContext": true, "runInNewContext": true, "runInContext": true,
	"compileFunction": true, "Script": true, "SourceTextModule": true,
}

func isVMModule(mod string) bool { return mod == "vm" || mod == "node:vm" }

// How a command-running export takes its command.
const (
	execNone      = iota
	execShellLine // one shell command line: exec("curl ... | sh")
	execSpawn     // a program and its arguments: spawn("sh", ["-c", "..."])
	execTemplate  // a tagged template run by a shell: $`curl ... | sh`
)

func execExportKind(mod, export string) int {
	switch strings.TrimPrefix(mod, "node:") {
	case "child_process":
		switch export {
		case "exec", "execSync":
			return execShellLine
		case "spawn", "spawnSync", "execFile", "execFileSync":
			return execSpawn
		}
	case "execa":
		switch export {
		case "", "*", "default", "execa", "execaSync", "sync":
			return execSpawn
		case "execaCommand", "execaCommandSync", "command", "commandSync":
			return execShellLine
		case "$":
			return execTemplate
		}
	case "cross-spawn":
		switch export {
		case "", "*", "default", "spawn", "sync":
			return execSpawn
		}
	case "shelljs":
		if export == "exec" {
			return execShellLine
		}
	case "zx", "bun":
		if export == "$" {
			return execTemplate
		}
	}
	return execNone
}

func isExecModuleName(mod string) bool {
	switch strings.TrimPrefix(mod, "node:") {
	case "child_process", "execa", "cross-spawn", "shelljs", "zx", "zx/globals", "bun":
		return true
	}
	return false
}

// transparentCalls return their argument in another form (decoded, parsed,
// joined or converted), so fetched content stays fetched content through them.
var transparentCalls = map[string]bool{
	"concat": true, "from": true, "parse": true, "atob": true, "decodeURIComponent": true,
	"decodeURI": true, "unescape": true, "String": true, "decode": true, "update": true,
	"final": true, "gunzipSync": true, "inflateSync": true, "inflateRawSync": true,
	"unzipSync": true, "brotliDecompressSync": true, "decrypt": true, "decompress": true,
	"inflate": true, "gunzip": true, "toString": true,
}

// interopWrappers are the helpers transpilers wrap around require().
var interopWrappers = map[string]bool{
	"__importDefault": true, "__importStar": true, "_interopRequireDefault": true,
	"_interopRequireWildcard": true, "__toESM": true,
}

var tsParamModifiers = map[string]bool{
	"public": true, "private": true, "protected": true, "readonly": true, "override": true,
}

func isModuleObject(export string) bool {
	return export == "" || export == "*" || export == "default"
}

type dxBinding struct {
	name         string
	from, to     int // scope: token range in which the name refers to this binding
	declIdx      int // token index of the name where it is declared, or -1
	initFrom     int // initializer expression, or -1
	initTo       int
	key          string // property key the name is destructured from
	destructured bool
	module       string // module the binding refers to, if any
	export       string // export of module ("" or "*" or "default" for the module itself)
	fn           int    // function the binding is declared as or assigned, or -1
	static       string // static text of the initializer
	hasStatic    bool
	shellProc    string // interpreter of a spawned process reading its program from stdin
	taint        uint8
}

type dxFunc struct {
	start, end           int // tokens skipped as a whole when reading an expression
	paramsFrom, paramsTo int
	bodyFrom, bodyTo     int
	block                bool
	params               []int    // binding indices
	rets                 [][2]int // returned expressions of a block body
	argOf                int      // "(" of the call the function is passed to, or -1
	returns              uint8
}

type dxCall struct {
	open, close      int
	name             string // callee name, or method name of a member call
	calleeIdx        int
	member           bool
	recvFrom, recvTo int // receiver expression of a member call
	isNew            bool
}

type dxAssign struct {
	bind     int
	from, to int
}

// dxTaintMemo is what exprTaint found for a range of tokens.
type dxTaintMemo struct {
	level   uint8
	literal bool
}

type dxExecutor struct {
	open     int // "(" of new Promise(...)
	fn       int
	resolver int // binding of the executor's first parameter
}

type dxNameIndex struct {
	ids    []int // binding indices sorted by scope start
	parent []int // per entry, the entry of the innermost binding enclosing it, or -1
}

type dxPatName struct {
	idx int
	key string
}

const (
	dxFlagParamsOpen uint8 = 1 << iota
	dxFlagFuncBody
)

type dxAnalysis struct {
	toks           []lexer.Token
	match          []int32
	parent         []int32
	funcAt         []int32
	tokFlags       []uint8
	funcs          []dxFunc
	binds          []dxBinding
	order          []int // binding indices by declaration position
	names          map[string]*dxNameIndex
	calls          []dxCall
	assigns        []dxAssign
	executors      []dxExecutor
	promiseTaint   map[int]uint8
	requireAliases map[string]bool
	zxGlobals      bool
	ends           []int32 // exprEnd results by start token, -1 if unknown
	endScratch     []int32
	endSteps       int // tokens exprEnd has scanned, for tests
	budget         int
	exhausted      bool
	memo           map[uint64]dxTaintMemo // exprTaint results of the current pass of computeTaint
	findings       []downloadExecFinding
	seen           map[string]bool
}

// findDownloadExec reports the download-and-execute patterns in a lexed file.
// Results are in token order and depend only on the tokens.
func findDownloadExec(tokens []lexer.Token) []downloadExecFinding {
	net, exec, sink := scanDownloadExecCandidates(tokens)
	return findDownloadExecWithCandidates(tokens, net, exec, sink)
}

func findDownloadExecWithCandidates(tokens []lexer.Token, net, exec, sink bool) []downloadExecFinding {
	runFlow := net && (sink || exec)
	if !exec && !runFlow {
		return nil
	}
	a := newDXAnalysisMode(tokens, runFlow)
	a.run(exec, runFlow)
	return a.findings
}

// untracedReason is the finding for a file whose flow analysis ran out of
// budget. Such a file both fetches content and can run code, and what it does
// between the two was not followed to the end, so it counts as a
// download-and-execute pattern: padding a dropper with code that is costly to
// analyze must not hide it.
const untracedReason = "fetches content and runs code, but the flow between them is too costly to trace; counted as download-and-execute"

// run checks static commands when the file can run commands, and follows
// fetched content into code sinks when it also fetches content.
func (a *dxAnalysis) run(exec, runFlow bool) {
	if exec {
		a.findShellCommands()
	}
	if !runFlow {
		return
	}
	a.computeTaint()
	a.findFlows()
	if a.exhausted {
		a.add(a.networkLine(), untracedReason)
	}
}

// networkLine returns the line of the first fetch or network module in the
// file.
func (a *dxAnalysis) networkLine() int {
	for i, t := range a.toks {
		switch {
		case t.Kind == lexer.TokenIdent && t.Value == "fetch",
			t.Kind == lexer.TokenString && isModuleSpecifierAt(a.toks, i) && isDownloadModuleName(t.Value):
			return t.Line
		}
	}
	return 1
}

// scanDownloadExecCandidates is a cheap first pass: a file with no network
// module, no fetch and no exec module cannot hold a pattern.
func scanDownloadExecCandidates(tokens []lexer.Token) (net, exec, sink bool) {
	for i, t := range tokens {
		switch t.Kind {
		case lexer.TokenIdent:
			switch t.Value {
			case "fetch":
				net = true
			case "eval", "Function", "_compile", "runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script":
				sink = true
			case "$":
				if i+1 < len(tokens) && (tokens[i+1].Kind == lexer.TokenTemplate || tokens[i+1].Kind == lexer.TokenTemplateHead) {
					exec = true
				}
			}
		case lexer.TokenKeyword:
			if t.Value == "import" && i+1 < len(tokens) && tokens[i+1].Value == "(" {
				sink = true
			}
		case lexer.TokenString:
			if isModuleSpecifierAt(tokens, i) {
				if isDownloadModuleName(t.Value) {
					net = true
				}
				if isExecModuleName(t.Value) {
					exec = true
				}
			}
		}
	}
	return net, exec, sink
}

func isModuleSpecifierAt(tokens []lexer.Token, i int) bool {
	if i == 0 {
		return false
	}
	p := tokens[i-1]
	switch {
	case p.Kind == lexer.TokenIdent && p.Value == "from", p.Kind == lexer.TokenKeyword && p.Value == "import":
		return true
	case p.Kind == lexer.TokenPunct && p.Value == "(" && i >= 2:
		q := tokens[i-2]
		return q.Kind == lexer.TokenIdent ||
			(q.Kind == lexer.TokenKeyword && q.Value == "import") ||
			(q.Kind == lexer.TokenPunct && q.Value == ")")
	}
	return false
}

func newDXAnalysis(tokens []lexer.Token) *dxAnalysis {
	return newDXAnalysisMode(tokens, true)
}

func newDXAnalysisMode(tokens []lexer.Token, runFlow bool) *dxAnalysis {
	a := &dxAnalysis{
		toks:           tokens,
		budget:         32*len(tokens) + 100000,
		requireAliases: collectRequireAliases(tokens),
	}
	if runFlow {
		a.promiseTaint = map[int]uint8{}
	}
	a.matchBrackets()
	a.findFunctions()
	a.collectBindings()
	a.indexBindings()
	a.collectCalls()
	if runFlow {
		a.collectAssignments()
	}
	a.annotateBindings()
	if runFlow {
		a.linkCallbacks()
	}
	return a
}

func (a *dxAnalysis) add(line int, reason string) {
	key := fmt.Sprintf("%d\x00%s", line, reason)
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[key] || len(a.findings) >= maxDownloadExecFindings {
		return
	}
	a.seen[key] = true
	a.findings = append(a.findings, downloadExecFinding{line: line, reason: reason})
}

// matchBrackets pairs (), [] and {} tokens and records, for every token, the
// innermost open bracket around it.
func (a *dxAnalysis) matchBrackets() {
	n := len(a.toks)
	a.match = make([]int32, n)
	a.parent = make([]int32, n)
	stack := make([]int32, 0, 64)
	for i := 0; i < n; i++ {
		a.match[i] = -1
		top := int32(-1)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		a.parent[i] = top
		t := a.toks[i]
		if t.Kind != lexer.TokenPunct {
			continue
		}
		switch t.Value {
		case "(", "[", "{":
			stack = append(stack, int32(i))
		case ")", "]", "}":
			if top >= 0 && bracketsPair(a.toks[top].Value, t.Value) {
				a.match[top] = int32(i)
				a.match[i] = top
				a.parent[i] = a.parent[top]
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func bracketsPair(open, close string) bool {
	return (open == "(" && close == ")") || (open == "[" && close == "]") || (open == "{" && close == "}")
}

func (a *dxAnalysis) matchOf(i int) int {
	if i < 0 || i >= len(a.match) {
		return -1
	}
	return int(a.match[i])
}

// endsValue reports whether a token can end an expression statement.
func endsValue(t lexer.Token) bool {
	switch t.Kind {
	case lexer.TokenIdent, lexer.TokenNumber, lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateTail, lexer.TokenRegex:
		return true
	case lexer.TokenKeyword:
		switch t.Value {
		case "this", "true", "false", "null", "super":
			return true
		}
	case lexer.TokenPunct:
		switch t.Value {
		case ")", "]", "}", "++", "--":
			return true
		}
	}
	return false
}

// startsStatement reports whether a token on a new line starts a new
// statement after a complete expression (automatic semicolon insertion).
func startsStatement(t lexer.Token) bool {
	switch t.Kind {
	case lexer.TokenIdent, lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateHead, lexer.TokenNumber:
		return true
	case lexer.TokenKeyword:
		switch t.Value {
		case "in", "instanceof", "of":
			return false
		}
		return true
	case lexer.TokenPunct:
		switch t.Value {
		case "!", "~", "++", "--":
			return true
		}
	}
	return false
}

// exprEnd returns the index just past the expression starting at from: the
// next top-level ",", ";", unmatched closing bracket, or statement boundary.
//
// Expressions nest: in a = b = c or x => y => z, the expression at b ends
// where the one at a does. A scan from from that passes a token at template
// depth 0 without stopping there has reached the state a scan from that token
// starts in, so both end at the same index. Every such token is remembered
// with the result and a later scan stops at the first remembered one it
// reaches, so the scans of a file visit each token about once in all,
// however deeply its expressions nest.
func (a *dxAnalysis) exprEnd(from int) int {
	t := a.toks
	if from >= len(t) {
		return len(t)
	}
	if a.ends == nil {
		a.ends = make([]int32, len(t))
		for i := range a.ends {
			a.ends[i] = -1
		}
	}
	if e := a.ends[from]; e >= 0 {
		return int(e)
	}
	visited := a.endScratch[:0]
	end := len(t)
	tdepth := 0
scan:
	for j := from; j < len(t); j++ {
		a.endSteps++
		tok := t[j]
		if tdepth == 0 {
			if j > from {
				if tok.Line > t[j-1].Line && endsValue(t[j-1]) && startsStatement(tok) {
					end = j
					break scan
				}
				if e := a.ends[j]; e >= 0 {
					end = int(e)
					break scan
				}
			}
			visited = append(visited, int32(j))
		}
		switch tok.Kind {
		case lexer.TokenTemplateHead:
			tdepth++
		case lexer.TokenTemplateTail:
			if tdepth > 0 {
				tdepth--
			}
		case lexer.TokenPunct:
			switch tok.Value {
			case "(", "[", "{":
				m := a.matchOf(j)
				if m < 0 {
					end = len(t)
					break scan
				}
				j = m
			case ")", "]", "}":
				end = j
				break scan
			case ",", ";":
				if tdepth == 0 {
					end = j
					break scan
				}
			}
		}
	}
	for _, v := range visited {
		a.ends[v] = int32(end)
	}
	a.endScratch = visited
	return end
}

// skipType skips a TypeScript type annotation and returns the index of the
// token after it.
func (a *dxAnalysis) skipType(from int) int {
	t := a.toks
	angle := 0
	for j := from; j < len(t); j++ {
		tok := t[j]
		if j > from && angle == 0 && tok.Line > t[j-1].Line && endsValue(t[j-1]) && startsStatement(tok) {
			return j
		}
		if tok.Kind != lexer.TokenPunct {
			continue
		}
		switch tok.Value {
		case "(", "[", "{":
			m := a.matchOf(j)
			if m < 0 {
				return len(t)
			}
			j = m
		case ")", "]", "}", ",", ";", "=":
			if angle == 0 {
				return j
			}
		case "<":
			angle++
		case ">", ">>", ">>>":
			angle -= len(tok.Value)
			if angle < 0 {
				angle = 0
			}
		}
	}
	return len(t)
}

// findFunctions records function expressions, declarations, arrows and
// method definitions.
func (a *dxAnalysis) findFunctions() {
	t := a.toks
	n := len(t)
	a.tokFlags = make([]uint8, n)
	found := make([]dxFunc, 0, n/64+16)
	for i := 0; i < n; i++ {
		tok := t[i]
		switch {
		case tok.Kind == lexer.TokenKeyword && tok.Value == "function":
			j := i + 1
			if j < n && t[j].Value == "*" {
				j++
			}
			if j < n && t[j].Kind == lexer.TokenIdent {
				j++
			}
			if j >= n || t[j].Value != "(" {
				continue
			}
			pc := a.matchOf(j)
			if pc < 0 {
				continue
			}
			k := a.bodyStart(pc + 1)
			if k < 0 {
				continue
			}
			start := i
			if i > 0 && t[i-1].Kind == lexer.TokenIdent && t[i-1].Value == "async" {
				start = i - 1
			}
			end := a.matchOf(k) + 1
			found = append(found, dxFunc{start: start, end: end, paramsFrom: j, paramsTo: pc + 1, bodyFrom: k, bodyTo: end, block: true})
		case tok.Kind == lexer.TokenPunct && tok.Value == "=>":
			pf := a.arrowParams(i)
			if pf < 0 {
				continue
			}
			start := pf
			if pf > 0 && t[pf-1].Kind == lexer.TokenIdent && t[pf-1].Value == "async" {
				start = pf - 1
			}
			f := dxFunc{start: start, paramsFrom: pf, paramsTo: i}
			if i+1 < n && t[i+1].Value == "{" && a.matchOf(i+1) > i {
				f.bodyFrom, f.bodyTo, f.block = i+1, a.matchOf(i+1)+1, true
			} else {
				f.bodyFrom, f.bodyTo = i+1, a.exprEnd(i+1)
			}
			f.end = f.bodyTo
			found = append(found, f)
		case tok.Kind == lexer.TokenIdent && i+1 < n && t[i+1].Value == "(" && a.isMethodHead(i):
			pc := a.matchOf(i + 1)
			k := a.bodyStart(pc + 1)
			if k < 0 {
				continue
			}
			end := a.matchOf(k) + 1
			found = append(found, dxFunc{start: i, end: end, paramsFrom: i + 1, paramsTo: pc + 1, bodyFrom: k, bodyTo: end, block: true})
		}
	}
	sort.SliceStable(found, func(p, q int) bool {
		if found[p].start != found[q].start {
			return found[p].start < found[q].start
		}
		return found[p].end > found[q].end
	})
	a.funcAt = make([]int32, n)
	for i := range a.funcAt {
		a.funcAt[i] = -1
	}
	a.funcs = found[:0]
	for _, f := range found {
		if f.end <= f.start || a.funcAt[f.start] >= 0 {
			continue
		}
		f.argOf = -1
		a.funcAt[f.start] = int32(len(a.funcs))
		if t[f.paramsFrom].Value == "(" {
			a.tokFlags[f.paramsFrom] |= dxFlagParamsOpen
		}
		if f.block {
			a.tokFlags[f.bodyFrom] |= dxFlagFuncBody
		}
		a.funcs = append(a.funcs, f)
	}
}

// bodyStart returns the "{" opening a function body at or after k, past a
// TypeScript return type, or -1.
func (a *dxAnalysis) bodyStart(k int) int {
	t := a.toks
	if k >= len(t) {
		return -1
	}
	if t[k].Value == "{" {
		if a.matchOf(k) > k {
			return k
		}
		return -1
	}
	if t[k].Value != ":" {
		return -1
	}
	for j := k + 1; j < len(t) && j < k+128; j++ {
		switch t[j].Value {
		case "{":
			if a.matchOf(j) > j {
				return j
			}
			return -1
		case "(", "[":
			m := a.matchOf(j)
			if m < 0 {
				return -1
			}
			j = m
		case ";", "=>", "=":
			return -1
		}
	}
	return -1
}

// arrowParams returns the first token of the parameters of the arrow at
// index arrow, or -1.
func (a *dxAnalysis) arrowParams(arrow int) int {
	t := a.toks
	if arrow == 0 {
		return -1
	}
	p := arrow - 1
	if t[p].Value == ")" {
		return a.matchOf(p)
	}
	if t[p].Kind == lexer.TokenIdent && !(p > 0 && t[p-1].Value == ":") {
		return p
	}
	// TypeScript return type: (a: T): R => ...
	for k := p; k > 0 && k > arrow-64; k-- {
		if t[k].Value == ")" && k+1 < arrow && t[k+1].Value == ":" {
			return a.matchOf(k)
		}
		if t[k].Value == ";" || t[k].Value == "{" || t[k].Value == "}" {
			break
		}
	}
	return -1
}

// isMethodHead reports whether the identifier at i starts a method
// definition: name(params) { body } in a class or object literal.
func (a *dxAnalysis) isMethodHead(i int) bool {
	t := a.toks
	if i == 0 {
		return false
	}
	prev := t[i-1]
	ok := false
	switch prev.Kind {
	case lexer.TokenPunct:
		switch prev.Value {
		case "{", ",", ";", "}", "*":
			ok = true
		}
	case lexer.TokenIdent:
		switch prev.Value {
		case "async", "get", "set", "static", "public", "private", "protected", "override":
			ok = true
		}
	}
	if !ok {
		return false
	}
	pc := a.matchOf(i + 1)
	return pc > 0 && pc+1 < len(t) && (t[pc+1].Value == "{" || t[pc+1].Value == ":")
}

func (a *dxAnalysis) addBinding(name string, declIdx, from, to, initFrom, initTo int) int {
	a.binds = append(a.binds, dxBinding{name: name, declIdx: declIdx, from: from, to: to, initFrom: initFrom, initTo: initTo, fn: -1})
	return len(a.binds) - 1
}

// collectBindings records parameters, declarations, imports and catch
// parameters with their scopes.
func (a *dxAnalysis) collectBindings() {
	t := a.toks
	n := len(t)
	initBinds := len(a.funcs)*2 + n/32 + 16
	if initBinds > n+16 {
		initBinds = n + 16
	}
	a.binds = make([]dxBinding, 0, initBinds)
	for fi := range a.funcs {
		f := &a.funcs[fi]
		for _, p := range a.paramNames(f.paramsFrom, f.paramsTo) {
			f.params = append(f.params, a.addBinding(t[p.idx].Value, p.idx, f.paramsFrom, f.bodyTo, -1, -1))
		}
		// function NAME() {} declares NAME in the enclosing block.
		kw := f.start
		if t[kw].Kind == lexer.TokenIdent && t[kw].Value == "async" {
			kw++
		}
		if t[kw].Kind != lexer.TokenKeyword || t[kw].Value != "function" {
			continue
		}
		nm := kw + 1
		if nm < n && t[nm].Value == "*" {
			nm++
		}
		if nm >= n || t[nm].Kind != lexer.TokenIdent || !a.statementStart(f.start) {
			continue
		}
		from, to := 0, n
		if q := int(a.parent[f.start]); q >= 0 && t[q].Value == "{" {
			from, to = q, a.matchOf(q)+1
		}
		b := a.addBinding(t[nm].Value, nm, from, to, -1, -1)
		a.binds[b].fn = fi
	}
	for i := 0; i < n; i++ {
		tok := t[i]
		if tok.Kind != lexer.TokenKeyword {
			continue
		}
		switch tok.Value {
		case "const", "let", "var":
			a.collectDeclarators(i)
		case "import":
			a.collectImport(i)
		case "catch":
			if i+3 < n && t[i+1].Value == "(" && t[i+2].Kind == lexer.TokenIdent && t[i+3].Value == ")" && i+4 < n && t[i+4].Value == "{" {
				a.addBinding(t[i+2].Value, i+2, i+1, a.matchOf(i+4)+1, -1, -1)
			}
		}
	}
}

// statementStart reports whether a token at i starts a statement, which
// tells a function declaration from a function expression.
func (a *dxAnalysis) statementStart(i int) bool {
	if i == 0 {
		return true
	}
	t := a.toks
	p := t[i-1]
	switch p.Kind {
	case lexer.TokenPunct:
		switch p.Value {
		case ";", "{", "}":
			return true
		}
	case lexer.TokenKeyword:
		return p.Value == "export" || p.Value == "default"
	}
	return p.Line < t[i].Line && endsValue(p)
}

func (a *dxAnalysis) collectDeclarators(kw int) {
	t := a.toks
	n := len(t)
	isVar := t[kw].Value == "var"
	scopeFrom, scopeTo := a.declScope(kw, isVar)
	j := kw + 1
	for j < n {
		patFrom := j
		var patTo int
		switch {
		case t[j].Kind == lexer.TokenIdent:
			patTo = j + 1
		case (t[j].Value == "{" || t[j].Value == "[") && a.matchOf(j) > j:
			patTo = a.matchOf(j) + 1
		default:
			return
		}
		k := patTo
		if k < n && t[k].Value == "!" {
			k++
		}
		if k < n && t[k].Value == ":" {
			k = a.skipType(k + 1)
		}
		initFrom, initTo := -1, -1
		if k < n && (t[k].Value == "=" || t[k].Value == "of" || t[k].Value == "in") {
			initFrom = k + 1
			initTo = a.exprEnd(initFrom)
			k = initTo
		}
		for _, p := range a.patternNames(patFrom, patTo, nil, 0) {
			from := p.idx
			if isVar {
				from = scopeFrom
			}
			b := a.addBinding(t[p.idx].Value, p.idx, from, scopeTo, initFrom, initTo)
			a.binds[b].key = p.key
			a.binds[b].destructured = patTo-patFrom > 1
		}
		if k < n && t[k].Value == "," {
			j = k + 1
			continue
		}
		return
	}
}

// declScope returns the scope of a declaration: the enclosing block for let
// and const, the enclosing function body for var.
func (a *dxAnalysis) declScope(kw int, isVar bool) (int, int) {
	n := len(a.toks)
	for q := int(a.parent[kw]); q >= 0; q = int(a.parent[q]) {
		if a.toks[q].Value != "{" || (isVar && a.tokFlags[q]&dxFlagFuncBody == 0) {
			continue
		}
		if m := a.matchOf(q); m >= 0 {
			return q, m + 1
		}
		return q, n
	}
	return 0, n
}

func (a *dxAnalysis) collectImport(i int) {
	t := a.toks
	n := len(t)
	j := i + 1
	if j >= n || t[j].Value == "(" || t[j].Value == "." {
		return
	}
	if t[j].IsStringLiteral() {
		if t[j].Value == "zx/globals" {
			a.zxGlobals = true
		}
		return
	}
	if t[j].Kind == lexer.TokenIdent && t[j].Value == "type" && j+1 < n && t[j+1].Value != "from" && t[j+1].Value != "," {
		return // type-only import
	}
	end := -1
	for k := j; k < n && k < j+256; k++ {
		if t[k].Value == ";" {
			break
		}
		if t[k].Kind == lexer.TokenIdent && t[k].Value == "from" && k+1 < n && t[k+1].IsStringLiteral() {
			end = k
			break
		}
	}
	if end < 0 {
		return
	}
	mod := t[end+1].Value
	bind := func(idx int, export string) {
		b := a.addBinding(t[idx].Value, idx, 0, n, -1, -1)
		a.binds[b].module = mod
		a.binds[b].export = export
	}
	for k := j; k < end; k++ {
		switch {
		case k == j && t[k].Kind == lexer.TokenIdent:
			bind(k, "default")
		case t[k].Value == "*" && k+2 < end && t[k+1].Value == "as" && t[k+2].Kind == lexer.TokenIdent:
			bind(k+2, "*")
			k += 2
		case t[k].Value == "{":
			m := a.matchOf(k)
			if m < 0 || m > end {
				return
			}
			for s := k + 1; s < m; s++ {
				if t[s].Value == "," {
					continue
				}
				if t[s].Kind == lexer.TokenIdent && t[s].Value == "type" && s+1 < m && t[s+1].Kind == lexer.TokenIdent && t[s+1].Value != "as" {
					continue
				}
				if s+2 < m && t[s+1].Kind == lexer.TokenIdent && t[s+1].Value == "as" && t[s+2].Kind == lexer.TokenIdent {
					bind(s+2, t[s].Value)
					s += 2
					continue
				}
				if t[s].Kind == lexer.TokenIdent {
					bind(s, t[s].Value)
				}
			}
			k = m
		}
	}
}

// paramNames returns the parameter names of a function.
func (a *dxAnalysis) paramNames(from, to int) []dxPatName {
	t := a.toks
	if t[from].Kind == lexer.TokenIdent {
		return []dxPatName{{idx: from}}
	}
	close := a.matchOf(from)
	if t[from].Value != "(" || close < 0 {
		return nil
	}
	var out []dxPatName
	for _, it := range a.listItems(from, close) {
		out = a.elementNames(it[0], it[1], out, 0)
	}
	return out
}

// elementNames returns the names bound by one element of a parameter list,
// an array pattern or an object pattern value.
func (a *dxAnalysis) elementNames(from, to int, out []dxPatName, depth int) []dxPatName {
	t := a.toks
	i := from
	if i < to && t[i].Value == "..." {
		i++
	}
	for i+1 < to && t[i].Kind == lexer.TokenIdent && tsParamModifiers[t[i].Value] &&
		(t[i+1].Kind == lexer.TokenIdent || t[i+1].Value == "{" || t[i+1].Value == "[") {
		i++
	}
	if i >= to {
		return out
	}
	switch {
	case t[i].Kind == lexer.TokenIdent:
		return append(out, dxPatName{idx: i})
	case (t[i].Value == "{" || t[i].Value == "[") && depth < 16:
		if m := a.matchOf(i); m > i && m < to {
			return a.patternNames(i, m+1, out, depth+1)
		}
	}
	return out
}

// patternNames returns the names bound by a binding pattern in [from, to),
// with the property key each name is destructured from.
func (a *dxAnalysis) patternNames(from, to int, out []dxPatName, depth int) []dxPatName {
	t := a.toks
	if to-from == 1 {
		if t[from].Kind == lexer.TokenIdent {
			out = append(out, dxPatName{idx: from})
		}
		return out
	}
	open := t[from].Value
	for _, it := range a.listItems(from, to-1) {
		s, e := it[0], it[1]
		if s >= e {
			continue
		}
		if open == "[" || t[s].Value == "..." {
			out = a.elementNames(s, e, out, depth)
			continue
		}
		k := s
		key := ""
		if t[k].Value == "[" {
			m := a.matchOf(k)
			if m < k || m >= e {
				continue
			}
			k = m + 1
		} else {
			if t[k].Kind == lexer.TokenIdent || t[k].Kind == lexer.TokenString || t[k].Kind == lexer.TokenKeyword {
				key = t[k].Value
			}
			k++
		}
		if k < e && t[k].Value == ":" {
			before := len(out)
			out = a.elementNames(k+1, e, out, depth)
			if len(out) == before+1 && t[k+1].Kind == lexer.TokenIdent {
				out[before].key = key
			}
			continue
		}
		if t[s].Kind == lexer.TokenIdent {
			out = append(out, dxPatName{idx: s, key: t[s].Value})
		}
	}
	return out
}

// listItems splits the tokens between brackets open and close at top-level
// commas.
func (a *dxAnalysis) listItems(open, close int) [][2]int {
	var out [][2]int
	start := open + 1
	for i := open + 1; i < close; i++ {
		tok := a.toks[i]
		if tok.Kind != lexer.TokenPunct {
			continue
		}
		switch tok.Value {
		case "(", "[", "{":
			if m := a.matchOf(i); m > i && m < close {
				i = m
			}
		case ",":
			out = append(out, [2]int{start, i})
			start = i + 1
		}
	}
	if start < close {
		out = append(out, [2]int{start, close})
	}
	return out
}

// indexBindings builds, per name, the bindings sorted by scope with the
// innermost enclosing binding of each, for scope-aware name resolution.
// Backing slices are carved from flat arenas to avoid O(distinct names) small
// heap allocations on large bundles.
func (a *dxAnalysis) indexBindings() {
	nb := len(a.binds)
	counts := make(map[string]int, nb/2+1)
	for i := range a.binds {
		counts[a.binds[i].name]++
	}
	a.names = make(map[string]*dxNameIndex, len(counts))
	arena := make([]dxNameIndex, len(counts))
	idsArena := make([]int, nb)
	parentArena := make([]int, nb)
	slot := 0
	off := 0
	for name, cnt := range counts {
		ix := &arena[slot]
		ix.ids = idsArena[off : off : off+cnt]
		ix.parent = parentArena[off : off+cnt : off+cnt]
		a.names[name] = ix
		slot++
		off += cnt
	}
	for i := range a.binds {
		ix := a.names[a.binds[i].name]
		ix.ids = append(ix.ids, i)
	}
	var stack []int
	for i := range arena {
		ix := &arena[i]
		if len(ix.ids) == 1 {
			ix.parent[0] = -1
			continue
		}
		sort.SliceStable(ix.ids, func(p, q int) bool {
			bp, bq := &a.binds[ix.ids[p]], &a.binds[ix.ids[q]]
			if bp.from != bq.from {
				return bp.from < bq.from
			}
			if bp.to != bq.to {
				return bp.to > bq.to
			}
			return ix.ids[p] < ix.ids[q]
		})
		stack = stack[:0]
		for k, id := range ix.ids {
			b := &a.binds[id]
			for len(stack) > 0 {
				top := &a.binds[ix.ids[stack[len(stack)-1]]]
				if top.from <= b.from && b.to <= top.to {
					break
				}
				stack = stack[:len(stack)-1]
			}
			ix.parent[k] = -1
			if len(stack) > 0 {
				ix.parent[k] = stack[len(stack)-1]
			}
			stack = append(stack, k)
		}
	}
	a.order = make([]int, nb)
	for i := range a.order {
		a.order[i] = i
	}
	sort.SliceStable(a.order, func(p, q int) bool { return a.binds[a.order[p]].declIdx < a.binds[a.order[q]].declIdx })
}

// resolve returns the binding a name at token pos refers to, or -1 for a
// global.
func (a *dxAnalysis) resolve(name string, pos int) int {
	ix := a.names[name]
	if ix == nil {
		return -1
	}
	k := sort.Search(len(ix.ids), func(q int) bool { return a.binds[ix.ids[q]].from > pos }) - 1
	for k >= 0 {
		if a.binds[ix.ids[k]].to > pos {
			return ix.ids[k]
		}
		k = ix.parent[k]
	}
	return -1
}

// collectCalls records every call site in token order.
func (a *dxAnalysis) collectCalls() {
	a.calls = make([]dxCall, 0, len(a.toks)/16+16)
	for i, tok := range a.toks {
		if tok.Kind == lexer.TokenPunct && tok.Value == "(" {
			if c, ok := a.callAt(i); ok {
				a.calls = append(a.calls, c)
			}
		}
	}
}

func (a *dxAnalysis) callAtOpen(p int) *dxCall {
	k := sort.Search(len(a.calls), func(q int) bool { return a.calls[q].open >= p })
	if k < len(a.calls) && a.calls[k].open == p {
		return &a.calls[k]
	}
	return nil
}

// callAt describes the call whose argument list opens at p.
func (a *dxAnalysis) callAt(p int) (dxCall, bool) {
	t := a.toks
	if p == 0 || a.tokFlags[p]&dxFlagParamsOpen != 0 {
		return dxCall{}, false
	}
	cl := a.matchOf(p)
	if cl < 0 {
		return dxCall{}, false
	}
	c := dxCall{open: p, close: cl}
	k := p - 1
	if t[k].Value == ">" {
		if g := a.genericStart(k); g > 0 {
			k = g - 1
		}
	}
	prev := t[k]
	switch {
	case prev.Kind == lexer.TokenIdent || (prev.Kind == lexer.TokenKeyword && prev.Value == "import"):
		c.name, c.calleeIdx = prev.Value, k
		if k > 0 && (t[k-1].Value == "." || t[k-1].Value == "?.") {
			c.member = true
			c.recvTo = k - 1
			c.recvFrom = a.receiverStart(k - 1)
			if c.recvFrom < 0 {
				return dxCall{}, false
			}
			c.isNew = c.recvFrom > 0 && t[c.recvFrom-1].Kind == lexer.TokenKeyword && t[c.recvFrom-1].Value == "new"
		} else {
			c.isNew = k > 0 && t[k-1].Kind == lexer.TokenKeyword && t[k-1].Value == "new"
		}
		return c, true
	case prev.Value == ")":
		// (0, eval)(...) and the (0, mod.fn)(...) form transpilers emit.
		o := a.matchOf(k)
		if o < 0 || o+3 >= k || t[o+1].Kind != lexer.TokenNumber || t[o+2].Value != "," || t[o+3].Kind != lexer.TokenIdent {
			return dxCall{}, false
		}
		switch {
		case o+4 == k:
			c.name, c.calleeIdx = t[o+3].Value, o+3
			return c, true
		case o+6 == k && t[o+4].Value == "." && t[o+5].Kind == lexer.TokenIdent:
			c.name, c.calleeIdx, c.member, c.recvFrom, c.recvTo = t[o+5].Value, o+5, true, o+3, o+4
			return c, true
		}
	}
	return dxCall{}, false
}

// genericStart returns the "<" opening the TypeScript type arguments that end
// at gt, when an identifier precedes it, or -1.
func (a *dxAnalysis) genericStart(gt int) int {
	t := a.toks
	depth := 0
	for k := gt; k > 0 && k > gt-64; k-- {
		switch t[k].Value {
		case ">":
			depth++
		case ">>":
			depth += 2
		case "<":
			depth--
			if depth == 0 {
				if t[k-1].Kind == lexer.TokenIdent {
					return k
				}
				return -1
			}
		case ";", "=", "{", "}":
			return -1
		}
	}
	return -1
}

// receiverStart returns the first token of the receiver expression that ends
// just before the "." at dot, or -1.
func (a *dxAnalysis) receiverStart(dot int) int {
	t := a.toks
	j := dot - 1
	for steps := 0; j >= 0 && steps < 512; steps++ {
		tok := t[j]
		switch {
		case tok.Value == ")" || tok.Value == "]":
			o := a.matchOf(j)
			if o < 0 {
				return -1
			}
			if o > 0 && (t[o-1].Kind == lexer.TokenIdent || t[o-1].Value == ")" || t[o-1].Value == "]" ||
				(t[o-1].Kind == lexer.TokenKeyword && (t[o-1].Value == "import" || t[o-1].Value == "this" || t[o-1].Value == "super"))) {
				j = o - 1
				continue
			}
			return o
		case tok.Kind == lexer.TokenIdent || (tok.Kind == lexer.TokenKeyword && (tok.Value == "this" || tok.Value == "super" || tok.Value == "import")):
			if j > 1 && (t[j-1].Value == "." || t[j-1].Value == "?.") {
				j -= 2
				continue
			}
			return j
		case tok.Kind == lexer.TokenString || tok.Kind == lexer.TokenTemplate || tok.Kind == lexer.TokenRegex || tok.Kind == lexer.TokenNumber:
			return j
		default:
			return -1
		}
	}
	return -1
}

// collectAssignments records assignments that can carry a value into a
// binding: x = v, x += v, x[i] = v and x.push(v). A name assigned without a
// declaration in scope becomes a file-wide binding.
func (a *dxAnalysis) collectAssignments() {
	t := a.toks
	n := len(t)
	type site struct {
		name         string
		at, from, to int
	}
	var sites []site
	for i := 0; i+1 < n; i++ {
		tok := t[i]
		if tok.Kind != lexer.TokenIdent || isMemberPropName(t, i) {
			continue
		}
		nx := t[i+1]
		switch {
		case nx.Kind == lexer.TokenPunct && isAssignOp(nx.Value):
			sites = append(sites, site{tok.Value, i, i + 2, a.exprEnd(i + 2)})
		case nx.Value == "." && i+3 < n && t[i+2].Kind == lexer.TokenIdent && (t[i+2].Value == "push" || t[i+2].Value == "unshift") && t[i+3].Value == "(":
			if m := a.matchOf(i + 3); m > 0 {
				sites = append(sites, site{tok.Value, i, i + 4, m})
			}
		case nx.Value == "[":
			if m := a.matchOf(i + 1); m > 0 && m+1 < n && t[m+1].Kind == lexer.TokenPunct && t[m+1].Value == "=" {
				sites = append(sites, site{tok.Value, i, m + 2, a.exprEnd(m + 2)})
			}
		}
	}
	added := map[string]bool{}
	for _, s := range sites {
		if !added[s.name] && a.resolve(s.name, s.at) < 0 {
			added[s.name] = true
			a.addBinding(s.name, -1, 0, n, -1, -1)
		}
	}
	if len(added) > 0 {
		a.indexBindings()
	}
	for _, s := range sites {
		b := a.resolve(s.name, s.at)
		if b < 0 || a.binds[b].declIdx == s.at {
			continue
		}
		a.assigns = append(a.assigns, dxAssign{bind: b, from: s.from, to: s.to})
	}
	// Inner assignments first: in a = b = c the value of b = c is traced
	// before a's, so tracing a's can use it (see exprTaint).
	sort.SliceStable(a.assigns, func(x, y int) bool {
		p, q := a.assigns[x], a.assigns[y]
		if p.to != q.to {
			return p.to < q.to
		}
		return p.from > q.from
	})
}

func isAssignOp(v string) bool {
	switch v {
	case "=", "+=", "||=", "??=", "&&=":
		return true
	}
	return false
}

// annotateBindings records what each initializer tells about its binding: the
// module it refers to, its static text, the function it holds, and whether it
// is a spawned interpreter reading its program from stdin.
func (a *dxAnalysis) annotateBindings() {
	t := a.toks
	for _, bi := range a.order {
		b := &a.binds[bi]
		if b.initFrom < 0 || b.initFrom >= b.initTo {
			continue
		}
		if mod, exp, ok := a.moduleOfExpr(b.initFrom, b.initTo, 0); ok {
			switch {
			case !b.destructured:
				b.module, b.export = mod, exp
			case b.key != "" && isModuleObject(exp):
				b.module, b.export = mod, b.key
			}
			continue
		}
		if b.destructured {
			continue
		}
		if fi := a.funcAt[b.initFrom]; fi >= 0 && a.funcs[fi].end == b.initTo {
			b.fn = int(fi)
			continue
		}
		if s, ok := a.staticText(b.initFrom, b.initTo); ok {
			b.static, b.hasStatic = s, true
		}
		if t[b.initTo-1].Value == ")" {
			if c := a.callAtOpen(a.matchOf(b.initTo - 1)); c != nil && (c.calleeIdx == b.initFrom || (c.member && c.recvFrom == b.initFrom)) {
				b.shellProc = a.stdinInterpreter(c)
			}
		}
	}
}

// moduleOfExpr reports the module (and export) an expression refers to:
// require("m"), require("m").x, import("m"), an alias of a module binding, a
// member of one, or promisify() of one.
func (a *dxAnalysis) moduleOfExpr(from, to, depth int) (string, string, bool) {
	t := a.toks
	if depth > 4 {
		return "", "", false
	}
	i := from
	if i < to && t[i].Kind == lexer.TokenKeyword && t[i].Value == "await" {
		i++
	}
	if i >= to {
		return "", "", false
	}
	if mod, end, ok := a.requireCallAt(i, 0); ok {
		switch {
		case end == to:
			return mod, "", true
		case end+2 == to && t[end].Value == "." && t[end+1].Kind == lexer.TokenIdent:
			return mod, t[end+1].Value, true
		}
		return "", "", false
	}
	if i+4 == to && t[i].Kind == lexer.TokenKeyword && t[i].Value == "import" && t[i+1].Value == "(" && t[i+2].Kind == lexer.TokenString && t[i+3].Value == ")" {
		return t[i+2].Value, "", true
	}
	if t[i].Kind != lexer.TokenIdent {
		return "", "", false
	}
	if b := a.resolve(t[i].Value, i); b >= 0 && a.binds[b].module != "" {
		bb := a.binds[b]
		if i+1 == to {
			return bb.module, bb.export, true
		}
		if i+3 == to && t[i+1].Value == "." && t[i+2].Kind == lexer.TokenIdent && isModuleObject(bb.export) {
			return bb.module, t[i+2].Value, true
		}
	}
	k := i
	if k+2 < to && t[k+1].Value == "." && t[k+2].Value == "promisify" {
		k += 2
	}
	if t[k].Value == "promisify" && k+1 < to && t[k+1].Value == "(" && a.matchOf(k+1) == to-1 {
		return a.moduleOfExpr(k+2, to-1, depth+1)
	}
	return "", "", false
}

// requireCallAt matches require("m"), a createRequire alias call,
// process.getBuiltinModule("m"), module._load("m"), inline
// createRequire(...)("m"), or an interop wrapper around one, at i.
func (a *dxAnalysis) requireCallAt(i, depth int) (string, int, bool) {
	t := a.toks
	n := len(t)
	if i+3 < n && t[i].Kind == lexer.TokenIdent && (t[i].Value == "require" || a.requireAliases[t[i].Value]) &&
		t[i+1].Value == "(" && t[i+2].Kind == lexer.TokenString && t[i+3].Value == ")" {
		// Handle chained require("module").createRequire(...)("m") and require("module")._load("m").
		end := i + 4
		if end+3 < n && t[end].Value == "." && t[end+1].Kind == lexer.TokenIdent && t[end+1].Value == "createRequire" && t[end+2].Value == "(" {
			if mod, after, ok := a.inlineCreateRequireAt(end + 1); ok {
				return mod, after, true
			}
		}
		if end+5 < n && t[end].Value == "." && t[end+1].Kind == lexer.TokenIdent && t[end+1].Value == "_load" &&
			t[end+2].Value == "(" && t[end+3].Kind == lexer.TokenString {
			if m := a.matchOf(end + 2); m > end+3 {
				return t[end+3].Value, m + 1, true
			}
		}
		return t[i+2].Value, end, true
	}
	// process.getBuiltinModule("m") / module._load("m") / Module._load("m") /
	// module.constructor._load("m") and globalThis.process.getBuiltinModule("m").
	base := i
	if base+2 < n && t[base].Kind == lexer.TokenIdent && isGlobalObject(t[base].Value) && t[base+1].Value == "." {
		base += 2
	}
	if base+2 < n && t[base].Kind == lexer.TokenIdent && t[base].Value == "module" &&
		t[base+1].Value == "." && t[base+2].Kind == lexer.TokenIdent && t[base+2].Value == "constructor" {
		base += 2
	}
	if base+5 < n && t[base].Kind == lexer.TokenIdent && t[base+1].Value == "." &&
		t[base+2].Kind == lexer.TokenIdent && t[base+3].Value == "(" &&
		t[base+4].Kind == lexer.TokenString &&
		((t[base].Value == "process" && t[base+2].Value == "getBuiltinModule") ||
			((t[base].Value == "module" || t[base].Value == "Module" || t[base].Value == "constructor") && t[base+2].Value == "_load")) {
		end := base + 6
		if m := a.matchOf(base + 3); m > base+4 {
			end = m + 1
		} else if t[base+5].Value != ")" {
			return "", 0, false
		}
		// Handle chained process.getBuiltinModule("module").createRequire(...)("m").
		if end+3 < n && t[end].Value == "." && t[end+1].Kind == lexer.TokenIdent && t[end+1].Value == "createRequire" && t[end+2].Value == "(" {
			if mod, after, ok := a.inlineCreateRequireAt(end + 1); ok {
				return mod, after, true
			}
		}
		return t[base+4].Value, end, true
	}
	// Inline createRequire(...)("m") or mod.createRequire(...)("m").
	if i+1 < n && t[i].Kind == lexer.TokenIdent && t[i].Value == "createRequire" && t[i+1].Value == "(" {
		if mod, after, ok := a.inlineCreateRequireAt(i); ok {
			return mod, after, true
		}
	}
	if i+3 < n && t[i].Kind == lexer.TokenIdent && t[i+1].Value == "." && t[i+2].Kind == lexer.TokenIdent && t[i+2].Value == "createRequire" && t[i+3].Value == "(" {
		if mod, after, ok := a.inlineCreateRequireAt(i + 2); ok {
			return mod, after, true
		}
	}
	if depth < 2 && i+1 < n && t[i].Kind == lexer.TokenIdent && interopWrappers[t[i].Value] && t[i+1].Value == "(" {
		if mod, end, ok := a.requireCallAt(i+2, depth+1); ok {
			if m := a.matchOf(i + 1); m >= end {
				return mod, m + 1, true
			}
		}
	}
	return "", 0, false
}

// inlineCreateRequireAt matches createRequire(...)("m") starting at the
// createRequire identifier token.
func (a *dxAnalysis) inlineCreateRequireAt(crIdx int) (string, int, bool) {
	t := a.toks
	n := len(t)
	if crIdx+1 >= n || t[crIdx+1].Value != "(" {
		return "", 0, false
	}
	closeFactory := a.matchOf(crIdx + 1)
	if closeFactory < 0 || closeFactory+4 >= n {
		return "", 0, false
	}
	if t[closeFactory+1].Value == "(" && t[closeFactory+2].Kind == lexer.TokenString && t[closeFactory+3].Value == ")" {
		return t[closeFactory+2].Value, closeFactory + 4, true
	}
	return "", 0, false
}

// receiverModule reports the module a member call's receiver refers to.
func (a *dxAnalysis) receiverModule(c *dxCall) (string, bool) {
	t := a.toks
	if !c.member {
		return "", false
	}
	n := c.recvTo - c.recvFrom
	if (n == 1 || (n == 3 && t[c.recvFrom+1].Value == "." && t[c.recvFrom+2].Value == "default")) && t[c.recvFrom].Kind == lexer.TokenIdent {
		if b := a.resolve(t[c.recvFrom].Value, c.recvFrom); b >= 0 && a.binds[b].module != "" && isModuleObject(a.binds[b].export) {
			return a.binds[b].module, true
		}
		return "", false
	}
	if mod, end, ok := a.requireCallAt(c.recvFrom, 0); ok && end == c.recvTo {
		return mod, true
	}
	return "", false
}

// moduleExport returns the module and export a callee refers to.
func (a *dxAnalysis) moduleExport(c *dxCall) (string, string, bool) {
	if c.member {
		mod, ok := a.receiverModule(c)
		return mod, c.name, ok
	}
	if b := a.resolve(c.name, c.calleeIdx); b >= 0 && a.binds[b].module != "" {
		return a.binds[b].module, a.binds[b].export, true
	}
	return "", "", false
}

// downloadCall reports whether a call returns, or calls back with, content
// fetched over the network.
func (a *dxAnalysis) downloadCall(c *dxCall) bool {
	t := a.toks
	if !c.member && c.name == "fetch" {
		return true
	}
	if c.member && c.name == "fetch" && c.recvTo-c.recvFrom == 1 && isGlobalObject(t[c.recvFrom].Value) && a.resolve(t[c.recvFrom].Value, c.recvFrom) < 0 {
		return true
	}
	mod, exp, ok := a.moduleExport(c)
	if !ok {
		return false
	}
	if !c.member && isModuleObject(exp) {
		return callableDownloadModules[mod]
	}
	return isDownloadMethod(mod, exp)
}

// execCall classifies a call that runs a command.
func (a *dxAnalysis) execCall(c *dxCall) (int, string) {
	mod, exp, ok := a.moduleExport(c)
	if !ok {
		return execNone, ""
	}
	k := execExportKind(mod, exp)
	if k == execNone {
		return execNone, ""
	}
	label := strings.TrimPrefix(mod, "node:")
	if !isModuleObject(exp) && exp != label {
		label += "." + exp
	}
	return k, label
}

// stdinInterpreter returns the interpreter a spawn call starts when that
// interpreter reads its program from stdin, as in spawn("sh").
func (a *dxAnalysis) stdinInterpreter(c *dxCall) string {
	if k, _ := a.execCall(c); k != execSpawn {
		return ""
	}
	args := a.listItems(c.open, c.close)
	if len(args) == 0 {
		return ""
	}
	prog, ok := a.staticText(args[0][0], args[0][1])
	if !ok {
		return ""
	}
	name := shellCommandName(strings.ToLower(strings.TrimSpace(prog)))
	if !isInterpreter(name) {
		return ""
	}
	var words []string
	if len(args) > 1 && a.toks[args[1][0]].Value == "[" && a.matchOf(args[1][0]) == args[1][1]-1 {
		for _, e := range a.listItems(args[1][0], args[1][1]-1) {
			w, ok := a.commandText(e[0], e[1])
			if !ok {
				return ""
			}
			words = append(words, strings.ToLower(w))
		}
	}
	if interpreterProgram(name, words).kind != progStdin {
		return ""
	}
	return name
}

// linkCallbacks records, for each function passed directly to a call, that
// call, and finds promise executors.
func (a *dxAnalysis) linkCallbacks() {
	t := a.toks
	for fi := range a.funcs {
		f := &a.funcs[fi]
		q := int(a.parent[f.start])
		if q < 0 || t[q].Value != "(" {
			continue
		}
		c := a.callAtOpen(q)
		if c == nil {
			continue
		}
		f.argOf = q
		if !c.member && c.isNew && c.name == "Promise" && f.start == q+1 && len(f.params) > 0 {
			a.executors = append(a.executors, dxExecutor{open: q, fn: fi, resolver: f.params[0]})
		}
	}
	// Returned expressions of block bodies, attributed to the innermost function.
	var stack []int
	next := 0
	for i := range t {
		for len(stack) > 0 && i >= a.funcs[stack[len(stack)-1]].end {
			stack = stack[:len(stack)-1]
		}
		for next < len(a.funcs) && a.funcs[next].start <= i {
			stack = append(stack, next)
			next++
		}
		if t[i].Kind != lexer.TokenKeyword || t[i].Value != "return" || len(stack) == 0 {
			continue
		}
		from := i + 1
		if from >= len(t) || t[from].Value == ";" || t[from].Value == "}" || t[from].Line > t[i].Line {
			continue
		}
		fi := stack[len(stack)-1]
		if a.funcs[fi].block {
			a.funcs[fi].rets = append(a.funcs[fi].rets, [2]int{from, a.exprEnd(from)})
		}
	}
}

// maxStaticText caps the static text kept for a variable or a program name.
// Longer text is never a module, a property or an interpreter that matters.
const maxStaticText = 4096

// textBuilder builds static text up to limit bytes. It drops what would go
// past the limit and records that it did, so text repeated through variables
// (const y = x + x + ... with a long x) costs the limit, not its full length.
type textBuilder struct {
	b     strings.Builder
	limit int
	over  bool
}

func (w *textBuilder) WriteString(s string) {
	if room := w.limit - w.b.Len(); len(s) > room {
		w.b.WriteString(s[:room])
		w.over = true
		return
	}
	w.b.WriteString(s)
}

// staticText returns the text of a string expression built from literals,
// template literals and + concatenation, with "X" for each part that is not
// static (and the static text of a variable that has one). Text longer than
// maxStaticText is not returned.
func (a *dxAnalysis) staticText(from, to int) (string, bool) {
	w := textBuilder{limit: maxStaticText}
	if !a.writeStatic(&w, from, to, 0) || w.over {
		return "", false
	}
	return w.b.String(), true
}

// commandText is staticText for a command line or an argument of one. It
// keeps the text the shell matcher reads, maxShellScanBytes, and drops the
// rest instead of giving up.
func (a *dxAnalysis) commandText(from, to int) (string, bool) {
	w := textBuilder{limit: maxShellScanBytes}
	if !a.writeStatic(&w, from, to, 0) {
		return "", false
	}
	return w.b.String(), true
}

// writeStatic writes the static text of the expression in tokens [from, to)
// to w and reports whether it is a string expression.
func (a *dxAnalysis) writeStatic(w *textBuilder, from, to, depth int) bool {
	t := a.toks
	lit := false
	expectOperand := true
	for i := from; i < to; i++ {
		tok := t[i]
		switch tok.Kind {
		case lexer.TokenString, lexer.TokenTemplate, lexer.TokenNumber:
			if !expectOperand {
				return false
			}
			w.WriteString(tok.Value)
			lit = lit || tok.Kind != lexer.TokenNumber
			expectOperand = false
		case lexer.TokenTemplateHead:
			if !expectOperand {
				return false
			}
			end, ok := a.writeTemplate(w, i, to)
			if !ok {
				return false
			}
			lit, expectOperand = true, false
			i = end - 1
		case lexer.TokenIdent, lexer.TokenKeyword:
			if tok.Kind == lexer.TokenKeyword && tok.Value == "await" && expectOperand {
				continue
			}
			if !expectOperand || (tok.Kind == lexer.TokenKeyword && tok.Value != "this") {
				return false
			}
			expectOperand = false
			if tok.Kind == lexer.TokenIdent && (i+1 == to || t[i+1].Value == "+") {
				if bi := a.resolve(tok.Value, i); bi >= 0 && a.binds[bi].hasStatic {
					w.WriteString(a.binds[bi].static)
					continue
				}
			}
			w.WriteString("X")
		case lexer.TokenPunct:
			switch tok.Value {
			case "+":
				if expectOperand {
					return false
				}
				expectOperand = true
			case ".", "?.":
				if expectOperand || i+1 >= to || (t[i+1].Kind != lexer.TokenIdent && t[i+1].Kind != lexer.TokenKeyword) {
					return false
				}
				i++
			case "(":
				m := a.matchOf(i)
				if m < 0 || m >= to {
					return false
				}
				if expectOperand {
					if depth > 16 || !a.writeStatic(w, i+1, m, depth+1) {
						return false
					}
					lit, expectOperand = true, false
				}
				i = m
			case "[":
				m := a.matchOf(i)
				if expectOperand || m < 0 || m >= to {
					return false
				}
				i = m
			default:
				return false
			}
		default:
			return false
		}
	}
	return lit && !expectOperand
}

// writeTemplate writes a template literal that opens at head, with "X" for
// each substitution, and returns the index after it.
func (a *dxAnalysis) writeTemplate(w *textBuilder, head, to int) (int, bool) {
	t := a.toks
	w.WriteString(t[head].Value)
	depth := 1
	for i := head + 1; i < to; i++ {
		switch t[i].Kind {
		case lexer.TokenTemplateHead:
			depth++
		case lexer.TokenTemplateMiddle:
			if depth == 1 {
				w.WriteString("X")
				w.WriteString(t[i].Value)
			}
		case lexer.TokenTemplateTail:
			depth--
			if depth == 0 {
				w.WriteString("X")
				w.WriteString(t[i].Value)
				return i + 1, true
			}
		}
	}
	return to, false
}

// findShellCommands checks the static command of every call that runs a
// command, and of $`...` templates, with the shell matcher.
func (a *dxAnalysis) findShellCommands() {
	t := a.toks
	for ci := range a.calls {
		c := &a.calls[ci]
		if kind, label := a.execCall(c); kind == execShellLine || kind == execSpawn {
			a.checkExecCall(c, kind, label, false)
		}
	}
	for i := 0; i+1 < len(t); i++ {
		if t[i].Kind != lexer.TokenIdent || t[i].Value != "$" || isMemberPropName(t, i) {
			continue
		}
		nx := t[i+1]
		if nx.Kind != lexer.TokenTemplate && nx.Kind != lexer.TokenTemplateHead {
			continue
		}
		label := ""
		if bi := a.resolve("$", i); bi >= 0 {
			if execExportKind(a.binds[bi].module, a.binds[bi].export) == execTemplate {
				label = strings.TrimPrefix(a.binds[bi].module, "node:") + " $"
			}
		} else if a.zxGlobals {
			label = "zx $"
		}
		if label == "" {
			continue
		}
		w := textBuilder{limit: maxShellScanBytes}
		if nx.Kind == lexer.TokenTemplate {
			w.WriteString(nx.Value)
		} else if _, ok := a.writeTemplate(&w, i+1, len(t)); !ok {
			continue
		}
		if r, ok := matchShellDownloadExec(w.b.String()); ok {
			a.add(t[i].Line, label+" runs a command that "+r)
		}
	}
}

// checkExecCall checks one command-running call: its static command with the
// shell matcher, or, with flow set, whether fetched content is the command.
func (a *dxAnalysis) checkExecCall(c *dxCall, kind int, label string, flow bool) {
	t := a.toks
	args := a.listItems(c.open, c.close)
	if len(args) == 0 {
		return
	}
	line := t[c.calleeIdx].Line
	if kind == execShellLine {
		if !flow {
			if text, ok := a.commandText(args[0][0], args[0][1]); ok {
				if r, ok := matchShellDownloadExec(text); ok {
					a.add(line, label+" runs a command that "+r)
				}
			}
		} else if lvl, lit := a.exprTaint(args[0][0], args[0][1]); lvl == taintStrong && !lit {
			a.add(line, label+" runs fetched content as a shell command")
		}
		return
	}
	prog, ok := a.staticText(args[0][0], args[0][1])
	if !ok {
		return
	}
	name := shellCommandName(strings.ToLower(strings.TrimSpace(prog)))
	var elems [][2]int
	if len(args) > 1 && t[args[1][0]].Value == "[" && a.matchOf(args[1][0]) == args[1][1]-1 {
		elems = a.listItems(args[1][0], args[1][1]-1)
	}
	if isInterpreter(name) {
		for k := 0; k+1 < len(elems); k++ {
			flag, ok := a.staticText(elems[k][0], elems[k][1])
			if !ok || !isInlineCodeFlag(name, strings.ToLower(flag)) {
				continue
			}
			code := elems[k+1]
			if flow {
				if lvl, lit := a.exprTaint(code[0], code[1]); lvl == taintStrong && !lit {
					a.add(line, fmt.Sprintf("%s runs fetched content with %s %s", label, name, flag))
				}
			} else if posixShells[name] || name == "cmd" || name == "pwsh" || name == "powershell" {
				if text, ok := a.commandText(code[0], code[1]); ok {
					if r, ok := matchShellDownloadExec(text); ok {
						a.add(line, label+" runs a command that "+r)
					}
				}
			}
			return
		}
	}
	if flow || !a.hasShellOption(args) {
		return
	}
	parts := []string{prog}
	for _, e := range elems {
		s, ok := a.commandText(e[0], e[1])
		if !ok {
			s = "X"
		}
		parts = append(parts, s)
	}
	if r, ok := matchShellDownloadExec(strings.Join(parts, " ")); ok {
		a.add(line, label+" runs a command that "+r)
	}
}

// hasShellOption reports whether an options object passes shell: true.
func (a *dxAnalysis) hasShellOption(args [][2]int) bool {
	t := a.toks
	for _, r := range args[1:] {
		if t[r[0]].Value != "{" {
			continue
		}
		for i := r[0] + 1; i+2 < r[1]; i++ {
			if t[i].Kind == lexer.TokenIdent && t[i].Value == "shell" && t[i+1].Value == ":" {
				v := t[i+2]
				return !(v.Value == "false" || v.Value == "null" || v.Value == "undefined" || v.Value == "0" || (v.Kind == lexer.TokenString && v.Value == ""))
			}
		}
	}
	return false
}

// computeTaint propagates fetched content through bindings, callback
// parameters, promise executors and function returns until nothing changes.
func (a *dxAnalysis) computeTaint() {
	a.memo = map[uint64]dxTaintMemo{}
	defer func() { a.memo = nil }()
	for pass := 0; pass < 8 && !a.exhausted; pass++ {
		clear(a.memo)
		changed := false
		raise := func(b int, lvl uint8) {
			if lvl > a.binds[b].taint {
				a.binds[b].taint = lvl
				changed = true
			}
		}
		for _, bi := range a.order {
			b := &a.binds[bi]
			if b.initFrom < 0 || b.module != "" || b.fn >= 0 {
				continue
			}
			lvl, _ := a.exprTaint(b.initFrom, b.initTo)
			raise(bi, lvl)
		}
		for _, as := range a.assigns {
			lvl, _ := a.exprTaint(as.from, as.to)
			raise(as.bind, lvl)
		}
		for fi := range a.funcs {
			f := &a.funcs[fi]
			r := taintNone
			if !f.block {
				r, _ = a.exprTaint(f.bodyFrom, f.bodyTo)
			}
			for _, ret := range f.rets {
				if lvl, _ := a.exprTaint(ret[0], ret[1]); lvl > r {
					r = lvl
				}
			}
			if r > f.returns {
				f.returns = r
				changed = true
			}
			if f.argOf >= 0 && len(f.params) > 0 {
				if lvl := a.callbackTaint(f); lvl > taintNone {
					for _, p := range f.params {
						raise(p, lvl)
					}
				}
			}
		}
		for _, pe := range a.executors {
			if lvl := a.executorTaint(pe); lvl > a.promiseTaint[pe.open] {
				a.promiseTaint[pe.open] = lvl
				changed = true
			}
		}
		if !changed {
			return
		}
	}
}

// callbackTaint returns the taint a callback's parameters receive: fetched
// content for the callback of a network call, and the receiver's taint for a
// callback on a fetched value (.then, .on("data"), .forEach).
func (a *dxAnalysis) callbackTaint(f *dxFunc) uint8 {
	c := a.callAtOpen(f.argOf)
	if c == nil {
		return taintNone
	}
	if a.downloadCall(c) {
		return taintStrong
	}
	if !c.member || c.name == "catch" {
		return taintNone
	}
	switch c.name {
	case "on", "once", "addListener", "prependListener":
		if args := a.listItems(c.open, c.close); len(args) > 0 {
			if ev := a.toks[args[0][0]]; ev.IsStringLiteral() {
				switch ev.Value {
				case "error", "close", "timeout", "abort":
					return taintNone
				}
			}
		}
	}
	lvl, _ := a.exprTaint(c.recvFrom, c.recvTo)
	return lvl
}

// executorTaint returns the taint of the values a promise executor resolves.
func (a *dxAnalysis) executorTaint(pe dxExecutor) uint8 {
	f := &a.funcs[pe.fn]
	name := a.binds[pe.resolver].name
	lvl := taintNone
	k := sort.Search(len(a.calls), func(q int) bool { return a.calls[q].open >= f.bodyFrom })
	for ; k < len(a.calls) && a.calls[k].open < f.bodyTo; k++ {
		c := &a.calls[k]
		if c.member || c.name != name || a.resolve(name, c.calleeIdx) != pe.resolver {
			continue
		}
		if l, _ := a.exprTaint(c.open+1, c.close); l > lvl {
			lvl = l
		}
	}
	return lvl
}

// callFrame returns how a call passes the taint of its arguments to its
// result (capLvl) and the taint its result has regardless (forced).
func (a *dxAnalysis) callFrame(c *dxCall) (capLvl, forced uint8) {
	if a.downloadCall(c) {
		return taintStrong, taintStrong
	}
	if !c.member {
		if c.isNew && c.name == "Promise" {
			return taintWeak, a.promiseTaint[c.open]
		}
		if bi := a.resolve(c.name, c.calleeIdx); bi >= 0 && a.binds[bi].fn >= 0 {
			return taintWeak, a.funcs[a.binds[bi].fn].returns
		}
	} else if c.name == "then" {
		for _, r := range a.listItems(c.open, c.close) {
			if fi := a.funcAt[r[0]]; fi >= 0 && a.funcs[fi].returns > forced {
				forced = a.funcs[fi].returns
			}
		}
		return taintWeak, forced
	}
	if transparentCalls[c.name] {
		return taintStrong, taintNone
	}
	return taintWeak, taintNone
}

// exprTaint returns the taint of the expression in tokens [from, to) and
// whether a literal sits at its top level. Function bodies inside it are
// skipped: their values only flow out through calls.
//
// Within a pass of computeTaint a range is traced once: names destructured
// from one initializer share it, and tracing it again for each name made
// the cost names times elements. A traced range costs one step after that.
func (a *dxAnalysis) exprTaint(from, to int) (uint8, bool) {
	key := uint64(from)<<32 | uint64(uint32(to))
	if a.memo != nil {
		if m, ok := a.memo[key]; ok {
			if a.budget <= 0 {
				a.exhausted = true
				return taintNone, m.literal
			}
			a.budget--
			return m.level, m.literal
		}
	}
	lvl, literal := a.traceExpr(from, to)
	if a.memo != nil && !a.exhausted {
		a.memo[key] = dxTaintMemo{level: lvl, literal: literal}
	}
	return lvl, literal
}

// traceExpr is exprTaint without the remembered results.
func (a *dxAnalysis) traceExpr(from, to int) (uint8, bool) {
	type frame struct {
		level, capLvl, forced uint8
		brace                 bool
	}
	t := a.toks
	var stack []frame
	cur := frame{capLvl: taintStrong}
	literal := false
	for i := from; i < to; i++ {
		if a.budget <= 0 {
			a.exhausted = true
			return taintNone, literal
		}
		a.budget--
		if fi := a.funcAt[i]; fi >= 0 {
			if end := a.funcs[fi].end; end > i {
				i = end - 1
			}
			continue
		}
		tok := t[i]
		switch tok.Kind {
		case lexer.TokenIdent:
			if isMemberPropName(t, i) {
				continue
			}
			if cur.brace && i+1 < to && t[i+1].Value == ":" && (t[i-1].Value == "{" || t[i-1].Value == ",") {
				continue // object literal key
			}
			if b := a.resolve(tok.Value, i); b >= 0 && a.binds[b].taint > cur.level {
				cur.level = a.binds[b].taint
			}
			// x = v has the value of v. In a chain a = b = c each link
			// is an assignment computeTaint traced earlier in the pass,
			// so its result stands in for the rest of the chain; read
			// token by token, the chain cost its length squared.
			if a.memo != nil && i+2 < to && t[i+1].Kind == lexer.TokenPunct && isAssignOp(t[i+1].Value) {
				if e := a.exprEnd(i + 2); e <= to {
					if m, ok := a.memo[uint64(i+2)<<32|uint64(uint32(e))]; ok {
						if m.level > cur.level {
							cur.level = m.level
						}
						if len(stack) == 0 && m.literal {
							literal = true
						}
						i = e - 1
					}
				}
			}
		case lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateHead, lexer.TokenTemplateMiddle, lexer.TokenTemplateTail, lexer.TokenNumber:
			if len(stack) == 0 && tok.Value != "" {
				literal = true
			}
		case lexer.TokenPunct:
			switch tok.Value {
			case "(", "[", "{":
				fr := frame{capLvl: taintStrong}
				switch tok.Value {
				case "(":
					if c := a.callAtOpen(i); c != nil {
						fr.capLvl, fr.forced = a.callFrame(c)
					}
				case "[":
					if i > from && (t[i-1].Kind == lexer.TokenIdent || t[i-1].Value == ")" || t[i-1].Value == "]") {
						fr.capLvl = taintWeak
					}
				case "{":
					fr.brace = true
				}
				stack = append(stack, cur)
				cur = fr
			case ")", "]", "}":
				if len(stack) == 0 {
					continue
				}
				lvl := cur.level
				if lvl > cur.capLvl {
					lvl = cur.capLvl
				}
				if cur.forced > lvl {
					lvl = cur.forced
				}
				cur = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if lvl > cur.level {
					cur.level = lvl
				}
			}
		}
	}
	for len(stack) > 0 {
		lvl := cur.level
		if lvl > cur.capLvl {
			lvl = cur.capLvl
		}
		if cur.forced > lvl {
			lvl = cur.forced
		}
		cur = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if lvl > cur.level {
			cur.level = lvl
		}
	}
	return cur.level, literal
}

// codeSink reports whether a call runs its first argument (all arguments for
// Function) as JavaScript, and names the sink.
func (a *dxAnalysis) codeSink(c *dxCall) (string, bool) {
	t := a.toks
	if !c.member {
		switch c.name {
		case "eval", "Function":
			if a.resolve(c.name, c.calleeIdx) < 0 {
				return c.name + "()", true
			}
			return "", false
		case "import":
			if t[c.calleeIdx].Kind == lexer.TokenKeyword {
				return "import()", true
			}
		}
	} else if c.name == "_compile" {
		return "Module._compile()", true
	}
	if c.member && (c.name == "eval" || c.name == "Function") && c.recvTo-c.recvFrom == 1 {
		r := t[c.recvFrom].Value
		if isGlobalObject(r) && a.resolve(r, c.recvFrom) < 0 {
			return r + "." + c.name + "()", true
		}
	}
	if mod, exp, ok := a.moduleExport(c); ok && isVMModule(mod) && vmCodeExports[exp] {
		return "vm." + exp + "()", true
	}
	return "", false
}

// codeRef reports whether a call's only argument is a reference to a code
// sink, as in .then(eval).
func (a *dxAnalysis) codeRef(c *dxCall) (string, bool) {
	t := a.toks
	args := a.listItems(c.open, c.close)
	if len(args) != 1 {
		return "", false
	}
	s, e := args[0][0], args[0][1]
	switch {
	case e-s == 1 && t[s].Kind == lexer.TokenIdent && (t[s].Value == "eval" || t[s].Value == "Function") && a.resolve(t[s].Value, s) < 0:
		return t[s].Value + "()", true
	case e-s == 3 && t[s].Kind == lexer.TokenIdent && t[s+1].Value == "." && t[s+2].Kind == lexer.TokenIdent:
		if isGlobalObject(t[s].Value) && (t[s+2].Value == "eval" || t[s+2].Value == "Function") && a.resolve(t[s].Value, s) < 0 {
			return t[s].Value + "." + t[s+2].Value + "()", true
		}
		if b := a.resolve(t[s].Value, s); b >= 0 && isVMModule(a.binds[b].module) && isModuleObject(a.binds[b].export) && vmCodeExports[t[s+2].Value] {
			return "vm." + t[s+2].Value + "()", true
		}
	}
	return "", false
}

// findFlows reports fetched content that reaches a code sink, a command, or
// the stdin of a spawned interpreter.
func (a *dxAnalysis) findFlows() {
	t := a.toks
	for ci := range a.calls {
		if a.exhausted {
			return
		}
		c := &a.calls[ci]
		line := t[c.calleeIdx].Line
		if label, ok := a.codeSink(c); ok {
			args := a.listItems(c.open, c.close)
			if len(args) == 0 {
				continue
			}
			switch {
			case label == "import()":
				first := t[args[0][0]]
				if (first.Kind == lexer.TokenString || first.Kind == lexer.TokenTemplateHead) && strings.HasPrefix(strings.ToLower(first.Value), "data:") {
					if lvl, _ := a.exprTaint(args[0][0], args[0][1]); lvl == taintStrong {
						a.add(line, "imports fetched content as a data: URL module")
					}
				}
			case strings.HasSuffix(label, "Function()"):
				if lvl, _ := a.exprTaint(c.open+1, c.close); lvl > taintNone {
					a.add(line, "passes fetched content to "+label)
				}
			default:
				if lvl, _ := a.exprTaint(args[0][0], args[0][1]); lvl > taintNone {
					a.add(line, "passes fetched content to "+label)
				}
			}
			continue
		}
		if c.member && c.name == "then" {
			if label, ok := a.codeRef(c); ok {
				if lvl, _ := a.exprTaint(c.recvFrom, c.recvTo); lvl > taintNone {
					a.add(line, "passes fetched content to "+label+" through a promise chain")
				}
				continue
			}
		}
		if kind, label := a.execCall(c); kind == execShellLine || kind == execSpawn {
			a.checkExecCall(c, kind, label, true)
			continue
		}
		if c.member {
			a.checkStdinSink(c, line)
		}
	}
}

// checkStdinSink reports fetched content piped or written into the stdin of
// a spawned interpreter, as in res.pipe(spawn("sh").stdin) or, with
// p = spawn("bash"), p.stdin.write(text).
func (a *dxAnalysis) checkStdinSink(c *dxCall, line int) {
	t := a.toks
	shellProc := func(i int) string {
		if t[i].Kind != lexer.TokenIdent || t[i+1].Value != "." || t[i+2].Value != "stdin" {
			return ""
		}
		if b := a.resolve(t[i].Value, i); b >= 0 {
			return a.binds[b].shellProc
		}
		return ""
	}
	// stdinOf names the interpreter whose stdin t[from:to] is: p.stdin, or
	// the stdin of a spawn call written in place.
	stdinOf := func(from, to int) string {
		if to-from == 3 {
			return shellProc(from)
		}
		if to-from < 6 || t[to-1].Value != "stdin" || t[to-2].Value != "." || t[to-3].Value != ")" {
			return ""
		}
		sc := a.callAtOpen(a.matchOf(to - 3))
		if sc == nil || (sc.calleeIdx != from && !(sc.member && sc.recvFrom == from)) {
			return ""
		}
		return a.stdinInterpreter(sc)
	}
	switch c.name {
	case "pipe":
		args := a.listItems(c.open, c.close)
		if len(args) == 0 {
			return
		}
		if name := stdinOf(args[0][0], args[0][1]); name != "" {
			if lvl, _ := a.exprTaint(c.recvFrom, c.recvTo); lvl == taintStrong {
				a.add(line, "pipes fetched content into a "+name+" process")
			}
		}
	case "write", "end":
		if c.recvTo-c.recvFrom != 3 {
			return
		}
		if name := shellProc(c.recvFrom); name != "" {
			if args := a.listItems(c.open, c.close); len(args) > 0 {
				if lvl, _ := a.exprTaint(args[0][0], args[0][1]); lvl == taintStrong {
					a.add(line, "writes fetched content to the stdin of a "+name+" process")
				}
			}
		}
	}
}
