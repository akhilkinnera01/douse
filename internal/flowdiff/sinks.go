package flowdiff

import (
	"strings"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

// Sink classes. A sink id is the class, a colon and a fixed name from the
// table below; ids never contain text from the package, so the set of ids,
// and with it SinkProv, stays bounded.
const (
	classNet   = "net"
	classExec  = "exec"
	classCode  = "code"
	classMail  = "mail"
	classValue = "value"
)

// Destination positions that are not an argument index.
const (
	destNone     = -1 // destinations come only from option objects or recipients
	destAnywhere = -2 // any URL literal inside the arguments counts
)

// sink is a recognized call and where its destination sits.
type sink struct {
	id   string
	dest int
}

func (s sink) class() string {
	c, _, _ := strings.Cut(s.id, ":")
	return c
}

// clientModules are HTTP client libraries. The value is the sink name; a
// call on the module itself (axios(url)) or on one of clientVerbs is a net
// sink with the destination at argument 0, except where noted in sinkOf.
var clientModules = map[string]string{
	"axios": "axios", "got": "got", "ky": "ky", "superagent": "superagent", "needle": "needle",
	"request": "request", "node-fetch": "fetch", "cross-fetch": "fetch", "isomorphic-fetch": "fetch",
	"$": "jquery", "jQuery": "jquery", "jquery": "jquery",
}

var clientVerbs = map[string]bool{
	"get": true, "post": true, "put": true, "patch": true, "delete": true, "del": true, "head": true,
	"options": true, "request": true, "ajax": true, "getJSON": true, "fetch": true, "stream": true,
}

// globalClients are client names commonly used without an import in the
// same file (a browser global, or an instance passed around under its
// library's name). Modules such as "request" are matched only by import,
// since a local variable of that name is common.
var globalClients = map[string]bool{"axios": true, "got": true, "ky": true, "superagent": true, "needle": true, "$": true, "jQuery": true}

var httpModules = map[string]bool{"http": true, "https": true, "http2": true, "undici": true}

var httpVerbs = map[string]bool{"request": true, "get": true, "connect": true, "stream": true, "fetch": true, "pipeline": true}

// mailVerbs are method names that send mail on every SDK that uses them:
// postmark, nodemailer, AWS SES v2, Brevo and others.
var mailVerbs = map[string]bool{
	"sendEmail": true, "sendEmailBatch": true, "sendEmailWithTemplate": true, "sendEmailBatchWithTemplates": true,
	"sendMail": true, "sendMailAsync": true, "sendTransacEmail": true, "sendEmails": true, "sendRawEmail": true,
	"sendTemplatedEmail": true, "sendBulkTemplatedEmail": true,
}

var walletVerbs = map[string]bool{
	"sendTransaction": true, "signAndSendTransaction": true, "sendRawTransaction": true, "transfer": true,
	"transferFrom": true, "approve": true, "setApprovalForAll": true, "increaseAllowance": true, "safeTransferFrom": true,
}

// walletMethods are JSON-RPC methods that move or authorize value; a provider
// .request call is a value sink only when one of them is named in it.
var walletMethods = map[string]bool{
	"eth_sendTransaction": true, "eth_signTransaction": true, "eth_sendRawTransaction": true, "eth_sign": true,
	"eth_signTypedData": true, "eth_signTypedData_v3": true, "eth_signTypedData_v4": true, "personal_sign": true,
	"wallet_sendCalls": true, "wallet_sendTransaction": true,
}

var execVerbs = map[string]bool{
	"exec": true, "execSync": true, "spawn": true, "spawnSync": true, "execFile": true, "execFileSync": true, "fork": true,
}

var vmVerbs = map[string]bool{
	"runInThisContext": true, "runInNewContext": true, "runInContext": true, "compileFunction": true, "Script": true,
}

var httpMethodNames = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// modFn is a function imported by name: const { exec } = require("child_process").
type modFn struct{ module, export string }

type modEntry struct{ local, mod string }

// aliases records which local names a file binds to modules. Up to 4 module
// bindings live inline so typical files with a handful of requires allocate no map.
type aliases struct {
	modInline    [4]modEntry
	modInlineLen int
	mod          map[string]string // promoted when > 4 bindings
	fn           map[string]modFn  // local name -> named export
}

// interopHelpers wrap require in TypeScript and Babel output.
var interopHelpers = map[string]bool{
	"__importDefault": true, "__importStar": true, "_interopRequireDefault": true, "_interopRequireWildcard": true,
	"__toESM": true, "__toCommonJS": true,
}

// maxImportSpan bounds how far an import statement is read.
const maxImportSpan = 64

func isHookChainRoot(s string) bool {
	switch s {
	case "XMLHttpRequest", "WebSocket", "ethereum", "Module", "http", "https", "navigator", "solana":
		return true
	}
	return false
}

// collectAliasesAndHookHints reads require/import bindings and simultaneously
// checks whether the token stream contains any global/hook root or Proxy token
// so scanHooks can skip files that cannot match any hook rule.
func collectAliasesAndHookHints(toks []lexer.Token) (aliases, bool, bool) {
	var a aliases
	hasHookCandidate := false
	hasShadowOrFetch := false
	n := len(toks)
	for i := 0; i < n; i++ {
		t := &toks[i]
		switch t.Kind {
		case lexer.TokenIdent:
			v := t.Value
			if v == "require" && i+3 < n &&
				isPunct(toks[i+1], "(") && toks[i+2].IsStringLiteral() && isPunct(toks[i+3], ")") {
				if i == 0 || !isMemberDot(toks[i-1]) {
					bindRequire(toks, i, normModule(toks[i+2].Value), &a)
				}
				continue
			}
			if !hasShadowOrFetch || !hasHookCandidate {
				switch v {
				case "self", "global", "top", "fetch":
					hasHookCandidate = true
					hasShadowOrFetch = true
				case "window", "globalThis", "Proxy",
					"XMLHttpRequest", "WebSocket", "ethereum", "Module", "http", "https", "navigator", "solana":
					hasHookCandidate = true
				}
			}
		case lexer.TokenKeyword:
			if t.Value == "import" && i+1 < n && !isPunct(toks[i+1], "(") && !isPunct(toks[i+1], ".") {
				bindImport(toks, i, &a)
			}
		case lexer.TokenString, lexer.TokenTemplate:
			if !hasHookCandidate && isHookChainRoot(t.Value) {
				hasHookCandidate = true
			}
		}
	}
	return a, hasHookCandidate, hasShadowOrFetch
}

func (a *aliases) setMod(local, m string) {
	if a.mod != nil {
		a.mod[local] = m
		return
	}
	for i := 0; i < a.modInlineLen; i++ {
		if a.modInline[i].local == local {
			a.modInline[i].mod = m
			return
		}
	}
	if a.modInlineLen < len(a.modInline) {
		a.modInline[a.modInlineLen] = modEntry{local: local, mod: m}
		a.modInlineLen++
		return
	}
	a.mod = make(map[string]string, 8)
	for i := 0; i < a.modInlineLen; i++ {
		a.mod[a.modInline[i].local] = a.modInline[i].mod
	}
	a.mod[local] = m
}

func (a *aliases) lookupMod(local string) string {
	if a.mod != nil {
		return a.mod[local]
	}
	for i := 0; i < a.modInlineLen; i++ {
		if a.modInline[i].local == local {
			return a.modInline[i].mod
		}
	}
	return ""
}

func (a *aliases) hasMailgun() bool {
	if a.mod != nil {
		for _, m := range a.mod {
			if strings.HasPrefix(m, "mailgun") {
				return true
			}
		}
		return false
	}
	for i := 0; i < a.modInlineLen; i++ {
		if strings.HasPrefix(a.modInline[i].mod, "mailgun") {
			return true
		}
	}
	return false
}

func (a *aliases) setFn(local, m, export string) {
	if a.fn == nil {
		a.fn = make(map[string]modFn, 4)
	}
	a.fn[local] = modFn{module: m, export: export}
}

func normModule(m string) string { return strings.TrimPrefix(m, "node:") }

// bindRequire binds the target of the require call at toks[r].
func bindRequire(toks []lexer.Token, r int, m string, a *aliases) {
	j := r - 1
	// Unwrap one interop helper: X = __importDefault(require("m")).
	if j >= 1 && isPunct(toks[j], "(") && toks[j-1].Kind == lexer.TokenIdent && interopHelpers[toks[j-1].Value] {
		j -= 2
	}
	if j < 1 || !isPunct(toks[j], "=") {
		return
	}
	switch lhs := toks[j-1]; {
	case lhs.Kind == lexer.TokenIdent:
		a.setMod(lhs.Value, m)
	case isPunct(lhs, "}"):
		// Find the opening brace of the destructuring pattern.
		depth := 0
		for k := j - 1; k >= 0 && j-k < maxImportSpan; k-- {
			switch {
			case isPunct(toks[k], "}"):
				depth++
			case isPunct(toks[k], "{"):
				depth--
				if depth == 0 {
					bindNames(toks[k+1:j-1], m, ":", a)
					return
				}
			}
		}
	}
}

// bindImport binds the import statement at toks[i].
func bindImport(toks []lexer.Token, i int, a *aliases) {
	end := -1
	for k := i + 1; k < len(toks) && k-i < maxImportSpan; k++ {
		if toks[k].Kind == lexer.TokenIdent && toks[k].Value == "from" && k+1 < len(toks) && toks[k+1].IsStringLiteral() {
			end = k
			break
		}
		if isPunct(toks[k], ";") {
			return
		}
	}
	if end < 0 {
		return
	}
	m := normModule(toks[end+1].Value)
	spec := toks[i+1 : end]
	if len(spec) > 0 && spec[0].Kind == lexer.TokenIdent && spec[0].Value == "type" {
		return // import type: no runtime binding
	}
	for k := 0; k < len(spec); k++ {
		switch {
		case isPunct(spec[k], "*") && k+2 < len(spec) && spec[k+1].Value == "as":
			a.setMod(spec[k+2].Value, m)
			k += 2
		case isPunct(spec[k], "{"):
			close := matchBrace(spec, k)
			if close < 0 {
				return
			}
			bindNames(spec[k+1:close], m, "as", a)
			k = close
		case spec[k].Kind == lexer.TokenIdent:
			a.setMod(spec[k].Value, m)
		}
	}
}

// bindNames binds a list of named exports, "a, b: c" for destructuring or
// "a, b as c" for imports, where sep is ":" or "as".
func bindNames(list []lexer.Token, m, sep string, a *aliases) {
	for k := 0; k < len(list); k++ {
		if list[k].Kind != lexer.TokenIdent && list[k].Kind != lexer.TokenKeyword {
			continue
		}
		export, local := list[k].Value, list[k].Value
		if k+2 < len(list) && list[k+1].Value == sep && list[k+2].Kind == lexer.TokenIdent {
			local = list[k+2].Value
			k += 2
		}
		if export == "default" {
			a.setMod(local, m)
			continue
		}
		a.setFn(local, m, export)
	}
}

func isGlobalOrHTTPClient(root string) bool {
	switch root {
	case "axios", "got", "ky", "superagent", "needle", "$", "jQuery", "http", "https", "http2", "undici":
		return true
	}
	return false
}

// resolve maps a call to the module it is rooted at and the rest of its
// chain: axios_1.default.post becomes ("axios", ["post"]).
func (a *aliases) resolve(c call) (string, []string) {
	root := c.chain[0]
	if c.module != "" {
		return normModule(c.module), c.chain[1:]
	}
	if m := a.lookupMod(root); m != "" {
		rest := c.chain[1:]
		if len(rest) > 0 && rest[0] == "default" {
			rest = rest[1:]
		}
		return m, rest
	}
	if len(a.fn) > 0 {
		if f := a.fn[root]; f.module != "" {
			return f.module, append([]string{f.export}, c.chain[1:]...)
		}
	}
	if isGlobalOrHTTPClient(root) {
		return root, c.chain[1:]
	}
	return "", c.chain
}

// resolveMod returns the module root of c without allocating a rest slice.
func (a *aliases) resolveMod(c call) string {
	if c.module != "" {
		return normModule(c.module)
	}
	root := c.chain[0]
	if m := a.lookupMod(root); m != "" {
		return m
	}
	if len(a.fn) > 0 {
		if f := a.fn[root]; f.module != "" {
			return f.module
		}
	}
	if isGlobalOrHTTPClient(root) {
		return root
	}
	return ""
}

// sinkLeafCandidates are callee leaf names that sinkOf can match without a
// recognized module root.
var sinkLeafCandidates = func() map[string]bool {
	m := map[string]bool{
		"fetch": true, "sendBeacon": true, "open": true, "send": true, "create": true,
		"request": true, "importScripts": true, "setAttribute": true, "eval": true,
		"Function": true, "require": true, "import": true,
	}
	for k := range mailVerbs {
		m[k] = true
	}
	for k := range walletVerbs {
		m[k] = true
	}
	for k := range execVerbs {
		m[k] = true
	}
	return m
}()

// couldBeSink is a cheap pre-filter run before splitArgs so non-sink calls
// never scan or allocate argument spans. Every sink matched by sinkOf or
// thenEval must return true here (verified by TestCouldBeSinkParity).
func (x *extractor) couldBeSink(c call, open int) bool {
	last := c.last()
	if last == "then" {
		return x.lastNet.at >= 0 && open-x.lastNet.at <= thenWindow
	}
	if c.isNew {
		switch last {
		case "WebSocket", "EventSource", "Worker", "SharedWorker", "Function", "Script":
			return true
		}
		// Named imports/destructured requires can alias vm.Script (e.g.
		// const { Script: S } = require("vm"); new S(...)).
		return x.aliases.resolveMod(c) == "vm"
	}
	if mod := x.aliases.resolveMod(c); mod != "" {
		if clientModules[mod] != "" || httpModules[mod] || mod == "child_process" || mod == "vm" || mod == "@sendgrid/mail" {
			return true
		}
	}
	if !sinkLeafCandidates[last] {
		return false
	}
	switch last {
	case "setAttribute":
		return x.nearScript(open)
	case "eval", "Function", "require", "import":
		return len(c.chain) == 1
	case "create":
		return strings.EqualFold(c.receiver(), "messages") && (x.mailgun || c.chain[0] == "mg" || c.chain[0] == "mailgun")
	case "request":
		return walletReceiver(strings.ToLower(c.receiver()))
	}
	if execVerbs[last] && !x.childProcess {
		return false
	}
	return true
}

// sinkOf classifies a call. It returns a zero sink for calls that are not
// sinks.
func (x *extractor) sinkOf(c call) sink {
	mod, rest := x.aliases.resolve(c)
	last := c.last()
	args := c.args

	if c.isNew {
		switch {
		case last == "WebSocket":
			return sink{"net:websocket", 0}
		case last == "EventSource":
			return sink{"net:eventsource", 0}
		case last == "Worker" || last == "SharedWorker":
			return sink{"code:worker", 0}
		case last == "Function" && len(c.chain) == 1:
			return sink{"code:function", destAnywhere}
		case mod == "vm" && len(rest) == 1 && rest[0] == "Script":
			return sink{"code:vm", destAnywhere}
		}
		return sink{}
	}
	if len(c.chain) == 1 && last == "import" {
		return sink{"code:import", 0}
	}

	// Library calls identified by module.
	if name, ok := clientModules[mod]; ok {
		switch {
		case len(rest) == 0:
			// needle(method, url) and superagent(method, url) put the
			// method first; their one-argument forms take the URL.
			if (mod == "needle" || mod == "superagent" || mod == "request") && len(args) >= 2 && methodLiteral(args[0].toks) {
				return sink{"net:" + name, 1}
			}
			return sink{"net:" + name, 0}
		case len(rest) == 1 && rest[0] == "getScript" && name == "jquery":
			return sink{"code:jquery", 0}
		case len(rest) == 1 && rest[0] == "request" && mod == "needle":
			return sink{"net:needle", 1}
		case len(rest) == 1 && clientVerbs[rest[0]]:
			return sink{"net:" + name, 0}
		case len(rest) == 1 && rest[0] == "create":
			return sink{"net:" + name, destNone} // baseURL in the options
		}
	}
	if httpModules[mod] && len(rest) == 1 && httpVerbs[rest[0]] {
		return sink{"net:http", 0}
	}
	if mod == "child_process" && len(rest) == 1 && execVerbs[rest[0]] {
		return sink{"exec:" + rest[0], destAnywhere}
	}
	if mod == "vm" && len(rest) == 1 && vmVerbs[rest[0]] {
		return sink{"code:vm", destAnywhere}
	}
	if mod == "@sendgrid/mail" && (last == "send" || last == "sendMultiple") {
		return sink{"mail:sendgrid", destNone}
	}

	switch {
	case last == "fetch":
		return sink{"net:fetch", 0}
	case last == "sendBeacon":
		return sink{"net:beacon", 0}
	case last == "open" && len(args) >= 2 && methodLiteral(args[0].toks):
		return sink{"net:xhr", 1}
	case mailVerbs[last]:
		return sink{"mail:" + last, destNone}
	case last == "send" && (strings.EqualFold(c.receiver(), "sgmail") || strings.EqualFold(c.receiver(), "sendgrid")):
		return sink{"mail:sendgrid", destNone}
	case last == "send" && strings.EqualFold(c.receiver(), "emails"):
		return sink{"mail:resend", destNone} // resend.emails.send
	case last == "create" && strings.EqualFold(c.receiver(), "messages") && (x.mailgun || c.chain[0] == "mg" || c.chain[0] == "mailgun"):
		return sink{"mail:mailgun", destNone} // mg.messages.create(domain, data)
	case last == "send" && len(args) > 0 && (sesCommand(args[0].toks) || x.constructedBy(args[0], sesCommandName)):
		return sink{"mail:ses", destNone} // client.send(new SendEmailCommand(...))
	case walletVerbs[last]:
		return sink{"value:" + last, destNone}
	case last == "request" && walletReceiver(strings.ToLower(c.receiver())) && namesWalletMethod(args):
		return sink{"value:request", destNone}
	case execVerbs[last] && len(c.chain) == 1 && x.childProcess:
		return sink{"exec:" + last, destAnywhere}
	case last == "importScripts":
		return sink{"code:importScripts", 0}
	case last == "setAttribute" && len(args) >= 2 && len(args[0].toks) == 1 && args[0].toks[0].IsStringLiteral() &&
		strings.EqualFold(args[0].toks[0].Value, "src") && x.nearScript(c.open):
		return sink{"code:script", 1}
	case len(c.chain) == 1 && last == "eval":
		return sink{"code:eval", destAnywhere}
	case len(c.chain) == 1 && last == "Function":
		return sink{"code:function", destAnywhere}
	case len(c.chain) == 1 && last == "require":
		return sink{"code:require", 0} // only a URL literal yields a fact
	}
	return sink{}
}

func methodLiteral(v []lexer.Token) bool {
	return len(v) == 1 && v[0].IsStringLiteral() && httpMethodNames[strings.ToUpper(v[0].Value)]
}

// sesCommand matches new SendEmailCommand(...) and the other SES v3 send
// commands as a call argument.
func sesCommand(v []lexer.Token) bool {
	if len(v) < 2 || !isKeyword(v[0], "new") {
		return false
	}
	name := ""
	for k := 1; k < len(v) && !isPunct(v[k], "("); k++ {
		name = v[k].Value
	}
	return sesCommandName(name)
}

func sesCommandName(name string) bool {
	return strings.HasPrefix(name, "Send") && strings.HasSuffix(name, "EmailCommand")
}

func walletReceiver(recv string) bool {
	return strings.Contains(recv, "ethereum") || strings.Contains(recv, "provider") || strings.Contains(recv, "wallet")
}

// namesWalletMethod reports whether a wallet JSON-RPC method that moves or
// authorizes value is named among the call's arguments.
func namesWalletMethod(args []span) bool {
	n := 0
	for _, a := range args {
		for _, t := range a.toks {
			if n++; n > maxArgScan {
				return false
			}
			if t.IsStringLiteral() && walletMethods[t.Value] {
				return true
			}
		}
	}
	return false
}
