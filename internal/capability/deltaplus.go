package capability

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/lexer"
	"github.com/akhilkinnera01/douse/internal/model"
)

const (
	maxConstStringBindings = 512
	maxStaticDecodeInput   = 4096
)

var ignoredEgressHosts = map[string]bool{
	"localhost":                  true,
	"127.0.0.1":                  true,
	"::1":                        true,
	"0.0.0.0":                    true,
	"example.com":                true,
	"example.org":                true,
	"example.net":                true,
	"w3.org":                     true,
	"www.w3.org":                 true,
	"schemas.openxmlformats.org": true,
	"json-schema.org":            true,
	"spdx.org":                   true,
	"opensource.org":             true,
	"creativecommons.org":        true,
	"mozilla.org":                true,
	"developer.mozilla.org":      true,
	"nodejs.org":                 true,
	"ecma-international.org":     true,
	"tc39.es":                    true,
	"tools.ietf.org":             true,
	"datatracker.ietf.org":       true,
	"rfc-editor.org":             true,
	"unicode.org":                true,
	"github.com":                 true,
	"npmjs.org":                  true,
	"npmjs.com":                  true,
	"registry.npmjs.org":         true,
	"typescriptlang.org":         true,
	"yarnpkg.com":                true,
	"pnpm.io":                    true,
}

var suspiciousEgress2Label = map[string]bool{
	"webhook.site":         true,
	"webhook-test.com":     true,
	"pipedream.net":        true,
	"requestbin.net":       true,
	"requestbin.com":       true,
	"requestcatcher.com":   true,
	"beeceptor.com":        true,
	"hookbin.com":          true,
	"oastify.com":          true,
	"interact.sh":          true,
	"interactsh.com":       true,
	"oast.pro":             true,
	"oast.live":            true,
	"oast.site":            true,
	"oast.online":          true,
	"oast.fun":             true,
	"oast.me":              true,
	"oast.io":              true,
	"burpcollaborator.net": true,
	"burpcollaborator.com": true,
	"dnslog.cn":            true,
	"ceye.io":              true,
	"canarytokens.com":     true,
	"ngrok.io":             true,
	"ngrok-free.app":       true,
	"ngrok-free.dev":       true,
	"ngrok.app":            true,
	"trycloudflare.com":    true,
	"localtunnel.me":       true,
	"loca.lt":              true,
	"serveo.net":           true,
	"pastebin.com":         true,
	"paste.ee":             true,
	"hastebin.com":         true,
	"dpaste.org":           true,
	"transfer.sh":          true,
	"bashupload.com":       true,
	"0x0.st":               true,
}

var suspiciousEgressHostPaths = []struct {
	hostSuffix    string
	pathPrefix    string
	requireSuffix bool
}{
	{"discord.com", "/api/webhooks", false},
	{"discordapp.com", "/api/webhooks", false},
	{"hooks.slack.com", "/services/", true},
}

// propagateConstStrings performs single-pass constant string propagation for
// simple local declarations (`const a = "child_"; const b = "process"; require(a + b)`),
// then re-runs string concatenation folding within budget so split module
// names and properties resolve. It rewrites tokens in place, so callers must
// use the returned slice and not reuse the argument.
func propagateConstStrings(tokens []lexer.Token, budget *lexer.FoldBudget) ([]lexer.Token, error) {
	if len(tokens) < 4 {
		return tokens, nil
	}

	// Pass 1a: collect unambiguous string bindings lazily (allocating nothing
	// on files without `const/let/var x = "..."` declarations).
	var bindings map[string]string
	var dup map[string]bool
	n := len(tokens)
	for i := 0; i+3 < n; i++ {
		tok := &tokens[i]
		if tok.Kind == lexer.TokenKeyword && (tok.Value == "const" || tok.Value == "let" || tok.Value == "var") {
			if tokens[i+1].Kind == lexer.TokenIdent &&
				tokens[i+2].Kind == lexer.TokenPunct && tokens[i+2].Value == "=" &&
				tokens[i+3].IsStringLiteral() &&
				(i+4 >= n || isConstDeclTerminator(tokens[i+4])) {
				name := tokens[i+1].Value
				if !dup[name] {
					if _, exists := bindings[name]; exists {
						delete(bindings, name)
						if dup == nil {
							dup = make(map[string]bool, 4)
						}
						dup[name] = true
					} else if len(bindings) < maxConstStringBindings {
						if bindings == nil {
							bindings = make(map[string]string, 16)
						}
						bindings[name] = tokens[i+3].Value
					}
				}
				i += 3
			}
		}
	}
	if len(bindings) == 0 {
		return tokens, nil
	}

	// Pass 1b: drop any bound identifier that is reassigned via '=' or '+='
	// outside its own string declaration (avoiding map inserts for unbound names).
	for i := 0; i < n; i++ {
		tok := &tokens[i]
		if tok.Kind == lexer.TokenKeyword && (tok.Value == "const" || tok.Value == "let" || tok.Value == "var") {
			if i+3 < n &&
				tokens[i+1].Kind == lexer.TokenIdent &&
				tokens[i+2].Kind == lexer.TokenPunct && tokens[i+2].Value == "=" &&
				tokens[i+3].IsStringLiteral() &&
				(i+4 >= n || isConstDeclTerminator(tokens[i+4])) {
				i += 3
			}
			continue
		}
		if tok.Kind == lexer.TokenIdent && i+1 < n && tokens[i+1].Kind == lexer.TokenPunct {
			op := tokens[i+1].Value
			if op == "=" || op == "+=" {
				if _, ok := bindings[tok.Value]; ok {
					delete(bindings, tok.Value)
					if len(bindings) == 0 {
						return tokens, nil
					}
				}
			}
		}
	}

	// Pass 2: substitute constant string identifiers in expression positions
	// (never replacing property names after '.', declaration LHS, or object keys).
	// Substitution rewrites tokens in place: the caller hands over the slice,
	// and a copy would double the memory held for the largest file.
	changed := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.Kind != lexer.TokenIdent {
			continue
		}
		val, ok := bindings[tok.Value]
		if !ok {
			continue
		}
		if !isSafeConstSubPosition(tokens, i) {
			continue
		}
		// The token shares the bound string, but analysis scans every
		// occurrence, so each one is charged to the budget.
		if err := budget.Take(len(val)); err != nil {
			return nil, err
		}
		tokens[i] = lexer.Token{
			Kind:  lexer.TokenString,
			Value: val,
			Raw:   tok.Raw,
			Line:  tok.Line,
			Col:   tok.Col,
		}
		changed = true
	}
	if !changed {
		return tokens, nil
	}
	return lexer.FoldStringConcatsInPlace(tokens, budget)
}

func isConstDeclTerminator(tok lexer.Token) bool {
	if tok.Kind == lexer.TokenPunct && (tok.Value == ";" || tok.Value == "," || tok.Value == "}") {
		return true
	}
	if tok.Kind == lexer.TokenKeyword || tok.Kind == lexer.TokenIdent {
		// ASI across newline.
		return true
	}
	return false
}

func isSafeConstSubPosition(tokens []lexer.Token, idx int) bool {
	// Never replace declaration target (`const a = ...`) or property name (`obj.a`).
	if idx > 0 {
		prev := tokens[idx-1]
		if prev.Kind == lexer.TokenKeyword && (prev.Value == "const" || prev.Value == "let" || prev.Value == "var" || prev.Value == "function" || prev.Value == "class") {
			return false
		}
		if prev.Kind == lexer.TokenPunct && (prev.Value == "." || prev.Value == "?.") {
			return false
		}
	}
	// Never replace object key (`{ a: ... }`), function call name (`a(...)`), or assignment LHS (`a = ...`).
	if idx+1 < len(tokens) {
		next := tokens[idx+1]
		if next.Kind == lexer.TokenPunct && (next.Value == ":" || next.Value == "(" || next.Value == "=" || next.Value == "+=") {
			return false
		}
	}
	// Only substitute in high-signal positions: inside `(...)`, `[...]`, or adjacent to `+`.
	if idx > 0 && tokens[idx-1].Kind == lexer.TokenPunct {
		switch tokens[idx-1].Value {
		case "(", "[", ",", "+":
			return true
		}
	}
	if idx+1 < len(tokens) && tokens[idx+1].Kind == lexer.TokenPunct {
		switch tokens[idx+1].Value {
		case "+", ")", "]":
			return true
		}
	}
	return false
}

// collectRequireAliases finds local bindings created via createRequire(...) so
// ESM packages using `const req = createRequire(import.meta.url); req("child_process")`
// are tracked without false-positiving benign createRequire(import.meta.url) calls.
func collectRequireAliases(tokens []lexer.Token) map[string]bool {
	var aliases map[string]bool
	for i := 0; i+4 < len(tokens); i++ {
		if tokens[i].Kind != lexer.TokenKeyword {
			continue
		}
		if tokens[i].Value != "const" && tokens[i].Value != "let" && tokens[i].Value != "var" {
			continue
		}
		if tokens[i+1].Kind != lexer.TokenIdent || tokens[i+2].Value != "=" {
			continue
		}
		name := tokens[i+1].Value
		// `const req = createRequire(...)`
		if tokens[i+3].Kind == lexer.TokenIdent && tokens[i+3].Value == "createRequire" && tokens[i+4].Value == "(" {
			if aliases == nil {
				aliases = make(map[string]bool, 2)
			}
			aliases[name] = true
			continue
		}
		// `const req = Module.createRequire(...)` or `module.createRequire(...)`
		if i+6 < len(tokens) && tokens[i+4].Value == "." && tokens[i+5].Value == "createRequire" && tokens[i+6].Value == "(" {
			if aliases == nil {
				aliases = make(map[string]bool, 2)
			}
			aliases[name] = true
		}
	}
	return aliases
}

// isReflectExecCall matches `Reflect.construct(Function, ...)` or `Reflect.apply(eval|Function, ...)`.
func isReflectExecCall(tokens []lexer.Token, idx int) (string, bool) {
	if tokens[idx].Value != "Reflect" || idx+4 >= len(tokens) {
		return "", false
	}
	if tokens[idx+1].Value != "." || tokens[idx+3].Value != "(" {
		return "", false
	}
	method := tokens[idx+2].Value
	if method != "construct" && method != "apply" {
		return "", false
	}
	target := tokens[idx+4].Value
	if target == "Function" || (method == "apply" && target == "eval") {
		return fmt.Sprintf("invokes Reflect.%s(%s, ...) dynamic code execution", method, target), true
	}
	return "", false
}

func isDynamicReflectionRoot(name string) bool {
	switch name {
	case "globalThis", "global", "window", "self", "process", "module":
		return true
	}
	return false
}

// matchDynamicRootSubscript detects `root[expr]` where root is a security-critical
// global/process/module object and expr is a non-literal, non-Symbol expression.
func matchDynamicRootSubscript(tokens []lexer.Token, idx int) (string, bool) {
	tok := tokens[idx]
	if tok.Kind != lexer.TokenIdent || !isDynamicReflectionRoot(tok.Value) {
		return "", false
	}
	// Ignore property names like `obj.process[k]` or `obj.window[k]`.
	if idx > 0 && (tokens[idx-1].Value == "." || tokens[idx-1].Value == "?.") {
		return "", false
	}
	if idx+2 >= len(tokens) || tokens[idx+1].Kind != lexer.TokenPunct || tokens[idx+1].Value != "[" {
		return "", false
	}
	// Find matching ']'.
	depth := 0
	closeIdx := -1
	for j := idx + 1; j < len(tokens) && j < idx+64; j++ {
		if tokens[j].Kind == lexer.TokenPunct {
			if tokens[j].Value == "[" {
				depth++
			} else if tokens[j].Value == "]" {
				depth--
				if depth == 0 {
					closeIdx = j
					break
				}
			}
		}
	}
	if closeIdx <= idx+1 {
		return "", false
	}
	inner := tokens[idx+2 : closeIdx]
	if len(inner) == 0 {
		return "", false
	}
	// Static string or numeric subscripts are handled by standard member-chain rules.
	if len(inner) == 1 && (inner[0].IsStringLiteral() || inner[0].Kind == lexer.TokenNumber) {
		return "", false
	}
	// Standard Symbol registry lookups (`globalThis[Symbol.for("...")]`) are benign.
	if inner[0].Kind == lexer.TokenIdent && inner[0].Value == "Symbol" {
		return "", false
	}
	return fmt.Sprintf("computed dynamic property access on %s[...]", tok.Value), true
}

// isLiteralCharCodeCall reports whether `fromCharCode(...)` is invoked purely
// with numeric literal arguments (e.g. `String.fromCharCode(112)`).
func (s *fileScan) isLiteralCharCodeCall(idx int) bool {
	tokens := s.tokens
	if idx+1 >= len(tokens) || tokens[idx+1].Value != "(" {
		return false
	}
	args, closeParen := s.splitCallArgs(idx + 1)
	if closeParen <= idx+1 || len(args) == 0 {
		return false
	}
	for _, arg := range args {
		if len(arg.tokens) != 1 || arg.tokens[0].Kind != lexer.TokenNumber {
			return false
		}
	}
	return true
}

type charCodeClass uint8

const (
	charCodePlain charCodeClass = iota
	charCodeDynamic
	charCodeDeferredPkg
	charCodeDeferredFileBase64
	charCodeDeferredFileUTF16
)

// classifyDynamicCharCodeUse classifies a String.fromCharCode or
// String.fromCodePoint call as:
//   - charCodeDynamic: obfuscated/array-decoder usage (`.apply`/`.call`,
//     callback passing, non-base64 spread, arithmetic/XOR cipher, `.map`/`.reduce`).
//   - charCodeDeferredPkg: matched only the narrow local RFC 5987
//     percent-escape hex-byte helper pattern; callers still promote this to
//     DYNAMIC_REFLECTION|OBFUSCATION if the file or package holds dynamic
//     require, eval/exec, percent-obfuscated literals, or sensitive caps.
//   - charCodeDeferredFileBase64: matched the narrow byte-spread-to-btoa
//     encoder pattern; callers still promote this to
//     DYNAMIC_REFLECTION|OBFUSCATION if the same file holds eval/exec,
//     dynamic require, reflection, or shadows/reassigns btoa.
//   - charCodeDeferredFileUTF16: matched the narrow UTF-16 surrogate-pair
//     polyfill pattern; callers still promote this to
//     DYNAMIC_REFLECTION|OBFUSCATION if the same file holds eval/exec,
//     dynamic require, or reflection.
//   - charCodePlain: plain scalar parser calls like `String.fromCharCode(code)`
//     in UTF-8, glob, or HTTP header decoders.
func (s *fileScan) classifyDynamicCharCodeUse(idx int) charCodeClass {
	tokens := s.tokens
	// Case 1: `.apply(` or `.call(` chained onto `fromCharCode`.
	if idx+3 < len(tokens) && tokens[idx+1].Value == "." &&
		(tokens[idx+2].Value == "apply" || tokens[idx+2].Value == "call") &&
		tokens[idx+3].Value == "(" {
		return charCodeDynamic
	}
	// Case 2: passed as callback value without immediate `(` (e.g. `.map(String.fromCharCode)`).
	if idx+1 < len(tokens) && (tokens[idx+1].Value == ")" || tokens[idx+1].Value == ",") {
		if idx >= 2 && tokens[idx-1].Value == "." && tokens[idx-2].Value == "String" {
			return charCodeDynamic
		}
	}
	cls := charCodePlain
	// Case 3: called with spread, arithmetic/XOR cipher expression, or inside `.map(...)`.
	if idx+1 < len(tokens) && tokens[idx+1].Value == "(" {
		args, closeParen := s.splitCallArgs(idx + 1)
		if closeParen > idx+1 && len(args) > 0 {
			for _, arg := range args {
				if len(arg.tokens) == 0 {
					continue
				}
				// Spread argument: `String.fromCharCode(...bytes)`
				if arg.tokens[0].Value == "..." {
					if len(args) == 1 && s.isBenignBase64ByteSpread(idx, closeParen, arg.tokens) {
						cls = charCodeDeferredFileBase64
						continue
					}
					return charCodeDynamic
				}
				// Arithmetic or bitwise cipher expression: `c ^ k`, `n - 1`, `b + 3`
				if len(arg.tokens) >= 3 {
					if s.isUTF16SurrogateCharCodeArg(idx, arg.tokens) {
						if cls == charCodePlain {
							cls = charCodeDeferredFileUTF16
						}
						continue
					}
					if s.isSafePercentEscapeHexCharCodeArg(idx, arg.tokens) {
						cls = charCodeDeferredPkg
						continue
					}
					s.spend(len(arg.tokens))
					for _, t := range arg.tokens {
						if t.Kind == lexer.TokenPunct && (t.Value == "^" || t.Value == "-" || t.Value == "+" || t.Value == "|" || t.Value == "&" || t.Value == ">>" || t.Value == "<<" || t.Value == ">>>") {
							return charCodeDynamic
						}
					}
				}
			}
			// Callback decoder pattern: `arr.map((c) => String.fromCharCode(c))`
			start := idx - 18
			if start < 0 {
				start = 0
			}
			for j := idx - 1; j >= start; j-- {
				if tokens[j].Kind == lexer.TokenIdent && (tokens[j].Value == "map" || tokens[j].Value == "reduce") &&
					j > 0 && tokens[j-1].Value == "." &&
					j+1 < len(tokens) && tokens[j+1].Value == "(" {
					return charCodeDynamic
				}
				if tokens[j].Value == ";" || tokens[j].Value == "}" {
					break
				}
			}
		}
	}
	return cls
}

// isBareEvalAlias reports whether the `eval` token at idx is aliased or
// bound as a value (`const fn = eval`, `fn = (0, eval)`, `eval.call(...)`,
// `eval.apply(...)`, `eval.bind(...)`).
func isBareEvalAlias(tokens []lexer.Token, idx int) bool {
	if idx < 0 || idx >= len(tokens) || isMemberPropName(tokens, idx) {
		return false
	}
	// eval.call(...) / eval.apply(...) / eval.bind(...)
	if idx+2 < len(tokens) && tokens[idx+1].Value == "." &&
		(tokens[idx+2].Value == "call" || tokens[idx+2].Value == "apply" || tokens[idx+2].Value == "bind") {
		return true
	}
	if idx+1 < len(tokens) && (tokens[idx+1].Value == "." || tokens[idx+1].Value == "?." || tokens[idx+1].Value == ":") {
		return false
	}
	if idx > 0 && tokens[idx-1].Kind == lexer.TokenPunct && tokens[idx-1].Value == "=" {
		return true
	}
	if idx >= 4 && tokens[idx-1].Value == "," && idx+1 < len(tokens) && tokens[idx+1].Value == ")" &&
		tokens[idx-3].Value == "(" && tokens[idx-4].Value == "=" {
		return true
	}
	return false
}

// isIdentShadowedOrAssigned reports whether the identifier at idx is declared,
// destructured, imported, bound as a function parameter, or assigned/overwritten
// (including property assignment like `globalThis.btoa = ...`).
func isIdentShadowedOrAssigned(tokens []lexer.Token, idx int) bool {
	if idx < 0 || idx >= len(tokens) {
		return false
	}
	// Direct or property assignment: `btoa = ...`, `globalThis.btoa = ...`, `(btoa = ...)`
	if idx+1 < len(tokens) && tokens[idx+1].Kind == lexer.TokenPunct && tokens[idx+1].Value == "=" {
		return true
	}
	if isMemberPropName(tokens, idx) {
		return false
	}
	// Declaration or import alias: `const/let/var/function/class/import btoa`, `as btoa`
	if idx > 0 {
		prev := tokens[idx-1]
		if prev.Kind == lexer.TokenKeyword {
			switch prev.Value {
			case "const", "let", "var", "function", "class", "import":
				return true
			}
		}
		if prev.Kind == lexer.TokenIdent && prev.Value == "as" {
			return true
		}
	}
	// Single-parameter arrow function: `btoa => ...`
	if idx+1 < len(tokens) && tokens[idx+1].Value == "=>" {
		return true
	}
	// Parameter list `(btoa)` / `(a, btoa)` followed by `=>` or `{`.
	if idx > 0 && (tokens[idx-1].Value == "(" || tokens[idx-1].Value == ",") &&
		idx+1 < len(tokens) && (tokens[idx+1].Value == ")" || tokens[idx+1].Value == ",") {
		limit := idx + 32
		if limit > len(tokens) {
			limit = len(tokens)
		}
		for j := idx + 1; j < limit; j++ {
			v := tokens[j].Value
			if v == ";" || v == "{" || v == "}" || v == "(" {
				break
			}
			if v == ")" {
				if j+1 < len(tokens) && (tokens[j+1].Value == "=>" || tokens[j+1].Value == "{") {
					return true
				}
				break
			}
		}
	}
	// Destructuring declaration: `const { btoa } = ...`, `const { f: btoa } = ...`, `const [btoa] = ...`
	if idx > 0 && (tokens[idx-1].Value == "{" || tokens[idx-1].Value == "[" || tokens[idx-1].Value == "," || tokens[idx-1].Value == ":") &&
		(idx+1 >= len(tokens) || tokens[idx+1].Value != ":") {
		start := idx - 16
		if start < 0 {
			start = 0
		}
		for j := idx - 1; j >= start; j-- {
			v := tokens[j].Value
			if v == ";" || v == "}" || v == "]" {
				break
			}
			if (v == "{" || v == "[") && j > 0 && tokens[j-1].Kind == lexer.TokenKeyword &&
				(tokens[j-1].Value == "const" || tokens[j-1].Value == "let" || tokens[j-1].Value == "var") {
				return true
			}
		}
	}
	return false
}

// isBenignBase64ByteSpread reports whether a single-argument spread call to
// String.fromCharCode or String.fromCodePoint is a standard byte-array-to-base64
// encoder whose output flows immediately and exclusively into bare btoa(...).
// Array literals, arithmetic/bitwise transforms, callbacks, and any other use
// of the constructed string are rejected so obfuscated decoders stay flagged.
func (s *fileScan) isBenignBase64ByteSpread(idx, closeParen int, argTokens []lexer.Token) bool {
	tokens := s.tokens
	if idx < 2 || tokens[idx-1].Value != "." || tokens[idx-2].Kind != lexer.TokenIdent || tokens[idx-2].Value != "String" {
		return false
	}
	if !isSimpleByteSliceSpread(argTokens) {
		return false
	}
	// Form A: inline argument to bare btoa(String.fromCharCode(...)).
	if idx >= 4 && tokens[idx-3].Value == "(" &&
		tokens[idx-4].Kind == lexer.TokenIdent && tokens[idx-4].Value == "btoa" &&
		isBareCall(tokens, idx-4) &&
		closeParen+1 < len(tokens) && tokens[closeParen+1].Value == ")" {
		return true
	}
	// Form B/C: local variable assigned/accumulated and immediately returned via btoa(lhs).
	if idx < 5 {
		return false
	}
	op := tokens[idx-3]
	lhs := tokens[idx-4]
	if op.Kind != lexer.TokenPunct || lhs.Kind != lexer.TokenIdent {
		return false
	}
	prev := tokens[idx-5]
	after := closeParen + 1
	if after < len(tokens) && tokens[after].Value == ";" {
		after++
	}
	switch op.Value {
	case "=":
		if prev.Kind != lexer.TokenKeyword || (prev.Value != "const" && prev.Value != "let" && prev.Value != "var") {
			return false
		}
		return s.matchesReturnBtoa(after, lhs.Value)
	case "+=":
		forCloseIdx := -1
		if prev.Value == ")" {
			forCloseIdx = idx - 5
		} else if prev.Value == "{" && idx >= 6 && tokens[idx-6].Value == ")" {
			if after >= len(tokens) || tokens[after].Value != "}" {
				return false
			}
			after++
			if after < len(tokens) && tokens[after].Value == ";" {
				after++
			}
			forCloseIdx = idx - 6
		} else {
			return false
		}
		forKwIdx, ok := s.forLoopHeaderKeyword(forCloseIdx, lhs.Value)
		if !ok {
			return false
		}
		if !hasCleanLocalEmptyInitBefore(tokens, forKwIdx, lhs.Value) {
			return false
		}
		return s.matchesReturnBtoa(after, lhs.Value)
	default:
		return false
	}
}

func isSimpleByteSliceSpread(argTokens []lexer.Token) bool {
	if len(argTokens) < 2 || argTokens[0].Value != "..." {
		return false
	}
	rest := argTokens[1:]
	if len(rest) == 1 {
		return rest[0].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(rest[0].Value)
	}
	if len(rest) == 5 && rest[0].Kind == lexer.TokenKeyword && rest[0].Value == "new" &&
		rest[1].Kind == lexer.TokenIdent && rest[1].Value == "Uint8Array" &&
		rest[2].Value == "(" && rest[3].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(rest[3].Value) &&
		rest[4].Value == ")" {
		return true
	}
	if len(rest) >= 5 && rest[0].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(rest[0].Value) &&
		rest[1].Value == "." &&
		rest[2].Kind == lexer.TokenIdent && (rest[2].Value == "subarray" || rest[2].Value == "slice") &&
		rest[3].Value == "(" && rest[len(rest)-1].Value == ")" {
		depth := 0
		for j := 3; j < len(rest); j++ {
			tok := rest[j]
			if tok.Kind == lexer.TokenPunct && tok.Value == "(" {
				depth++
			} else if tok.Kind == lexer.TokenPunct && tok.Value == ")" {
				depth--
				if depth == 0 && j != len(rest)-1 {
					return false
				}
			}
			if j > 3 && j < len(rest)-1 && !isSafeSliceIndexToken(tok) {
				return false
			}
		}
		return depth == 0
	}
	return false
}

func isSensitiveSpreadIdent(name string) bool {
	switch name {
	case "eval", "Function", "require", "globalThis", "global", "window", "self", "process", "module", "atob":
		return true
	default:
		return false
	}
}

func isSafeSliceIndexToken(tok lexer.Token) bool {
	switch tok.Kind {
	case lexer.TokenNumber:
		return true
	case lexer.TokenIdent:
		return !isSensitiveSpreadIdent(tok.Value)
	case lexer.TokenPunct:
		switch tok.Value {
		case "(", ")", ",", ".", "+", "-", "*", "/":
			return true
		}
	}
	return false
}

func (s *fileScan) forLoopHeaderKeyword(closeParenIdx int, lhs string) (int, bool) {
	tokens := s.tokens
	if closeParenIdx <= 1 || tokens[closeParenIdx].Value != ")" {
		return -1, false
	}
	limit := closeParenIdx - 48
	if limit < 0 {
		limit = 0
	}
	depth := 1
	for j := closeParenIdx - 1; j >= limit; j-- {
		s.spend(1)
		tok := tokens[j]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case ")":
				depth++
			case "(":
				depth--
				if depth == 0 {
					if j > 0 && tokens[j-1].Kind == lexer.TokenKeyword && tokens[j-1].Value == "for" {
						return j - 1, true
					}
					return -1, false
				}
			case "{", "}":
				return -1, false
			}
		} else if tok.Kind == lexer.TokenIdent && (tok.Value == lhs || isSensitiveSpreadIdent(tok.Value)) {
			return -1, false
		}
	}
	return -1, false
}

// hasCleanLocalEmptyInitBefore reports whether lhs is initialized to "" in a
// local let/var declaration shortly before forKwIdx inside the same block with
// no intervening references to lhs that could capture or leak it.
func hasCleanLocalEmptyInitBefore(tokens []lexer.Token, forKwIdx int, lhs string) bool {
	limit := forKwIdx - 32
	if limit < 0 {
		limit = 0
	}
	for j := forKwIdx - 1; j >= limit; j-- {
		tok := tokens[j]
		if tok.Kind == lexer.TokenPunct && (tok.Value == "{" || tok.Value == "}") {
			return false
		}
		if tok.Kind != lexer.TokenIdent || tok.Value != lhs {
			continue
		}
		if j < 1 || j+2 >= forKwIdx {
			return false
		}
		if tokens[j+1].Value != "=" || !tokens[j+2].IsStringLiteral() || tokens[j+2].Value != "" {
			return false
		}
		if tokens[j-1].Kind == lexer.TokenKeyword && (tokens[j-1].Value == "let" || tokens[j-1].Value == "var") {
			return true
		}
		if tokens[j-1].Value == "," {
			// Comma-separated local declaration: let chunk = 32768, binary = "";
			for k := j - 2; k >= limit; k-- {
				kt := tokens[k]
				if kt.Kind == lexer.TokenKeyword && (kt.Value == "let" || kt.Value == "var") {
					return true
				}
				if kt.Kind == lexer.TokenPunct && (kt.Value == ";" || kt.Value == "{" || kt.Value == "}" || kt.Value == "(" || kt.Value == ")" || kt.Value == "=>") {
					return false
				}
				if kt.Kind == lexer.TokenIdent && kt.Value == lhs {
					return false
				}
			}
		}
		return false
	}
	return false
}

func (s *fileScan) matchesReturnBtoa(pos int, lhs string) bool {
	tokens := s.tokens
	if pos+4 >= len(tokens) {
		return false
	}
	if tokens[pos].Kind != lexer.TokenKeyword || tokens[pos].Value != "return" ||
		tokens[pos+1].Kind != lexer.TokenIdent || tokens[pos+1].Value != "btoa" ||
		tokens[pos+2].Value != "(" ||
		tokens[pos+3].Kind != lexer.TokenIdent || tokens[pos+3].Value != lhs ||
		tokens[pos+4].Value != ")" {
		return false
	}
	cur := pos + 5
	for reps := 0; reps < 4 && cur+6 < len(tokens) &&
		tokens[cur].Value == "." &&
		tokens[cur+1].Kind == lexer.TokenIdent && tokens[cur+1].Value == "replace" &&
		tokens[cur+2].Value == "("; reps++ {
		arg1 := tokens[cur+3]
		comma := tokens[cur+4]
		arg2 := tokens[cur+5]
		closeR := tokens[cur+6]
		if (arg1.Kind != lexer.TokenRegex && !arg1.IsStringLiteral()) ||
			comma.Value != "," || !arg2.IsStringLiteral() || closeR.Value != ")" {
			return false
		}
		cur += 7
	}
	return cur >= len(tokens) || tokens[cur].Kind == lexer.TokenEOF || tokens[cur].Value == ";" || tokens[cur].Value == "}"
}

// isUTF16SurrogateCharCodeArg reports whether an argument to String.fromCharCode
// is the standard ECMA-262 UTF-16 surrogate-pair conversion formula
// (e.g. `Math.floor((cp - 0x10000) / 0x400) + 0xD800` or
// `((cp - 0x10000) % 0x400) + 0xDC00`, or the `>> 10` / `& 0x3FF` equivalents)
// guarded by a BMP range check (`<= 0xFFFF` / `< 0x10000`) in the same function.
// Note that the `.map`/`.reduce` callback check still runs after this so array
// cipher decoders cannot abuse these constants.
func (s *fileScan) isUTF16SurrogateCharCodeArg(idx int, argTokens []lexer.Token) bool {
	tokens := s.tokens
	if idx < 2 || tokens[idx].Value != "fromCharCode" || tokens[idx-1].Value != "." ||
		tokens[idx-2].Kind != lexer.TokenIdent || tokens[idx-2].Value != "String" {
		return false
	}
	if !isUTF16SurrogatePairExpr(argTokens) {
		return false
	}
	return hasUTF16BMPGuardBefore(tokens, idx)
}

func isUTF16SurrogatePairExpr(argTokens []lexer.Token) bool {
	var (
		hasPlaneOffset bool
		hasHighBase    bool
		hasLowBase     bool
		hasHighScale   bool
		hasLowMask     bool
		cpIdent        string
	)
	for i, tok := range argTokens {
		switch tok.Kind {
		case lexer.TokenNumber:
			switch {
			case isHexOrDec(tok.Value, "0x10000", "65536"):
				hasPlaneOffset = true
			case isHexOrDec(tok.Value, "0xd800", "55296"):
				hasHighBase = true
			case isHexOrDec(tok.Value, "0xdc00", "56320"):
				hasLowBase = true
			case isHexOrDec(tok.Value, "0x400", "1024"):
				if i > 0 && argTokens[i-1].Kind == lexer.TokenPunct {
					if argTokens[i-1].Value == "/" {
						hasHighScale = true
					} else if argTokens[i-1].Value == "%" {
						hasLowMask = true
					}
				}
			case tok.Value == "10":
				if i > 0 && argTokens[i-1].Kind == lexer.TokenPunct && (argTokens[i-1].Value == ">>" || argTokens[i-1].Value == ">>>") {
					hasHighScale = true
				}
			case isHexOrDec(tok.Value, "0x3ff", "1023"):
				if i > 0 && argTokens[i-1].Kind == lexer.TokenPunct && argTokens[i-1].Value == "&" {
					hasLowMask = true
				}
			default:
				return false
			}
		case lexer.TokenIdent:
			if isSensitiveSpreadIdent(tok.Value) {
				return false
			}
			if tok.Value == "Math" || tok.Value == "floor" {
				continue
			}
			if cpIdent == "" {
				cpIdent = tok.Value
			} else if cpIdent != tok.Value {
				return false
			}
		case lexer.TokenPunct:
			switch tok.Value {
			case "(", ")", ".", "-", "+", "/", "%", ">>", ">>>", "&", "|":
			default:
				return false
			}
		default:
			return false
		}
	}
	if !hasPlaneOffset || cpIdent == "" {
		return false
	}
	return (hasHighBase && hasHighScale) || (hasLowBase && hasLowMask)
}

func hasUTF16BMPGuardBefore(tokens []lexer.Token, idx int) bool {
	limit := idx - 64
	if limit < 0 {
		limit = 0
	}
	foundGuard := false
	for j := idx - 1; j > limit; j-- {
		tok := tokens[j]
		if tok.Kind == lexer.TokenIdent && (tok.Value == "map" || tok.Value == "reduce") &&
			j > 0 && tokens[j-1].Value == "." &&
			j+1 < len(tokens) && tokens[j+1].Value == "(" {
			return false
		}
		if tok.Kind == lexer.TokenKeyword && tok.Value == "function" {
			// Reject anonymous callbacks passed directly to .map(function(...) { ... }).
			if j >= 3 && tokens[j-1].Value == "(" &&
				(tokens[j-2].Value == "map" || tokens[j-2].Value == "reduce") &&
				tokens[j-3].Value == "." {
				return false
			}
			return foundGuard
		}
		if tok.Kind != lexer.TokenNumber {
			continue
		}
		prev := tokens[j-1]
		if prev.Kind != lexer.TokenPunct {
			continue
		}
		if isHexOrDec(tok.Value, "0xffff", "65535") && (prev.Value == "<=" || prev.Value == ">") {
			foundGuard = true
		}
		if isHexOrDec(tok.Value, "0x10000", "65536") && (prev.Value == "<" || prev.Value == ">=") {
			foundGuard = true
		}
	}
	return foundGuard
}

func isHexOrDec(val, hexLower, dec string) bool {
	return val == dec || strings.EqualFold(val, hexLower)
}

// isSafePercentEscapeHexCharCodeArg reports whether a String.fromCharCode /
// String.fromCodePoint argument is a local, unexported RFC 3986 / RFC 5987
// percent-escape byte decoder (`parseInt(str[i + 1] + str[i + 2], 16)` or
// `parseInt(str.slice(i + 1, i + 3), 16)`) guarded by a preceding `%` check on
// the same string and index (e.g. content-disposition@1.1.0's decodeHexEscapes).
// Exported helpers, aliased/callback uses, calls with string literals, calls
// inside computed bracket subscripts, and calls passed directly to require/eval
// are rejected so percent-encoded payload loaders stay flagged.
func (s *fileScan) isSafePercentEscapeHexCharCodeArg(idx int, argTokens []lexer.Token) bool {
	tokens := s.tokens
	if idx < 2 || tokens[idx-1].Value != "." || tokens[idx-2].Kind != lexer.TokenIdent || tokens[idx-2].Value != "String" {
		return false
	}
	// Expect exact `parseInt(<expr>, 16)` or `Number.parseInt(<expr>, 16)` with
	// no surrounding operators on the returned code unit.
	pos := 0
	if len(argTokens) >= 7 &&
		argTokens[0].Kind == lexer.TokenIdent && argTokens[0].Value == "Number" &&
		argTokens[1].Kind == lexer.TokenPunct && argTokens[1].Value == "." {
		pos = 2
	}
	if pos+5 >= len(argTokens) ||
		argTokens[pos].Kind != lexer.TokenIdent || argTokens[pos].Value != "parseInt" ||
		argTokens[pos+1].Kind != lexer.TokenPunct || argTokens[pos+1].Value != "(" ||
		argTokens[len(argTokens)-1].Kind != lexer.TokenPunct || argTokens[len(argTokens)-1].Value != ")" {
		return false
	}
	// Last two tokens inside parseInt(...) must be `, 16` (or `, 0x10`).
	commaIdx := len(argTokens) - 3
	radixTok := argTokens[len(argTokens)-2]
	if argTokens[commaIdx].Kind != lexer.TokenPunct || argTokens[commaIdx].Value != "," ||
		radixTok.Kind != lexer.TokenNumber || !isHexOrDec(radixTok.Value, "0x10", "16") {
		return false
	}

	expr := argTokens[pos+2 : commaIdx]
	strIdent, idxIdent, ok := matchPercentHexExpr(expr)
	if !ok {
		return false
	}
	if !hasPercentEscapeGuardBefore(tokens, idx, strIdent, idxIdent) {
		return false
	}
	fnName, declIdentIdx, ok := s.enclosingLocalFunctionName(idx)
	if !ok {
		return false
	}
	return s.localStringHelperIsSafeInFile(fnName, declIdentIdx)
}

// enclosingLocalFunctionName returns the name and identifier token index of the
// enclosing non-exported `function name(...)` declaration around idx.
func (s *fileScan) enclosingLocalFunctionName(idx int) (string, int, bool) {
	tokens := s.tokens
	limit := idx - 256
	if limit < 0 {
		limit = 0
	}
	depth := 0
	for j := idx - 1; j >= limit; j-- {
		s.spend(1)
		tok := tokens[j]
		if tok.Kind != lexer.TokenPunct {
			continue
		}
		switch tok.Value {
		case "}":
			depth++
		case "{":
			if depth > 0 {
				depth--
				continue
			}
			if j < 4 || tokens[j-1].Kind != lexer.TokenPunct || tokens[j-1].Value != ")" {
				continue
			}
			pDepth := 1
			openParen := -1
			pLimit := j - 64
			if pLimit < 0 {
				pLimit = 0
			}
			for k := j - 2; k >= pLimit; k-- {
				s.spend(1)
				if tokens[k].Kind != lexer.TokenPunct {
					continue
				}
				if tokens[k].Value == ")" {
					pDepth++
				} else if tokens[k].Value == "(" {
					pDepth--
					if pDepth == 0 {
						openParen = k
						break
					}
				}
			}
			if openParen >= 2 &&
				tokens[openParen-1].Kind == lexer.TokenIdent &&
				tokens[openParen-2].Kind == lexer.TokenKeyword && tokens[openParen-2].Value == "function" {
				fnIdx := openParen - 2
				if fnIdx > 0 && tokens[fnIdx-1].Kind == lexer.TokenIdent && tokens[fnIdx-1].Value == "async" {
					fnIdx--
				}
				if fnIdx > 0 {
					prev := tokens[fnIdx-1]
					if (prev.Kind == lexer.TokenKeyword && (prev.Value == "export" || prev.Value == "default" || prev.Value == "return")) ||
						(prev.Kind == lexer.TokenPunct && (prev.Value == "=" || prev.Value == ":" || prev.Value == "(" || prev.Value == ",")) {
						return "", 0, false
					}
				}
				return tokens[openParen-1].Value, openParen - 1, true
			}
		}
	}
	return "", 0, false
}

// localStringHelperIsSafeInFile checks that every non-declaration reference to
// fnName in the file is a direct call on a non-literal expression, never
// exported, aliased, placed inside a computed bracket key, or passed directly
// to require/eval/Function/import.
func (s *fileScan) localStringHelperIsSafeInFile(fnName string, declIdentIdx int) bool {
	tokens := s.tokens
	n := len(tokens)
	s.spend(n)
	for k := 0; k < n; k++ {
		if k == declIdentIdx {
			continue
		}
		tok := tokens[k]
		if tok.Kind != lexer.TokenIdent || tok.Value != fnName {
			continue
		}
		// Ignore unrelated property accesses like obj.decodeHexEscapes unless
		// being assigned on exports (handled by the non-call check on the RHS).
		if k > 0 && tokens[k-1].Kind == lexer.TokenPunct && tokens[k-1].Value == "." {
			continue
		}
		// Every non-declaration reference must be a direct call `fnName(...)`.
		// This blocks `module.exports = d`, `exports.d = d`, `export { d }`,
		// `export default d`, `const f = d`, `return d`, and `.map(d)`.
		if k+1 >= n || tokens[k+1].Kind != lexer.TokenPunct || tokens[k+1].Value != "(" {
			return false
		}
		// Reject calls with string or template literal arguments (`d('%63...')`).
		if k+2 < n && (tokens[k+2].IsStringLiteral() || tokens[k+2].Kind == lexer.TokenTemplate) {
			return false
		}
		// Reject computed property access `[d(...)]`.
		if k > 0 && tokens[k-1].Kind == lexer.TokenPunct && tokens[k-1].Value == "[" {
			return false
		}
		// Reject direct passing into require/eval/Function/import.
		if k >= 2 && tokens[k-1].Kind == lexer.TokenPunct && tokens[k-1].Value == "(" {
			callee := tokens[k-2].Value
			if callee == "require" || callee == "eval" || callee == "Function" || callee == "import" {
				return false
			}
		}
		// Reject exported wrapper expressions like `module.exports = (x) => d(x)`.
		start := k - 16
		if start < 0 {
			start = 0
		}
		for b := k - 1; b >= start; b-- {
			bt := tokens[b]
			if bt.Kind == lexer.TokenPunct && (bt.Value == ";" || bt.Value == "}") {
				break
			}
			if (bt.Kind == lexer.TokenIdent && bt.Value == "exports") ||
				(bt.Kind == lexer.TokenKeyword && bt.Value == "export") {
				return false
			}
		}
	}
	return true
}

// matchPercentHexExpr matches the two-hex-digit slice immediately following a
// `%` escape at strIdent[idxIdent]:
//   - `strIdent[idxIdent + 1] + strIdent[idxIdent + 2]`
//   - `strIdent.slice(idxIdent + 1, idxIdent + 3)` / `substring(...)`
//   - `strIdent.substr(idxIdent + 1, 2)`
func matchPercentHexExpr(expr []lexer.Token) (strIdent, idxIdent string, ok bool) {
	isOffset := func(toks []lexer.Token, idxName, want string) bool {
		return len(toks) == 3 &&
			toks[0].Kind == lexer.TokenIdent && toks[0].Value == idxName &&
			toks[1].Kind == lexer.TokenPunct && toks[1].Value == "+" &&
			toks[2].Kind == lexer.TokenNumber && toks[2].Value == want
	}

	// Form A: str[idx + 1] + str[idx + 2]
	if len(expr) == 13 &&
		expr[0].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[0].Value) &&
		expr[1].Value == "[" && expr[5].Value == "]" &&
		expr[6].Kind == lexer.TokenPunct && expr[6].Value == "+" &&
		expr[7].Kind == lexer.TokenIdent && expr[7].Value == expr[0].Value &&
		expr[8].Value == "[" && expr[12].Value == "]" &&
		expr[2].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[2].Value) &&
		isOffset(expr[2:5], expr[2].Value, "1") &&
		isOffset(expr[9:12], expr[2].Value, "2") {
		return expr[0].Value, expr[2].Value, true
	}

	// Form B: str.slice(idx + 1, idx + 3) or str.substring(idx + 1, idx + 3)
	if len(expr) == 12 &&
		expr[0].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[0].Value) &&
		expr[1].Value == "." &&
		expr[2].Kind == lexer.TokenIdent && (expr[2].Value == "slice" || expr[2].Value == "substring") &&
		expr[3].Value == "(" && expr[7].Value == "," && expr[11].Value == ")" &&
		expr[4].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[4].Value) &&
		isOffset(expr[4:7], expr[4].Value, "1") &&
		isOffset(expr[8:11], expr[4].Value, "3") {
		return expr[0].Value, expr[4].Value, true
	}

	// Form C: str.substr(idx + 1, 2)
	if len(expr) == 10 &&
		expr[0].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[0].Value) &&
		expr[1].Value == "." &&
		expr[2].Kind == lexer.TokenIdent && expr[2].Value == "substr" &&
		expr[3].Value == "(" && expr[7].Value == "," && expr[9].Value == ")" &&
		expr[4].Kind == lexer.TokenIdent && !isSensitiveSpreadIdent(expr[4].Value) &&
		isOffset(expr[4:7], expr[4].Value, "1") &&
		expr[8].Kind == lexer.TokenNumber && expr[8].Value == "2" {
		return expr[0].Value, expr[4].Value, true
	}

	return "", "", false
}

// hasPercentEscapeGuardBefore checks within the current function/block (at most
// 64 tokens before idx) for a guard confirming strIdent[idxIdent] (or
// strIdent.charCodeAt(idxIdent)) is '%' (0x25 / 37), while rejecting `.map` /
// `.reduce` callback decoders.
func hasPercentEscapeGuardBefore(tokens []lexer.Token, idx int, strIdent, idxIdent string) bool {
	limit := idx - 64
	if limit < 0 {
		limit = 0
	}
	isEqOp := func(tok lexer.Token) bool {
		return tok.Kind == lexer.TokenPunct && (tok.Value == "===" || tok.Value == "==")
	}
	isPercentStr := func(tok lexer.Token) bool {
		return tok.IsStringLiteral() && tok.Value == "%"
	}
	isPercentCode := func(tok lexer.Token) bool {
		return tok.Kind == lexer.TokenNumber && isHexOrDec(tok.Value, "0x25", "37")
	}

	foundGuard := false
	for j := idx - 1; j >= limit; j-- {
		tok := tokens[j]
		if tok.Kind == lexer.TokenIdent && (tok.Value == "map" || tok.Value == "reduce") &&
			j > 0 && tokens[j-1].Value == "." &&
			j+1 < len(tokens) && tokens[j+1].Value == "(" {
			return false
		}
		if tok.Kind == lexer.TokenKeyword && tok.Value == "function" {
			if j >= 3 && tokens[j-1].Value == "(" &&
				(tokens[j-2].Value == "map" || tokens[j-2].Value == "reduce") &&
				tokens[j-3].Value == "." {
				return false
			}
			return foundGuard
		}

		// Match `strIdent[idxIdent] === '%'` or `'%' === strIdent[idxIdent]`.
		if j+5 < idx &&
			tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == strIdent &&
			tokens[j+1].Value == "[" &&
			tokens[j+2].Kind == lexer.TokenIdent && tokens[j+2].Value == idxIdent &&
			tokens[j+3].Value == "]" &&
			isEqOp(tokens[j+4]) && isPercentStr(tokens[j+5]) {
			foundGuard = true
		}
		if j+5 < idx &&
			isPercentStr(tokens[j]) && isEqOp(tokens[j+1]) &&
			tokens[j+2].Kind == lexer.TokenIdent && tokens[j+2].Value == strIdent &&
			tokens[j+3].Value == "[" &&
			tokens[j+4].Kind == lexer.TokenIdent && tokens[j+4].Value == idxIdent &&
			tokens[j+5].Value == "]" {
			foundGuard = true
		}

		// Match `strIdent.charCodeAt(idxIdent) === 0x25` (or 37) and reversed.
		if j+7 < idx &&
			tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == strIdent &&
			tokens[j+1].Value == "." &&
			tokens[j+2].Kind == lexer.TokenIdent && tokens[j+2].Value == "charCodeAt" &&
			tokens[j+3].Value == "(" &&
			tokens[j+4].Kind == lexer.TokenIdent && tokens[j+4].Value == idxIdent &&
			tokens[j+5].Value == ")" &&
			isEqOp(tokens[j+6]) && isPercentCode(tokens[j+7]) {
			foundGuard = true
		}
		if j+7 < idx &&
			isPercentCode(tokens[j]) && isEqOp(tokens[j+1]) &&
			tokens[j+2].Kind == lexer.TokenIdent && tokens[j+2].Value == strIdent &&
			tokens[j+3].Value == "." &&
			tokens[j+4].Kind == lexer.TokenIdent && tokens[j+4].Value == "charCodeAt" &&
			tokens[j+5].Value == "(" &&
			tokens[j+6].Kind == lexer.TokenIdent && tokens[j+6].Value == idxIdent &&
			tokens[j+7].Value == ")" {
			foundGuard = true
		}
	}
	return foundGuard
}

// decodeStaticEncodedLiteral attempts bounded decoding of a static base64/hex
// argument to atob(...) or Buffer.from(..., "base64"|"hex").
func decodeStaticEncodedLiteral(raw string, encoding string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || len(s) > maxStaticDecodeInput {
		return "", false
	}
	var decoded []byte
	var err error
	switch strings.ToLower(encoding) {
	case "base64", "atob":
		decoded, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(s)
		}
	case "base64url":
		decoded, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(s)
		}
	case "hex":
		decoded, err = hex.DecodeString(s)
	default:
		return "", false
	}
	if err != nil || len(decoded) == 0 || !utf8.Valid(decoded) {
		return "", false
	}
	return string(decoded), true
}

// decodePercentObfuscatedLiteral decodes a string literal that percent-encodes
// at least three RFC 3986 unreserved ASCII identifier characters ([A-Za-z0-9_.-]),
// such as '%63%68%69%6c%64%5f%70%72%6f%63%65%73%73' ("child_process"). Normal
// URLs and headers percent-encode spaces, punctuation, or non-ASCII bytes and
// are skipped cleanly.
func decodePercentObfuscatedLiteral(raw string) (string, bool) {
	if len(raw) < 9 || len(raw) > maxStaticDecodeInput || strings.Count(raw, "%") < 3 {
		return "", false
	}
	if strings.Contains(raw, "://") {
		return "", false
	}
	hexVal := func(b byte) (byte, bool) {
		switch {
		case b >= '0' && b <= '9':
			return b - '0', true
		case b >= 'a' && b <= 'f':
			return b - 'a' + 10, true
		case b >= 'A' && b <= 'F':
			return b - 'A' + 10, true
		default:
			return 0, false
		}
	}
	out := make([]byte, 0, len(raw))
	unreservedEncoded := 0
	for i := 0; i < len(raw); {
		if raw[i] == '%' && i+2 < len(raw) {
			if hi, ok1 := hexVal(raw[i+1]); ok1 {
				if lo, ok2 := hexVal(raw[i+2]); ok2 {
					b := (hi << 4) | lo
					if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-' {
						unreservedEncoded++
					}
					out = append(out, b)
					i += 3
					continue
				}
			}
		}
		out = append(out, raw[i])
		i++
	}
	if unreservedEncoded < 3 || len(out) == 0 || !utf8.Valid(out) {
		return "", false
	}
	return string(out), true
}

// inspectPercentDecodedLiteral checks a percent-obfuscated literal for hidden
// sensitive modules, shell primitives, secret paths, or egress destinations
// that did not already appear verbatim in raw.
func inspectPercentDecodedLiteral(raw, decoded string) (caps model.Capability, reasons []string, hosts []string, suspicious []string) {
	rawLower := strings.ToLower(raw)
	decLower := strings.ToLower(decoded)
	for mod := range codeExecModules {
		if (len(mod) >= 4 && strings.Contains(decLower, mod) && !strings.Contains(rawLower, mod)) ||
			(len(mod) < 4 && decLower == mod && rawLower != mod) {
			caps |= model.CapCodeExec | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("percent-encoded literal references execution module %q", mod))
			break
		}
	}
	for mod := range netEgressModules {
		if len(mod) >= 4 && strings.Contains(decLower, mod) && !strings.Contains(rawLower, mod) {
			caps |= model.CapNetEgress | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("percent-encoded literal references network module %q", mod))
			break
		}
	}
	if pat, ok := matchSecretString(decoded); ok {
		if _, rawOK := matchSecretString(raw); !rawOK {
			caps |= model.CapSecretPaths | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("percent-encoded literal references secret path/token %q", pat))
		}
	}
	for _, sh := range []string{"curl ", "wget ", "bash -c", "/bin/sh", "powershell", "cmd /c", "eval(", "execsync", "execfile", "spawn"} {
		if strings.Contains(decLower, sh) && !strings.Contains(rawLower, sh) {
			caps |= model.CapCodeExec | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("percent-encoded literal contains shell/exec primitive %q", strings.TrimSpace(sh)))
			break
		}
	}
	hosts, suspicious = extractEgressDestinations(decoded)
	if len(suspicious) > 0 {
		caps |= model.CapNetEgress | model.CapObfuscation
	}
	return caps, reasons, hosts, suspicious
}

// inspectDecodedPayload examines statically decoded base64/hex payloads for
// hidden capabilities (sensitive modules, shell commands, secret paths, egress).
func inspectDecodedPayload(decoded string) (caps model.Capability, reasons []string, hosts []string, suspicious []string) {
	lower := strings.ToLower(decoded)
	for mod := range codeExecModules {
		if strings.Contains(lower, mod) {
			caps |= model.CapCodeExec | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("decoded payload references execution module %q", mod))
			break
		}
	}
	for mod := range netEgressModules {
		if len(mod) >= 4 && strings.Contains(lower, mod) {
			caps |= model.CapNetEgress | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("decoded payload references network module %q", mod))
			break
		}
	}
	if pat, ok := matchSecretString(decoded); ok {
		caps |= model.CapSecretPaths | model.CapObfuscation
		reasons = append(reasons, fmt.Sprintf("decoded payload references secret path/token %q", pat))
	}
	for _, sh := range []string{"curl ", "wget ", "bash -c", "/bin/sh", "powershell", "cmd /c", "eval(", "execsync"} {
		if strings.Contains(lower, sh) {
			caps |= model.CapCodeExec | model.CapObfuscation
			reasons = append(reasons, fmt.Sprintf("decoded payload contains shell/exec primitive %q", strings.TrimSpace(sh)))
			break
		}
	}
	hosts, suspicious = extractEgressDestinations(decoded)
	if len(suspicious) > 0 {
		caps |= model.CapNetEgress | model.CapObfuscation
	}
	return caps, reasons, hosts, suspicious
}

// maxHostLen is the longest name DNS resolves, 253 bytes. Hosts and sinks up
// to this length are kept as they are; longer ones are kept as the bounded
// stand-ins boundEgressName makes, after they have been classified whole.
const maxHostLen = 253

// extractEgressDestinations scans a string for http(s)/ws(s) URLs using stdlib
// net/url + net/netip (no backtracking regexes) and returns normalized external
// hosts plus any high-risk suspicious egress sinks (raw public IPs, webhooks, OAST/C2).
// Each host is normalized as a URL parser would before resolving it, and is
// classified whole however long it is, since the length that reaches DNS can
// be far shorter: the parser drops soft hyphens and encodes non-ASCII labels.
func extractEgressDestinations(text string) (hosts []string, suspicious []string) {
	if len(text) < 10 {
		return nil, nil
	}
	idx := findNextURLScheme(text, 0)
	if idx < 0 {
		return nil, nil
	}

	var seenHost map[string]bool
	var seenSusp map[string]bool

	for pos := 0; idx >= 0; {
		end := idx
		for end < len(text) && !isURLStopByte(text[end]) {
			end++
		}
		rawURL := strings.TrimRight(text[idx:end], ".,;:!?")
		pos = end

		host, urlPath, ok := fastParseEgressURL(rawURL)
		if !ok {
			u, err := url.Parse(rawURL)
			if err != nil || u.Host == "" {
				idx = findNextURLScheme(text, pos)
				continue
			}
			host = normalizeHost(u.Hostname())
			urlPath = u.Path
		}
		if host == "" || ignoredEgressHosts[host] {
			idx = findNextURLScheme(text, pos)
			continue
		}
		label, isSusp := classifySuspiciousEgress(host, urlPath)
		kept := boundEgressName(host)
		switch len(hosts) {
		case 0:
			hosts = append(hosts, kept)
		case 1:
			if hosts[0] != kept {
				seenHost = map[string]bool{hosts[0]: true, kept: true}
				hosts = append(hosts, kept)
			}
		default:
			if !seenHost[kept] {
				seenHost[kept] = true
				hosts = append(hosts, kept)
			}
		}
		if isSusp {
			keptLabel := boundEgressName(label)
			switch len(suspicious) {
			case 0:
				suspicious = append(suspicious, keptLabel)
			case 1:
				if suspicious[0] != keptLabel {
					seenSusp = map[string]bool{suspicious[0]: true, keptLabel: true}
					suspicious = append(suspicious, keptLabel)
				}
			default:
				if !seenSusp[keptLabel] {
					seenSusp[keptLabel] = true
					suspicious = append(suspicious, keptLabel)
				}
			}
		}
		idx = findNextURLScheme(text, pos)
	}
	if len(hosts) > 1 {
		slices.Sort(hosts)
	}
	if len(suspicious) > 1 {
		slices.Sort(suspicious)
	}
	return hosts, suspicious
}

// fastParseEgressURL parses common pure-ASCII http(s)/ws(s) URLs without
// allocating a net/url.URL. Anything with userinfo ('@'), percent-encoding,
// IPv6 brackets, control/non-ASCII bytes, or unusual ports falls back to
// net/url.Parse + normalizeHost for full RFC/IDNA parity.
func fastParseEgressURL(rawURL string) (host, urlPath string, ok bool) {
	sep := strings.Index(rawURL, "://")
	if sep < 2 {
		return "", "", false
	}
	authStart := sep + 3
	if authStart >= len(rawURL) {
		return "", "", false
	}
	authEnd := authStart
	colon := -1
	hasUpper := false
	for authEnd < len(rawURL) {
		c := rawURL[authEnd]
		if c == '/' || c == '?' || c == '#' {
			break
		}
		if c == ':' {
			if colon >= 0 {
				return "", "", false
			}
			colon = authEnd
		} else if colon >= 0 {
			if c < '0' || c > '9' {
				return "", "", false
			}
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			// valid lowercase hostname/IPv4 byte
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else {
			return "", "", false
		}
		authEnd++
	}
	hostEnd := authEnd
	if colon >= 0 {
		hostEnd = colon
	}
	if hostEnd == authStart {
		return "", "", false
	}
	// Validate remainder of URL has no control/non-ASCII or percent-escapes
	// that url.Parse would reject or unescape in Path.
	pathStart := authEnd
	pathEnd := authEnd
	inPath := authEnd < len(rawURL) && rawURL[authEnd] == '/'
	for i := authEnd; i < len(rawURL); i++ {
		c := rawURL[i]
		if c < 0x20 || c == 0x7f {
			return "", "", false
		}
		if inPath {
			if c == '?' || c == '#' {
				pathEnd = i
				inPath = false
			} else if c == '%' {
				return "", "", false
			}
		}
	}
	if inPath {
		pathEnd = len(rawURL)
	}
	h := rawURL[authStart:hostEnd]
	if hasUpper {
		h = strings.ToLower(h)
	}
	h = strings.TrimRight(h, ".")
	if h == "" {
		return "", "", false
	}
	if pathEnd > pathStart {
		urlPath = rawURL[pathStart:pathEnd]
	}
	return h, urlPath, true
}

// normalizeHost maps a URL host the way WHATWG URL parsers such as Node's
// do before resolving it, so a host is classified as the name that would be
// looked up. It lowercases, drops the code points IDNA ignores (soft
// hyphens, zero width spaces, word joiners, variation selectors), maps
// fullwidth ASCII, the ideographic full stops and long s to ASCII, and trims
// trailing dots. Other IDNA compatibility mappings are not applied.
func normalizeHost(host string) string {
	ascii := true
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.TrimRight(strings.ToLower(host), ".")
	}
	var b strings.Builder
	b.Grow(len(host))
	for _, r := range host {
		switch {
		case isIDNAIgnored(r):
			continue
		case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII, including the fullwidth full stop
			r -= 0xFF01 - '!'
		case r == 0x3002 || r == 0xFF61: // ideographic and halfwidth ideographic full stops
			r = '.'
		case r == 0x017F: // long s
			r = 's'
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimRight(b.String(), ".")
}

// isIDNAIgnored reports whether IDNA mapping (UTS #46) removes r from a
// domain name, as it does soft hyphens and zero width spaces.
func isIDNAIgnored(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x034F, r >= 0x180B && r <= 0x180D, r == 0x180F,
		r == 0x200B, r == 0x2060, r == 0x2064, r >= 0xFE00 && r <= 0xFE0F,
		r == 0xFEFF, r >= 0x1BCA0 && r <= 0x1BCA3, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return false
}

// boundEgressName returns a host or sink label longer than maxHostLen as a
// stand-in of a bounded length: a hash of the whole name followed by its
// last bytes, so the stand-in still ends in the name's domain. Distinct
// names keep distinct stand-ins, and every stand-in is longer than
// maxHostLen, so none can equal a name that is kept as it is.
func boundEgressName(name string) string {
	if len(name) <= maxHostLen {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	prefix := hex.EncodeToString(sum[:16]) + "~"
	// Start the tail just far enough back that the stand-in exceeds
	// maxHostLen even after moving forward to a rune boundary.
	start := len(name) - (maxHostLen + utf8.UTFMax - len(prefix))
	for i := 0; i < utf8.UTFMax-1 && !utf8.RuneStart(name[start]); i++ {
		start++
	}
	return prefix + name[start:]
}

// urlSchemes are the URL schemes extractEgressDestinations looks for, in
// lowercase. None ends with another, so at most one ends at a given "://".
var urlSchemes = [...]string{"https", "http", "wss", "ws"}

// findNextURLScheme returns the offset in text of the next http, https, ws
// or wss URL that starts at or after from, or -1 if there is none. Schemes
// match in any ASCII case, as URL parsers read them. It searches text
// itself, not a lowercased copy, whose offsets differ wherever lowercasing
// changes a character's length, and it finds each "://" once and checks
// the letters before it, so a scan of the whole text is linear in its
// length however many URLs it holds.
func findNextURLScheme(text string, from int) int {
	for search := from; search < len(text); {
		i := strings.Index(text[search:], "://")
		if i < 0 {
			return -1
		}
		sep := search + i
		for _, scheme := range urlSchemes {
			if start := sep - len(scheme); start >= from && asciiEqualFold(text[start:sep], scheme) {
				return start
			}
		}
		search = sep + len("://")
	}
	return -1
}

// asciiEqualFold reports whether s equals lower, a lowercase ASCII word,
// when ASCII letters in s are lowercased. Other bytes must match exactly.
func asciiEqualFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func isURLStopByte(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', ')', ']', '}', '\\':
		return true
	}
	return false
}

func looksLikeIP(host string) bool {
	if len(host) == 0 {
		return false
	}
	c := host[0]
	return (c >= '0' && c <= '9') || strings.IndexByte(host, ':') >= 0
}

func hostMatchesSuffix(host, suffix string) bool {
	if host == suffix {
		return true
	}
	return len(host) > len(suffix) && host[len(host)-len(suffix)-1] == '.' && strings.HasSuffix(host, suffix)
}

func asciiHasPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	return asciiEqualFold(s[:len(lowerPrefix)], lowerPrefix)
}

// lastTwoLabels returns the last two dot-separated labels of host (or host
// itself if it has fewer than two dots).
func lastTwoLabels(host string) string {
	last := strings.LastIndexByte(host, '.')
	if last <= 0 {
		return host
	}
	prev := strings.LastIndexByte(host[:last], '.')
	if prev < 0 {
		return host
	}
	return host[prev+1:]
}

func classifySuspiciousEgress(host, rawPath string) (string, bool) {
	// 1. Raw public IPv4/IPv6 URL literal (excluding loopback/private/link-local/unspecified).
	if looksLikeIP(host) {
		if addr, err := netip.ParseAddr(host); err == nil {
			if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsUnspecified() {
				return "raw-ip:" + addr.String(), true
			}
			return "", false
		}
	}
	// 2. Known webhook / exfiltration host+path combinations (e.g. Discord/Slack webhooks).
	for _, hp := range suspiciousEgressHostPaths {
		if hostMatchesSuffix(host, hp.hostSuffix) && asciiHasPrefixFold(rawPath, hp.pathPrefix) {
			if hp.requireSuffix && len(strings.TrimRight(rawPath, "/")) <= len(strings.TrimRight(hp.pathPrefix, "/")) {
				continue
			}
			return host + hp.pathPrefix, true
		}
	}
	// 3. Known OAST, C2 tunnel, webhook, paste, and Telegram bot API hosts.
	if suspiciousEgress2Label[lastTwoLabels(host)] || hostMatchesSuffix(host, "api.telegram.org") {
		return host, true
	}
	return "", false
}

// isHostPropertyValue reports whether tokens[idx] is the value of a `host` or
// `hostname` object literal property (e.g. `{ hostname: "45.133.1.2" }`).
func isHostPropertyValue(tokens []lexer.Token, idx int) bool {
	if idx < 2 || tokens[idx-1].Kind != lexer.TokenPunct || tokens[idx-1].Value != ":" {
		return false
	}
	key := tokens[idx-2]
	if key.Kind != lexer.TokenIdent && key.Kind != lexer.TokenString {
		return false
	}
	return key.Value == "host" || key.Value == "hostname"
}

var benignPublicDNSResolvers = map[string]bool{
	"1.1.1.1":         true,
	"1.0.0.1":         true,
	"8.8.8.8":         true,
	"8.8.4.4":         true,
	"9.9.9.9":         true,
	"149.112.112.112": true,
	"208.67.222.222":  true,
	"208.67.220.220":  true,
}

var (
	rfc5737TestNet1 = netip.MustParsePrefix("192.0.2.0/24")
	rfc5737TestNet2 = netip.MustParsePrefix("198.51.100.0/24")
	rfc5737TestNet3 = netip.MustParsePrefix("203.0.113.0/24")
	rfc6598CGNAT    = netip.MustParsePrefix("100.64.0.0/10")
	ipv4Broadcast   = netip.MustParseAddr("255.255.255.255")
)

// extractSchemelessSuspiciousHost detects bare OAST/webhook/tunnel hostnames
// (including leading-dot suffixes such as ".xyz.oastify.com" used in DNS exfil)
// and host-context raw public IPv4 literals (such as `hostname: "185.x.x.x"` or
// `"45.x.x.x:8080"`) in literals without an http(s):// scheme.
func extractSchemelessSuspiciousHost(raw string, allowBareIP bool) (host, label string, ok bool) {
	if len(raw) < 7 || len(raw) > 256 || strings.Contains(raw, "://") {
		return "", "", false
	}
	s := strings.TrimSpace(raw)
	if len(s) < 7 || strings.ContainsAny(s, " \t\r\n<>\"'`\\") {
		return "", "", false
	}
	// Trim optional leading dot (`.abc.oastify.com` in template DNS exfil).
	leadingDot := strings.HasPrefix(s, ".")
	if leadingDot {
		s = strings.TrimLeft(s, ".")
	}
	if len(s) < 5 || !strings.ContainsRune(s, '.') {
		return "", "", false
	}

	urlPath := ""
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		urlPath = s[slash:]
		s = s[:slash]
	}
	hasPort := false
	if colon := strings.LastIndexByte(s, ':'); colon > 0 {
		portPart := s[colon+1:]
		if len(portPart) > 0 && len(portPart) <= 5 {
			allDigits := true
			for i := 0; i < len(portPart); i++ {
				if portPart[i] < '0' || portPart[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				hasPort = true
				s = s[:colon]
			}
		}
	}
	s = strings.TrimRight(s, ".")
	if len(s) < 5 || !strings.ContainsRune(s, '.') {
		return "", "", false
	}
	// Reject invalid hostname bytes before normalizing.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "", "", false
		}
	}
	norm := strings.ToLower(s)
	if norm == "" || ignoredEgressHosts[norm] {
		return "", "", false
	}

	// 1. Bare public IPv4 literal (only when in host/hostname property or explicit host:port
	//    so 4-part version strings like "1.2.3.4" never false-positive).
	if (allowBareIP || hasPort) && !leadingDot && urlPath == "" && looksLikeIP(norm) {
		if addr, err := netip.ParseAddr(norm); err == nil && addr.Is4() {
			if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() &&
				!addr.IsLinkLocalMulticast() && !addr.IsMulticast() && !addr.IsUnspecified() &&
				addr != ipv4Broadcast && !rfc5737TestNet1.Contains(addr) &&
				!rfc5737TestNet2.Contains(addr) && !rfc5737TestNet3.Contains(addr) &&
				!rfc6598CGNAT.Contains(addr) && !benignPublicDNSResolvers[addr.String()] {
				return addr.String(), "raw-ip:" + addr.String(), true
			}
		}
		return "", "", false
	}

	// 2. Known webhook host+path combinations (e.g. hooks.slack.com/services/...).
	for _, hp := range suspiciousEgressHostPaths {
		if hostMatchesSuffix(norm, hp.hostSuffix) && asciiHasPrefixFold(urlPath, hp.pathPrefix) {
			if hp.requireSuffix && len(strings.TrimRight(urlPath, "/")) <= len(strings.TrimRight(hp.pathPrefix, "/")) {
				continue
			}
			return norm, norm + hp.pathPrefix, true
		}
	}

	// 3. Known OAST, C2 tunnel, webhook, paste, and Telegram bot API domains.
	if suspiciousEgress2Label[lastTwoLabels(norm)] || hostMatchesSuffix(norm, "api.telegram.org") {
		return norm, norm, true
	}
	return "", "", false
}

// analyzeLifecycleScript inspects npm install/prepare shell commands for
// downloaders, inline execution, and suspicious egress URLs.
func analyzeLifecycleScript(hook, cmd string) (caps model.Capability, ev []model.Evidence, hosts []string, suspicious []string) {
	lower := strings.ToLower(cmd)
	snippet := scriptSnippet(hook, cmd)
	shellSignals := []struct {
		needle string
		capBit model.Capability
		reason string
	}{
		{"curl ", model.CapNetEgress | model.CapCodeExec, "install hook invokes curl"},
		{"wget ", model.CapNetEgress | model.CapCodeExec, "install hook invokes wget"},
		{"| sh", model.CapCodeExec, "install hook pipes payload into sh"},
		{"| bash", model.CapCodeExec, "install hook pipes payload into bash"},
		{"bash -c", model.CapCodeExec, "install hook executes inline bash -c"},
		{"sh -c", model.CapCodeExec, "install hook executes inline sh -c"},
		{"powershell", model.CapCodeExec, "install hook invokes PowerShell"},
		{"cmd /c", model.CapCodeExec, "install hook invokes cmd /c"},
		{"base64 -d", model.CapObfuscation | model.CapCodeExec, "install hook decodes base64 payload"},
		{"base64 --decode", model.CapObfuscation | model.CapCodeExec, "install hook decodes base64 payload"},
		{"node -e", model.CapCodeExec, "install hook runs inline node -e code"},
		{"python -c", model.CapCodeExec, "install hook runs inline python -c code"},
		{"python3 -c", model.CapCodeExec, "install hook runs inline python3 -c code"},
		{"nslookup ", model.CapNetEgress | model.CapCodeExec, "install hook invokes nslookup"},
		{"dig ", model.CapNetEgress | model.CapCodeExec, "install hook invokes dig"},
		{"nc ", model.CapNetEgress | model.CapCodeExec, "install hook invokes netcat"},
		{"certutil", model.CapNetEgress | model.CapCodeExec, "install hook invokes certutil"},
		{"/dev/tcp/", model.CapNetEgress | model.CapCodeExec, "install hook uses bash /dev/tcp network redirect"},
	}

	for _, sig := range shellSignals {
		if strings.Contains(lower, sig.needle) {
			caps |= sig.capBit
			ev = append(ev, model.Evidence{
				Capability: sig.capBit,
				CapName:    sig.capBit.String(),
				File:       "package.json",
				Line:       1,
				Snippet:    snippet,
				Reason:     fmt.Sprintf("%s (%q)", sig.reason, hook),
			})
		}
	}

	dlxBits := model.CapDownloadExec | model.CapNetEgress | model.CapCodeExec
	dlxReason, dlx := matchShellDownloadExec(cmd)
	if dlx {
		dlxReason = fmt.Sprintf("install hook %s (%q)", dlxReason, hook)
	} else {
		for _, code := range inlineNodeCode(cmd) {
			if f := findDownloadExec(lexer.ExtractTokens("inline.js", []byte(code))); len(f) > 0 {
				dlxReason, dlx = fmt.Sprintf("install hook runs inline node code: %s (%q)", f[0].reason, hook), true
				break
			}
		}
	}
	if dlx {
		caps |= dlxBits
		ev = append(ev, model.Evidence{
			Capability: dlxBits,
			CapName:    dlxBits.String(),
			File:       "package.json",
			Line:       1,
			Snippet:    truncateSnippet(fmt.Sprintf("%s: %s", hook, cmd)),
			Reason:     dlxReason,
		})
	}

	hosts, suspicious = extractEgressDestinations(cmd)
	for _, field := range strings.Fields(cmd) {
		trimmed := strings.Trim(field, "\"'`;|&()[]{}")
		if shHost, shLabel, ok := extractSchemelessSuspiciousHost(trimmed, false); ok {
			if !slices.Contains(hosts, shHost) {
				hosts = append(hosts, shHost)
			}
			if !slices.Contains(suspicious, shLabel) {
				suspicious = append(suspicious, shLabel)
			}
		}
	}
	if len(hosts) > 1 {
		slices.Sort(hosts)
	}
	if len(suspicious) > 1 {
		slices.Sort(suspicious)
	}
	if len(suspicious) > 0 {
		caps |= model.CapNetEgress
		for _, s := range suspicious {
			// A fingerprint keeps no more evidence than this, however many
			// sinks a script names.
			if len(ev) == maxEvidence {
				break
			}
			ev = append(ev, model.Evidence{
				Capability: model.CapNetEgress,
				CapName:    model.CapNetEgress.String(),
				File:       "package.json",
				Line:       1,
				Snippet:    snippet,
				Reason:     fmt.Sprintf("install hook references suspicious egress sink %q", s),
			})
		}
	}
	return caps, ev, hosts, suspicious
}

// scriptSnippet is truncateSnippet of "hook: cmd", made from the start of
// cmd alone. A script can be as large as the manifest, and copying all of
// it for each piece of evidence made a 1 MiB script naming 30,000 sinks
// take 9 s.
func scriptSnippet(hook, cmd string) string {
	if len(cmd) > maxSnippetLen {
		cmd = cmd[:maxSnippetLen]
	}
	return truncateSnippet(hook + ": " + cmd)
}

func diffStringSets(prev, next []string) []string {
	if len(next) == 0 {
		return nil
	}
	prevSet := make(map[string]bool, len(prev))
	for _, s := range prev {
		prevSet[s] = true
	}
	var added []string
	for _, s := range next {
		if !prevSet[s] {
			added = append(added, s)
		}
	}
	slices.Sort(added)
	return added
}

// normalizeCoupledFilePath canonicalizes a relative file path for cross-version
// coupled-file set diffing (CG-03), masking bundler content-hash segments such as
// `dist/chunk-A1B2C3D4.mjs`, `dist/chunks/base.CYbb9pQW.js`, or
// `dist/register-Ciecs-Zx.cjs` -> `dist/chunk-*.mjs` so benign Rollup/Vite/esbuild
// rebuilds do not false-positive when chunk hashes rotate.
func normalizeCoupledFilePath(raw string) string {
	norm := strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(raw), "./"), "\\", "/")
	slash := strings.LastIndexByte(norm, '/')
	dir := ""
	base := norm
	if slash >= 0 {
		dir = norm[:slash+1]
		base = norm[slash+1:]
	}
	dot := strings.LastIndexByte(base, '.')
	stem := base
	rest := ""
	if dot > 0 {
		stem = base[:dot]
		rest = base[dot:]
	}
	// Rollup/Vite/esbuild frequently emit 8-char Base64URL chunk hashes that may
	// themselves contain '-' or '_' (e.g. `register-Ciecs-Zx`, `defaultSettingsView-D-g2vrvf`).
	if len(stem) > 9 {
		sep := stem[len(stem)-9]
		if sep == '-' || sep == '.' {
			tail8 := stem[len(stem)-8:]
			if looksLikeRollupHash8(tail8) {
				return dir + stem[:len(stem)-8] + "*" + rest
			}
		}
	}
	// Mask embedded 3-part semver tags in filenames (e.g. `sharp-wasm32-0.35.5.node.js`
	// -> `sharp-wasm32-*.node.js`) so version-stamped WASM/native loaders do not
	// false-positive on every patch release.
	stem = maskSemverSegments(stem)

	// Standard trailing `-<hash>` or `.<hash>` segments (len >= 6, hex or mixed alnum+digits).
	for _, sep := range []byte{'-', '.'} {
		if idx := strings.LastIndexByte(stem, sep); idx > 0 {
			suffix := stem[idx+1:]
			if looksLikeContentHash(suffix) {
				stem = stem[:idx+1] + "*"
				break
			}
		}
	}
	return dir + stem + rest
}

// normalizeBinaryPath masks embedded 3-part semver tags in native binary
// filenames (e.g. `package/lib/sharp-linux-x64-0.35.6.node` ->
// `package/lib/sharp-linux-x64-*.node` and `package/lib/libvips-cpp.so.8.18.8`
// -> `package/lib/libvips-cpp.so.*`) so version-stamped platform binaries match
// 1:1 across releases while any renamed or newly added binary path stays distinct.
func normalizeBinaryPath(raw string) string {
	norm := strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(raw), "./"), "\\", "/")
	slash := strings.LastIndexByte(norm, '/')
	dir := ""
	base := norm
	if slash >= 0 {
		dir = norm[:slash+1]
		base = norm[slash+1:]
	}
	return dir + maskSemverSegments(base)
}

// maskSemverSegments replaces 3-part numeric semver tokens (`X.Y.Z`, optionally
// preceded by 'v' and optionally followed by a recognized prerelease suffix
// such as `-rc.0`, `-beta.1`, `-alpha.2`, or `-canary.123`) bounded by '-',
// '_', or '.' (or end of stem) with `*`.
func maskSemverSegments(stem string) string {
	for i := 0; i < len(stem); i++ {
		sep := stem[i]
		if sep != '-' && sep != '_' && sep != '.' {
			continue
		}
		j := i + 1
		if j < len(stem) && (stem[j] == 'v' || stem[j] == 'V') {
			j++
		}
		end, ok := scanSemverTriple(stem, j)
		if !ok {
			continue
		}
		if end < len(stem) && stem[end] == '-' {
			if preEnd, preOK := scanSemverPrerelease(stem, end); preOK {
				end = preEnd
			}
		}
		if end == len(stem) || stem[end] == '.' || stem[end] == '-' || stem[end] == '_' {
			return stem[:i+1] + "*" + stem[end:]
		}
	}
	return stem
}

// scanSemverPrerelease advances past a recognized SemVer prerelease suffix
// starting at `start` (pointing at '-'), such as `-rc.0`, `-beta.2`,
// `-alpha-1`, or `-canary.20260101`, stopping before a trailing file extension
// like `.node`, `.so`, `.dll`, `.dylib`, or `.wasm`.
func scanSemverPrerelease(s string, start int) (int, bool) {
	if start >= len(s) || s[start] != '-' {
		return start, false
	}
	p := start + 1
	tagStart := p
	for p < len(s) && ((s[p] >= 'a' && s[p] <= 'z') || (s[p] >= 'A' && s[p] <= 'Z')) {
		p++
	}
	tag := strings.ToLower(s[tagStart:p])
	switch tag {
	case "alpha", "beta", "rc", "canary", "next", "dev", "pre", "nightly", "insiders", "preview", "snapshot", "experimental", "exp", "stage":
	default:
		return start, false
	}
	// Consume optional trailing prerelease identifiers (`.0`, `.12`, `-abc123`)
	// while never swallowing known binary/script file extensions.
	for p < len(s) {
		if s[p] == '.' || s[p] == '-' {
			segStart := p + 1
			segEnd := segStart
			for segEnd < len(s) && ((s[segEnd] >= '0' && s[segEnd] <= '9') ||
				(s[segEnd] >= 'a' && s[segEnd] <= 'z') ||
				(s[segEnd] >= 'A' && s[segEnd] <= 'Z')) {
				segEnd++
			}
			if segEnd == segStart {
				break
			}
			if s[p] == '.' {
				ext := strings.ToLower(s[segStart:segEnd])
				if ext == "node" || ext == "so" || ext == "dll" || ext == "dylib" || ext == "wasm" || ext == "exe" || ext == "js" || ext == "mjs" || ext == "cjs" || ext == "ts" || ext == "mts" || ext == "cts" {
					break
				}
			}
			p = segEnd
			continue
		}
		break
	}
	return p, true
}

func scanSemverTriple(s string, start int) (int, bool) {
	p := start
	for part := range 3 {
		dStart := p
		for p < len(s) && s[p] >= '0' && s[p] <= '9' {
			p++
		}
		if p == dStart || p-dStart > 5 {
			return 0, false
		}
		if part < 2 {
			if p >= len(s) || s[p] != '.' {
				return 0, false
			}
			p++
		}
	}
	return p, true
}

// looksLikeRollupHash8 matches 8-character Base64URL chunk hashes emitted by
// Rollup, Vite, and esbuild (e.g. `CYbb9pQW`, `loq3nxmB`, `Ciecs-Zx`, `D-g2vrvf`).
// Requires mixed upper+lower case (or digits with mixed case) to avoid colliding
// with ordinary English filename segments.
func looksLikeRollupHash8(s string) bool {
	if len(s) != 8 {
		return false
	}
	var upper, lower, digits int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digits++
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	if upper == 0 || lower == 0 {
		return false
	}
	// Require either a digit or at least 2 uppercase letters (and not simple TitleCase).
	if digits >= 1 {
		return true
	}
	return upper >= 2 || (upper == 1 && !(s[0] >= 'A' && s[0] <= 'Z'))
}

func looksLikeContentHash(s string) bool {
	if len(s) < 6 || len(s) > 40 {
		return false
	}
	digits := 0
	letters := 0
	hexOnly := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			letters++
		case (c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z') || c == '_':
			letters++
			hexOnly = false
		default:
			return false
		}
	}
	if hexOnly && ((len(s) >= 6 && digits > 0) || len(s) >= 8) {
		return true
	}
	// Base62/Rollup chunk hashes (e.g. `Ck9x2P1a`): >=8 chars with both digits and letters.
	return len(s) >= 8 && digits >= 2 && letters >= 2
}
