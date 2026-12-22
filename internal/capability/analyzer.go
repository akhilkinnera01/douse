// Package capability performs static capability extraction, fingerprinting,
// and version-to-version security delta analysis for npm packages.
package capability

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/lexer"
	"github.com/akhilkinnera01/douse/internal/model"
)

const maxPooledTokens = 65536

type fileScratch struct {
	tokens []lexer.Token
	pairs  []int32
	groups []int32
}

var fileScratchPool = sync.Pool{
	New: func() any { return &fileScratch{} },
}

// AnalyzerVersion is incremented whenever static capability detection rules
// change so cached fingerprints produced by older analyzer revisions are
// automatically invalidated and re-analyzed.
const AnalyzerVersion = 27

const (
	maxSnippetLen      = 160
	maxEvidencePerFile = 200
	entropyThreshold   = 4.8
	entropyMinLen      = 48
	minifiedBlobBytes  = 10 * 1024
	minifiedMaxLines   = 3
)

// maxEvidence caps the evidence a whole fingerprint keeps. Evidence only
// explains a decision: the capabilities that drive it are recorded in full,
// so evidence past this cap is dropped, as it is past maxEvidencePerFile.
// Without it, evidence grows with the file count: a 208 KiB tarball of
// 12,000 small files kept 2.4M items and grew the heap by 2.9 GiB. The most
// among 31 large npm packages was 8,987 (aws-cdk-lib).
const maxEvidence = 20_000

// maxEgressDestinations caps the distinct egress hosts a fingerprint keeps,
// and separately its distinct suspicious egress sinks. Unlike evidence,
// both drive decisions, so a package with more is refused rather than
// fingerprinted in part. The most among 31 large npm packages was 328 hosts
// (googleapis) and no suspicious sinks.
const maxEgressDestinations = 10_000

// ErrFingerprintLimit is returned when a package yields more egress hosts,
// suspicious egress sinks, MCP artifacts or MCP artifact text than a
// fingerprint keeps.
var ErrFingerprintLimit = errors.New("fingerprint exceeds limit")

// analysisWorkBase and analysisWorkPerToken bound the steps that analyzing a
// file may take: a bounded analysis refuses a file whose scans take more
// than analysisWorkBase steps plus analysisWorkPerToken steps per token.
// A scan that can run past the token it starts from, such as splitting a
// call's arguments, counts each token it visits as a step, and each 64
// bytes of text it hashes or sorts; other work is linear in the tokens.
// Most of these scans are linear too, but splitting calls nested in calls,
// or walking objects whose depth a stray closing bracket lowers, takes
// steps quadratic in the tokens, and without the limit the time to match.
// The most among 31 large npm packages is 2.03 steps per token, and a file
// made only of MCP tool definitions takes 2.60.
const (
	analysisWorkBase     = 1 << 12
	analysisWorkPerToken = 32
)

// ErrAnalysisLimit is returned when analyzing a file takes more steps than
// analysisWorkBase and analysisWorkPerToken allow.
var ErrAnalysisLimit = errors.New("analysis exceeds work limit")

const (
	secretTrigDot uint8 = 1 << iota
	secretTrigDUnder
	secretTrigSlash
	secretTrigSlashE
	secretTrigSpaceDS
)

type secretPathEntry struct {
	pat    string
	req    uint8
	dotBit uint32
}

const (
	dotBitA uint32 = 1 << 0
	dotBitB uint32 = 1 << ('b' - 'a')
	dotBitC uint32 = 1 << ('c' - 'a')
	dotBitD uint32 = 1 << ('d' - 'a')
	dotBitE uint32 = 1 << ('e' - 'a')
	dotBitG uint32 = 1 << ('g' - 'a')
	dotBitJ uint32 = 1 << ('j' - 'a')
	dotBitK uint32 = 1 << ('k' - 'a')
	dotBitN uint32 = 1 << ('n' - 'a')
	dotBitP uint32 = 1 << ('p' - 'a')
	dotBitS uint32 = 1 << ('s' - 'a')
	dotBitZ uint32 = 1 << ('z' - 'a')

	allSecretDotBits = dotBitA | dotBitB | dotBitC | dotBitD | dotBitE | dotBitG | dotBitJ | dotBitK | dotBitN | dotBitP | dotBitS | dotBitZ
)

var secretPathEntries = []secretPathEntry{
	{".ssh", secretTrigDot, dotBitS},
	{".aws", secretTrigDot, dotBitA},
	{".npmrc", secretTrigDot, dotBitN},
	{".claude", secretTrigDot, dotBitC},
	{".cursor", secretTrigDot, dotBitC},
	{"mcp.json", secretTrigDot, dotBitJ},
	{"id_rsa", secretTrigDUnder, 0},
	{"id_ed25519", secretTrigDUnder, 0},
	{"id_ecdsa", secretTrigDUnder, 0},
	{".kube/config", secretTrigDot | secretTrigSlash, dotBitK},
	{".docker/config.json", secretTrigDot | secretTrigSlash, dotBitD},
	{".netrc", secretTrigDot, dotBitN},
	{".gnupg", secretTrigDot, dotBitG},
	{".pypirc", secretTrigDot, dotBitP},
	{".git-credentials", secretTrigDot, dotBitG},
	{".bashrc", secretTrigDot, dotBitB},
	{".zshrc", secretTrigDot, dotBitZ},
	{".profile", secretTrigDot, dotBitP},
	{".git/hooks", secretTrigDot | secretTrigSlash, dotBitG},
	{"/etc/passwd", secretTrigSlashE, 0},
	{"/etc/shadow", secretTrigSlashE, 0},
	{"wallet.dat", secretTrigDot, dotBitD},
	{"login data", secretTrigSpaceDS, 0},
	{"local state", secretTrigSpaceDS, 0},
}

var secretEnvSubstrings = []string{
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"NPM_TOKEN",
	"NODE_AUTH_TOKEN",
	"AWS_SECRET",
	"AWS_ACCESS_KEY_ID",
	"AWS_SESSION_TOKEN",
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"SLACK_TOKEN",
	"STRIPE_SECRET",
}

var netEgressModules = map[string]bool{
	"http":       true,
	"https":      true,
	"http2":      true,
	"tls":        true,
	"node:http":  true,
	"node:https": true,
	"node:http2": true,
	"node:tls":   true,
	"net":        true,
	"node:net":   true,
	"dns":        true,
	"node:dns":   true,
	"dgram":      true,
	"node:dgram": true,
	"undici":     true,
	"axios":      true,
	"node-fetch": true,
	"got":        true,
	"superagent": true,
	"ky":         true,
}

var codeExecModules = map[string]bool{
	"child_process":       true,
	"node:child_process":  true,
	"vm":                  true,
	"node:vm":             true,
	"worker_threads":      true,
	"node:worker_threads": true,
	"inspector":           true,
	"node:inspector":      true,
}

// npm install lifecycle hooks that execute when installing a published registry tarball.
// Note: "prepublish" (publish-only since npm 5+, e.g. function-bind@1.1.2) and
// "preprepare"/"prepare"/"postprepare" (local repo & git-dep only per npm/arborist,
// e.g. uuid@14.0.1/14.0.3 running husky/lefthook) never execute when installing a
// tarball from an npm registry. Git/URL dependencies are independently blocked by
// inspectRemoteDeps.
var lifecycleScripts = []string{
	"preinstall",
	"install",
	"postinstall",
}

func isGlobalObject(name string) bool {
	switch name {
	case "globalThis", "window", "global", "self":
		return true
	}
	return false
}

// AnalyzeSource lexes and inspects a single JS/TS/MJS/CJS source file, returning
// pinned capability evidence, the combined capability bitmask, and any extracted
// MCP tool-registration artifacts. Its constant folding and analysis work
// are unbounded, as in BuildFingerprint, and it stops collecting artifacts
// just past their caps.
func AnalyzeSource(filename string, src []byte) ([]model.Evidence, model.Capability, []model.MCPArtifact) {
	tokens, _ := sourceTokens(filename, src, nil)
	ev, caps, arts, _, _, _ := analyzeSourceDetailed(filename, src, tokens, false)
	return ev, caps, arts
}

// sourceTokens lexes src and folds its constants within budget, producing the
// token stream that analyzeSourceDetailed inspects. A nil budget is unlimited.
func sourceTokens(filename string, src []byte, budget *lexer.FoldBudget) ([]lexer.Token, error) {
	return sourceTokensInto(filename, src, budget, nil, 0, false)
}

func sourceTokensInto(filename string, src []byte, budget *lexer.FoldBudget, dst []lexer.Token, tokenHint int, zeroCopy bool) ([]lexer.Token, error) {
	var tokens []lexer.Token
	var err error
	if zeroCopy {
		tokens, err = lexer.ExtractTokensZeroCopyInto(filename, src, budget, dst, tokenHint)
	} else {
		tokens, err = lexer.ExtractTokensWithBudgetInto(filename, src, budget, dst)
	}
	if err != nil {
		return nil, err
	}
	return propagateConstStrings(tokens, budget)
}

type stringDataCandidate struct {
	file   string
	line   int
	method string
}

type fileScanSignals struct {
	hasDynamicRequire       bool
	hasPercentObfuscatedLit bool
	exemptStringData        []stringDataCandidate
}

// analyzeSourceDetailed inspects the tokens of one file, returning its
// evidence, capabilities, MCP artifacts, egress hosts and suspicious egress
// sinks. If bounded, a file whose scans take more steps than its tokens
// allow fails with ErrAnalysisLimit.
func analyzeSourceDetailed(filename string, src []byte, tokens []lexer.Token, bounded bool) ([]model.Evidence, model.Capability, []model.MCPArtifact, []string, []string, error) {
	var egressHosts, suspiciousEgress destinations
	ev, caps, arts, _, _, _, err := analyzeSourceDetailedInto(filename, src, tokens, bounded, nil, nil, nil, nil, &egressHosts, &suspiciousEgress)
	if err != nil {
		return nil, 0, nil, nil, nil, err
	}
	return ev, caps, arts, egressHosts.sorted(), suspiciousEgress.sorted(), nil
}

func analyzeSourceDetailedInto(
	filename string,
	src []byte,
	tokens []lexer.Token,
	bounded bool,
	pairsBuf, groupsBuf []int32,
	registryDeps map[string]string,
	imported map[string]bool,
	egressHosts, suspiciousEgress *destinations,
) ([]model.Evidence, model.Capability, []model.MCPArtifact, []int32, []int32, fileScanSignals, error) {
	s := initFileScan(tokens, bounded, pairsBuf, groupsBuf)
	ev, caps, arts, sig := s.analyze(filename, src, registryDeps, imported, egressHosts, suspiciousEgress)
	if s.over() {
		return nil, 0, nil, s.pairs, s.groups, fileScanSignals{}, fmt.Errorf("%w: more than %d steps for %d tokens", ErrAnalysisLimit, s.limit, len(tokens))
	}
	return ev, caps, arts, s.pairs, s.groups, sig, nil
}

func isInterestingChainRoot(name string, osAliases, vmAliases map[string]bool) bool {
	switch name {
	case "globalThis", "window", "global", "self", "process", "Deno", "WebAssembly", "Module", "module", "os", "vm", "constructor":
		return true
	}
	return osAliases[name] || vmAliases[name]
}

func (s *fileScan) analyze(
	filename string,
	src []byte,
	registryDeps map[string]string,
	imported map[string]bool,
	egressHosts, suspiciousEgress *destinations,
) ([]model.Evidence, model.Capability, []model.MCPArtifact, fileScanSignals) {
	tokens := s.tokens
	var (
		evidence []model.Evidence
		caps     model.Capability
	)

	addEvidence := func(capBit model.Capability, line int, reason string) {
		caps |= capBit
		if len(evidence) >= maxEvidencePerFile {
			return
		}
		// Reasons quote identifiers and hosts from the source, which can be as
		// long as the file, so they are truncated like snippets. Snippets are
		// filled in once the file's evidence is known.
		evidence = append(evidence, model.Evidence{
			Capability: capBit,
			CapName:    capBit.String(),
			File:       filename,
			Line:       line,
			Reason:     strings.Clone(truncateSnippet(reason)),
		})
	}

	// Track local module bindings, createRequire aliases, imports, download-exec
	// candidates, and MCP method/schema hints in one fused token pass.
	var osAliases, osFnAliases, vmAliases map[string]bool
	var impBuf [8]importRef
	imports, dxNet, dxExec, dxSink, hasMCPMethod, hasDescriptionKey := s.prescan(&osAliases, &osFnAliases, &vmAliases, impBuf[:0])

	// 1. Imports & require(...) checks (NetEgress, CodeExec, and imported registry deps).
	hasDynamicRequire := false
	hasStaticCodeExec := false
	for _, imp := range imports {
		if len(registryDeps) > 0 && imp.module != "" {
			mod := imp.module
			if strings.HasPrefix(mod, "@") {
				scope, rest, _ := strings.Cut(mod, "/")
				pkg, _, _ := strings.Cut(rest, "/")
				mod = scope + "/" + pkg
			} else {
				mod, _, _ = strings.Cut(mod, "/")
			}
			if _, ok := registryDeps[mod]; ok {
				imported[mod] = true
			}
		}
		if imp.isDynamic && imp.module == "" {
			hasDynamicRequire = true
			continue
		}
		if isNetEgressModule(imp.module) {
			addEvidence(model.CapNetEgress, imp.line, fmt.Sprintf("imports/requires network module %q", imp.module))
		}
		if codeExecModules[imp.module] {
			hasStaticCodeExec = true
			addEvidence(model.CapCodeExec, imp.line, fmt.Sprintf("imports/requires execution module %q", imp.module))
		}
	}

	// 2. Unified member access chains (zero-alloc stack buffer for chains <= 8 parts).
	// Ordinary roots that cannot match env/net/exec chains advance without filling
	// partsBuf or invoking matchers, tracking only adjacent ".constructor.constructor".
	var chainBuf [8]string
	nTokens := len(tokens)
	for i := 0; i < nTokens; {
		tok := &tokens[i]
		if tok.Kind != lexer.TokenIdent && !(tok.Kind == lexer.TokenKeyword && tok.Value == "this") {
			i++
			continue
		}
		// Fast skip: if next token cannot continue a member chain, advance immediately.
		if i+1 >= nTokens || tokens[i+1].Kind != lexer.TokenPunct {
			i++
			continue
		}
		nv := tokens[i+1].Value
		if nv != "." && nv != "?." && nv != "[" {
			i++
			continue
		}
		startLine := tok.Line
		j := i + 1
		if !isInterestingChainRoot(tok.Value, osAliases, vmAliases) {
			prevCtor := false
			hasCtorPair := false
			for j < nTokens {
				tj := &tokens[j]
				if tj.Kind == lexer.TokenPunct && (tj.Value == "." || tj.Value == "?.") &&
					j+1 < nTokens && (tokens[j+1].Kind == lexer.TokenIdent || tokens[j+1].Kind == lexer.TokenKeyword) {
					isCtor := tokens[j+1].Value == "constructor"
					if prevCtor && isCtor {
						hasCtorPair = true
					}
					prevCtor = isCtor
					j += 2
					continue
				}
				brackIdx := j
				if tj.Kind == lexer.TokenPunct && tj.Value == "?." &&
					j+1 < nTokens && tokens[j+1].Value == "[" {
					brackIdx = j + 1
				}
				if tokens[brackIdx].Kind == lexer.TokenPunct && tokens[brackIdx].Value == "[" {
					if prop, nextIdx, ok := matchConstBracket(tokens, brackIdx); ok {
						isCtor := prop == "constructor"
						if prevCtor && isCtor {
							hasCtorPair = true
						}
						prevCtor = isCtor
						j = nextIdx
						continue
					}
				}
				break
			}
			if hasCtorPair {
				hasStaticCodeExec = true
				addEvidence(model.CapCodeExec, startLine, "accesses chained constructor.constructor (dynamic Function)")
			}
			i = j
			continue
		}
		parts := chainBuf[:1]
		parts[0] = tok.Value
		hasBrack := false
		for j < nTokens {
			tj := &tokens[j]
			if tj.Kind == lexer.TokenPunct && (tj.Value == "." || tj.Value == "?.") &&
				j+1 < nTokens && (tokens[j+1].Kind == lexer.TokenIdent || tokens[j+1].Kind == lexer.TokenKeyword) {
				parts = append(parts, tokens[j+1].Value)
				j += 2
				continue
			}
			brackIdx := j
			if tj.Kind == lexer.TokenPunct && tj.Value == "?." &&
				j+1 < nTokens && tokens[j+1].Value == "[" {
				brackIdx = j + 1
			}
			if tokens[brackIdx].Kind == lexer.TokenPunct && tokens[brackIdx].Value == "[" {
				if prop, nextIdx, ok := matchConstBracket(tokens, brackIdx); ok {
					parts = append(parts, prop)
					hasBrack = true
					j = nextIdx
					continue
				}
			}
			break
		}
		if len(parts) >= 2 {
			called := j < nTokens && tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "("
			ch := memberChain{
				parts:    parts,
				called:   called,
				line:     startLine,
				hasBrack: hasBrack,
			}
			if matched, reason := matchEnvAccessChain(ch, osAliases); matched {
				addEvidence(model.CapEnvAccess, ch.line, reason)
			}
			if matched, reason := matchNetEgressChain(ch); matched {
				addEvidence(model.CapNetEgress, ch.line, reason)
			}
			if matched, reason := matchCodeExecChain(ch, vmAliases); matched {
				hasStaticCodeExec = true
				addEvidence(model.CapCodeExec, ch.line, reason)
			}
		}
		i = j
	}

	// 3. Direct identifier calls/references, destructuring, and string/secret checks.
	var base64Calls []base64Call
	hasEvalOrExecInFile := hasStaticCodeExec
	hasDynamicRootSubscript := false
	hasPercentObfuscatedLit := false
	hasShadowedBtoa := false
	var stringDataCandidates []stringDataCandidate
	var fileBase64Candidates []stringDataCandidate
	var fileUTF16Candidates []stringDataCandidate
	charCodeCalls := 0
	literalCharCodeCalls := 0
	charCodeFirstLine := 0
	var seenURLInline [8]string
	seenURLInlineLen := 0
	var seenCleanURLStrings map[string]struct{}
	type schemelessHostHit struct {
		host  string
		label string
		line  int
	}
	var schemelessHits []schemelessHostHit

	for i := 0; i < nTokens; i++ {
		tok := &tokens[i]

		switch tok.Kind {
		case lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateHead, lexer.TokenTemplateMiddle, lexer.TokenTemplateTail:
			// String literals / template parts: secret paths, egress hosts, and high Shannon entropy.
			if pat, ok := matchSecretString(tok.Value); ok {
				addEvidence(model.CapSecretPaths, tok.Line, fmt.Sprintf("references sensitive path/token %q", pat))
			}
			if len(tok.Value) >= 10 {
				seen := false
				if seenCleanURLStrings != nil {
					_, seen = seenCleanURLStrings[tok.Value]
				} else {
					for k := 0; k < seenURLInlineLen; k++ {
						if seenURLInline[k] == tok.Value {
							seen = true
							break
						}
					}
				}
				if !seen {
					hosts, susp := extractEgressDestinations(tok.Value)
					if len(hosts) > 0 || len(susp) > 0 {
						egressHosts.add(hosts...)
						if len(susp) > 0 {
							suspiciousEgress.add(susp...)
							for _, s := range susp {
								addEvidence(model.CapNetEgress, tok.Line, fmt.Sprintf("references suspicious egress sink %q", s))
							}
						} else if seenCleanURLStrings == nil && seenURLInlineLen < len(seenURLInline) {
							seenURLInline[seenURLInlineLen] = tok.Value
							seenURLInlineLen++
						} else if len(seenCleanURLStrings) < 512 {
							if seenCleanURLStrings == nil {
								seenCleanURLStrings = make(map[string]struct{}, 16)
								for k := 0; k < seenURLInlineLen; k++ {
									seenCleanURLStrings[seenURLInline[k]] = struct{}{}
								}
							}
							seenCleanURLStrings[tok.Value] = struct{}{}
						}
					} else if len(schemelessHits) < 32 {
						allowBareIP := isHostPropertyValue(tokens, i)
						if shHost, shLabel, ok := extractSchemelessSuspiciousHost(tok.Value, allowBareIP); ok {
							schemelessHits = append(schemelessHits, schemelessHostHit{
								host:  shHost,
								label: shLabel,
								line:  tok.Line,
							})
						}
					}
				}
			}
			if tok.Kind == lexer.TokenString || tok.Kind == lexer.TokenTemplate {
				if ent, runeLen, ok := isObfuscatedHighEntropyLiteral(tok.Value); ok {
					addEvidence(model.CapObfuscation, tok.Line, fmt.Sprintf("high-entropy string literal (%.2f bits/char, len=%d)", ent, runeLen))
				}
				if decoded, ok := decodePercentObfuscatedLiteral(tok.Value); ok {
					hasPercentObfuscatedLit = true
					decCaps, decReasons, decHosts, decSusp := inspectPercentDecodedLiteral(tok.Value, decoded)
					if decCaps != 0 {
						for _, r := range decReasons {
							addEvidence(decCaps, tok.Line, r)
						}
						if decCaps.Has(model.CapCodeExec) {
							hasEvalOrExecInFile = true
						}
					}
					egressHosts.add(decHosts...)
					if len(decSusp) > 0 {
						suspiciousEgress.add(decSusp...)
						for _, susp := range decSusp {
							addEvidence(model.CapNetEgress|model.CapObfuscation, tok.Line, fmt.Sprintf("percent-encoded literal references suspicious egress sink %q", susp))
						}
					}
				}
			}
			continue

		case lexer.TokenIdent, lexer.TokenKeyword:
		default:
			continue
		}

		// Unicode-escaped JS identifiers (e.g. ev\u0061l, \u{72}equire) are a classic evasion signal.
		if tok.EscapedIdent {
			addEvidence(model.CapObfuscation, tok.Line, fmt.Sprintf("uses Unicode escape sequence in identifier %q", tok.Value))
		}

		// Secret env identifiers (e.g. process.env.GITHUB_TOKEN).
		if tok.Kind == lexer.TokenIdent {
			if pat, ok := matchSecretIdent(tok.Value); ok {
				addEvidence(model.CapSecretPaths, tok.Line, fmt.Sprintf("references sensitive credential identifier %q", pat))
			}
		}

		// Destructured os.homedir() / os.userInfo() call.
		if len(osFnAliases) > 0 && osFnAliases[tok.Value] && isBareCall(tokens, i) {
			addEvidence(model.CapEnvAccess, tok.Line, fmt.Sprintf("calls os.%s()", tok.Value))
		}

		// Disjoint identifier-specific checks in one switch.
		switch tok.Value {
		case "env":
			// Destructured env from process: `const { env } = process`
			if isDestructuredProcessEnv(tokens, i) {
				addEvidence(model.CapEnvAccess, tok.Line, "destructures env from process")
			}

		case "fetch":
			// Bare fetch(...) call (excluding arbitrary obj.fetch()).
			if isBareCall(tokens, i) {
				addEvidence(model.CapNetEgress, tok.Line, "calls global fetch()")
			}

		case "XMLHttpRequest", "WebSocket":
			// XMLHttpRequest / WebSocket usage (skipping `typeof X` feature checks).
			if !isTypeofOperand(tokens, i) && !isMemberPropName(tokens, i) {
				addEvidence(model.CapNetEgress, tok.Line, fmt.Sprintf("uses %s network API", tok.Value))
			}

		case "eval":
			// Bare eval(...), indirect (0, eval)(...), or value aliasing (`const fn = eval`).
			if isBareCall(tokens, i) || isIndirectEval(tokens, i) {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, "invokes eval()")
			} else if isBareEvalAlias(tokens, i) {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, "aliases eval() function")
			}

		case "btoa":
			if isIdentShadowedOrAssigned(tokens, i) {
				hasShadowedBtoa = true
			}

		case "Function":
			// new Function(...) or bare Function(...)
			if i+1 < nTokens && tokens[i+1].Kind == lexer.TokenPunct && tokens[i+1].Value == "(" {
				if (i > 0 && tokens[i-1].Kind == lexer.TokenKeyword && tokens[i-1].Value == "new") || isBareCall(tokens, i) {
					hasEvalOrExecInFile = true
					addEvidence(model.CapCodeExec, tok.Line, "constructs dynamic function via Function()")
				}
			}

		case "Reflect":
			// Reflect.construct(Function, ...) / Reflect.apply(eval|Function, ...)
			if reason, ok := isReflectExecCall(tokens, i); ok {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, reason)
			}

		case "constructor":
			// Prototype-chain constructor.constructor(...) code execution bypass.
			if isChainedConstructorCall(tokens, i) {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, "invokes chained constructor.constructor() dynamic code execution")
			}

		case "globalThis", "global", "window", "self", "process", "module":
			// Computed non-literal subscript on security-critical roots excluding Symbol.* keys.
			if reason, ok := matchDynamicRootSubscript(tokens, i); ok {
				hasDynamicRootSubscript = true
				addEvidence(model.CapDynamicReflection, tok.Line, reason)
			}

		case "fromCharCode", "fromCodePoint":
			// String.fromCharCode(...) / fromCodePoint(...)
			charCodeCalls++
			if charCodeFirstLine == 0 {
				charCodeFirstLine = tok.Line
			}
			if s.isLiteralCharCodeCall(i) {
				literalCharCodeCalls++
			}
			if s.isCharCodeFlood(i) {
				addEvidence(model.CapObfuscation, tok.Line, fmt.Sprintf("constructs string via String.%s() numeric sequence", tok.Value))
			} else {
				switch s.classifyDynamicCharCodeUse(i) {
				case charCodeDynamic:
					if s.isProvenStringDataUse(i) {
						stringDataCandidates = append(stringDataCandidates, stringDataCandidate{
							file:   filename,
							line:   tok.Line,
							method: tok.Value,
						})
					} else {
						addEvidence(model.CapDynamicReflection|model.CapObfuscation, tok.Line, fmt.Sprintf("dynamic/callback String.%s() runtime string construction", tok.Value))
					}
				case charCodeDeferredPkg:
					stringDataCandidates = append(stringDataCandidates, stringDataCandidate{
						file:   filename,
						line:   tok.Line,
						method: tok.Value,
					})
				case charCodeDeferredFileBase64:
					fileBase64Candidates = append(fileBase64Candidates, stringDataCandidate{
						file:   filename,
						line:   tok.Line,
						method: tok.Value,
					})
				case charCodeDeferredFileUTF16:
					fileUTF16Candidates = append(fileUTF16Candidates, stringDataCandidate{
						file:   filename,
						line:   tok.Line,
						method: tok.Value,
					})
				}
			}

		case "atob", "Buffer":
			// Encoded decode call detection: Buffer.from(..., "base64"|"hex") or atob(...).
			if bc, ok := s.matchBase64Call(i); ok {
				base64Calls = append(base64Calls, bc)
				if bc.decoded != "" {
					decCaps, decReasons, decHosts, decSusp := inspectDecodedPayload(bc.decoded)
					if decCaps != 0 {
						for _, r := range decReasons {
							addEvidence(decCaps, bc.line, r)
						}
						if decCaps.Has(model.CapCodeExec) {
							hasEvalOrExecInFile = true
						}
					}
					egressHosts.add(decHosts...)
					if len(decSusp) > 0 {
						suspiciousEgress.add(decSusp...)
						for _, s := range decSusp {
							addEvidence(model.CapNetEgress|model.CapObfuscation, bc.line, fmt.Sprintf("decoded %s payload references suspicious egress sink %q", bc.kind, s))
						}
					}
				}
			}
		}
	}

	// 3b. Sparse String.fromCharCode/fromCodePoint accumulation across a file
	// (defeats splitting a numeric char-code flood across >= 3 single-character calls
	// or combining repeated charCode decoding with computed globalThis/process reflection,
	// without false-positiving on ordinary scalar UTF-8/MIME/glob parsers).
	if literalCharCodeCalls >= 3 || (charCodeCalls >= 3 && hasDynamicRootSubscript) {
		addEvidence(model.CapDynamicReflection|model.CapObfuscation, charCodeFirstLine, fmt.Sprintf("repeated String.fromCharCode/fromCodePoint calls (%d occurrences) reconstructing strings", charCodeCalls))
	}

	// 3c. Schemeless OAST/webhook/tunnel/host-IP literals inside network-capable files
	// (catches `https.request({hostname: "abc.oastify.com"})`, `dns.lookup(hex + ".xyz.interact.sh")`,
	// and `net.connect({host: "185.x.x.x"})` without flagging docs or version strings).
	if len(schemelessHits) > 0 && caps.Has(model.CapNetEgress) {
		for _, h := range schemelessHits {
			egressHosts.add(boundEgressName(h.host))
			label := boundEgressName(h.label)
			suspiciousEgress.add(label)
			addEvidence(model.CapNetEgress, h.line, fmt.Sprintf("references schemeless suspicious egress sink %q", label))
		}
	}

	// 4. Base64/hex decoding paired with exec / eval / dynamic or same-statement require.
	if len(base64Calls) > 0 {
		for _, bc := range base64Calls {
			if hasEvalOrExecInFile || hasDynamicRequire || bc.nearExecOrRequire {
				addEvidence(model.CapObfuscation, bc.line, fmt.Sprintf("encoded decoding (%s) paired with execution or dynamic require", bc.kind))
			}
		}
	}

	// 4b. Fetched content run as code (download-and-execute droppers).
	for _, f := range findDownloadExecWithCandidates(tokens, dxNet, dxExec, dxSink) {
		addEvidence(model.CapDownloadExec|model.CapNetEgress|model.CapCodeExec, f.line, f.reason)
	}

	// 5. Heavily minified single-line blob (> 10KB on <= 3 lines with short identifiers).
	if len(src) > minifiedBlobBytes && countSourceLines(src) <= minifiedMaxLines && hasShortIdentifiers(tokens) {
		addEvidence(model.CapObfuscation, 1, fmt.Sprintf("minified single-line blob (%d bytes on %d lines with short identifiers)", len(src), countSourceLines(src)))
	}

	// 6. Revoke local string data attribution when the surrounding file
	// contains dynamic require, reflection, execution, obfuscated literals
	// or sensitive capabilities.
	var deferredStringData []stringDataCandidate
	if len(stringDataCandidates) > 0 {
		const unsafeStringDataFileCaps = model.CapCodeExec | model.CapNetEgress | model.CapEnvAccess |
			model.CapSecretPaths | model.CapDynamicReflection | model.CapDownloadExec
		if hasDynamicRequire || hasEvalOrExecInFile || hasDynamicRootSubscript ||
			hasPercentObfuscatedLit || caps.HasAny(unsafeStringDataFileCaps) {
			for _, cand := range stringDataCandidates {
				addEvidence(model.CapDynamicReflection|model.CapObfuscation, cand.line, fmt.Sprintf("dynamic/callback String.%s() runtime string construction", cand.method))
			}
		} else {
			deferredStringData = stringDataCandidates
		}
	}
	const unsafeFileCharCodeCaps = model.CapCodeExec | model.CapDynamicReflection | model.CapDownloadExec
	fileHasExecOrReflection := hasDynamicRequire || hasEvalOrExecInFile || hasDynamicRootSubscript ||
		hasPercentObfuscatedLit || caps.HasAny(unsafeFileCharCodeCaps)
	if len(fileBase64Candidates) > 0 && (fileHasExecOrReflection || hasShadowedBtoa) {
		for _, cand := range fileBase64Candidates {
			addEvidence(model.CapDynamicReflection|model.CapObfuscation, cand.line, fmt.Sprintf("dynamic/callback String.%s() runtime string construction", cand.method))
		}
	}
	if len(fileUTF16Candidates) > 0 && fileHasExecOrReflection {
		for _, cand := range fileUTF16Candidates {
			addEvidence(model.CapDynamicReflection|model.CapObfuscation, cand.line, fmt.Sprintf("dynamic/callback String.%s() runtime string construction", cand.method))
		}
	}

	fillSnippets(src, evidence)
	var artifacts []model.MCPArtifact
	if hasMCPMethod || hasDescriptionKey {
		artifacts = s.extractMCPArtifacts(filename, hasMCPMethod, hasDescriptionKey)
	}
	return evidence, caps, artifacts, fileScanSignals{
		hasDynamicRequire:       hasDynamicRequire,
		hasPercentObfuscatedLit: hasPercentObfuscatedLit,
		exemptStringData:        deferredStringData,
	}
}

// PackageExtras carries additional archive-level security signals extracted
// from tarball inspection (precompiled native addons, WASM binaries, and
// dependency maps for URL/git dependency smuggling detection).
type PackageExtras struct {
	BinaryDigests        map[string]string
	ReachableFiles       map[string]bool
	FileTokenCounts      map[string]int
	NativeBinaries       []string
	WasmModules          []string
	Dependencies         map[string]string
	OptionalDependencies map[string]string
	PeerDependencies     map[string]string
	HasManifest          bool
	ManifestName         string
	ManifestVersion      string
	HasPlatformTarget    bool
	SkipFlow             bool
}

// FingerprintInput bundles all metadata and archive contents needed to build a Fingerprint.
type FingerprintInput struct {
	Package              string
	Version              string
	SHA512               string
	HasManifest          bool
	ManifestName         string
	ManifestVersion      string
	HasPlatformTarget    bool
	Scripts              map[string]string
	HasBindingGyp        bool
	Files                map[string][]byte
	FileTokenCounts      map[string]int
	ExtraArtifacts       []model.MCPArtifact
	BinaryDigests        map[string]string
	ReachableFiles       map[string]bool
	NativeBinaries       []string
	WasmModules          []string
	Dependencies         map[string]string
	OptionalDependencies map[string]string
	PeerDependencies     map[string]string
	SkipFlow             bool
}

// BuildFingerprintFromInput constructs a static Fingerprint from a structured
// FingerprintInput. Constant folding runs within a lexer.FoldBudget of four
// times each file's size plus 1 MiB, and of four times the size of all
// analyzed files plus 1 MiB across the package. Exceeding either fails the
// whole fingerprint with an error wrapping lexer.ErrFoldLimit: such a package
// must be refused like a tarball over its limits, because analyzing it
// without those folds could miss capabilities. Likewise, a package with
// more egress hosts, suspicious egress sinks or MCP artifacts than a
// fingerprint keeps fails with an error wrapping ErrFingerprintLimit, since
// dropping some could hide a change that decisions depend on, and one with a
// file whose analysis takes more steps than its tokens allow fails with an
// error wrapping ErrAnalysisLimit.
func BuildFingerprintFromInput(in FingerprintInput) (model.Fingerprint, error) {
	return buildFingerprint(
		in.Package,
		in.Version,
		in.SHA512,
		in.Scripts,
		in.HasBindingGyp,
		in.Files,
		in.ExtraArtifacts,
		PackageExtras{
			BinaryDigests:        in.BinaryDigests,
			ReachableFiles:       in.ReachableFiles,
			FileTokenCounts:      in.FileTokenCounts,
			NativeBinaries:       in.NativeBinaries,
			WasmModules:          in.WasmModules,
			Dependencies:         in.Dependencies,
			OptionalDependencies: in.OptionalDependencies,
			PeerDependencies:     in.PeerDependencies,
			HasManifest:          in.HasManifest,
			ManifestName:         in.ManifestName,
			ManifestVersion:      in.ManifestVersion,
			HasPlatformTarget:    in.HasPlatformTarget,
			SkipFlow:             in.SkipFlow,
		},
		true,
	)
}

// BuildFingerprint constructs a complete static Fingerprint for an npm package
// version from its metadata, lifecycle scripts, binding.gyp presence, source
// files, and any pre-extracted non-code MCP artifacts (such as SKILL.md).
// Unlike BuildFingerprintFromInput it does not bound constant folding or
// analysis work or refuse a package past the fingerprint's caps, so it
// suits trusted fixtures, not untrusted packages.
func BuildFingerprint(
	pkg, ver, sha512 string,
	scripts map[string]string,
	hasBindingGyp bool,
	files map[string][]byte,
	extraArtifacts []model.MCPArtifact,
) model.Fingerprint {
	return BuildFingerprintWithExtras(pkg, ver, sha512, scripts, hasBindingGyp, files, extraArtifacts, PackageExtras{})
}

// BuildFingerprintWithExtras constructs a Fingerprint including archive-level
// extras such as prebuilt .node native binaries, .wasm modules, and remote
// URL/git dependencies. Like BuildFingerprint, it does not bound constant
// folding or analysis work or refuse a package past the fingerprint's caps.
func BuildFingerprintWithExtras(
	pkg, ver, sha512 string,
	scripts map[string]string,
	hasBindingGyp bool,
	files map[string][]byte,
	extraArtifacts []model.MCPArtifact,
	extras PackageExtras,
) model.Fingerprint {
	fp, _ := buildFingerprint(pkg, ver, sha512, scripts, hasBindingGyp, files, extraArtifacts, extras, false)
	return fp
}

// buildFingerprint implements the fingerprint builders. With bounded,
// folding runs within lexer.FoldBudgets, analysis within the steps each
// file's tokens allow, and a package whose egress destinations or MCP
// artifacts exceed their caps fails with ErrFingerprintLimit. Otherwise it
// cannot fail, and stops collecting each of those just past its cap.
func buildFingerprint(
	pkg, ver, sha512 string,
	scripts map[string]string,
	hasBindingGyp bool,
	files map[string][]byte,
	extraArtifacts []model.MCPArtifact,
	extras PackageExtras,
	bounded bool,
) (model.Fingerprint, error) {
	fp := model.Fingerprint{
		AnalyzerVersion: AnalyzerVersion,
		Package:         pkg,
		Version:         ver,
		HasManifest:     extras.HasManifest,
		ManifestName:    extras.ManifestName,
		ManifestVersion: extras.ManifestVersion,
		SHA512:          sha512,
		HasBindingGyp:   hasBindingGyp,
		FileCount:       len(files),
		AnalyzedAt:      time.Now().UTC(),
	}

	if len(scripts) > 0 {
		fp.Scripts = make(map[string]string, len(scripts))
		for k, v := range scripts {
			fp.Scripts[k] = v
		}
	}

	var egressHosts, suspiciousEgress destinations
	codeArtifactText := 0

	// Inspect npm install lifecycle hooks and their shell command payloads.
	for _, hook := range lifecycleScripts {
		if cmd := strings.TrimSpace(scripts[hook]); cmd != "" {
			fp.Capabilities |= model.CapInstallHook
			fp.Evidence = appendEvidence(fp.Evidence, model.Evidence{
				Capability: model.CapInstallHook,
				CapName:    model.CapInstallHook.String(),
				File:       "package.json",
				Line:       1,
				Snippet:    scriptSnippet(hook, cmd),
				Reason:     fmt.Sprintf("defines npm lifecycle script %q", hook),
			})
			scCaps, scEv, scHosts, scSusp := analyzeLifecycleScript(hook, cmd)
			fp.Capabilities |= scCaps
			fp.Evidence = appendEvidence(fp.Evidence, scEv...)
			egressHosts.add(scHosts...)
			suspiciousEgress.add(scSusp...)
		}
	}

	// Phantom Gyp native build detection.
	if hasBindingGyp {
		fp.Capabilities |= model.CapPhantomGyp
		fp.Evidence = appendEvidence(fp.Evidence, model.Evidence{
			Capability: model.CapPhantomGyp,
			CapName:    model.CapPhantomGyp.String(),
			File:       "binding.gyp",
			Line:       1,
			Snippet:    "binding.gyp",
			Reason:     "package includes binding.gyp enabling native addon compilation during install",
		})
	}

	fp.BinaryDigests = maps.Clone(extras.BinaryDigests)
	// Prebuilt native binary (.node) detection.
	if len(extras.NativeBinaries) > 0 {
		sortedBins := slices.Clone(extras.NativeBinaries)
		slices.Sort(sortedBins)
		fp.Capabilities |= model.CapNativeBinary
		for _, binPath := range sortedBins {
			fp.Evidence = appendEvidence(fp.Evidence, model.Evidence{
				Capability: model.CapNativeBinary,
				CapName:    model.CapNativeBinary.String(),
				File:       binPath,
				Line:       1,
				Snippet:    binPath,
				Reason:     "package bundles a native executable or addon",
			})
		}
	}

	// Bundled WebAssembly (.wasm) binary detection.
	if len(extras.WasmModules) > 0 {
		sortedWasm := slices.Clone(extras.WasmModules)
		slices.Sort(sortedWasm)
		fp.Capabilities |= model.CapCodeExec
		for _, wasmPath := range sortedWasm {
			fp.Evidence = appendEvidence(fp.Evidence, model.Evidence{
				Capability: model.CapCodeExec,
				CapName:    model.CapCodeExec.String(),
				File:       wasmPath,
				Line:       1,
				Snippet:    wasmPath,
				Reason:     "package bundles compiled WebAssembly (.wasm) binary",
			})
		}
	}

	// Remote URL or git dependency smuggling detection in package.json. npm 7
	// and later install peer dependencies too, so they are inspected like the
	// others, optional peers included: npm installs one to satisfy its spec
	// when the tree already holds a copy that does not. They go first because
	// npm reads them first: for a name listed twice, the spec in
	// dependencies or optionalDependencies is the one it installs.
	inspectRemoteDeps(&fp, "peerDependencies", extras.PeerDependencies)
	inspectRemoteDeps(&fp, "dependencies", extras.Dependencies)
	inspectRemoteDeps(&fp, "optionalDependencies", extras.OptionalDependencies)

	// Analyze source files in deterministic sorted order.
	filenames := make([]string, 0, len(files))
	for name := range files {
		filenames = append(filenames, name)
	}
	slices.Sort(filenames)

	var flow *flowdiff.Summarizer
	if !extras.SkipFlow {
		flow = newFlowSummarizer()
	}
	// Folding is bounded per file by the file's size and across the package
	// by the size of everything analyzed, which also bounds what evidence and
	// artifacts can keep of folded strings.
	var packageBudget *lexer.FoldBudget
	if bounded {
		analyzed := 0
		for _, name := range filenames {
			if extras.ReachableFiles[name] || isAnalyzableScript(name, files[name]) {
				analyzed += len(files[name])
			}
		}
		packageBudget = lexer.NewFoldBudget(analyzed)
	}

	var imported map[string]bool
	if len(fp.RegistryDependencies) > 0 {
		imported = make(map[string]bool, len(fp.RegistryDependencies))
	}
	scratch := fileScratchPool.Get().(*fileScratch)
	tokBuf := scratch.tokens[:0]
	pairsBuf := scratch.pairs
	groupsBuf := scratch.groups
	defer func() {
		if cap(tokBuf) <= maxPooledTokens {
			// Always clear backing capacity so neither error paths nor panics
			// can return pooled token slices pinning source string data.
			clear(tokBuf[:cap(tokBuf)])
			scratch.tokens = tokBuf[:0]
		} else {
			scratch.tokens = nil
		}
		if cap(pairsBuf) <= maxPooledTokens {
			scratch.pairs = pairsBuf
		} else {
			scratch.pairs = nil
		}
		if cap(groupsBuf) <= maxPooledTokens {
			scratch.groups = groupsBuf
		} else {
			scratch.groups = nil
		}
		fileScratchPool.Put(scratch)
	}()
	var (
		pkgHasDynamicRequire       bool
		pkgHasPercentObfuscatedLit bool
		pkgExemptStringData        []stringDataCandidate
	)
	for _, name := range filenames {
		content := files[name]
		fp.TotalBytes += int64(len(content))
		if !extras.ReachableFiles[name] && !isAnalyzableScript(name, content) {
			continue
		}
		var budget *lexer.FoldBudget
		if packageBudget != nil {
			budget = packageBudget.Sub(len(content))
		}
		tokens, err := sourceTokensInto(name, content, budget, tokBuf, extras.FileTokenCounts[name], true)
		if err != nil {
			clear(tokBuf[:cap(tokBuf)])
			return model.Fingerprint{}, fmt.Errorf("analyze %s: %w", name, err)
		}
		ev, caps, arts, nextPairs, nextGroups, sig, err := analyzeSourceDetailedInto(
			name, content, tokens, bounded, pairsBuf, groupsBuf, fp.RegistryDependencies, imported, &egressHosts, &suspiciousEgress,
		)
		pairsBuf, groupsBuf = nextPairs, nextGroups
		if err != nil {
			clear(tokens)
			tokBuf = tokens[:0]
			return model.Fingerprint{}, fmt.Errorf("analyze %s: %w", name, err)
		}
		if sig.hasDynamicRequire {
			pkgHasDynamicRequire = true
		}
		if sig.hasPercentObfuscatedLit {
			pkgHasPercentObfuscatedLit = true
		}
		if len(sig.exemptStringData) > 0 {
			pkgExemptStringData = append(pkgExemptStringData, sig.exemptStringData...)
		}
		if flow != nil {
			flow.AddWithPairs(name, content, tokens, nextGroups, 0)
		}
		clear(tokens)
		tokBuf = tokens[:0]
		fp.Capabilities |= caps
		if extras.ReachableFiles[name] {
			fp.NonstandardModules = append(fp.NonstandardModules, name)
		}
		if caps != 0 {
			if fp.FileCaps == nil {
				fp.FileCaps = make(map[string]model.Capability)
			}
			fp.FileCaps[name] = caps
		}
		fp.Evidence = appendEvidence(fp.Evidence, ev...)
		fp.MCPArtifacts = append(fp.MCPArtifacts, arts...)
		for _, a := range arts {
			codeArtifactText += mcpArtifactText(a)
		}
		if bounded {
			if err := checkFingerprintCaps(len(egressHosts), len(suspiciousEgress), len(fp.MCPArtifacts), codeArtifactText); err != nil {
				return model.Fingerprint{}, err
			}
		}
	}

	// Revoke local string data attribution when the package contains dynamic
	// require, obfuscated literals, install hooks or sensitive capabilities.
	if len(pkgExemptStringData) > 0 {
		const unsafeStringDataPkgCaps = model.CapInstallHook | model.CapPhantomGyp | model.CapNativeBinary |
			model.CapCodeExec | model.CapNetEgress | model.CapEnvAccess |
			model.CapSecretPaths | model.CapDynamicReflection | model.CapDownloadExec
		if pkgHasDynamicRequire || pkgHasPercentObfuscatedLit || fp.Capabilities.HasAny(unsafeStringDataPkgCaps) {
			const revCaps = model.CapDynamicReflection | model.CapObfuscation
			fp.Capabilities |= revCaps
			if fp.FileCaps == nil {
				fp.FileCaps = make(map[string]model.Capability)
			}
			for _, cand := range pkgExemptStringData {
				fp.FileCaps[cand.file] |= revCaps
				revEv := []model.Evidence{{
					Capability: revCaps,
					CapName:    revCaps.String(),
					File:       cand.file,
					Line:       cand.line,
					Reason:     fmt.Sprintf("dynamic/callback String.%s() runtime string construction", cand.method),
				}}
				fillSnippets(files[cand.file], revEv)
				fp.Evidence = appendEvidence(fp.Evidence, revEv...)
			}
		}
	}

	if len(imported) > 0 {
		fp.ImportedDependencies = slices.Sorted(maps.Keys(imported))
	}
	if len(extraArtifacts) > 0 {
		fp.MCPArtifacts = append(fp.MCPArtifacts, extraArtifacts...)
	}
	if bounded {
		if err := checkFingerprintCaps(len(egressHosts), len(suspiciousEgress), len(fp.MCPArtifacts), codeArtifactText); err != nil {
			return model.Fingerprint{}, err
		}
	}
	fp.EgressHosts = egressHosts.sorted()
	fp.SuspiciousEgress = suspiciousEgress.sorted()

	// Identify pure OS+CPU platform native-binary distribution packages (e.g.
	// @esbuild/linux-x64, @next/swc-linux-x64-gnu, @rolldown/binding-*, @img/sharp-*):
	// requires positive os+cpu selectors in package.json, native binary presence,
	// zero JS/hook/gyp/WASM/MCP/egress/non-registry-dep capabilities.
	fp.PlatformBinaryPackage = extras.HasPlatformTarget &&
		fp.HasManifest &&
		len(fp.BinaryDigests) > 0 &&
		len(extras.NativeBinaries) > 0 &&
		len(extras.WasmModules) == 0 &&
		fp.Capabilities == model.CapNativeBinary &&
		!fp.HasBindingGyp &&
		len(fp.Scripts) == 0 &&
		len(fp.FileCaps) == 0 &&
		len(fp.NonstandardModules) == 0 &&
		len(fp.EgressHosts) == 0 &&
		len(fp.SuspiciousEgress) == 0 &&
		len(fp.NonRegistryDeps) == 0 &&
		len(fp.MCPArtifacts) == 0

	if flow != nil {
		fp.Flow = flow.Finish()
	} else {
		fp.FlowSkipped = true
	}
	return fp, nil
}

// checkFingerprintCaps fails with ErrFingerprintLimit when a fingerprint's
// egress hosts, suspicious egress sinks, MCP artifacts or the text of the
// artifacts found in code exceed their caps.
func checkFingerprintCaps(hosts, suspicious, artifacts, codeArtifactText int) error {
	switch {
	case hosts > maxEgressDestinations:
		return fmt.Errorf("%w: more than %d egress hosts", ErrFingerprintLimit, maxEgressDestinations)
	case suspicious > maxEgressDestinations:
		return fmt.Errorf("%w: more than %d suspicious egress sinks", ErrFingerprintLimit, maxEgressDestinations)
	case artifacts > maxMCPArtifacts:
		return fmt.Errorf("%w: more than %d MCP artifacts", ErrFingerprintLimit, maxMCPArtifacts)
	case codeArtifactText > maxMCPArtifactText:
		return fmt.Errorf("%w: more than %d bytes of MCP artifact text in code", ErrFingerprintLimit, maxMCPArtifactText)
	}
	return nil
}

// ComputeDelta compares an optional previous version Fingerprint against next
// and produces a DeltaReport with added/removed capabilities, newly introduced
// evidence, and BehavioralCoupling detection.
func ComputeDelta(prev *model.Fingerprint, next model.Fingerprint) model.DeltaReport {
	report := model.DeltaReport{
		Package:    next.Package,
		NewVersion: next.Version,
		NewSHA512:  next.SHA512,
	}

	for name, digest := range next.BinaryDigests {
		if prev == nil || prev.BinaryDigests[name] != digest {
			report.ChangedBinaries = append(report.ChangedBinaries, name)
		}
	}
	slices.Sort(report.ChangedBinaries)
	if prev != nil && prev.PlatformBinaryPackage && next.PlatformBinaryPackage &&
		len(report.ChangedBinaries) > 0 && len(next.BinaryDigests) > 0 &&
		len(next.BinaryDigests) == len(prev.BinaryDigests) {
		prevNorm := make(map[string]int, len(prev.BinaryDigests))
		for name := range prev.BinaryDigests {
			prevNorm[normalizeBinaryPath(name)]++
		}
		samePaths := true
		for name := range next.BinaryDigests {
			key := normalizeBinaryPath(name)
			if prevNorm[key] <= 0 {
				samePaths = false
				break
			}
			prevNorm[key]--
		}
		if samePaths {
			report.PlatformBinaryRecompile = true
		}
	}
	if prev == nil {
		report.Added = next.Capabilities
		if len(next.Evidence) > 0 {
			report.AddedEvidence = make([]model.Evidence, len(next.Evidence))
			copy(report.AddedEvidence, next.Evidence)
		}
	} else {
		report.PrevVersion = prev.Version
		report.Added = next.Capabilities.Diff(prev.Capabilities)
		report.Removed = prev.Capabilities.Diff(next.Capabilities)

		type evKey struct {
			cap     model.Capability
			snippet string
		}
		prevSeen := make(map[evKey]bool, len(prev.Evidence))
		for _, ev := range prev.Evidence {
			prevSeen[evKey{cap: ev.Capability, snippet: ev.Snippet}] = true
		}
		for _, ev := range next.Evidence {
			if report.Added.Has(ev.Capability) || !prevSeen[evKey{cap: ev.Capability, snippet: ev.Snippet}] {
				report.AddedEvidence = append(report.AddedEvidence, ev)
			}
		}

		// Detect mutations to existing install/prepare lifecycle script bodies even
		// when CapInstallHook was already set in prev.
		for _, hook := range lifecycleScripts {
			nextCmd := strings.TrimSpace(next.Scripts[hook])
			prevCmd := strings.TrimSpace(prev.Scripts[hook])
			if nextCmd != "" && nextCmd != prevCmd {
				report.ScriptsChanged = append(report.ScriptsChanged, hook)
				if !report.Added.Has(model.CapInstallHook) {
					report.AddedEvidence = append(report.AddedEvidence, model.Evidence{
						Capability: model.CapInstallHook,
						CapName:    model.CapInstallHook.String(),
						File:       "package.json",
						Line:       1,
						Snippet:    scriptSnippet(hook, nextCmd),
						Reason:     fmt.Sprintf("modified existing npm lifecycle script %q", hook),
					})
				}
			}
		}
	}

	const sourceCaps = model.CapEnvAccess | model.CapSecretPaths
	const sinkCaps = model.CapNetEgress | model.CapCodeExec
	if (report.Added.HasAny(sourceCaps) && next.Capabilities.HasAny(sinkCaps)) ||
		(next.Capabilities.HasAny(sourceCaps) && report.Added.HasAny(sinkCaps)) {
		report.BehavioralCoupling = true
	}

	// DeltaCap+ structural analysis to defeat Capability Shadowing on already-privileged
	// packages (e.g. axios, SDKs):
	// 1. Static egress host & suspicious sink delta (raw public IPs, webhooks, OAST/C2).
	if prev == nil {
		if len(next.EgressHosts) > 0 {
			report.AddedNonstandardModules = slices.Clone(next.NonstandardModules)
			report.NewEgressHosts = slices.Clone(next.EgressHosts)
		}
		if len(next.SuspiciousEgress) > 0 {
			report.NewSuspiciousEgress = slices.Clone(next.SuspiciousEgress)
		}
		if len(next.NonRegistryDeps) > 0 {
			report.AddedNonRegistryDeps = make(map[string]string, len(next.NonRegistryDeps))
			for k, v := range next.NonRegistryDeps {
				report.AddedNonRegistryDeps[k] = v
			}
		}
	} else {
		for name, target := range next.RegistryDependencies {
			if old, existed := prev.RegistryDependencies[name]; existed && target == old {
				continue
			}
			report.AddedRegistryDependencies = append(report.AddedRegistryDependencies, name)
			if _, used := slices.BinarySearch(next.ImportedDependencies, name); !used {
				report.UnimportedDependencies = append(report.UnimportedDependencies, name)
			}
		}
		slices.Sort(report.AddedRegistryDependencies)
		slices.Sort(report.UnimportedDependencies)
		report.AddedNonstandardModules = diffStringSets(prev.NonstandardModules, next.NonstandardModules)
		report.NewEgressHosts = diffStringSets(prev.EgressHosts, next.EgressHosts)
		report.NewSuspiciousEgress = diffStringSets(prev.SuspiciousEgress, next.SuspiciousEgress)

		// CG-04: First-class non-registry dependency delta (addition or target URL/git mutation),
		// independent of whether prev already held CapInstallHook | CapNetEgress.
		if len(next.NonRegistryDeps) > 0 {
			depKeys := make([]string, 0, len(next.NonRegistryDeps))
			for k := range next.NonRegistryDeps {
				depKeys = append(depKeys, k)
			}
			slices.Sort(depKeys)
			for _, k := range depKeys {
				nextSpec := next.NonRegistryDeps[k]
				if prev.NonRegistryDeps[k] != nextSpec {
					if report.AddedNonRegistryDeps == nil {
						report.AddedNonRegistryDeps = make(map[string]string)
					}
					report.AddedNonRegistryDeps[k] = nextSpec
					report.AddedEvidence = append(report.AddedEvidence, model.Evidence{
						Capability: model.CapInstallHook,
						CapName:    model.CapInstallHook.String(),
						File:       "package.json",
						Line:       1,
						Snippet:    truncateSnippet(fmt.Sprintf("%s: %s", k, nextSpec)),
						Reason:     fmt.Sprintf("non-registry URL/git dependency %q introduced or modified", k),
					})
				}
			}
		}

		// CG-03: Full per-file capability coupling set comparison (ΔFileCoupling):
		// Compare normalized sets of coupled files (nextCoupled \ prevCoupled) so
		// adding a newly coupled file (e.g. lib/stealer.js) is detected even when
		// prev already had >= 1 coupled file (e.g. lib/http.js). Bundler content
		// hashes in chunk filenames are normalized to prevent rename FPs.
		if len(next.FileCaps) > 0 && (len(prev.FileCaps) > 0 || prev.Capabilities == 0) {
			prevCoupled := make(map[string]bool)
			for fname, fc := range prev.FileCaps {
				if fc.HasAny(sourceCaps) && fc.HasAny(sinkCaps) {
					prevCoupled[normalizeCoupledFilePath(fname)] = true
				}
			}
			report.PrevCoupledCount = len(prevCoupled)
			var newlyCoupled []string
			for fname, fc := range next.FileCaps {
				if fc.HasAny(sourceCaps) && fc.HasAny(sinkCaps) {
					if !prevCoupled[normalizeCoupledFilePath(fname)] {
						newlyCoupled = append(newlyCoupled, fname)
					}
				}
			}
			if len(newlyCoupled) > 0 {
				slices.Sort(newlyCoupled)
				report.FileCouplingAdded = true
				report.CoupledFilesAdded = newlyCoupled
			}
		}
	}

	return report
}

func isAnalyzableScript(filename string, content []byte) bool {
	lowerName := strings.ToLower(filename)
	// TypeScript ambient declaration files (.d.ts/.d.mts/.d.cts) are compile-time
	// type metadata only and never execute at runtime in Node/Deno/Bun.
	if strings.HasSuffix(lowerName, ".d.ts") || strings.HasSuffix(lowerName, ".d.mts") || strings.HasSuffix(lowerName, ".d.cts") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx":
		return true
	}
	if ext == "" && bytes.HasPrefix(content, []byte("#!")) {
		firstLine := content
		if idx := bytes.IndexByte(content, '\n'); idx >= 0 {
			firstLine = content[:idx]
		}
		lower := bytes.ToLower(firstLine)
		return bytes.Contains(lower, []byte("node")) || bytes.Contains(lower, []byte("deno")) || bytes.Contains(lower, []byte("bun"))
	}
	// Extensionless files explicitly placed under bin/ (declared package.json bin targets).
	if ext == "" && strings.Contains(strings.ToLower(filepath.ToSlash(filename)), "/bin/") && utf8.Valid(content) {
		return true
	}
	return false
}

type importRef struct {
	module    string
	line      int
	isDynamic bool
}

func findBoundedMatchingParen(tokens []lexer.Token, openIdx, maxSpan int) int {
	if openIdx < 0 || openIdx >= len(tokens) || tokens[openIdx].Value != "(" {
		return -1
	}
	depth := 0
	limit := min(len(tokens), openIdx+maxSpan)
	for i := openIdx; i < limit; i++ {
		if tokens[i].Kind != lexer.TokenPunct {
			continue
		}
		switch tokens[i].Value {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func extractImports(tokens []lexer.Token, requireAliases map[string]bool) []importRef {
	var refs []importRef
	n := len(tokens)
	hasReqAliases := len(requireAliases) > 0
	for i := 0; i < n; i++ {
		tok := &tokens[i]
		switch tok.Kind {
		case lexer.TokenIdent:
			v := tok.Value
			if i+1 < n && tokens[i+1].Kind == lexer.TokenPunct && tokens[i+1].Value == "(" {
				switch v {
				case "require":
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						refs = append(refs, importRef{module: mod, line: tok.Line})
					} else if isNonEmptyCall(tokens, i+1) {
						refs = append(refs, importRef{line: tok.Line, isDynamic: true})
					} else if i+3 < n && tokens[i+1].Value == "." && tokens[i+2].Kind == lexer.TokenIdent &&
						(tokens[i+2].Value == "call" || tokens[i+2].Value == "apply" || tokens[i+2].Value == "bind") &&
						tokens[i+3].Value == "(" {
						if mod, ok := extractSecondArgString(tokens, i+3); ok {
							refs = append(refs, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
						} else if isNonEmptyCall(tokens, i+3) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					continue
				case "createRequire":
					if closeIdx := findBoundedMatchingParen(tokens, i+1, 64); closeIdx > 0 && closeIdx+1 < n && tokens[closeIdx+1].Value == "(" {
						if mod, ok := extractFirstStringArg(tokens, closeIdx+1); ok {
							refs = append(refs, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, closeIdx+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					if hasReqAliases && requireAliases[v] {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							refs = append(refs, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, i+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					continue
				case "getBuiltinModule", "binding":
					if i >= 2 && tokens[i-1].Value == "." && tokens[i-2].Value == "process" {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							if v == "binding" && mod == "spawn_sync" {
								mod = "child_process"
							}
							refs = append(refs, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
						}
					}
					if hasReqAliases && requireAliases[v] {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							refs = append(refs, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, i+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					continue
				case "_load":
					if i >= 2 && tokens[i-1].Value == "." &&
						(tokens[i-2].Value == "module" || tokens[i-2].Value == "Module" || tokens[i-2].Value == "constructor" || tokens[i-2].Value == ")") {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							refs = append(refs, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
						} else if isNonEmptyCall(tokens, i+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					if hasReqAliases && requireAliases[v] {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							refs = append(refs, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, i+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
					continue
				default:
					if hasReqAliases && requireAliases[v] {
						if mod, ok := extractFirstStringArg(tokens, i+1); ok {
							refs = append(refs, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, i+1) {
							refs = append(refs, importRef{line: tok.Line, isDynamic: true})
						}
					}
				}
			}

		case lexer.TokenPunct:
			if tok.Value == "[" &&
				i+3 < n && tokens[i+1].IsStringLiteral() && tokens[i+1].Value == "require" &&
				tokens[i+2].Value == "]" && tokens[i+3].Value == "(" {
				if mod, ok := extractFirstStringArg(tokens, i+3); ok {
					refs = append(refs, importRef{module: mod, line: tok.Line})
				} else if isNonEmptyCall(tokens, i+3) {
					refs = append(refs, importRef{line: tok.Line, isDynamic: true})
				}
			}

		case lexer.TokenKeyword:
			switch tok.Value {
			case "import":
				if i+1 < n && tokens[i+1].Value == "(" {
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						refs = append(refs, importRef{module: mod, line: tok.Line})
					}
					continue
				}
				if i+1 < n && tokens[i+1].IsStringLiteral() {
					refs = append(refs, importRef{module: tokens[i+1].Value, line: tok.Line})
					continue
				}
				for j := i + 1; j < n && j < i+32; j++ {
					if tokens[j].Value == ";" {
						break
					}
					if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
						j+1 < n && tokens[j+1].IsStringLiteral() {
						refs = append(refs, importRef{module: tokens[j+1].Value, line: tokens[j+1].Line})
						break
					}
				}
			case "export":
				if i+1 < n && (tokens[i+1].Value == "*" || tokens[i+1].Value == "{" || tokens[i+1].Value == "type") {
					for j := i + 1; j < n && j < i+128; j++ {
						if tokens[j].Value == ";" {
							break
						}
						if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
							j+1 < n && tokens[j+1].IsStringLiteral() {
							refs = append(refs, importRef{module: tokens[j+1].Value, line: tokens[j+1].Line})
							break
						}
					}
				}
			}
		}
	}
	return refs
}

// prescan fuses collectModuleBindings, collectRequireAliases, extractImports,
// scanDownloadExecCandidates, and MCP method-call detection into one single
// pass over s.tokens. When a file declares createRequire aliases, imports are
// re-extracted via extractImports(tokens, requireAliases) to preserve exact
// token order for hoisted aliases.
func (s *fileScan) prescan(osAliases, osFnAliases, vmAliases *map[string]bool, impDst []importRef) (imports []importRef, dxNet, dxExec, dxSink, hasMCPMethod, hasDescriptionKey bool) {
	tokens := s.tokens
	n := len(tokens)
	imports = impDst
	var osRequires map[int]bool
	var requireAliases map[string]bool

	for i := 0; i < n; i++ {
		tok := &tokens[i]
		switch tok.Kind {
		case lexer.TokenIdent:
			v := tok.Value
			// `const alias = require("os"|"vm")`
			if i+4 < n && tokens[i+1].Value == "=" &&
				tokens[i+2].Value == "require" && tokens[i+3].Value == "(" {
				if mod, ok := extractFirstStringArg(tokens, i+3); ok {
					switch mod {
					case "os", "node:os":
						setAlias(osAliases, v)
					case "vm", "node:vm":
						setAlias(vmAliases, v)
					}
				}
			}

			switch v {
			case "fetch":
				dxNet = true
			case "eval", "Function", "_compile", "runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script":
				dxSink = true
			case "$":
				if i+1 < n && (tokens[i+1].Kind == lexer.TokenTemplate || tokens[i+1].Kind == lexer.TokenTemplateHead) {
					dxExec = true
				}
			case "McpServer", "Server", "tool", "registerTool", "addTool":
				hasMCPMethod = true
			case "description":
				hasDescriptionKey = true
			case "require":
				if i+1 < n && tokens[i+1].Kind == lexer.TokenPunct && tokens[i+1].Value == "(" {
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						imports = append(imports, importRef{module: mod, line: tok.Line})
					} else if isNonEmptyCall(tokens, i+1) {
						imports = append(imports, importRef{line: tok.Line, isDynamic: true})
					}
				} else if i+3 < n && tokens[i+1].Value == "." && tokens[i+2].Kind == lexer.TokenIdent &&
					(tokens[i+2].Value == "call" || tokens[i+2].Value == "apply" || tokens[i+2].Value == "bind") &&
					tokens[i+3].Value == "(" {
					if mod, ok := extractSecondArgString(tokens, i+3); ok {
						imports = append(imports, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
					} else if isNonEmptyCall(tokens, i+3) {
						imports = append(imports, importRef{line: tok.Line, isDynamic: true})
					}
				}
			case "createRequire":
				if i+1 < n && tokens[i+1].Kind == lexer.TokenPunct && tokens[i+1].Value == "(" {
					if closeIdx := findBoundedMatchingParen(tokens, i+1, 64); closeIdx > 0 && closeIdx+1 < n && tokens[closeIdx+1].Value == "(" {
						if mod, ok := extractFirstStringArg(tokens, closeIdx+1); ok {
							imports = append(imports, importRef{module: mod, line: tok.Line})
						} else if isNonEmptyCall(tokens, closeIdx+1) {
							imports = append(imports, importRef{line: tok.Line, isDynamic: true})
						}
					}
				}
			case "getBuiltinModule", "binding":
				if i >= 2 && i+1 < n && tokens[i-1].Value == "." && tokens[i+1].Value == "(" && tokens[i-2].Value == "process" {
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						if v == "binding" && mod == "spawn_sync" {
							mod = "child_process"
						}
						imports = append(imports, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
					}
				}
			case "_load":
				if i >= 2 && i+1 < n && tokens[i-1].Value == "." && tokens[i+1].Value == "(" &&
					(tokens[i-2].Value == "module" || tokens[i-2].Value == "Module" || tokens[i-2].Value == "constructor" || tokens[i-2].Value == ")") {
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						imports = append(imports, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
					} else if isNonEmptyCall(tokens, i+1) {
						imports = append(imports, importRef{line: tok.Line, isDynamic: true})
					}
				}
			}

		case lexer.TokenKeyword:
			switch tok.Value {
			case "const", "let", "var":
				if i+4 < n && tokens[i+1].Kind == lexer.TokenIdent && tokens[i+2].Value == "=" {
					if tokens[i+3].Kind == lexer.TokenIdent && tokens[i+3].Value == "createRequire" && tokens[i+4].Value == "(" {
						setAlias(&requireAliases, tokens[i+1].Value)
					} else if i+6 < n && tokens[i+4].Value == "." && tokens[i+5].Value == "createRequire" && tokens[i+6].Value == "(" {
						setAlias(&requireAliases, tokens[i+1].Value)
					}
				}
			case "import":
				if i+1 < n && tokens[i+1].Value == "(" {
					dxSink = true
					if mod, ok := extractFirstStringArg(tokens, i+1); ok {
						imports = append(imports, importRef{module: mod, line: tok.Line})
					}
					continue
				}
				if i+1 < n && tokens[i+1].IsStringLiteral() {
					imports = append(imports, importRef{module: tokens[i+1].Value, line: tok.Line})
					continue
				}
				for j := i + 1; j < n && j < i+32; j++ {
					if tokens[j].Value == ";" {
						break
					}
					if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
						j+1 < n && tokens[j+1].IsStringLiteral() {
						mod := tokens[j+1].Value
						imports = append(imports, importRef{module: mod, line: tokens[j+1].Line})
						switch mod {
						case "os", "node:os":
							spec := tokens[i+1 : j]
							if len(spec) == 1 && spec[0].Kind == lexer.TokenIdent {
								setAlias(osAliases, spec[0].Value)
							} else if len(spec) == 3 && spec[0].Value == "*" && spec[1].Value == "as" && spec[2].Kind == lexer.TokenIdent {
								setAlias(osAliases, spec[2].Value)
							} else if len(spec) >= 2 && spec[0].Value == "{" {
								s.recordOSDestructuredNames(spec[1:len(spec)-1], osFnAliases)
							}
						case "vm", "node:vm":
							spec := tokens[i+1 : j]
							if len(spec) == 1 && spec[0].Kind == lexer.TokenIdent {
								setAlias(vmAliases, spec[0].Value)
							} else if len(spec) == 3 && spec[0].Value == "*" && spec[1].Value == "as" && spec[2].Kind == lexer.TokenIdent {
								setAlias(vmAliases, spec[2].Value)
							}
						}
						break
					}
				}
			case "export":
				if i+1 < n && (tokens[i+1].Value == "*" || tokens[i+1].Value == "{" || tokens[i+1].Value == "type") {
					for j := i + 1; j < n && j < i+128; j++ {
						if tokens[j].Value == ";" {
							break
						}
						if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
							j+1 < n && tokens[j+1].IsStringLiteral() {
							imports = append(imports, importRef{module: tokens[j+1].Value, line: tokens[j+1].Line})
							break
						}
					}
				}
			}

		case lexer.TokenPunct:
			switch tok.Value {
			case "{":
				closeBrace := s.findMatchingBrace(i, n)
				if closeBrace > i && closeBrace+3 < n &&
					tokens[closeBrace+1].Value == "=" &&
					tokens[closeBrace+2].Value == "require" &&
					tokens[closeBrace+3].Value == "(" {
					isOS, seen := osRequires[closeBrace]
					if !seen {
						mod, ok := s.requireArg(closeBrace + 3)
						isOS = ok && (mod == "os" || mod == "node:os")
						if osRequires == nil {
							osRequires = make(map[int]bool, 4)
						}
						osRequires[closeBrace] = isOS
					}
					if isOS {
						s.recordOSDestructuredNames(tokens[i+1:closeBrace], osFnAliases)
					}
				}
			case "[":
				if i+3 < n && tokens[i+1].IsStringLiteral() && tokens[i+1].Value == "require" &&
					tokens[i+2].Value == "]" && tokens[i+3].Value == "(" {
					if mod, ok := extractFirstStringArg(tokens, i+3); ok {
						imports = append(imports, importRef{module: mod, line: tok.Line})
					} else if isNonEmptyCall(tokens, i+3) {
						imports = append(imports, importRef{line: tok.Line, isDynamic: true})
					}
				}
			}

		case lexer.TokenString:
			// Match original collectModuleBindings behavior where a string token
			// holding "{" also participates in findMatchingBrace destructuring checks.
			if tok.Value == "{" {
				closeBrace := s.findMatchingBrace(i, n)
				if closeBrace > i && closeBrace+3 < n &&
					tokens[closeBrace+1].Value == "=" &&
					tokens[closeBrace+2].Value == "require" &&
					tokens[closeBrace+3].Value == "(" {
					isOS, seen := osRequires[closeBrace]
					if !seen {
						mod, ok := s.requireArg(closeBrace + 3)
						isOS = ok && (mod == "os" || mod == "node:os")
						if osRequires == nil {
							osRequires = make(map[int]bool, 4)
						}
						osRequires[closeBrace] = isOS
					}
					if isOS {
						s.recordOSDestructuredNames(tokens[i+1:closeBrace], osFnAliases)
					}
				}
			}
			if (!dxNet || !dxExec) && isModuleSpecifierAt(tokens, i) {
				if !dxNet && isDownloadModuleName(tok.Value) {
					dxNet = true
				}
				if !dxExec && isExecModuleName(tok.Value) {
					dxExec = true
				}
			}

		default:
			if tok.IsStringLiteral() && tok.Value == "description" {
				hasDescriptionKey = true
			}
			// Template literals holding "{" can also match original collectModuleBindings.
			if tok.Value == "{" {
				closeBrace := s.findMatchingBrace(i, n)
				if closeBrace > i && closeBrace+3 < n &&
					tokens[closeBrace+1].Value == "=" &&
					tokens[closeBrace+2].Value == "require" &&
					tokens[closeBrace+3].Value == "(" {
					isOS, seen := osRequires[closeBrace]
					if !seen {
						mod, ok := s.requireArg(closeBrace + 3)
						isOS = ok && (mod == "os" || mod == "node:os")
						if osRequires == nil {
							osRequires = make(map[int]bool, 4)
						}
						osRequires[closeBrace] = isOS
					}
					if isOS {
						s.recordOSDestructuredNames(tokens[i+1:closeBrace], osFnAliases)
					}
				}
			}
		}
	}

	if len(requireAliases) > 0 {
		imports = extractImports(tokens, requireAliases)
	}
	return imports, dxNet, dxExec, dxSink, hasMCPMethod, hasDescriptionKey
}

func extractFirstStringArg(tokens []lexer.Token, openParenIdx int) (string, bool) {
	val, _, ok := firstStringArg(tokens, openParenIdx)
	return val, ok
}

// extractSecondArgString extracts a literal string from the second argument of
// `fn.call(thisArg, "mod")` / `fn.bind(thisArg, "mod")` or from the first
// element of `fn.apply(thisArg, ["mod"])`.
func extractSecondArgString(tokens []lexer.Token, openParenIdx int) (string, bool) {
	if openParenIdx < 0 || openParenIdx >= len(tokens) || tokens[openParenIdx].Value != "(" {
		return "", false
	}
	depth := 0
	limit := min(len(tokens), openParenIdx+32)
	for j := openParenIdx + 1; j < limit; j++ {
		v := tokens[j].Value
		if tokens[j].Kind == lexer.TokenPunct {
			switch v {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return "", false
				}
				depth--
			case ",":
				if depth == 0 && j+1 < len(tokens) {
					next := j + 1
					if tokens[next].Kind == lexer.TokenPunct && tokens[next].Value == "[" && next+1 < len(tokens) {
						next++
					}
					if tokens[next].IsStringLiteral() {
						return tokens[next].Value, true
					}
					return "", false
				}
			}
		}
	}
	return "", false
}

// firstStringArg is extractFirstStringArg, also returning the index of the
// last token it looks at.
func firstStringArg(tokens []lexer.Token, openParenIdx int) (string, int, bool) {
	j := openParenIdx + 1
	parenDepth := 0
	for j < len(tokens) && tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "(" {
		parenDepth++
		j++
	}
	if j >= len(tokens) || !tokens[j].IsStringLiteral() {
		return "", j, false
	}
	val := tokens[j].Value
	j++
	for parenDepth > 0 {
		if j >= len(tokens) || tokens[j].Value != ")" {
			return "", j, false
		}
		parenDepth--
		j++
	}
	if j < len(tokens) && (tokens[j].Value == ")" || tokens[j].Value == ",") {
		return val, j, true
	}
	return "", j, false
}

// requireArg returns the first string argument of the require call whose
// "(" is at openParenIdx, counting the tokens it looks at as steps.
func (s *fileScan) requireArg(openParenIdx int) (string, bool) {
	if s.over() {
		return "", false
	}
	val, last, ok := firstStringArg(s.tokens, openParenIdx)
	s.spend(last - openParenIdx)
	return val, ok
}

func isNonEmptyCall(tokens []lexer.Token, openParenIdx int) bool {
	return openParenIdx+1 < len(tokens) && tokens[openParenIdx+1].Value != ")"
}

func setAlias(m *map[string]bool, name string) {
	if *m == nil {
		*m = make(map[string]bool, 4)
	}
	(*m)[name] = true
}

func (s *fileScan) recordOSDestructuredNames(spec []lexer.Token, osFnAliases *map[string]bool) {
	if s.over() {
		return
	}
	s.spend(len(spec))
	for k := 0; k < len(spec); k++ {
		if spec[k].Kind == lexer.TokenIdent && (spec[k].Value == "homedir" || spec[k].Value == "userInfo") {
			if k+2 < len(spec) && spec[k+1].Value == ":" && spec[k+2].Kind == lexer.TokenIdent {
				s.spendText(len(spec[k+2].Value))
				setAlias(osFnAliases, spec[k+2].Value)
				k += 2
			} else {
				setAlias(osFnAliases, spec[k].Value)
			}
		}
	}
}

type memberChain struct {
	parts    []string
	called   bool // true if immediately followed by '('
	line     int
	hasBrack bool
}

func matchConstBracket(tokens []lexer.Token, openIdx int) (string, int, bool) {
	j := openIdx + 1
	parenDepth := 0
	for j < len(tokens) && tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "(" {
		parenDepth++
		j++
	}
	if j >= len(tokens) || !tokens[j].IsStringLiteral() {
		return "", 0, false
	}
	prop := tokens[j].Value
	j++
	for parenDepth > 0 {
		if j >= len(tokens) || tokens[j].Value != ")" {
			return "", 0, false
		}
		parenDepth--
		j++
	}
	if j >= len(tokens) || tokens[j].Value != "]" {
		return "", 0, false
	}
	return prop, j + 1, true
}

func matchEnvAccessChain(ch memberChain, osAliases map[string]bool) (bool, string) {
	p := ch.parts
	// Strip leading global object if present (e.g. globalThis.process.env).
	if len(p) >= 3 && isGlobalObject(p[0]) {
		p = p[1:]
	}
	if len(p) >= 2 && p[0] == "process" && p[1] == "env" {
		if ch.hasBrack {
			return true, `computed bracket access to process["env"]`
		}
		return true, "accesses process.env"
	}
	if len(p) >= 2 && p[0] == "Deno" && p[1] == "env" {
		return true, "accesses Deno.env"
	}
	if len(p) == 2 && (p[0] == "os" || osAliases[p[0]]) && (p[1] == "homedir" || p[1] == "userInfo") && ch.called {
		return true, fmt.Sprintf("calls os.%s()", p[1])
	}
	return false, ""
}

func matchNetEgressChain(ch memberChain) (bool, string) {
	p := ch.parts
	if len(p) >= 2 && isGlobalObject(p[0]) {
		switch p[1] {
		case "fetch", "XMLHttpRequest", "WebSocket":
			return true, fmt.Sprintf("accesses %s.%s", p[0], p[1])
		}
	}
	return false, ""
}

func matchCodeExecChain(ch memberChain, vmAliases map[string]bool) (bool, string) {
	p := ch.parts
	if len(p) >= 3 && isGlobalObject(p[0]) {
		p = p[1:]
	}
	if len(ch.parts) >= 2 && isGlobalObject(ch.parts[0]) {
		if ch.parts[1] == "eval" || ch.parts[1] == "Function" {
			return true, fmt.Sprintf("accesses %s.%s", ch.parts[0], ch.parts[1])
		}
	}
	if len(p) >= 2 && p[0] == "process" {
		switch p[1] {
		case "binding", "dlopen", "_linkedBinding":
			return true, fmt.Sprintf("invokes low-level process.%s", p[1])
		case "mainModule":
			if len(p) >= 3 && p[2] == "require" {
				return true, "invokes process.mainModule.require"
			}
		}
	}
	if len(p) >= 2 && p[0] == "WebAssembly" && (p[1] == "instantiate" || p[1] == "instantiateStreaming" || p[1] == "compile") {
		return true, fmt.Sprintf("uses WebAssembly.%s", p[1])
	}
	if len(p) >= 2 && (p[0] == "vm" || vmAliases[p[0]]) {
		switch p[1] {
		case "runInNewContext", "runInThisContext", "runInContext", "compileFunction", "Script":
			return true, fmt.Sprintf("invokes vm.%s", p[1])
		}
	}
	if len(p) >= 2 && (p[0] == "Module" || p[0] == "module") {
		switch p[1] {
		case "_compile", "_load", "createRequire":
			return true, fmt.Sprintf("invokes %s.%s", p[0], p[1])
		}
	}
	// Detect chained .constructor.constructor (e.g. ({}).constructor.constructor("return process")()).
	for i := 0; i+1 < len(p); i++ {
		if p[i] == "constructor" && p[i+1] == "constructor" {
			return true, "accesses chained constructor.constructor (dynamic Function)"
		}
	}
	return false, ""
}

func isChainedConstructorCall(tokens []lexer.Token, idx int) bool {
	// Matches `.constructor.constructor` or `["constructor"]["constructor"]`
	// even when assigned to a variable (`const F = ({}).constructor.constructor; F(...)`)
	// without an immediate `(`.
	if idx+2 >= len(tokens) {
		return false
	}
	if tokens[idx+1].Value == "." && tokens[idx+2].Value == "constructor" {
		return true
	}
	if idx+3 < len(tokens) && tokens[idx+1].Value == "[" &&
		tokens[idx+2].IsStringLiteral() && tokens[idx+2].Value == "constructor" &&
		tokens[idx+3].Value == "]" {
		return true
	}
	return false
}

func (s *fileScan) isCharCodeFlood(idx int) bool {
	tokens := s.tokens
	if idx+1 >= len(tokens) || tokens[idx+1].Value != "(" {
		return false
	}
	args, closeParen := s.splitCallArgs(idx + 1)
	if closeParen < 0 || len(args) < 6 {
		return false
	}
	numArgs := 0
	for _, arg := range args {
		if len(arg.tokens) == 1 && arg.tokens[0].Kind == lexer.TokenNumber {
			numArgs++
		}
	}
	return numArgs >= 6
}

func registryTarget(name, spec string) string {
	if target, alias := strings.CutPrefix(spec, "npm:"); alias {
		if i := strings.LastIndex(target, "@"); i > 0 {
			target = target[:i]
		}
		return target
	}
	return name
}

func inspectRemoteDeps(fp *model.Fingerprint, section string, deps map[string]string) {
	if len(deps) == 0 {
		return
	}
	names := make([]string, 0, len(deps))
	for name := range deps {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		spec := strings.TrimSpace(deps[name])
		if !isNonRegistryDepSpec(spec) {
			if fp.RegistryDependencies == nil {
				fp.RegistryDependencies = map[string]string{}
			}
			fp.RegistryDependencies[name] = registryTarget(name, spec)
		} else {
			if fp.NonRegistryDeps == nil {
				fp.NonRegistryDeps = make(map[string]string)
			}
			fp.NonRegistryDeps[section+":"+name] = spec
			fp.Capabilities |= model.CapInstallHook | model.CapNetEgress
			fp.Evidence = appendEvidence(fp.Evidence, model.Evidence{
				Capability: model.CapInstallHook,
				CapName:    model.CapInstallHook.String(),
				File:       "package.json",
				Line:       1,
				Snippet:    truncateSnippet(fmt.Sprintf("%s.%s: %s", section, name, spec)),
				Reason:     truncateSnippet(fmt.Sprintf("non-registry URL/git dependency %q bypasses registry integrity", name)),
			})
		}
	}
}

func isNonRegistryDepSpec(spec string) bool {
	lower := strings.ToLower(strings.TrimSpace(spec))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{"http://", "https://", "git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:", "file:"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// npm GitHub shorthand: `owner/repo` or `owner/repo#ref` (not `npm:@scope/pkg`, not semver).
	if !strings.HasPrefix(lower, "npm:") && !strings.HasPrefix(lower, "@") && !strings.ContainsAny(lower, " ^~<>=|*") {
		if owner, repo, ok := strings.Cut(lower, "/"); ok && owner != "" && repo != "" && !strings.Contains(repo, "/") {
			return true
		}
	}
	return false
}

func isNetEgressModule(mod string) bool {
	if netEgressModules[mod] {
		return true
	}
	return strings.HasPrefix(mod, "undici/")
}

func matchSecretString(val string) (string, bool) {
	n := len(val)
	if n < 4 {
		return "", false
	}
	var mask uint8
	var dotNextMask uint32
	var hasUpper, hasNonASCII, hasUpperUnder bool
	for i := 0; i < n; i++ {
		c := val[i]
		switch {
		case c == '.':
			mask |= secretTrigDot
			if i+1 < n {
				nc := val[i+1] | 0x20
				if nc >= 'a' && nc <= 'z' {
					dotNextMask |= 1 << (nc - 'a')
				}
			}
		case c == '_':
			if i > 0 {
				prev := val[i-1]
				if prev|0x20 == 'd' {
					mask |= secretTrigDUnder
				}
				if !hasUpperUnder && i+1 < n &&
					prev >= 'A' && prev <= 'Z' &&
					val[i+1] >= 'A' && val[i+1] <= 'Z' {
					hasUpperUnder = true
				}
			}
		case c == '/':
			mask |= secretTrigSlash
			if i+1 < n && val[i+1]|0x20 == 'e' {
				mask |= secretTrigSlashE
			}
		case c == ' ':
			if i+1 < n {
				nc := val[i+1] | 0x20
				if nc == 'd' || nc == 's' {
					mask |= secretTrigSpaceDS
				}
			}
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= utf8.RuneSelf:
			hasNonASCII = true
		}
	}
	if hasNonASCII {
		// Non-ASCII code points (e.g. Kelvin sign) can lowercase into ASCII
		// letters, so bypass the ASCII pair filter when non-ASCII is present.
		dotNextMask = ^uint32(0)
		mask |= secretTrigDot | secretTrigDUnder | secretTrigSlash | secretTrigSlashE | secretTrigSpaceDS
	}
	if dotNextMask&allSecretDotBits == 0 && mask&(secretTrigDUnder|secretTrigSlashE|secretTrigSpaceDS) == 0 && !hasUpperUnder {
		return "", false
	}
	lower := val
	if hasUpper || hasNonASCII {
		lower = strings.ToLower(val)
	}
	if dotNextMask&allSecretDotBits != 0 || mask&(secretTrigDUnder|secretTrigSlashE|secretTrigSpaceDS) != 0 {
		for _, entry := range secretPathEntries {
			if mask&entry.req == entry.req && (entry.dotBit == 0 || dotNextMask&entry.dotBit != 0) && containsPathBounded(lower, entry.pat) {
				return entry.pat, true
			}
		}
		if dotNextMask&dotBitE != 0 {
			if lower == ".env" || strings.HasSuffix(lower, "/.env") || strings.HasSuffix(lower, `\.env`) || strings.Contains(lower, "/.env.") {
				return ".env", true
			}
		}
	}
	if hasUpperUnder && n >= 8 {
		for _, pat := range secretEnvSubstrings {
			if strings.Contains(val, pat) {
				return pat, true
			}
		}
	}
	return "", false
}

// containsPathBounded matches secret path patterns only on path/token boundaries
// so identifiers like `react.profiler`, `foo.awsRegion`, or `btn.cursorPointer`
// do not false-positive on `.profile`, `.aws`, or `.cursor`, while real paths
// (`~/.profile`, `/home/u/.ssh/id_rsa`, `.aws/credentials`) continue to match.
func containsPathBounded(lower, pat string) bool {
	if pat == "" || len(lower) < len(pat) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lower[start:], pat)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || isSecretPathLeftBoundary(lower[abs-1])
		end := abs + len(pat)
		rightOK := end == len(lower) || isSecretPathRightBoundary(lower[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func isSecretPathLeftBoundary(b byte) bool {
	switch b {
	case '/', '\\', '~', ' ', '\t', '\r', '\n', '"', '\'', '`', ':', '=', '(', '[', '{', ',', ';', '@', '$':
		return true
	}
	return false
}

func isSecretPathRightBoundary(b byte) bool {
	switch b {
	case '/', '\\', ' ', '\t', '\r', '\n', '"', '\'', '`', ')', ']', '}', ',', ';', ':', '?', '#', '.':
		return true
	}
	return false
}

// isObfuscatedHighEntropyLiteral distinguishes compact encoded/obfuscated
// payloads (base64, hex/base62 shellcode, packed strings) from ordinary English
// error messages, URLs, and multi-word UI/template text that naturally sit
// around 4.5-4.7 bits/char.
func isObfuscatedHighEntropyLiteral(val string) (float64, int, bool) {
	if len(val) < 40 {
		return 0, 0, false
	}
	runeLen := utf8.RuneCountInString(val)
	if runeLen < 40 {
		return 0, 0, false
	}
	trimmed := strings.TrimSpace(val)
	// Normal URLs and inline image data URIs are not code obfuscation.
	if asciiHasPrefixFold(trimmed, "http://") || asciiHasPrefixFold(trimmed, "https://") ||
		asciiHasPrefixFold(trimmed, "ws://") || asciiHasPrefixFold(trimmed, "wss://") ||
		asciiHasPrefixFold(trimmed, "data:image/") {
		return 0, 0, false
	}
	spaces := 0
	for i := 0; i < len(val); i++ {
		if val[i] == ' ' || val[i] == '\t' || val[i] == '\n' || val[i] == '\r' {
			spaces++
		}
	}
	spaceRatio := float64(spaces) / float64(len(val))
	ent := lexer.ShannonEntropy(val)
	// Compact non-prose blobs (virtually no whitespace): flag >=40 chars at >=4.9 bits/char
	// or >=48 chars at >=4.8 bits/char.
	if spaceRatio < 0.05 {
		if (runeLen >= entropyMinLen && ent >= entropyThreshold) || (runeLen >= 40 && ent >= 4.9) {
			return ent, runeLen, true
		}
		return 0, 0, false
	}
	// Multi-word prose/templates require much higher entropy and length to avoid
	// flagging normal English warning/error messages.
	if runeLen >= 100 && ent >= 5.35 {
		return ent, runeLen, true
	}
	return 0, 0, false
}

func matchSecretIdent(ident string) (string, bool) {
	if len(ident) < 8 {
		return "", false
	}
	// Every entry in secretEnvSubstrings contains an underscore flanked by
	// uppercase ASCII letters (e.g. GITHUB_TOKEN, AWS_SECRET). Rejecting
	// identifiers without this pattern skips >99% of JS identifiers in a
	// single byte scan.
	hasUpperUnder := false
	for i := 1; i+1 < len(ident); i++ {
		if ident[i] == '_' &&
			ident[i-1] >= 'A' && ident[i-1] <= 'Z' &&
			ident[i+1] >= 'A' && ident[i+1] <= 'Z' {
			hasUpperUnder = true
			break
		}
	}
	if !hasUpperUnder {
		return "", false
	}
	for _, pat := range secretEnvSubstrings {
		if strings.Contains(ident, pat) {
			return pat, true
		}
	}
	return "", false
}

func isDestructuredProcessEnv(tokens []lexer.Token, idx int) bool {
	if tokens[idx].Value != "env" {
		return false
	}
	// Look forward for `} = process` or `} = globalThis.process`.
	for j := idx + 1; j < len(tokens) && j < idx+12; j++ {
		if tokens[j].Value == "}" {
			if j+2 < len(tokens) && tokens[j+1].Value == "=" && tokens[j+2].Value == "process" {
				return true
			}
			return false
		}
		if tokens[j].Value == ";" || tokens[j].Value == "{" {
			return false
		}
	}
	return false
}

func isBareCall(tokens []lexer.Token, idx int) bool {
	if idx+1 >= len(tokens) || tokens[idx+1].Value != "(" {
		return false
	}
	if idx > 0 && (tokens[idx-1].Value == "." || tokens[idx-1].Value == "?.") {
		return false
	}
	return true
}

func isIndirectEval(tokens []lexer.Token, idx int) bool {
	// `(0, eval)(...)`
	if idx >= 3 && idx+2 < len(tokens) && tokens[idx-1].Value == "," &&
		tokens[idx+1].Value == ")" && tokens[idx+2].Value == "(" {
		return true
	}
	return false
}

func isTypeofOperand(tokens []lexer.Token, idx int) bool {
	return idx > 0 && tokens[idx-1].Kind == lexer.TokenKeyword && tokens[idx-1].Value == "typeof"
}

func isMemberPropName(tokens []lexer.Token, idx int) bool {
	return idx > 0 && (tokens[idx-1].Value == "." || tokens[idx-1].Value == "?.")
}

type base64Call struct {
	kind              string
	line              int
	nearExecOrRequire bool
	decoded           string
}

func (s *fileScan) matchBase64Call(idx int) (base64Call, bool) {
	tokens := s.tokens
	tok := tokens[idx]

	// atob(...)
	if tok.Value == "atob" && idx+1 < len(tokens) && tokens[idx+1].Value == "(" {
		decoded := ""
		if lit, ok := extractFirstStringArg(tokens, idx+1); ok {
			if d, ok := decodeStaticEncodedLiteral(lit, "atob"); ok {
				decoded = d
			}
		}
		return base64Call{
			kind:              "atob",
			line:              tok.Line,
			nearExecOrRequire: hasExecOrRequireInStmt(tokens, idx),
			decoded:           decoded,
		}, true
	}

	// Buffer.from(..., "base64"|"base64url"|"hex") or Buffer["from"](...)
	if tok.Value == "Buffer" && idx+3 < len(tokens) {
		openParen := -1
		if tokens[idx+1].Value == "." && tokens[idx+2].Value == "from" && tokens[idx+3].Value == "(" {
			openParen = idx + 3
		} else if tokens[idx+1].Value == "[" && tokens[idx+2].IsStringLiteral() && tokens[idx+2].Value == "from" &&
			idx+4 < len(tokens) && tokens[idx+3].Value == "]" && tokens[idx+4].Value == "(" {
			openParen = idx + 4
		}
		if openParen > 0 {
			args, closeParen := s.splitCallArgs(openParen)
			if closeParen > openParen && len(args) >= 2 {
				if enc, ok := extractSingleString(args[1]); ok {
					lower := strings.ToLower(enc)
					if lower == "base64" || lower == "base64url" || lower == "hex" {
						decoded := ""
						if lit, ok := extractSingleString(args[0]); ok {
							if d, ok := decodeStaticEncodedLiteral(lit, lower); ok {
								decoded = d
							}
						}
						return base64Call{
							kind:              "Buffer.from(" + lower + ")",
							line:              tok.Line,
							nearExecOrRequire: hasExecOrRequireInStmt(tokens, idx),
							decoded:           decoded,
						}, true
					}
				}
			}
		}
	}

	return base64Call{}, false
}

// hasExecOrRequireInStmt checks the enclosing statement (same line or bounded
// token window around idx) for eval/Function/require/exec/spawn calls.
func hasExecOrRequireInStmt(tokens []lexer.Token, idx int) bool {
	start := idx
	for start > 0 && idx-start < 24 {
		prev := tokens[start-1]
		if prev.Value == ";" || prev.Value == "{" {
			break
		}
		start--
	}
	end := idx
	for end+1 < len(tokens) && end-idx < 24 {
		next := tokens[end+1]
		if next.Value == ";" {
			break
		}
		end++
	}
	for k := start; k <= end; k++ {
		if tokens[k].Kind == lexer.TokenIdent && k+1 < len(tokens) && tokens[k+1].Value == "(" {
			switch tokens[k].Value {
			case "eval", "Function", "require", "exec", "execSync", "spawn", "spawnSync":
				return true
			}
		}
	}
	return false
}

func countSourceLines(src []byte) int {
	if len(src) == 0 {
		return 0
	}
	trimmed := bytes.TrimRight(src, "\r\n")
	if len(trimmed) == 0 {
		return 1
	}
	return bytes.Count(trimmed, []byte{'\n'}) + 1
}

func hasShortIdentifiers(tokens []lexer.Token) bool {
	total := 0
	short := 0
	charSum := 0
	for _, tok := range tokens {
		if tok.Kind != lexer.TokenIdent {
			continue
		}
		n := len(tok.Value)
		total++
		charSum += n
		if n <= 2 {
			short++
		}
	}
	if total < 10 {
		return false
	}
	avg := float64(charSum) / float64(total)
	shortRatio := float64(short) / float64(total)
	return avg <= 3.5 || shortRatio >= 0.5
}

// fillSnippets sets the snippet of each evidence item to the source line it
// points at, finding the lines in one pass over src. Indexing every line
// start instead costs 8 bytes a line: a 16 MiB file of newlines, which gzips
// to 16 KiB, grew the heap by 280 MiB. Items on one line share a snippet.
func fillSnippets(src []byte, evidence []model.Evidence) {
	if len(evidence) == 0 {
		return
	}
	order := make([]int, len(evidence))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Compare(evidence[a].Line, evidence[b].Line) })
	line, start := 1, 0 // start is the offset at which line begins
	lastLine, lastSnippet := 0, ""
	for _, i := range order {
		want := evidence[i].Line
		if want < 1 {
			continue
		}
		if want == lastLine {
			evidence[i].Snippet = lastSnippet
			continue
		}
		for line < want {
			nl := bytes.IndexByte(src[start:], '\n')
			if nl < 0 {
				return // past the last line, so no snippet
			}
			start += nl + 1
			line++
		}
		lastLine, lastSnippet = want, snippetAt(src, start)
		evidence[i].Snippet = lastSnippet
	}
}

// snippetAt returns the trimmed and truncated text of the line that begins at
// offset start of src.
func snippetAt(src []byte, start int) string {
	end := len(src)
	if nl := bytes.IndexByte(src[start:], '\n'); nl >= 0 {
		end = start + nl
	}
	if end > start && src[end-1] == '\r' {
		end--
	}
	// Trim leading whitespace before slicing so minified single-line files never
	// allocate multi-megabyte strings just to keep 160 bytes.
	for start < end && (src[start] == ' ' || src[start] == '\t') {
		start++
	}
	const maxRawWindow = maxSnippetLen + 64
	truncated := false
	if end-start > maxRawWindow {
		end = start + maxRawWindow
		for end > start && !utf8.RuneStart(src[end]) {
			end--
		}
		truncated = true
	}
	raw := strings.TrimSpace(string(src[start:end]))
	if truncated && len(raw) <= maxSnippetLen {
		return truncateSnippet(raw + "...")
	}
	return truncateSnippet(raw)
}

// destinations collects distinct egress hosts or suspicious egress sinks.
// It stops growing just past maxEgressDestinations, which is enough for
// buildFingerprint to refuse the package, so a file of a million URLs costs
// neither the memory to hold them nor time to sort them on every add. It
// copies what it keeps, so a short host does not pin the string it was
// found in.
type destinations map[string]struct{}

func (d *destinations) add(items ...string) {
	if len(items) == 0 {
		return
	}
	for _, s := range items {
		if len(*d) > maxEgressDestinations {
			return
		}
		if *d == nil {
			*d = make(destinations, len(items))
		}
		if _, ok := (*d)[s]; !ok {
			(*d)[strings.Clone(s)] = struct{}{}
		}
	}
}

// sorted returns what d holds in order, or nil if it is empty.
func (d destinations) sorted() []string {
	if len(d) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(d))
}

// appendEvidence appends ev to a fingerprint's evidence, keeping at most
// maxEvidence items in all.
func appendEvidence(dst []model.Evidence, ev ...model.Evidence) []model.Evidence {
	if room := maxEvidence - len(dst); len(ev) > room {
		ev = ev[:max(room, 0)]
	}
	return append(dst, ev...)
}

func truncateSnippet(s string) string {
	if len(s) <= maxSnippetLen {
		return s
	}
	cut := maxSnippetLen - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
