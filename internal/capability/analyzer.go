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
	"time"
	"unicode/utf8"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

// AnalyzerVersion is incremented whenever static capability detection rules
// change so cached fingerprints produced by older analyzer revisions are
// automatically invalidated and re-analyzed.
const AnalyzerVersion = 15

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

var secretPathSubstrings = []string{
	".ssh",
	".aws",
	".npmrc",
	".claude",
	".cursor",
	"mcp.json",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	".kube/config",
	".docker/config.json",
	".netrc",
	".gnupg",
	".pypirc",
	".git-credentials",
	".bashrc",
	".zshrc",
	".profile",
	".git/hooks",
	"/etc/passwd",
	"/etc/shadow",
	"wallet.dat",
	"login data",
	"local state",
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

var globalObjects = map[string]bool{
	"globalThis": true,
	"window":     true,
	"global":     true,
	"self":       true,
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
	tokens, err := lexer.ExtractTokensWithBudget(filename, src, budget)
	if err != nil {
		return nil, err
	}
	return propagateConstStrings(tokens, budget)
}

// analyzeSourceDetailed inspects the tokens of one file, returning its
// evidence, capabilities, MCP artifacts, egress hosts and suspicious egress
// sinks. If bounded, a file whose scans take more steps than its tokens
// allow fails with ErrAnalysisLimit.
func analyzeSourceDetailed(filename string, src []byte, tokens []lexer.Token, bounded bool) ([]model.Evidence, model.Capability, []model.MCPArtifact, []string, []string, error) {
	s := newFileScan(tokens, bounded)
	ev, caps, arts, hosts, susp := s.analyze(filename, src)
	if s.over() {
		return nil, 0, nil, nil, nil, fmt.Errorf("%w: more than %d steps for %d tokens", ErrAnalysisLimit, s.limit, len(tokens))
	}
	return ev, caps, arts, hosts, susp, nil
}

func (s *fileScan) analyze(filename string, src []byte) ([]model.Evidence, model.Capability, []model.MCPArtifact, []string, []string) {
	tokens := s.tokens
	var (
		evidence         []model.Evidence
		caps             model.Capability
		egressHosts      = destinations{}
		suspiciousEgress = destinations{}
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
			Reason:     truncateSnippet(reason),
		})
	}

	// Track local module bindings (e.g. const myOS = require("os"), import { homedir } from "os")
	// and createRequire aliases (`const req = createRequire(import.meta.url)`).
	osAliases := map[string]bool{"os": true}
	osFnAliases := map[string]bool{}
	vmAliases := map[string]bool{"vm": true}
	s.collectModuleBindings(osAliases, osFnAliases, vmAliases)
	requireAliases := collectRequireAliases(tokens)

	// 1. Imports & require(...) checks (NetEgress and CodeExec).
	hasDynamicRequire := false
	hasStaticCodeExec := false
	for _, imp := range extractImports(tokens, requireAliases) {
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

	// 2. Unified member access chains (covers dot access, bracket access, and mixed chains).
	chains := extractMemberChains(tokens)
	for _, ch := range chains {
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

	// 3. Direct identifier calls/references, destructuring, and string/secret checks.
	var base64Calls []base64Call
	hasEvalOrExecInFile := hasStaticCodeExec
	hasDynamicRootSubscript := false
	charCodeCalls := 0
	literalCharCodeCalls := 0
	charCodeFirstLine := 0

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// String literals / template parts: secret paths, egress hosts, and high Shannon entropy.
		if tok.IsStringLiteral() || tok.Kind == lexer.TokenTemplateHead || tok.Kind == lexer.TokenTemplateMiddle || tok.Kind == lexer.TokenTemplateTail {
			if pat, ok := matchSecretString(tok.Value); ok {
				addEvidence(model.CapSecretPaths, tok.Line, fmt.Sprintf("references sensitive path/token %q", pat))
			}
			if hosts, susp := extractEgressDestinations(tok.Value); len(hosts) > 0 || len(susp) > 0 {
				egressHosts.add(hosts...)
				if len(susp) > 0 {
					suspiciousEgress.add(susp...)
					for _, s := range susp {
						addEvidence(model.CapNetEgress, tok.Line, fmt.Sprintf("references suspicious egress sink %q", s))
					}
				}
			}
			if tok.Kind == lexer.TokenString || tok.Kind == lexer.TokenTemplate {
				if ent, runeLen, ok := isObfuscatedHighEntropyLiteral(tok.Value); ok {
					addEvidence(model.CapObfuscation, tok.Line, fmt.Sprintf("high-entropy string literal (%.2f bits/char, len=%d)", ent, runeLen))
				}
			}
			continue
		}

		if tok.Kind != lexer.TokenIdent && tok.Kind != lexer.TokenKeyword {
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

		// Destructured env from process: `const { env } = process`
		if isDestructuredProcessEnv(tokens, i) {
			addEvidence(model.CapEnvAccess, tok.Line, "destructures env from process")
		}

		// Destructured os.homedir() / os.userInfo() call.
		if osFnAliases[tok.Value] && isBareCall(tokens, i) {
			addEvidence(model.CapEnvAccess, tok.Line, fmt.Sprintf("calls os.%s()", tok.Value))
		}

		// Bare fetch(...) call (excluding arbitrary obj.fetch()).
		if tok.Value == "fetch" && isBareCall(tokens, i) {
			addEvidence(model.CapNetEgress, tok.Line, "calls global fetch()")
		}

		// XMLHttpRequest / WebSocket usage (skipping `typeof X` feature checks).
		if (tok.Value == "XMLHttpRequest" || tok.Value == "WebSocket") && !isTypeofOperand(tokens, i) && !isMemberPropName(tokens, i) {
			addEvidence(model.CapNetEgress, tok.Line, fmt.Sprintf("uses %s network API", tok.Value))
		}

		// Bare eval(...) or indirect (0, eval)(...).
		if tok.Value == "eval" && (isBareCall(tokens, i) || isIndirectEval(tokens, i)) {
			hasEvalOrExecInFile = true
			addEvidence(model.CapCodeExec, tok.Line, "invokes eval()")
		}

		// new Function(...) or bare Function(...)
		if tok.Value == "Function" && i+1 < len(tokens) && tokens[i+1].Kind == lexer.TokenPunct && tokens[i+1].Value == "(" {
			if (i > 0 && tokens[i-1].Kind == lexer.TokenKeyword && tokens[i-1].Value == "new") || isBareCall(tokens, i) {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, "constructs dynamic function via Function()")
			}
		}

		// Reflect.construct(Function, ...) / Reflect.apply(eval|Function, ...)
		if tok.Value == "Reflect" {
			if reason, ok := isReflectExecCall(tokens, i); ok {
				hasEvalOrExecInFile = true
				addEvidence(model.CapCodeExec, tok.Line, reason)
			}
		}

		// Prototype-chain constructor.constructor(...) code execution bypass.
		if tok.Value == "constructor" && isChainedConstructorCall(tokens, i) {
			hasEvalOrExecInFile = true
			addEvidence(model.CapCodeExec, tok.Line, "invokes chained constructor.constructor() dynamic code execution")
		}

		// Computed non-literal subscript on security-critical roots (globalThis[expr],
		// global[expr], window[expr], self[expr], process[expr], module[expr]) excluding
		// Symbol.* keys — closes fail-open dynamic reflection bypasses.
		if reason, ok := matchDynamicRootSubscript(tokens, i); ok {
			hasDynamicRootSubscript = true
			addEvidence(model.CapDynamicReflection, tok.Line, reason)
		}

		// String.fromCharCode(...) / fromCodePoint(...):
		//  - >= 6 numeric args in one call -> CapObfuscation (classic flood)
		//  - spread/apply, callback ref, .map(...) decoder, or arithmetic/XOR cipher -> CapDynamicReflection | CapObfuscation
		//  - >= 3 sparse numeric-literal calls (or >= 3 calls paired with dynamic root reflection) -> CapDynamicReflection | CapObfuscation
		if tok.Value == "fromCharCode" || tok.Value == "fromCodePoint" {
			charCodeCalls++
			if charCodeFirstLine == 0 {
				charCodeFirstLine = tok.Line
			}
			if s.isLiteralCharCodeCall(i) {
				literalCharCodeCalls++
			}
			if s.isCharCodeFlood(i) {
				addEvidence(model.CapObfuscation, tok.Line, fmt.Sprintf("constructs string via String.%s() numeric sequence", tok.Value))
			} else if s.isDynamicCharCodeUse(i) {
				addEvidence(model.CapDynamicReflection|model.CapObfuscation, tok.Line, fmt.Sprintf("dynamic/callback String.%s() runtime string construction", tok.Value))
			}
		}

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

	// 3b. Sparse String.fromCharCode/fromCodePoint accumulation across a file
	// (defeats splitting a numeric char-code flood across >= 3 single-character calls
	// or combining repeated charCode decoding with computed globalThis/process reflection,
	// without false-positiving on ordinary scalar UTF-8/MIME/glob parsers).
	if literalCharCodeCalls >= 3 || (charCodeCalls >= 3 && hasDynamicRootSubscript) {
		addEvidence(model.CapDynamicReflection|model.CapObfuscation, charCodeFirstLine, fmt.Sprintf("repeated String.fromCharCode/fromCodePoint calls (%d occurrences) reconstructing strings", charCodeCalls))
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
	for _, f := range findDownloadExec(tokens) {
		addEvidence(model.CapDownloadExec|model.CapNetEgress|model.CapCodeExec, f.line, f.reason)
	}

	// 5. Heavily minified single-line blob (> 10KB on <= 3 lines with short identifiers).
	if len(src) > minifiedBlobBytes && countSourceLines(src) <= minifiedMaxLines && hasShortIdentifiers(tokens) {
		addEvidence(model.CapObfuscation, 1, fmt.Sprintf("minified single-line blob (%d bytes on %d lines with short identifiers)", len(src), countSourceLines(src)))
	}

	fillSnippets(src, evidence)
	artifacts := s.extractMCPArtifacts(filename)
	return evidence, caps, artifacts, egressHosts.sorted(), suspiciousEgress.sorted()
}

// PackageExtras carries additional archive-level security signals extracted
// from tarball inspection (precompiled native addons, WASM binaries, and
// dependency maps for URL/git dependency smuggling detection).
type PackageExtras struct {
	BinaryDigests        map[string]string
	ReachableFiles       map[string]bool
	NativeBinaries       []string
	WasmModules          []string
	Dependencies         map[string]string
	OptionalDependencies map[string]string
}

// FingerprintInput bundles all metadata and archive contents needed to build a Fingerprint.
type FingerprintInput struct {
	Package              string
	Version              string
	SHA512               string
	Scripts              map[string]string
	HasBindingGyp        bool
	Files                map[string][]byte
	ExtraArtifacts       []model.MCPArtifact
	BinaryDigests        map[string]string
	ReachableFiles       map[string]bool
	NativeBinaries       []string
	WasmModules          []string
	Dependencies         map[string]string
	OptionalDependencies map[string]string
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
			NativeBinaries:       in.NativeBinaries,
			WasmModules:          in.WasmModules,
			Dependencies:         in.Dependencies,
			OptionalDependencies: in.OptionalDependencies,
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

	egressHosts, suspiciousEgress := destinations{}, destinations{}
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

	// Remote URL or git dependency smuggling detection in package.json.
	inspectRemoteDeps(&fp, "dependencies", extras.Dependencies)
	inspectRemoteDeps(&fp, "optionalDependencies", extras.OptionalDependencies)

	// Analyze source files in deterministic sorted order.
	filenames := make([]string, 0, len(files))
	for name := range files {
		filenames = append(filenames, name)
	}
	slices.Sort(filenames)

	flow := newFlowSummarizer()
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

	imported := map[string]bool{}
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
		start := time.Now()
		tokens, err := sourceTokens(name, content, budget)
		if err != nil {
			return model.Fingerprint{}, fmt.Errorf("analyze %s: %w", name, err)
		}
		lexTime := time.Since(start)
		if len(fp.RegistryDependencies) > 0 {
			for _, ref := range extractImports(tokens, collectRequireAliases(tokens)) {
				mod := ref.module
				if strings.HasPrefix(mod, "@") {
					scope, rest, _ := strings.Cut(mod, "/")
					pkg, _, _ := strings.Cut(rest, "/")
					mod = scope + "/" + pkg
				} else {
					mod, _, _ = strings.Cut(mod, "/")
				}
				if _, ok := fp.RegistryDependencies[mod]; ok {
					imported[mod] = true
				}
			}
		}
		ev, caps, arts, hosts, susp, err := analyzeSourceDetailed(name, content, tokens, bounded)
		if err != nil {
			return model.Fingerprint{}, fmt.Errorf("analyze %s: %w", name, err)
		}
		flow.Add(name, content, tokens, lexTime)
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
		egressHosts.add(hosts...)
		suspiciousEgress.add(susp...)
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

	fp.ImportedDependencies = slices.Sorted(maps.Keys(imported))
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

	fp.Flow = flow.Finish()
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
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// Builtin module loading APIs accept the module name as their first argument.
		if i >= 2 && i+1 < len(tokens) && tokens[i-1].Value == "." && tokens[i+1].Value == "(" &&
			((tokens[i-2].Value == "process" && (tok.Value == "getBuiltinModule" || tok.Value == "binding")) ||
				((tokens[i-2].Value == "module" || tokens[i-2].Value == "Module") && tok.Value == "_load")) {
			if mod, ok := extractFirstStringArg(tokens, i+1); ok {
				if tok.Value == "binding" && mod == "spawn_sync" {
					mod = "child_process"
				}
				refs = append(refs, importRef{module: strings.TrimPrefix(mod, "node:"), line: tok.Line})
			}
		}
		// Direct inline createRequire(import.meta.url)("mod") without assigning an alias.
		if tok.Kind == lexer.TokenIdent && tok.Value == "createRequire" && i+1 < len(tokens) && tokens[i+1].Value == "(" {
			if closeIdx := findBoundedMatchingParen(tokens, i+1, 64); closeIdx > 0 && closeIdx+1 < len(tokens) && tokens[closeIdx+1].Value == "(" {
				if mod, ok := extractFirstStringArg(tokens, closeIdx+1); ok {
					refs = append(refs, importRef{module: mod, line: tok.Line})
				} else if isNonEmptyCall(tokens, closeIdx+1) {
					refs = append(refs, importRef{line: tok.Line, isDynamic: true})
				}
			}
		}
		// CommonJS require(...), createRequire aliases, obj.require(...), or obj["require"](...)
		if tok.Kind == lexer.TokenIdent && (tok.Value == "require" || requireAliases[tok.Value]) && i+1 < len(tokens) && tokens[i+1].Value == "(" {
			if mod, ok := extractFirstStringArg(tokens, i+1); ok {
				refs = append(refs, importRef{module: mod, line: tok.Line})
			} else if isNonEmptyCall(tokens, i+1) {
				refs = append(refs, importRef{line: tok.Line, isDynamic: true})
			}
			continue
		}
		if tok.Kind == lexer.TokenPunct && tok.Value == "[" &&
			i+3 < len(tokens) && tokens[i+1].IsStringLiteral() && tokens[i+1].Value == "require" &&
			tokens[i+2].Value == "]" && tokens[i+3].Value == "(" {
			if mod, ok := extractFirstStringArg(tokens, i+3); ok {
				refs = append(refs, importRef{module: mod, line: tok.Line})
			} else if isNonEmptyCall(tokens, i+3) {
				refs = append(refs, importRef{line: tok.Line, isDynamic: true})
			}
			continue
		}

		// ES import / export ... from "mod", or side-effect import "mod", or dynamic import("mod").
		if tok.Kind == lexer.TokenKeyword && tok.Value == "import" {
			if i+1 < len(tokens) && tokens[i+1].Value == "(" {
				if mod, ok := extractFirstStringArg(tokens, i+1); ok {
					refs = append(refs, importRef{module: mod, line: tok.Line})
				}
				continue
			}
			if i+1 < len(tokens) && tokens[i+1].IsStringLiteral() {
				refs = append(refs, importRef{module: tokens[i+1].Value, line: tok.Line})
				continue
			}
			// Scan forward until ';' or newline for `from "mod"`.
			for j := i + 1; j < len(tokens) && j < i+32; j++ {
				if tokens[j].Value == ";" {
					break
				}
				if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
					j+1 < len(tokens) && tokens[j+1].IsStringLiteral() {
					refs = append(refs, importRef{module: tokens[j+1].Value, line: tokens[j+1].Line})
					break
				}
			}
		}

		if tok.Kind == lexer.TokenKeyword && tok.Value == "export" {
			if i+1 < len(tokens) && (tokens[i+1].Value == "*" || tokens[i+1].Value == "{" || tokens[i+1].Value == "type") {
				for j := i + 1; j < len(tokens) && j < i+128; j++ {
					if tokens[j].Value == ";" {
						break
					}
					if tokens[j].Kind == lexer.TokenIdent && tokens[j].Value == "from" &&
						j+1 < len(tokens) && tokens[j+1].IsStringLiteral() {
						refs = append(refs, importRef{module: tokens[j+1].Value, line: tokens[j+1].Line})
						break
					}
				}
			}
		}
	}
	return refs
}

func extractFirstStringArg(tokens []lexer.Token, openParenIdx int) (string, bool) {
	val, _, ok := firstStringArg(tokens, openParenIdx)
	return val, ok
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

func (s *fileScan) collectModuleBindings(osAliases, osFnAliases, vmAliases map[string]bool) {
	tokens := s.tokens
	// osRequires records, by the closing brace of a destructuring pattern,
	// whether the pattern is assigned from require("os"). Every brace inside
	// a string before the pattern closes where the pattern does, so looking
	// for the require again from each took steps in the braces times the
	// require's tokens.
	osRequires := map[int]bool{}
	for i := 0; i < len(tokens); i++ {
		// `const alias = require("os"|"vm")`
		if tokens[i].Kind == lexer.TokenIdent && i+4 < len(tokens) &&
			tokens[i+1].Value == "=" &&
			tokens[i+2].Value == "require" && tokens[i+3].Value == "(" {
			if mod, ok := extractFirstStringArg(tokens, i+3); ok {
				switch mod {
				case "os", "node:os":
					osAliases[tokens[i].Value] = true
				case "vm", "node:vm":
					vmAliases[tokens[i].Value] = true
				}
			}
		}

		// `const { homedir, userInfo } = require("os")`
		if tokens[i].Value == "{" {
			closeBrace := s.findMatchingBrace(i, len(tokens))
			if closeBrace > i && closeBrace+3 < len(tokens) &&
				tokens[closeBrace+1].Value == "=" &&
				tokens[closeBrace+2].Value == "require" &&
				tokens[closeBrace+3].Value == "(" {
				isOS, seen := osRequires[closeBrace]
				if !seen {
					mod, ok := s.requireArg(closeBrace + 3)
					isOS = ok && (mod == "os" || mod == "node:os")
					osRequires[closeBrace] = isOS
				}
				if isOS {
					s.recordOSDestructuredNames(tokens[i+1:closeBrace], osFnAliases)
				}
			}
		}

		// `import os from "os"` / `import * as os from "os"` / `import { homedir } from "os"`
		if tokens[i].Kind == lexer.TokenKeyword && tokens[i].Value == "import" {
			for j := i + 1; j < len(tokens) && j < i+32; j++ {
				if tokens[j].Value == ";" {
					break
				}
				if tokens[j].Value == "from" && j+1 < len(tokens) && tokens[j+1].IsStringLiteral() {
					mod := tokens[j+1].Value
					spec := tokens[i+1 : j]
					switch mod {
					case "os", "node:os":
						if len(spec) == 1 && spec[0].Kind == lexer.TokenIdent {
							osAliases[spec[0].Value] = true
						} else if len(spec) == 3 && spec[0].Value == "*" && spec[1].Value == "as" && spec[2].Kind == lexer.TokenIdent {
							osAliases[spec[2].Value] = true
						} else if len(spec) >= 2 && spec[0].Value == "{" {
							s.recordOSDestructuredNames(spec[1:len(spec)-1], osFnAliases)
						}
					case "vm", "node:vm":
						if len(spec) == 1 && spec[0].Kind == lexer.TokenIdent {
							vmAliases[spec[0].Value] = true
						} else if len(spec) == 3 && spec[0].Value == "*" && spec[1].Value == "as" && spec[2].Kind == lexer.TokenIdent {
							vmAliases[spec[2].Value] = true
						}
					}
					break
				}
			}
		}
	}
}

func (s *fileScan) recordOSDestructuredNames(spec []lexer.Token, osFnAliases map[string]bool) {
	if s.over() {
		return
	}
	s.spend(len(spec))
	for k := 0; k < len(spec); k++ {
		if spec[k].Kind == lexer.TokenIdent && (spec[k].Value == "homedir" || spec[k].Value == "userInfo") {
			if k+2 < len(spec) && spec[k+1].Value == ":" && spec[k+2].Kind == lexer.TokenIdent {
				s.spendText(len(spec[k+2].Value))
				osFnAliases[spec[k+2].Value] = true
				k += 2
			} else {
				osFnAliases[spec[k].Value] = true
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

func extractMemberChains(tokens []lexer.Token) []memberChain {
	var chains []memberChain
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if tok.Kind != lexer.TokenIdent && !(tok.Kind == lexer.TokenKeyword && tok.Value == "this") {
			i++
			continue
		}
		parts := []string{tok.Value}
		startLine := tok.Line
		hasBrack := false
		j := i + 1
		for j < len(tokens) {
			if tokens[j].Kind == lexer.TokenPunct && (tokens[j].Value == "." || tokens[j].Value == "?.") &&
				j+1 < len(tokens) && (tokens[j+1].Kind == lexer.TokenIdent || tokens[j+1].Kind == lexer.TokenKeyword) {
				parts = append(parts, tokens[j+1].Value)
				j += 2
				continue
			}
			brackIdx := j
			if tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "?." &&
				j+1 < len(tokens) && tokens[j+1].Value == "[" {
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
			called := j < len(tokens) && tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "("
			chains = append(chains, memberChain{
				parts:    parts,
				called:   called,
				line:     startLine,
				hasBrack: hasBrack,
			})
		}
		i = j
	}
	return chains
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
	if len(p) >= 3 && globalObjects[p[0]] {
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
	if len(p) == 2 && osAliases[p[0]] && (p[1] == "homedir" || p[1] == "userInfo") && ch.called {
		return true, fmt.Sprintf("calls os.%s()", p[1])
	}
	return false, ""
}

func matchNetEgressChain(ch memberChain) (bool, string) {
	p := ch.parts
	if len(p) >= 2 && globalObjects[p[0]] {
		switch p[1] {
		case "fetch", "XMLHttpRequest", "WebSocket":
			return true, fmt.Sprintf("accesses %s.%s", p[0], p[1])
		}
	}
	return false, ""
}

func matchCodeExecChain(ch memberChain, vmAliases map[string]bool) (bool, string) {
	p := ch.parts
	if len(p) >= 3 && globalObjects[p[0]] {
		p = p[1:]
	}
	if len(ch.parts) >= 2 && globalObjects[ch.parts[0]] {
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
	if len(p) >= 2 && vmAliases[p[0]] {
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
	lower := strings.ToLower(val)
	for _, pat := range secretPathSubstrings {
		if containsPathBounded(lower, pat) {
			return pat, true
		}
	}
	if lower == ".env" || strings.HasSuffix(lower, "/.env") || strings.HasSuffix(lower, `\.env`) || strings.Contains(lower, "/.env.") {
		return ".env", true
	}
	for _, pat := range secretEnvSubstrings {
		if strings.Contains(val, pat) {
			return pat, true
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
	runeLen := utf8.RuneCountInString(val)
	if runeLen < 40 {
		return 0, 0, false
	}
	lower := strings.ToLower(strings.TrimSpace(val))
	// Normal URLs and inline image data URIs are not code obfuscation.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") ||
		strings.HasPrefix(lower, "data:image/") {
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
	if idx >= 3 && tokens[idx-1].Value == "," && tokens[idx+1].Value == ")" &&
		idx+2 < len(tokens) && tokens[idx+2].Value == "(" {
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

func (d destinations) add(items ...string) {
	for _, s := range items {
		if len(d) > maxEgressDestinations {
			return
		}
		if _, ok := d[s]; !ok {
			d[strings.Clone(s)] = struct{}{}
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
