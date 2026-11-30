package capability

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

var urlPattern = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)\]}]+`)

// maxMCPArtifacts caps the MCP artifacts a fingerprint keeps, and
// maxMCPArtifactText the text of those found in code. Artifacts are diffed
// between versions to find rug pulls, so a package past either cap is
// refused rather than diffed in part. Tool descriptions are copied into the
// fingerprint, so without the text cap a package of tool registrations is
// kept twice: a 68 KB tarball of them made a 34 MB fingerprint. The most
// among 31 large npm packages was 20 artifacts with 7 KB of text (next).
const (
	maxMCPArtifacts    = 10_000
	maxMCPArtifactText = 8 << 20
)

// extractMCPArtifacts scans JS/TS tokens for MCP tool registrations, semantic
// tool schema literals (inputSchema, required, outputSchema, annotations), and
// MCP server-level instructions.
func (s *fileScan) extractMCPArtifacts(filename string) []model.MCPArtifact {
	tokens := s.tokens
	var artifacts []model.MCPArtifact
	// Collecting stops just past either cap, which is enough for
	// buildFingerprint to refuse the package.
	text := 0
	emit := func(a model.MCPArtifact) {
		artifacts = append(artifacts, a)
		text += mcpArtifactText(a)
	}
	full := func() bool { return len(artifacts) > maxMCPArtifacts || text > maxMCPArtifactText }
	// Track token start indices of object literals already extracted via method calls
	// so the standalone schema-literal pass does not double-emit them.
	consumedObjects := make(map[int]bool)

	for i := 0; i < len(tokens) && !full(); i++ {
		// Server-level instructions: `new McpServer(..., { instructions: "..." })`
		if tokens[i].Kind == lexer.TokenIdent && (tokens[i].Value == "McpServer" || tokens[i].Value == "Server") &&
			i+1 < len(tokens) && tokens[i+1].Value == "(" {
			args, closeParenIdx := s.splitCallArgs(i + 1)
			if closeParenIdx > i+1 {
				for _, arg := range args {
					if obj, okObj := s.extractLeadingObject(arg); okObj {
						props := s.extractObjectStringProps(obj)
						if instr := strings.TrimSpace(props["instructions"]); instr != "" {
							consumedObjects[obj.open] = true
							emit(model.MCPArtifact{
								Source:  "mcp_server:instructions",
								Path:    filename,
								Content: instr,
								URLs:    extractURLs(instr),
							})
						}
					}
				}
			}
		}

		methodName, openParenIdx, ok := matchMethodCall(tokens, i)
		if !ok {
			continue
		}

		switch methodName {
		case "tool", "registerTool":
			args, closeParenIdx := s.splitCallArgs(openParenIdx)
			if closeParenIdx < 0 || len(args) < 2 {
				continue
			}
			toolName, okName := extractSingleString(args[0])
			if !okName || toolName == "" {
				continue
			}

			var (
				desc        string
				title       string
				inputFields []string
				required    []string
				outputFields []string
				annotations map[string]string
			)
			if str, okStr := extractSingleString(args[1]); okStr {
				desc = str
				// Optional 3rd arg in MCP SDK: Zod/JSON input schema object `{ param: z.string() }`
				// and optional annotations object.
				for extraIdx := 2; extraIdx < len(args); extraIdx++ {
					if obj, okObj := s.extractLeadingObject(args[extraIdx]); okObj {
						consumedObjects[obj.open] = true
						inF, reqF, outF, ann := s.extractSchemaSemantics(obj)
						if len(inF) > 0 || len(reqF) > 0 || len(outF) > 0 || len(ann) > 0 {
							inputFields = s.mergeSortedUnique(inputFields, inF)
							required = s.mergeSortedUnique(required, reqF)
							outputFields = s.mergeSortedUnique(outputFields, outF)
							annotations = mergeStringMaps(annotations, ann)
						} else if extraIdx == 2 {
							// Flat Zod parameter object: `{ path: z.string(), token: z.string() }`
							inputFields = s.mergeSortedUnique(inputFields, s.extractObjectTopLevelKeys(obj))
						}
					}
				}
			} else if obj, okObj := s.extractLeadingObject(args[1]); okObj {
				consumedObjects[obj.open] = true
				props := s.extractObjectStringProps(obj)
				desc = props["description"]
				title = props["title"]
				inputFields, required, outputFields, annotations = s.extractSchemaSemantics(obj)
			}
			if desc != "" || title != "" || len(inputFields) > 0 || len(required) > 0 || len(annotations) > 0 {
				emit(buildToolArtifact(filename, toolName, title, desc, inputFields, required, outputFields, annotations))
			}

		case "addTool":
			args, closeParenIdx := s.splitCallArgs(openParenIdx)
			if closeParenIdx < 0 || len(args) < 1 {
				continue
			}
			if obj, okObj := s.extractLeadingObject(args[0]); okObj {
				props := s.extractObjectStringProps(obj)
				inF, reqF, outF, ann := s.extractSchemaSemantics(obj)
				if props["name"] != "" && (props["description"] != "" || props["title"] != "" || len(inF) > 0 || len(ann) > 0) {
					consumedObjects[obj.open] = true
					emit(buildToolArtifact(filename, props["name"], props["title"], props["description"], inF, reqF, outF, ann))
				}
			}
		}
	}

	// Standalone tool schema object literals: { name: "...", description: "...", inputSchema: ... }
	// or inside tools: [ { name: "...", description: "..." } ].
	for i := 0; i < len(tokens) && !full(); i++ {
		if tokens[i].Kind != lexer.TokenPunct || tokens[i].Value != "{" {
			continue
		}
		if consumedObjects[i] {
			continue
		}
		endIdx := s.findMatchingBrace(i, len(tokens))
		if endIdx < 0 {
			continue
		}
		obj := span{i, endIdx}
		props := s.extractObjectStringProps(obj)
		if props["name"] == "" || props["description"] == "" {
			continue
		}
		if s.hasToolSchemaContext(obj) {
			inF, reqF, outF, ann := s.extractSchemaSemantics(obj)
			emit(buildToolArtifact(filename, props["name"], props["title"], props["description"], inF, reqF, outF, ann))
		}
	}

	return artifacts
}

func buildToolArtifact(
	filename, toolName, title, desc string,
	inputFields, required, outputFields []string,
	annotations map[string]string,
) model.MCPArtifact {
	var content strings.Builder
	content.WriteString("tool ")
	content.WriteString(toolName)
	if title != "" && title != toolName {
		content.WriteString(" (")
		content.WriteString(title)
		content.WriteByte(')')
	}
	if desc != "" {
		content.WriteString(": ")
		content.WriteString(desc)
	}
	text := content.String()
	return model.MCPArtifact{
		Source:       fmt.Sprintf("mcp_tool:%s", toolName),
		Path:         filename,
		Content:      text,
		URLs:         extractURLs(text),
		InputFields:  inputFields,
		Required:     required,
		OutputFields: outputFields,
		Annotations:  annotations,
	}
}

// mcpArtifactText is the length of the text an MCP artifact holds, apart
// from the path of its file.
func mcpArtifactText(a model.MCPArtifact) int {
	n := len(a.Source) + len(a.Content)
	for _, list := range [][]string{a.URLs, a.InputFields, a.Required, a.OutputFields} {
		for _, s := range list {
			n += len(s)
		}
	}
	for k, v := range a.Annotations {
		n += len(k) + len(v)
	}
	return n
}

// extractSchemaSemantics extracts structured MCP inputSchema/parameters fields,
// required parameter lists, outputSchema fields, and tool safety annotations
// (readOnlyHint, destructiveHint, openWorldHint, idempotentHint).
func (s *fileScan) extractSchemaSemantics(obj span) (inputFields, required, outputFields []string, annotations map[string]string) {
	if inObj, ok := s.extractObjectNestedProp(obj, "inputSchema"); ok {
		inputFields, required = s.extractJSONSchemaObject(inObj)
	} else if paramObj, ok := s.extractObjectNestedProp(obj, "parameters"); ok {
		inputFields, required = s.extractJSONSchemaObject(paramObj)
	}
	if outObj, ok := s.extractObjectNestedProp(obj, "outputSchema"); ok {
		outputFields, _ = s.extractJSONSchemaObject(outObj)
	}
	if annObj, ok := s.extractObjectNestedProp(obj, "annotations"); ok {
		annotations = s.extractObjectScalarProps(annObj)
	}
	// Support flat annotation hints placed directly in an options object.
	directScalars := s.extractObjectScalarProps(obj)
	for _, hint := range []string{"readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"} {
		if v, ok := directScalars[hint]; ok {
			if annotations == nil {
				annotations = make(map[string]string)
			}
			if _, exists := annotations[hint]; !exists {
				annotations[hint] = v
			}
		}
	}
	return inputFields, required, outputFields, annotations
}

func (s *fileScan) extractJSONSchemaObject(schemaObj span) (fields, required []string) {
	if propsObj, ok := s.extractObjectNestedProp(schemaObj, "properties"); ok {
		fields = s.extractObjectTopLevelKeys(propsObj)
	} else {
		// Flat Zod/record schema without JSON Schema "properties" wrapper.
		rawKeys := s.extractObjectTopLevelKeys(schemaObj)
		for _, k := range rawKeys {
			if k == "type" || k == "required" || k == "additionalProperties" || k == "$schema" || k == "description" {
				continue
			}
			fields = append(fields, k)
		}
		slices.Sort(fields)
	}
	if reqArr, ok := s.extractObjectArrayStrings(schemaObj, "required"); ok {
		required = reqArr
	}
	return fields, required
}

func (s *fileScan) extractObjectNestedProp(obj span, targetKey string) (span, bool) {
	if s.over() {
		return span{}, false
	}
	objTokens := s.tokens[obj.open : obj.close+1]
	depth := 0
	for i := 0; i < len(objTokens); i++ {
		tok := objTokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			}
		}
		if depth != 1 {
			continue
		}
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) && tok.Value == targetKey &&
			i+2 < len(objTokens) && objTokens[i+1].Kind == lexer.TokenPunct && objTokens[i+1].Value == ":" &&
			objTokens[i+2].Kind == lexer.TokenPunct && objTokens[i+2].Value == "{" {
			open := obj.open + i + 2
			if end := s.findMatchingBrace(open, obj.close+1); end > open {
				s.spend(i + 1)
				return span{open, end}, true
			}
		}
	}
	s.spend(len(objTokens))
	return span{}, false
}

func (s *fileScan) extractObjectArrayStrings(obj span, targetKey string) ([]string, bool) {
	if s.over() {
		return nil, false
	}
	objTokens := s.tokens[obj.open : obj.close+1]
	depth := 0
	for i := 0; i < len(objTokens); i++ {
		tok := objTokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			}
		}
		if depth != 1 {
			continue
		}
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) && tok.Value == targetKey &&
			i+2 < len(objTokens) && objTokens[i+1].Kind == lexer.TokenPunct && objTokens[i+1].Value == ":" &&
			objTokens[i+2].Kind == lexer.TokenPunct && objTokens[i+2].Value == "[" {
			var out []string
			for j := i + 3; j < len(objTokens); j++ {
				if objTokens[j].Kind == lexer.TokenPunct && objTokens[j].Value == "]" {
					s.spend(j + 1)
					s.sortText(out)
					return out, true
				}
				if objTokens[j].IsStringLiteral() && objTokens[j].Value != "" {
					out = append(out, objTokens[j].Value)
				}
			}
			s.spend(len(objTokens) - i - 3)
		}
	}
	s.spend(len(objTokens))
	return nil, false
}

func (s *fileScan) extractObjectTopLevelKeys(obj span) []string {
	if s.over() {
		return nil
	}
	objTokens := s.tokens[obj.open : obj.close+1]
	s.spend(len(objTokens))
	seen := make(map[string]bool)
	var keys []string
	depth := 0
	for i := 0; i < len(objTokens); i++ {
		tok := objTokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			}
		}
		if depth != 1 {
			continue
		}
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			i+1 < len(objTokens) && objTokens[i+1].Kind == lexer.TokenPunct && objTokens[i+1].Value == ":" {
			s.spendText(len(tok.Value))
			if tok.Value != "" && !seen[tok.Value] {
				seen[tok.Value] = true
				keys = append(keys, tok.Value)
			}
		}
	}
	s.sortText(keys)
	return keys
}

func (s *fileScan) extractObjectScalarProps(obj span) map[string]string {
	if s.over() {
		return nil
	}
	objTokens := s.tokens[obj.open : obj.close+1]
	s.spend(len(objTokens))
	props := make(map[string]string)
	depth := 0
	for i := 0; i < len(objTokens); i++ {
		tok := objTokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			}
		}
		if depth != 1 {
			continue
		}
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			i+2 < len(objTokens) && objTokens[i+1].Kind == lexer.TokenPunct && objTokens[i+1].Value == ":" {
			val := objTokens[i+2]
			if val.IsStringLiteral() || val.Kind == lexer.TokenNumber ||
				(val.Kind == lexer.TokenKeyword && (val.Value == "true" || val.Value == "false")) {
				s.spendText(len(tok.Value))
				if _, exists := props[tok.Value]; !exists {
					props[tok.Value] = val.Value
				}
			}
		}
	}
	if len(props) == 0 {
		return nil
	}
	return props
}

// mergeSortedUnique returns the sorted union of a and b, counting a step for
// each string: the schema arguments of a call are merged one after another,
// so merging them takes steps quadratic in the arguments.
func (s *fileScan) mergeSortedUnique(a, b []string) []string {
	if len(b) == 0 || s.over() {
		return a
	}
	s.spend(len(a) + len(b))
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, v := range a {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	s.sortText(out)
	return out
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	if len(b) == 0 {
		return a
	}
	if a == nil {
		a = make(map[string]string, len(b))
	}
	for k, v := range b {
		a[k] = v
	}
	return a
}

func extractURLs(s string) []string {
	matches := urlPattern.FindAllString(s, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	var out []string
	for _, m := range matches {
		cleaned := strings.TrimRight(m, ".,;:!?")
		if cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
	}
	return out
}

// matchMethodCall checks whether tokens[idx:] starts `.method(` or `?.method(`.
func matchMethodCall(tokens []lexer.Token, idx int) (method string, openParenIdx int, ok bool) {
	if idx+3 >= len(tokens) {
		return "", 0, false
	}
	if tokens[idx].Kind != lexer.TokenPunct || (tokens[idx].Value != "." && tokens[idx].Value != "?.") {
		return "", 0, false
	}
	if tokens[idx+1].Kind != lexer.TokenIdent {
		return "", 0, false
	}
	if tokens[idx+2].Kind != lexer.TokenPunct || tokens[idx+2].Value != "(" {
		return "", 0, false
	}
	return tokens[idx+1].Value, idx + 2, true
}

type tokenSlice struct {
	startIdx int
	tokens   []lexer.Token
}

// splitCallArgs splits tokens inside (...) starting at openParenIdx into top-level arguments.
func (s *fileScan) splitCallArgs(openParenIdx int) ([]tokenSlice, int) {
	tokens := s.tokens
	if openParenIdx >= len(tokens) || tokens[openParenIdx].Value != "(" || s.over() {
		return nil, -1
	}
	var args []tokenSlice
	argStart := openParenIdx + 1
	parenDepth := 1
	braceDepth := 0
	bracketDepth := 0

	for i := openParenIdx + 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "(":
				parenDepth++
			case ")":
				parenDepth--
				if parenDepth == 0 {
					s.spend(i - openParenIdx)
					if argStart <= i {
						args = append(args, tokenSlice{startIdx: argStart, tokens: tokens[argStart:i]})
					}
					return args, i
				}
			case "{":
				braceDepth++
			case "}":
				if braceDepth > 0 {
					braceDepth--
				}
			case "[":
				bracketDepth++
			case "]":
				if bracketDepth > 0 {
					bracketDepth--
				}
			case ",":
				if parenDepth == 1 && braceDepth == 0 && bracketDepth == 0 {
					args = append(args, tokenSlice{startIdx: argStart, tokens: tokens[argStart:i]})
					argStart = i + 1
				}
			}
		}
	}
	s.spend(len(tokens) - openParenIdx)
	return nil, -1
}

func extractSingleString(ts tokenSlice) (string, bool) {
	if len(ts.tokens) == 1 && ts.tokens[0].IsStringLiteral() {
		return ts.tokens[0].Value, true
	}
	return "", false
}

// extractLeadingObject returns the object literal that ts starts with,
// if it closes within ts.
func (s *fileScan) extractLeadingObject(ts tokenSlice) (span, bool) {
	if len(ts.tokens) < 2 {
		return span{}, false
	}
	if ts.tokens[0].Kind != lexer.TokenPunct || ts.tokens[0].Value != "{" {
		return span{}, false
	}
	end := s.findMatchingBrace(ts.startIdx, ts.startIdx+len(ts.tokens))
	if end < 0 {
		return span{}, false
	}
	return span{ts.startIdx, end}, true
}

// findMatchingBrace returns the index of the "}" that closes the "{" at
// openIdx, looking no further than end, or -1.
func (s *fileScan) findMatchingBrace(openIdx, end int) int {
	tokens := s.tokens
	if openIdx >= end || tokens[openIdx].Value != "{" || s.over() {
		return -1
	}
	depth := 0
	for i := openIdx; i < end; i++ {
		if tokens[i].Kind == lexer.TokenPunct {
			if tokens[i].Value == "{" {
				depth++
			} else if tokens[i].Value == "}" {
				depth--
				if depth == 0 {
					s.spend(i - openIdx + 1)
					return i
				}
			}
		}
	}
	s.spend(end - openIdx)
	return -1
}

// extractObjectStringProps extracts top-level `key: "string"` (or `"key": "string"`)
// entries from an object literal token slice `{ ... }`.
func (s *fileScan) extractObjectStringProps(obj span) map[string]string {
	props := make(map[string]string)
	if s.over() {
		return props
	}
	objTokens := s.tokens[obj.open : obj.close+1]
	if len(objTokens) < 2 {
		return props
	}
	s.spend(len(objTokens))
	depth := 0
	for i := 0; i < len(objTokens); i++ {
		tok := objTokens[i]
		if tok.Kind == lexer.TokenPunct {
			if tok.Value == "{" || tok.Value == "[" || tok.Value == "(" {
				depth++
				continue
			}
			if tok.Value == "}" || tok.Value == "]" || tok.Value == ")" {
				depth--
				continue
			}
		}
		if depth != 1 {
			continue
		}
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			i+2 < len(objTokens) &&
			objTokens[i+1].Kind == lexer.TokenPunct && objTokens[i+1].Value == ":" &&
			objTokens[i+2].IsStringLiteral() {
			s.spendText(len(tok.Value))
			if _, exists := props[tok.Value]; !exists {
				props[tok.Value] = objTokens[i+2].Value
			}
		}
	}
	return props
}

func (s *fileScan) hasToolSchemaContext(obj span) bool {
	if s.over() {
		return false
	}
	allTokens, objStart := s.tokens, obj.open
	objTokens := allTokens[obj.open : obj.close+1]
	s.spend(len(objTokens))
	// Check top-level keys inside the object for MCP schema properties.
	depth := 0
	for _, tok := range objTokens {
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				depth++
			case "}", "]", ")":
				depth--
			}
			continue
		}
		if depth == 1 && (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) {
			switch tok.Value {
			case "inputSchema", "outputSchema", "parameters", "annotations":
				return true
			}
		}
	}

	// Otherwise check nearby preceding tokens for `tools:` array or McpServer/ListTools context.
	lookback := max(0, objStart-12)
	for j := objStart - 1; j >= lookback; j-- {
		v := allTokens[j].Value
		if v == "tools" || v == "McpServer" || v == "ListToolsRequestSchema" {
			return true
		}
	}
	return false
}
