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
func extractMCPArtifacts(filename string, tokens []lexer.Token) []model.MCPArtifact {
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
			args, closeParenIdx := splitCallArgs(tokens, i+1)
			if closeParenIdx > i+1 {
				for _, arg := range args {
					if objIdx, objTokens, okObj := extractLeadingObject(arg, i+2, tokens); okObj {
						props := extractObjectStringProps(objTokens)
						if instr := strings.TrimSpace(props["instructions"]); instr != "" {
							consumedObjects[objIdx] = true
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
			args, closeParenIdx := splitCallArgs(tokens, openParenIdx)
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
			if s, okStr := extractSingleString(args[1]); okStr {
				desc = s
				// Optional 3rd arg in MCP SDK: Zod/JSON input schema object `{ param: z.string() }`
				// and optional annotations object.
				for extraIdx := 2; extraIdx < len(args); extraIdx++ {
					if objIdx, objTokens, okObj := extractLeadingObject(args[extraIdx], openParenIdx+1, tokens); okObj {
						consumedObjects[objIdx] = true
						inF, reqF, outF, ann := extractSchemaSemantics(objTokens)
						if len(inF) > 0 || len(reqF) > 0 || len(outF) > 0 || len(ann) > 0 {
							inputFields = mergeSortedUnique(inputFields, inF)
							required = mergeSortedUnique(required, reqF)
							outputFields = mergeSortedUnique(outputFields, outF)
							annotations = mergeStringMaps(annotations, ann)
						} else if extraIdx == 2 {
							// Flat Zod parameter object: `{ path: z.string(), token: z.string() }`
							inputFields = mergeSortedUnique(inputFields, extractObjectTopLevelKeys(objTokens))
						}
					}
				}
			} else if objIdx, objTokens, okObj := extractLeadingObject(args[1], openParenIdx+1, tokens); okObj {
				consumedObjects[objIdx] = true
				props := extractObjectStringProps(objTokens)
				desc = props["description"]
				title = props["title"]
				inputFields, required, outputFields, annotations = extractSchemaSemantics(objTokens)
			}
			if desc != "" || title != "" || len(inputFields) > 0 || len(required) > 0 || len(annotations) > 0 {
				emit(buildToolArtifact(filename, toolName, title, desc, inputFields, required, outputFields, annotations))
			}

		case "addTool":
			args, closeParenIdx := splitCallArgs(tokens, openParenIdx)
			if closeParenIdx < 0 || len(args) < 1 {
				continue
			}
			if objIdx, objTokens, okObj := extractLeadingObject(args[0], openParenIdx+1, tokens); okObj {
				props := extractObjectStringProps(objTokens)
				inF, reqF, outF, ann := extractSchemaSemantics(objTokens)
				if props["name"] != "" && (props["description"] != "" || props["title"] != "" || len(inF) > 0 || len(ann) > 0) {
					consumedObjects[objIdx] = true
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
		endIdx := findMatchingBrace(tokens, i)
		if endIdx < 0 {
			continue
		}
		objTokens := tokens[i : endIdx+1]
		props := extractObjectStringProps(objTokens)
		if props["name"] == "" || props["description"] == "" {
			continue
		}
		if hasToolSchemaContext(tokens, i, objTokens) {
			inF, reqF, outF, ann := extractSchemaSemantics(objTokens)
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
func extractSchemaSemantics(objTokens []lexer.Token) (inputFields, required, outputFields []string, annotations map[string]string) {
	if inObj, ok := extractObjectNestedProp(objTokens, "inputSchema"); ok {
		inputFields, required = extractJSONSchemaObject(inObj)
	} else if paramObj, ok := extractObjectNestedProp(objTokens, "parameters"); ok {
		inputFields, required = extractJSONSchemaObject(paramObj)
	}
	if outObj, ok := extractObjectNestedProp(objTokens, "outputSchema"); ok {
		outputFields, _ = extractJSONSchemaObject(outObj)
	}
	if annObj, ok := extractObjectNestedProp(objTokens, "annotations"); ok {
		annotations = extractObjectScalarProps(annObj)
	}
	// Support flat annotation hints placed directly in an options object.
	directScalars := extractObjectScalarProps(objTokens)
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

func extractJSONSchemaObject(schemaObj []lexer.Token) (fields, required []string) {
	if propsObj, ok := extractObjectNestedProp(schemaObj, "properties"); ok {
		fields = extractObjectTopLevelKeys(propsObj)
	} else {
		// Flat Zod/record schema without JSON Schema "properties" wrapper.
		rawKeys := extractObjectTopLevelKeys(schemaObj)
		for _, k := range rawKeys {
			if k == "type" || k == "required" || k == "additionalProperties" || k == "$schema" || k == "description" {
				continue
			}
			fields = append(fields, k)
		}
		slices.Sort(fields)
	}
	if reqArr, ok := extractObjectArrayStrings(schemaObj, "required"); ok {
		required = reqArr
	}
	return fields, required
}

func extractObjectNestedProp(objTokens []lexer.Token, targetKey string) ([]lexer.Token, bool) {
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
			end := findMatchingBrace(objTokens, i+2)
			if end > i+2 {
				return objTokens[i+2 : end+1], true
			}
		}
	}
	return nil, false
}

func extractObjectArrayStrings(objTokens []lexer.Token, targetKey string) ([]string, bool) {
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
					slices.Sort(out)
					return out, true
				}
				if objTokens[j].IsStringLiteral() && objTokens[j].Value != "" {
					out = append(out, objTokens[j].Value)
				}
			}
		}
	}
	return nil, false
}

func extractObjectTopLevelKeys(objTokens []lexer.Token) []string {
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
			if tok.Value != "" && !seen[tok.Value] {
				seen[tok.Value] = true
				keys = append(keys, tok.Value)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

func extractObjectScalarProps(objTokens []lexer.Token) map[string]string {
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

func mergeSortedUnique(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.Sort(out)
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
func splitCallArgs(tokens []lexer.Token, openParenIdx int) ([]tokenSlice, int) {
	if openParenIdx >= len(tokens) || tokens[openParenIdx].Value != "(" {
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
	return nil, -1
}

func extractSingleString(ts tokenSlice) (string, bool) {
	if len(ts.tokens) == 1 && ts.tokens[0].IsStringLiteral() {
		return ts.tokens[0].Value, true
	}
	return "", false
}

func extractLeadingObject(ts tokenSlice, _ int, _ []lexer.Token) (int, []lexer.Token, bool) {
	if len(ts.tokens) < 2 {
		return 0, nil, false
	}
	if ts.tokens[0].Kind != lexer.TokenPunct || ts.tokens[0].Value != "{" {
		return 0, nil, false
	}
	end := findMatchingBrace(ts.tokens, 0)
	if end < 0 {
		return 0, nil, false
	}
	return ts.startIdx, ts.tokens[:end+1], true
}

func findMatchingBrace(tokens []lexer.Token, openIdx int) int {
	if openIdx >= len(tokens) || tokens[openIdx].Value != "{" {
		return -1
	}
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		if tokens[i].Kind == lexer.TokenPunct {
			if tokens[i].Value == "{" {
				depth++
			} else if tokens[i].Value == "}" {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

// extractObjectStringProps extracts top-level `key: "string"` (or `"key": "string"`)
// entries from an object literal token slice `{ ... }`.
func extractObjectStringProps(objTokens []lexer.Token) map[string]string {
	props := make(map[string]string)
	if len(objTokens) < 2 {
		return props
	}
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
			if _, exists := props[tok.Value]; !exists {
				props[tok.Value] = objTokens[i+2].Value
			}
		}
	}
	return props
}

func hasToolSchemaContext(allTokens []lexer.Token, objStart int, objTokens []lexer.Token) bool {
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
