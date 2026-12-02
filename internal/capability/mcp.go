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
func (s *fileScan) extractMCPArtifacts(filename string, hasMCPMethod, hasDescriptionKey bool) []model.MCPArtifact {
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
	// so the standalone schema-literal pass does not double-emit them. Allocated lazily.
	var consumedObjects map[int]bool
	markConsumed := func(idx int) {
		if consumedObjects == nil {
			consumedObjects = make(map[int]bool, 4)
		}
		consumedObjects[idx] = true
	}

	if hasMCPMethod {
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
								markConsumed(obj.open)
								instr = strings.Clone(instr)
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
					desc         string
					title        string
					inputFields  []string
					required     []string
					outputFields []string
					annotations  map[string]string
				)
				if str, okStr := extractSingleString(args[1]); okStr {
					desc = str
					// Optional 3rd arg in MCP SDK: Zod/JSON input schema object `{ param: z.string() }`
					// and optional annotations object.
					var inSet, reqSet, outSet fieldSet
					for extraIdx := 2; extraIdx < len(args); extraIdx++ {
						if obj, okObj := s.extractLeadingObject(args[extraIdx]); okObj {
							markConsumed(obj.open)
							inF, reqF, outF, ann := s.extractSchemaSemantics(obj)
							if len(inF) > 0 || len(reqF) > 0 || len(outF) > 0 || len(ann) > 0 {
								inSet.add(inF)
								reqSet.add(reqF)
								outSet.add(outF)
								annotations = mergeStringMaps(annotations, ann)
							} else if extraIdx == 2 {
								// Flat Zod parameter object: `{ path: z.string(), token: z.string() }`
								inSet.add(s.extractObjectTopLevelKeys(obj))
							}
						}
					}
					s.sortText(inSet.fields)
					s.sortText(reqSet.fields)
					s.sortText(outSet.fields)
					inputFields, required, outputFields = inSet.fields, reqSet.fields, outSet.fields
				} else if obj, okObj := s.extractLeadingObject(args[1]); okObj {
					markConsumed(obj.open)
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
						markConsumed(obj.open)
						emit(buildToolArtifact(filename, props["name"], props["title"], props["description"], inF, reqF, outF, ann))
					}
				}
			}
		}
	}

	// Standalone tool schema object literals: { name: "...", description: "...", inputSchema: ... }
	// or inside tools: [ { name: "...", description: "..." } ].
	// Skip entirely when the file contains no "description" key token.
	if !hasDescriptionKey {
		return artifacts
	}
	n := len(tokens)
	for i := 0; i < n && !full(); i++ {
		if tokens[i].Kind != lexer.TokenPunct || tokens[i].Value != "{" {
			continue
		}
		if consumedObjects[i] {
			continue
		}
		endIdx := s.findMatchingBrace(i, n)
		if endIdx < 0 {
			continue
		}
		obj := span{i, endIdx}
		name, desc, title := s.extractMCPToolStringProps(obj)
		if name == "" || desc == "" {
			continue
		}
		if s.hasToolSchemaContext(obj) {
			inF, reqF, outF, ann := s.extractSchemaSemantics(obj)
			emit(buildToolArtifact(filename, name, title, desc, inF, reqF, outF, ann))
		}
	}

	return artifacts
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.Clone(s)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[strings.Clone(k)] = strings.Clone(v)
	}
	return out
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
		InputFields:  cloneStringSlice(inputFields),
		Required:     cloneStringSlice(required),
		OutputFields: cloneStringSlice(outputFields),
		Annotations:  cloneStringMap(annotations),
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
	tokens := s.tokens
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) && tok.Value == targetKey &&
			k+2 <= obj.close && tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" &&
			tokens[k+2].Kind == lexer.TokenPunct && tokens[k+2].Value == "{" {
			if end := s.findMatchingBrace(k+2, obj.close+1); end > k+2 {
				return span{k + 2, end}, true
			}
		}
	}
	return span{}, false
}

func (s *fileScan) extractObjectArrayStrings(obj span, targetKey string) ([]string, bool) {
	tokens := s.tokens
	// Once no "]" follows a "[" within obj, none follows a later one.
	unclosed := false
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if !unclosed && (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) && tok.Value == targetKey &&
			k+2 <= obj.close && tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" &&
			tokens[k+2].Kind == lexer.TokenPunct && tokens[k+2].Value == "[" {
			var out []string
			for j := k + 3; j <= obj.close; j++ {
				if tokens[j].Kind == lexer.TokenPunct && tokens[j].Value == "]" {
					s.spend(j - k)
					s.sortText(out)
					return out, true
				}
				if tokens[j].IsStringLiteral() && tokens[j].Value != "" {
					out = append(out, tokens[j].Value)
				}
			}
			s.spend(obj.close - k)
			unclosed = true
		}
	}
	return nil, false
}

func (s *fileScan) extractObjectTopLevelKeys(obj span) []string {
	tokens := s.tokens
	seen := make(map[string]bool)
	var keys []string
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			k+1 <= obj.close && tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" {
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
	tokens := s.tokens
	props := make(map[string]string)
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			k+2 <= obj.close && tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" {
			val := tokens[k+2]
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

// fieldSet collects the distinct fields of a tool call's schema arguments,
// to be sorted once all are in: merging each argument's fields into one
// sorted list went over the fields of all the arguments before it.
type fieldSet struct {
	seen   map[string]bool
	fields []string
}

func (f *fieldSet) add(fields []string) {
	for _, v := range fields {
		if !f.seen[v] {
			if f.seen == nil {
				f.seen = make(map[string]bool)
			}
			f.seen[v] = true
			f.fields = append(f.fields, v)
		}
	}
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

// splitCallArgs splits tokens inside (...) starting at openParenIdx into
// top-level arguments, returning them and the index of the closing ")", or
// -1 if the call does not close. It scans the call's tokens, so splitting
// calls nested in calls takes steps quadratic in the depth.
func (s *fileScan) splitCallArgs(openParenIdx int) ([]tokenSlice, int) {
	tokens := s.tokens
	if openParenIdx >= len(tokens) || tokens[openParenIdx].Value != "(" || s.over() {
		return nil, -1
	}
	closeIdx := int(s.pairs[openParenIdx])
	if closeIdx < 0 {
		return nil, -1
	}
	s.spend(closeIdx - openParenIdx)
	var args []tokenSlice
	argStart := openParenIdx + 1
	parenDepth := 1
	braceDepth := 0
	bracketDepth := 0

	for i := openParenIdx + 1; i < closeIdx; i++ {
		tok := tokens[i]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "(":
				parenDepth++
			case ")":
				parenDepth--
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
	return append(args, tokenSlice{startIdx: argStart, tokens: tokens[argStart:closeIdx]}), closeIdx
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
// openIdx, looking no further than end, or -1. A "{" that is not
// punctuation, such as a string holding one, is closed where the first "{"
// after it at the same depth is.
func (s *fileScan) findMatchingBrace(openIdx, end int) int {
	if openIdx >= end || s.tokens[openIdx].Value != "{" {
		return -1
	}
	if m := int(s.pairs[openIdx]); m < end {
		return m
	}
	return -1
}

// extractMCPToolStringProps extracts only "name", "description", and "title"
// top-level string properties from obj without allocating a map, while
// preserving the exact topLevel step and key-length work accounting.
func (s *fileScan) extractMCPToolStringProps(obj span) (name, description, title string) {
	if s.over() {
		return "", "", ""
	}
	tokens := s.tokens
	groups := s.groups
	closeIdx := obj.close
	steps := s.steps
	depth := 1
	var hasName, hasDesc, hasTitle bool
	for k := obj.open + 1; k <= closeIdx; k++ {
		steps++
		tok := &tokens[k]
		if tok.Kind == lexer.TokenPunct {
			switch tok.Value {
			case "{", "[", "(":
				if depth < 1 {
					depth++
					continue
				}
				end := int(groups[k])
				if end < 0 || end >= closeIdx {
					s.steps = steps
					return name, description, title
				}
				k = end
				continue
			case "}", "]", ")":
				depth--
				continue
			}
			continue
		}
		if depth == 1 && k+2 <= closeIdx &&
			tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" &&
			(tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			tokens[k+2].IsStringLiteral() {
			steps += int64(len(tok.Value) >> 6)
			switch tok.Value {
			case "name":
				if !hasName {
					hasName = true
					name = tokens[k+2].Value
				}
			case "description":
				if !hasDesc {
					hasDesc = true
					description = tokens[k+2].Value
				}
			case "title":
				if !hasTitle {
					hasTitle = true
					title = tokens[k+2].Value
				}
			}
		}
	}
	s.steps = steps
	return name, description, title
}

// extractObjectStringProps extracts top-level `key: "string"` (or `"key": "string"`)
// entries from an object literal token slice `{ ... }`.
func (s *fileScan) extractObjectStringProps(obj span) map[string]string {
	tokens := s.tokens
	props := make(map[string]string)
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if (tok.Kind == lexer.TokenIdent || tok.IsStringLiteral()) &&
			k+2 <= obj.close &&
			tokens[k+1].Kind == lexer.TokenPunct && tokens[k+1].Value == ":" &&
			tokens[k+2].IsStringLiteral() {
			s.spendText(len(tok.Value))
			if _, exists := props[tok.Value]; !exists {
				props[tok.Value] = tokens[k+2].Value
			}
		}
	}
	return props
}

func (s *fileScan) hasToolSchemaContext(obj span) bool {
	tokens := s.tokens
	// Check top-level keys inside the object for MCP schema properties.
	for k := range s.topLevel(obj) {
		tok := tokens[k]
		if tok.Kind == lexer.TokenIdent || tok.IsStringLiteral() {
			switch tok.Value {
			case "inputSchema", "outputSchema", "parameters", "annotations":
				return true
			}
		}
	}

	// Otherwise check nearby preceding tokens for `tools:` array or McpServer/ListTools context.
	lookback := max(0, obj.open-12)
	for j := obj.open - 1; j >= lookback; j-- {
		v := tokens[j].Value
		if v == "tools" || v == "McpServer" || v == "ListToolsRequestSchema" {
			return true
		}
	}
	return false
}
