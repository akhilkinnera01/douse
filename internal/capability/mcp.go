package capability

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

var urlPattern = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)\]}]+`)

// extractMCPArtifacts scans JS/TS tokens for MCP tool registrations and tool
// schema literals (e.g. server.tool, server.registerTool, server.addTool,
// ListToolsRequestSchema / McpServer tool schema objects).
func extractMCPArtifacts(filename string, tokens []lexer.Token) []model.MCPArtifact {
	var artifacts []model.MCPArtifact
	// Track token start indices of object literals already extracted via method calls
	// so the standalone schema-literal pass does not double-emit them.
	consumedObjects := make(map[int]bool)

	for i := 0; i < len(tokens); i++ {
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

			var desc string
			var title string
			if s, okStr := extractSingleString(args[1]); okStr {
				desc = s
			} else if objIdx, objTokens, okObj := extractLeadingObject(args[1], openParenIdx+1, tokens); okObj {
				consumedObjects[objIdx] = true
				props := extractObjectStringProps(objTokens)
				desc = props["description"]
				title = props["title"]
			}
			if desc != "" || title != "" {
				artifacts = append(artifacts, buildToolArtifact(filename, toolName, title, desc))
			}

		case "addTool":
			args, closeParenIdx := splitCallArgs(tokens, openParenIdx)
			if closeParenIdx < 0 || len(args) < 1 {
				continue
			}
			if objIdx, objTokens, okObj := extractLeadingObject(args[0], openParenIdx+1, tokens); okObj {
				props := extractObjectStringProps(objTokens)
				if props["name"] != "" && (props["description"] != "" || props["title"] != "") {
					consumedObjects[objIdx] = true
					artifacts = append(artifacts, buildToolArtifact(filename, props["name"], props["title"], props["description"]))
				}
			}
		}
	}

	// Standalone tool schema object literals: { name: "...", description: "...", inputSchema: ... }
	// or inside tools: [ { name: "...", description: "..." } ].
	for i := 0; i < len(tokens); i++ {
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
			artifacts = append(artifacts, buildToolArtifact(filename, props["name"], props["title"], props["description"]))
		}
	}

	return artifacts
}

func buildToolArtifact(filename, toolName, title, desc string) model.MCPArtifact {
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
		Source:  fmt.Sprintf("mcp_tool:%s", toolName),
		Path:    filename,
		Content: text,
		URLs:    extractURLs(text),
	}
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
