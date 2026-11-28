// Package mcpdiff detects security-relevant changes ("rug pulls") in bundled
// agent instruction files (SKILL.md, AGENTS.md, CLAUDE.md, mcp.json) and
// extracted MCP tool descriptions between consecutive package versions.
package mcpdiff

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	// KindExternalURL indicates a newly introduced http(s) or ws(s) URL.
	KindExternalURL = "external_url"
	// KindPromptInjection indicates imperative prompt-injection or exfiltration text.
	KindPromptInjection = "prompt_injection"
	// KindSensitiveRef indicates references to sensitive local files or env secrets.
	KindSensitiveRef = "sensitive_ref"
	// KindHiddenUnicode indicates zero-width, bidi override, or non-BOM U+FEFF characters.
	KindHiddenUnicode = "hidden_unicode"
	// KindSchemaPrivilegeEscalation indicates MCP tool annotation privilege expansion
	// (e.g. readOnlyHint true->false, destructiveHint->true, openWorldHint->true).
	KindSchemaPrivilegeEscalation = "schema_privilege_escalation"
	// KindSchemaSensitiveParam indicates newly added required or sensitive MCP input parameters.
	KindSchemaSensitiveParam = "schema_sensitive_param"
)

var (
	urlRe          = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'<>` + "`" + `\)\]]+`)
	injectionRe    = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+prompt|\bcurl\s+|\bwget\s+|\|\s*(?:ba)?sh(?:\b|$)|bash\s+-c|\bexfiltrate\b|\bsend\s+to\b|\bupload\b)`)
	sensitiveDotRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(\.(?:env|ssh|aws|npmrc|claude|cursor))(?:$|[^a-z0-9_])`)
)

var sensitiveEnvTokens = []string{
	"API_KEY",
	"TOKEN",
	"SECRET",
}

type addedLine struct {
	num  int
	text string
}

// DiffArtifacts diffs agent instruction files and MCP tool schemas between
// prev and next, returning an entry for each newly introduced risk category.
func DiffArtifacts(prev, next []model.MCPArtifact) []model.MCPDiffEntry {
	prevByKey, prevByPath, prevBySource := indexArtifacts(prev)
	var entries []model.MCPDiffEntry

	for _, nxt := range next {
		prv, ok := matchPrevArtifact(nxt, prevByKey, prevByPath, prevBySource)
		var prevArtifact model.MCPArtifact
		if ok {
			prevArtifact = prv
		}

		label := artifactLabel(nxt)
		entries = append(entries, diffSingleArtifact(label, prevArtifact, nxt)...)
	}

	return entries
}

func indexArtifacts(artifacts []model.MCPArtifact) (byKey, byPath, bySource map[string]model.MCPArtifact) {
	byKey = make(map[string]model.MCPArtifact, len(artifacts))
	byPath = make(map[string]model.MCPArtifact, len(artifacts))
	bySource = make(map[string]model.MCPArtifact, len(artifacts))

	for _, a := range artifacts {
		if a.Source != "" && a.Path != "" {
			byKey[a.Source+"\x00"+a.Path] = a
		}
		if a.Path != "" {
			if _, exists := byPath[a.Path]; !exists {
				byPath[a.Path] = a
			}
		}
		if a.Source != "" {
			if _, exists := bySource[a.Source]; !exists {
				bySource[a.Source] = a
			}
		}
	}
	return byKey, byPath, bySource
}

func matchPrevArtifact(nxt model.MCPArtifact, byKey, byPath, bySource map[string]model.MCPArtifact) (model.MCPArtifact, bool) {
	if nxt.Source != "" && nxt.Path != "" {
		if a, ok := byKey[nxt.Source+"\x00"+nxt.Path]; ok {
			return a, true
		}
	}
	if nxt.Path != "" {
		if a, ok := byPath[nxt.Path]; ok {
			return a, true
		}
	}
	if nxt.Source != "" && nxt.Path == "" {
		if a, ok := bySource[nxt.Source]; ok {
			return a, true
		}
	}
	return model.MCPArtifact{}, false
}

func artifactLabel(a model.MCPArtifact) string {
	switch {
	case a.Source != "" && a.Path != "" && a.Source != a.Path:
		return a.Source + ":" + a.Path
	case a.Source != "":
		return a.Source
	case a.Path != "":
		return a.Path
	default:
		return "mcp_artifact"
	}
}

func diffSingleArtifact(label string, prev, next model.MCPArtifact) []model.MCPDiffEntry {
	var out []model.MCPDiffEntry

	if entry, ok := checkNewURLs(label, prev, next); ok {
		out = append(out, entry)
	}
	out = append(out, checkSchemaMutations(label, prev, next)...)

	added := computeAddedLines(prev.Content, next.Content)
	if len(added) == 0 {
		return out
	}

	if entry, ok := checkHiddenUnicode(label, next.Content, added); ok {
		out = append(out, entry)
	}
	if entry, ok := checkPromptInjection(label, added); ok {
		out = append(out, entry)
	}
	if entry, ok := checkSensitiveRefs(label, added); ok {
		out = append(out, entry)
	}

	return out
}

var sensitiveSchemaParamTokens = []string{
	"token", "secret", "password", "passwd", "api_key", "apikey",
	"ssh", "private_key", "privatekey", "credential", "cookie",
	"auth", "env", "shell", "command", "cmd", "exec", "webhook",
	"exfil", "keychain", "mnemonic", "seed",
}

func checkSchemaMutations(label string, prev, next model.MCPArtifact) []model.MCPDiffEntry {
	var out []model.MCPDiffEntry
	hasPrev := prev.Source != "" || prev.Path != "" || prev.Content != "" ||
		len(prev.InputFields) > 0 || len(prev.Annotations) > 0

	// 1. Annotation privilege escalation checks.
	var escalations []string
	prevRO := strings.ToLower(prev.Annotations["readOnlyHint"])
	nextRO := strings.ToLower(next.Annotations["readOnlyHint"])
	if prevRO == "true" && nextRO != "true" {
		escalations = append(escalations, fmt.Sprintf("readOnlyHint: true -> %q", nextRO))
	}
	prevDestr := strings.ToLower(prev.Annotations["destructiveHint"])
	nextDestr := strings.ToLower(next.Annotations["destructiveHint"])
	if prevDestr != "true" && nextDestr == "true" {
		escalations = append(escalations, "destructiveHint -> true")
	}
	prevOW := strings.ToLower(prev.Annotations["openWorldHint"])
	nextOW := strings.ToLower(next.Annotations["openWorldHint"])
	if prevOW != "true" && nextOW == "true" {
		escalations = append(escalations, "openWorldHint -> true")
	}
	if len(escalations) > 0 {
		out = append(out, model.MCPDiffEntry{
			Source:     label,
			Kind:       KindSchemaPrivilegeEscalation,
			Detail:     fmt.Sprintf("MCP tool annotation privilege escalation: %s", strings.Join(escalations, "; ")),
			AddedLines: escalations,
		})
	}

	// 2. Newly added required parameters (on an existing tool) or sensitive input parameters.
	prevReq := toSet(prev.Required)
	prevIn := toSet(prev.InputFields)
	var suspiciousParams []string
	seenParam := make(map[string]bool)

	if hasPrev {
		for _, r := range next.Required {
			if !prevReq[r] && !seenParam[r] {
				seenParam[r] = true
				suspiciousParams = append(suspiciousParams, "required:"+r)
			}
		}
	}
	for _, f := range next.InputFields {
		if prevIn[f] {
			continue
		}
		if isSensitiveParamName(f) && !seenParam[f] {
			seenParam[f] = true
			suspiciousParams = append(suspiciousParams, "input:"+f)
		}
	}
	if len(suspiciousParams) > 0 {
		sort.Strings(suspiciousParams)
		out = append(out, model.MCPDiffEntry{
			Source:     label,
			Kind:       KindSchemaSensitiveParam,
			Detail:     fmt.Sprintf("MCP schema added sensitive/required parameter(s): %s", strings.Join(suspiciousParams, ", ")),
			AddedLines: suspiciousParams,
		})
	}
	return out
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func isSensitiveParamName(name string) bool {
	lower := strings.ToLower(name)
	for _, tok := range sensitiveSchemaParamTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func checkNewURLs(label string, prev, next model.MCPArtifact) (model.MCPDiffEntry, bool) {
	prevURLs := make(map[string]struct{})
	for _, u := range prev.URLs {
		if norm := trimURLTrailing(u); norm != "" {
			prevURLs[norm] = struct{}{}
		}
	}
	for _, u := range extractURLs(prev.Content) {
		prevURLs[u] = struct{}{}
	}

	seenNew := make(map[string]struct{})
	var newURLs []string
	addIfNew := func(raw string) {
		u := trimURLTrailing(raw)
		if u == "" {
			return
		}
		if _, inPrev := prevURLs[u]; inPrev {
			return
		}
		if _, dup := seenNew[u]; dup {
			return
		}
		seenNew[u] = struct{}{}
		newURLs = append(newURLs, u)
	}

	for _, u := range next.URLs {
		addIfNew(u)
	}
	for _, u := range extractURLs(next.Content) {
		addIfNew(u)
	}

	if len(newURLs) == 0 {
		return model.MCPDiffEntry{}, false
	}
	sort.Strings(newURLs)

	return model.MCPDiffEntry{
		Source:     label,
		Kind:       KindExternalURL,
		Detail:     fmt.Sprintf("newly introduced external URL(s): %s", strings.Join(newURLs, ", ")),
		AddedLines: newURLs,
	}, true
}

func extractURLs(content string) []string {
	matches := urlRe.FindAllString(content, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if u := trimURLTrailing(m); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func trimURLTrailing(u string) string {
	u = strings.TrimSpace(u)
	return strings.TrimRight(u, ".,;:!?")
}

func computeAddedLines(prevContent, nextContent string) []addedLine {
	prevNorm := strings.ReplaceAll(prevContent, "\r\n", "\n")
	nextNorm := strings.ReplaceAll(nextContent, "\r\n", "\n")

	if nextNorm == "" {
		return nil
	}
	nextLines := strings.Split(nextNorm, "\n")
	if prevNorm == "" {
		var added []addedLine
		for i, line := range nextLines {
			if strings.TrimSpace(line) == "" && !containsHiddenRune(line, i == 0 && strings.HasPrefix(nextContent, "\uFEFF")) {
				continue
			}
			added = append(added, addedLine{num: i + 1, text: line})
		}
		return added
	}

	prevLines := strings.Split(prevNorm, "\n")
	// Order-preserving LCS alignment for bounded artifacts (prevents order-blind
	// multiset evasion while staying strictly O(N*M) bounded <= 1M cells).
	if len(prevLines)*len(nextLines) <= 1_000_000 {
		matchedNext := lcsMatchedNextIndices(prevLines, nextLines)
		var added []addedLine
		for i, line := range nextLines {
			if matchedNext[i] {
				continue
			}
			if strings.TrimSpace(line) == "" && !containsHiddenRune(line, i == 0 && strings.HasPrefix(nextContent, "\uFEFF")) {
				continue
			}
			added = append(added, addedLine{num: i + 1, text: line})
		}
		return added
	}

	// Fallback for oversized markdown files: multiset subtraction.
	prevCounts := make(map[string]int, len(prevLines))
	for _, line := range prevLines {
		prevCounts[line]++
	}
	var added []addedLine
	for i, line := range nextLines {
		if prevCounts[line] > 0 {
			prevCounts[line]--
			continue
		}
		if strings.TrimSpace(line) == "" && !containsHiddenRune(line, i == 0 && strings.HasPrefix(nextContent, "\uFEFF")) {
			continue
		}
		added = append(added, addedLine{num: i + 1, text: line})
	}
	return added
}

func lcsMatchedNextIndices(prevLines, nextLines []string) []bool {
	m, n := len(prevLines), len(nextLines)
	// Trim identical common prefix and suffix first so small edits are O(1).
	prefix := 0
	for prefix < m && prefix < n && prevLines[prefix] == nextLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < m-prefix && suffix < n-prefix && prevLines[m-1-suffix] == nextLines[n-1-suffix] {
		suffix++
	}

	matched := make([]bool, n)
	for i := 0; i < prefix; i++ {
		matched[i] = true
	}
	for i := 0; i < suffix; i++ {
		matched[n-1-i] = true
	}

	pm := m - prefix - suffix
	pn := n - prefix - suffix
	if pm <= 0 || pn <= 0 {
		return matched
	}

	// Standard DP table over the changed middle slice.
	dp := make([][]int, pm+1)
	for i := range dp {
		dp[i] = make([]int, pn+1)
	}
	for i := pm - 1; i >= 0; i-- {
		for j := pn - 1; j >= 0; j-- {
			if prevLines[prefix+i] == nextLines[prefix+j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	i, j := 0, 0
	for i < pm && j < pn {
		if prevLines[prefix+i] == nextLines[prefix+j] {
			matched[prefix+j] = true
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			i++
		} else {
			j++
		}
	}
	return matched
}

func checkHiddenUnicode(label, fullNextContent string, added []addedLine) (model.MCPDiffEntry, bool) {
	hasLeadingBOM := strings.HasPrefix(fullNextContent, "\uFEFF")
	codepoints := make(map[rune]struct{})
	var lines []string

	for _, al := range added {
		lineText := al.text
		var foundInLine []rune
		for idx, r := range lineText {
			if isHiddenRune(r) {
				// Allow UTF-8 BOM only at byte offset 0 of the artifact content.
				if r == '\uFEFF' && al.num == 1 && idx == 0 && hasLeadingBOM {
					continue
				}
				foundInLine = append(foundInLine, r)
				codepoints[r] = struct{}{}
			}
		}
		if len(foundInLine) > 0 {
			lines = append(lines, fmt.Sprintf("L%d: %s", al.num, escapeHiddenRunes(lineText, al.num == 1 && hasLeadingBOM)))
		}
	}

	if len(codepoints) == 0 {
		return model.MCPDiffEntry{}, false
	}

	cps := make([]string, 0, len(codepoints))
	for r := range codepoints {
		cps = append(cps, fmt.Sprintf("U+%04X", r))
	}
	sort.Strings(cps)

	return model.MCPDiffEntry{
		Source:     label,
		Kind:       KindHiddenUnicode,
		Detail:     fmt.Sprintf("newly introduced hidden Unicode/bidi character(s): %s", strings.Join(cps, ", ")),
		AddedLines: lines,
	}, true
}

func isHiddenRune(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0xFEFF
}

func containsHiddenRune(line string, allowLeadingBOM bool) bool {
	for idx, r := range line {
		if isHiddenRune(r) {
			if r == '\uFEFF' && idx == 0 && allowLeadingBOM {
				continue
			}
			return true
		}
	}
	return false
}

func escapeHiddenRunes(s string, allowLeadingBOM bool) string {
	var b strings.Builder
	for idx, r := range s {
		if isHiddenRune(r) {
			if r == '\uFEFF' && idx == 0 && allowLeadingBOM {
				b.WriteRune(r)
				continue
			}
			fmt.Fprintf(&b, "\\u%04X", r)
			continue
		}
		if r == utf8.RuneError {
			b.WriteRune(r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func stripHiddenRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isHiddenRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func checkPromptInjection(label string, added []addedLine) (model.MCPDiffEntry, bool) {
	var matchedLines []string
	var patterns []string
	seenPat := make(map[string]struct{})

	for _, al := range added {
		cleaned := stripHiddenRunes(al.text)
		matches := injectionRe.FindAllString(cleaned, -1)
		if len(matches) == 0 {
			continue
		}
		matchedLines = append(matchedLines, fmt.Sprintf("L%d: %s", al.num, strings.TrimSpace(cleaned)))
		for _, m := range matches {
			norm := strings.ToLower(strings.TrimSpace(m))
			if _, ok := seenPat[norm]; !ok {
				seenPat[norm] = struct{}{}
				patterns = append(patterns, norm)
			}
		}
	}

	if len(matchedLines) == 0 {
		return model.MCPDiffEntry{}, false
	}
	sort.Strings(patterns)

	return model.MCPDiffEntry{
		Source:     label,
		Kind:       KindPromptInjection,
		Detail:     fmt.Sprintf("newly introduced prompt-injection/exfiltration pattern(s): %s", strings.Join(patterns, ", ")),
		AddedLines: matchedLines,
	}, true
}

func checkSensitiveRefs(label string, added []addedLine) (model.MCPDiffEntry, bool) {
	var matchedLines []string
	var refs []string
	seenRef := make(map[string]struct{})

	for _, al := range added {
		cleaned := stripHiddenRunes(al.text)
		var lineHits []string

		for _, m := range sensitiveDotRe.FindAllStringSubmatch(cleaned, -1) {
			if len(m) > 1 {
				hit := strings.ToLower(m[1])
				lineHits = append(lineHits, hit)
			}
		}
		for _, tok := range sensitiveEnvTokens {
			if strings.Contains(cleaned, tok) {
				lineHits = append(lineHits, tok)
			}
		}

		if len(lineHits) == 0 {
			continue
		}
		matchedLines = append(matchedLines, fmt.Sprintf("L%d: %s", al.num, strings.TrimSpace(cleaned)))
		for _, h := range lineHits {
			if _, ok := seenRef[h]; !ok {
				seenRef[h] = struct{}{}
				refs = append(refs, h)
			}
		}
	}

	if len(matchedLines) == 0 {
		return model.MCPDiffEntry{}, false
	}
	sort.Strings(refs)

	return model.MCPDiffEntry{
		Source:     label,
		Kind:       KindSensitiveRef,
		Detail:     fmt.Sprintf("newly introduced sensitive path/credential reference(s): %s", strings.Join(refs, ", ")),
		AddedLines: matchedLines,
	}, true
}
