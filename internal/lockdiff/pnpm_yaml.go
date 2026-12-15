package lockdiff

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file holds a reader for the YAML subset that pnpm writes into
// pnpm-lock.yaml. The module has no third-party dependencies, and a lockfile
// is untrusted input, so rather than a general YAML 1.2 parser it implements
// exactly what pnpm's serialisers emit and refuses everything else:
//
//   - block mappings indented by spaces, with plain, single-quoted or
//     double-quoted keys, plus the explicit "? key" form that pnpm uses for
//     keys longer than 1024 characters;
//   - block sequences, including sequence items that are compact mappings;
//   - single-line flow mappings and sequences;
//   - single-line plain, single-quoted and double-quoted scalars and literal
//     block scalars;
//   - pnpm's optional leading configuration document (pnpm 11 and later).
//
// Anchors, aliases, tags, merge keys, directives, folded scalars, multi-line
// plain or quoted scalars, multi-line flow collections, tabs, bare carriage
// returns, duplicate keys and plain keys that YAML would type as something
// other than a string all fail closed. pnpm never writes them, so a lockfile
// that contains them was edited by hand or crafted, and reading it in a way
// that might differ from pnpm's own reader is worse than refusing it.

const (
	maxPnpmLockfileBytes = 64 << 20 // matches the npm lockfile size cap
	maxYAMLDepth         = 32
	maxYAMLNodes         = 3_000_000
)

type yamlKind uint8

const (
	yamlScalar yamlKind = iota + 1
	yamlMapping
	yamlSequence
)

type yamlStyle uint8

const (
	stylePlain yamlStyle = iota
	styleSingle
	styleDouble
	styleLiteral
)

type yamlNode struct {
	kind  yamlKind
	style yamlStyle
	line  int
	value string
	pairs []yamlPair
	items []*yamlNode
}

type yamlPair struct {
	key  string
	line int
	val  *yamlNode
}

func (n *yamlNode) get(key string) *yamlNode {
	if n == nil || n.kind != yamlMapping {
		return nil
	}
	for i := range n.pairs {
		if n.pairs[i].key == key {
			return n.pairs[i].val
		}
	}
	return nil
}

func (n *yamlNode) isNull() bool {
	return n != nil && n.kind == yamlScalar && n.style == stylePlain && isYAMLNull(n.value)
}

type yamlParser struct {
	lines []string
	first int // 1-based file line number of lines[0]
	pos   int
	nodes int
}

func (p *yamlParser) errAt(idx int, format string, args ...any) error {
	return fmt.Errorf("line %d: %s", p.first+idx, fmt.Sprintf(format, args...))
}

func (p *yamlParser) newNode(idx int, kind yamlKind) (*yamlNode, error) {
	p.nodes++
	if p.nodes > maxYAMLNodes {
		return nil, p.errAt(idx, "document has more than %d YAML nodes", maxYAMLNodes)
	}
	return &yamlNode{kind: kind, line: p.first + idx}, nil
}

// splitPnpmYAMLDocuments validates the raw bytes and splits them into pnpm's
// optional configuration document and the main lockfile document. Each
// returned slice holds the document's lines; first gives the 1-based line
// number of its first line. A nil slice means the document is absent.
func splitPnpmYAMLDocuments(data []byte) (env []string, envFirst int, main []string, mainFirst int, err error) {
	if len(data) > maxPnpmLockfileBytes {
		return nil, 0, nil, 0, fmt.Errorf("lockfile exceeds max size of %d bytes", maxPnpmLockfileBytes)
	}
	if !utf8.Valid(data) {
		return nil, 0, nil, 0, errors.New("lockfile is not valid UTF-8")
	}
	text := strings.TrimPrefix(string(data), "\uFEFF")
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		l = strings.TrimSuffix(l, "\r")
		lines[i] = l
		for _, r := range l {
			switch {
			case r == '\t':
				return nil, 0, nil, 0, fmt.Errorf("line %d: tab characters are not allowed", i+1)
			case r == '\r':
				return nil, 0, nil, 0, fmt.Errorf("line %d: bare carriage return line breaks are not allowed", i+1)
			case !isYAMLPrintable(r):
				return nil, 0, nil, 0, fmt.Errorf("line %d: non-printable character %U", i+1, r)
			}
		}
	}
	// toEOF drops the empty element that strings.Split leaves after a final
	// newline, so that a document running to the end of the file has only
	// its real lines (this matters for keep-chomping block scalars).
	toEOF := func(doc []string) []string {
		if strings.HasSuffix(text, "\n") && len(doc) > 0 && doc[len(doc)-1] == "" {
			return doc[:len(doc)-1]
		}
		return doc
	}
	isMarker := func(l string) bool {
		return l == "---" || strings.HasPrefix(l, "--- ") || l == "..." || strings.HasPrefix(l, "... ") || strings.HasPrefix(l, "%")
	}
	if len(lines) > 0 && lines[0] == "---" {
		// pnpm 11 and later write "---\n<config document>\n---\n<main document>".
		sep := -1
		for i := 1; i < len(lines); i++ {
			if lines[i] == "---" && i < len(lines)-1 {
				sep = i
				break
			}
			if isMarker(lines[i]) && !(lines[i] == "---" && i == len(lines)-1) {
				return nil, 0, nil, 0, fmt.Errorf("line %d: unexpected YAML document marker", i+1)
			}
		}
		if sep < 0 {
			// A configuration document alone, optionally closed by a final
			// "---" without a trailing newline.
			end := len(lines)
			if end > 1 && lines[end-1] == "---" {
				end--
				return lines[1:end], 2, nil, 0, nil
			}
			return toEOF(lines[1:end]), 2, nil, 0, nil
		}
		for i := sep + 1; i < len(lines); i++ {
			if isMarker(lines[i]) {
				return nil, 0, nil, 0, fmt.Errorf("line %d: more YAML documents than pnpm writes", i+1)
			}
		}
		return lines[1:sep], 2, toEOF(lines[sep+1:]), sep + 2, nil
	}
	for i, l := range lines {
		if isMarker(l) {
			return nil, 0, nil, 0, fmt.Errorf("line %d: YAML document markers and directives are not supported here", i+1)
		}
	}
	return nil, 0, toEOF(lines), 1, nil
}

func isYAMLPrintable(r rune) bool {
	switch {
	case r >= 0x20 && r <= 0x7E:
		return true
	case r == 0x85:
		return true
	case r >= 0xA0 && r <= 0xD7FF:
		return true
	case r >= 0xE000 && r <= 0xFFFD:
		return r != 0xFEFF
	case r >= 0x10000 && r <= 0x10FFFF:
		return true
	}
	return false
}

// parseYAMLDocument parses one document whose root must be a block mapping.
// It returns nil for a document that holds only blank and comment lines.
func parseYAMLDocument(lines []string, first int) (*yamlNode, error) {
	p := &yamlParser{lines: lines, first: first}
	idx, ok := p.nextContent()
	if !ok {
		return nil, nil
	}
	if ind := indentOf(p.lines[idx]); ind != 0 {
		return nil, p.errAt(idx, "document root must start at column 1")
	}
	root, err := p.parseBlockMapping(0, 1)
	if err != nil {
		return nil, err
	}
	if idx, ok := p.nextContent(); ok {
		return nil, p.errAt(idx, "unexpected content after the document root mapping")
	}
	return root, nil
}

// nextContent advances past blank and comment lines and reports the index of
// the next content line without consuming it.
func (p *yamlParser) nextContent() (int, bool) {
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		t := strings.TrimLeft(l, " ")
		if t == "" || t[0] == '#' {
			p.pos++
			continue
		}
		return p.pos, true
	}
	return 0, false
}

func indentOf(l string) int {
	return len(l) - len(strings.TrimLeft(l, " "))
}

// parseBlockMapping parses mapping entries that start exactly at column
// indent, beginning at the next content line.
func (p *yamlParser) parseBlockMapping(indent, depth int) (*yamlNode, error) {
	if depth > maxYAMLDepth {
		return nil, p.errAt(p.pos, "nesting deeper than %d levels", maxYAMLDepth)
	}
	idx, _ := p.nextContent()
	m, err := p.newNode(idx, yamlMapping)
	if err != nil {
		return nil, err
	}
	var seen map[string]struct{}
	for {
		idx, ok := p.nextContent()
		if !ok {
			break
		}
		line := p.lines[idx]
		ind := indentOf(line)
		if ind < indent {
			break
		}
		if ind > indent {
			return nil, p.errAt(idx, "unexpected indentation")
		}
		content := line[indent:]
		if content == "-" || strings.HasPrefix(content, "- ") {
			if len(m.pairs) == 0 {
				return nil, p.errAt(idx, "expected a mapping entry, found a sequence item")
			}
			break
		}
		key, keyLine, val, err := p.parseMappingEntry(idx, indent, depth)
		if err != nil {
			return nil, err
		}
		if len(m.pairs) < 8 {
			for _, pr := range m.pairs {
				if pr.key == key {
					return nil, p.errAt(keyLine-p.first, "duplicate mapping key %q", key)
				}
			}
		} else {
			if seen == nil {
				seen = make(map[string]struct{}, 16)
				for _, pr := range m.pairs {
					seen[pr.key] = struct{}{}
				}
			}
			if _, dup := seen[key]; dup {
				return nil, p.errAt(keyLine-p.first, "duplicate mapping key %q", key)
			}
		}
		if seen != nil {
			seen[key] = struct{}{}
		}
		m.pairs = append(m.pairs, yamlPair{key: key, line: keyLine, val: val})
	}
	if len(m.pairs) == 0 {
		return nil, p.errAt(idx, "expected a mapping")
	}
	return m, nil
}

// parseMappingEntry parses the entry on line idx (at column indent) and its
// value, consuming every line that belongs to it.
func (p *yamlParser) parseMappingEntry(idx, indent, depth int) (string, int, *yamlNode, error) {
	content := p.lines[idx][indent:]
	keyLine := p.first + idx
	if content == "?" || strings.HasPrefix(content, "? ") {
		key, rest, err := p.parseKeyScalar(idx, strings.TrimLeft(strings.TrimPrefix(content, "?"), " "), false)
		if err != nil {
			return "", 0, nil, err
		}
		if strings.TrimSpace(stripYAMLComment(rest)) != "" {
			return "", 0, nil, p.errAt(idx, "unexpected text after explicit key")
		}
		p.pos = idx + 1
		vidx, ok := p.nextContent()
		if !ok || indentOf(p.lines[vidx]) != indent {
			return "", 0, nil, p.errAt(idx, "explicit key without a value")
		}
		vcontent := p.lines[vidx][indent:]
		if vcontent != ":" && !strings.HasPrefix(vcontent, ": ") {
			return "", 0, nil, p.errAt(vidx, "explicit key without a value")
		}
		val, err := p.parseValue(vidx, indent, indent+1, strings.TrimPrefix(vcontent, ":"), depth, true)
		return key, keyLine, val, err
	}
	key, rest, err := p.parseKeyScalar(idx, content, true)
	if err != nil {
		return "", 0, nil, err
	}
	val, err := p.parseValue(idx, indent, indent+len(content)-len(rest), rest, depth, false)
	return key, keyLine, val, err
}

// parseKeyScalar reads a key at the start of s. With colon set, the key must
// be followed by ':' and a space or the end of the line, and rest is what
// follows the colon; otherwise rest is what follows the key.
func (p *yamlParser) parseKeyScalar(idx int, s string, colon bool) (key, rest string, err error) {
	if s == "" {
		return "", "", p.errAt(idx, "empty mapping key")
	}
	switch s[0] {
	case '\'', '"':
		val, n, err := readQuoted(s)
		if err != nil {
			return "", "", p.errAt(idx, "%v", err)
		}
		key, rest = val, s[n:]
	case '{', '[':
		return "", "", p.errAt(idx, "flow collections are not supported as mapping keys")
	default:
		end := -1
		if colon {
			for i := 0; i < len(s); i++ {
				if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ') {
					end = i
					break
				}
				if s[i] == '#' && i > 0 && s[i-1] == ' ' {
					break
				}
			}
			if end < 0 {
				return "", "", p.errAt(idx, "expected a mapping entry")
			}
		} else {
			end = len(stripYAMLComment(s))
		}
		raw := s[:end]
		if raw != strings.TrimRight(raw, " ") {
			return "", "", p.errAt(idx, "space before ':' in mapping key")
		}
		if err := checkPlainScalar(raw, false); err != nil {
			return "", "", p.errAt(idx, "mapping key: %v", err)
		}
		if plainResolvesToNonString(raw) {
			return "", "", p.errAt(idx, "mapping key %q is not a string in YAML; pnpm quotes such keys", raw)
		}
		key, rest = raw, s[end:]
	}
	if key == "<<" || key == "__proto__" {
		return "", "", p.errAt(idx, "mapping key %q is not allowed", key)
	}
	if !colon {
		return key, rest, nil
	}
	if !strings.HasPrefix(rest, ":") || (len(rest) > 1 && rest[1] != ' ') {
		return "", "", p.errAt(idx, "expected ': ' after mapping key")
	}
	return key, rest[1:], nil
}

// parseValue parses the value that follows a mapping colon. rest is the text
// after the colon, col the column where rest starts, and indent the column of
// the owning key (or of the ':' indicator for an explicit key, when explicit
// is set).
func (p *yamlParser) parseValue(idx, indent, col int, rest string, depth int, explicit bool) (*yamlNode, error) {
	trimmed := strings.TrimLeft(rest, " ")
	col += len(rest) - len(trimmed)
	if trimmed == "" || trimmed[0] == '#' {
		p.pos = idx + 1
		return p.parseNestedBlock(idx, indent, depth)
	}
	if explicit && looksLikeMappingEntry(trimmed) {
		// A compact mapping after the explicit value indicator: its entries
		// line up with the column where the first one starts.
		p.lines[idx] = strings.Repeat(" ", col) + trimmed
		p.pos = idx
		return p.parseBlockMapping(col, depth+1)
	}
	p.pos = idx + 1
	return p.parseInlineValue(idx, indent, trimmed, depth)
}

// parseNestedBlock parses the block collection that follows a key whose
// value is not on the key's own line, or returns a null scalar.
func (p *yamlParser) parseNestedBlock(idx, indent, depth int) (*yamlNode, error) {
	nidx, ok := p.nextContent()
	if ok {
		line := p.lines[nidx]
		ind := indentOf(line)
		content := line[ind:]
		isSeq := content == "-" || strings.HasPrefix(content, "- ")
		switch {
		case ind > indent && isSeq:
			return p.parseBlockSequence(ind, depth+1)
		case ind > indent:
			return p.parseBlockMapping(ind, depth+1)
		case ind == indent && isSeq:
			return p.parseBlockSequence(ind, depth+1)
		}
	}
	n, err := p.newNode(idx, yamlScalar)
	if err != nil {
		return nil, err
	}
	return n, nil
}

// parseInlineValue parses a value written on the same line as its key or
// sequence indicator. s starts with a non-space character.
func (p *yamlParser) parseInlineValue(idx, indent int, s string, depth int) (*yamlNode, error) {
	switch s[0] {
	case '|':
		return p.parseLiteral(idx, indent, s)
	case '>':
		return nil, p.errAt(idx, "folded block scalars are not supported")
	case '&', '*', '!':
		return nil, p.errAt(idx, "anchors, aliases and tags are not supported")
	case '{', '[':
		n, end, err := p.parseFlow(idx, s, 0, depth+1)
		if err != nil {
			return nil, err
		}
		if err := checkTrailing(s[end:]); err != nil {
			return nil, p.errAt(idx, "%v", err)
		}
		return n, nil
	case '\'', '"':
		val, end, err := readQuoted(s)
		if err != nil {
			return nil, p.errAt(idx, "%v", err)
		}
		if err := checkTrailing(s[end:]); err != nil {
			return nil, p.errAt(idx, "%v", err)
		}
		n, err := p.newNode(idx, yamlScalar)
		if err != nil {
			return nil, err
		}
		n.value = val
		n.style = styleSingle
		if s[0] == '"' {
			n.style = styleDouble
		}
		return n, nil
	}
	raw := strings.TrimRight(stripYAMLComment(s), " ")
	if err := checkPlainScalar(raw, false); err != nil {
		return nil, p.errAt(idx, "%v", err)
	}
	if strings.Contains(raw, ": ") || strings.HasSuffix(raw, ":") {
		return nil, p.errAt(idx, "a mapping cannot start on the same line as its key")
	}
	n, err := p.newNode(idx, yamlScalar)
	if err != nil {
		return nil, err
	}
	n.value = raw
	return n, nil
}

// parseBlockSequence parses "- item" lines at column indent.
func (p *yamlParser) parseBlockSequence(indent, depth int) (*yamlNode, error) {
	if depth > maxYAMLDepth {
		return nil, p.errAt(p.pos, "nesting deeper than %d levels", maxYAMLDepth)
	}
	idx, _ := p.nextContent()
	seq, err := p.newNode(idx, yamlSequence)
	if err != nil {
		return nil, err
	}
	for {
		idx, ok := p.nextContent()
		if !ok {
			break
		}
		line := p.lines[idx]
		ind := indentOf(line)
		if ind < indent {
			break
		}
		if ind > indent {
			return nil, p.errAt(idx, "unexpected indentation")
		}
		content := line[ind:]
		if content != "-" && !strings.HasPrefix(content, "- ") {
			break
		}
		rest := strings.TrimLeft(strings.TrimPrefix(content, "-"), " ")
		col := len(line) - len(rest)
		var item *yamlNode
		switch {
		case rest == "" || rest[0] == '#':
			p.pos = idx + 1
			nidx, ok := p.nextContent()
			if ok && indentOf(p.lines[nidx]) > indent {
				nind := indentOf(p.lines[nidx])
				nc := p.lines[nidx][nind:]
				if nc == "-" || strings.HasPrefix(nc, "- ") {
					return nil, p.errAt(nidx, "nested sequences are not supported")
				}
				item, err = p.parseBlockMapping(nind, depth+1)
			} else {
				item, err = p.newNode(idx, yamlScalar)
			}
		case rest == "-" || strings.HasPrefix(rest, "- "):
			return nil, p.errAt(idx, "nested sequences are not supported")
		case rest[0] == '?':
			return nil, p.errAt(idx, "explicit keys in sequence items are not supported")
		case looksLikeMappingEntry(rest):
			p.lines[idx] = strings.Repeat(" ", col) + rest
			p.pos = idx
			item, err = p.parseBlockMapping(col, depth+1)
		case rest[0] == '|':
			return nil, p.errAt(idx, "block scalars in sequence items are not supported")
		default:
			p.pos = idx + 1
			item, err = p.parseInlineValue(idx, indent, rest, depth)
		}
		if err != nil {
			return nil, err
		}
		seq.items = append(seq.items, item)
	}
	return seq, nil
}

// parseLiteral parses a literal block scalar whose header is s. indent is the
// column of the owning key.
func (p *yamlParser) parseLiteral(idx, indent int, s string) (*yamlNode, error) {
	header := strings.TrimRight(stripYAMLComment(s), " ")
	chomp := byte(0)
	explicitIndent := 0
	for _, c := range []byte(header[1:]) {
		switch {
		case (c == '-' || c == '+') && chomp == 0:
			chomp = c
		case c >= '1' && c <= '9' && explicitIndent == 0:
			explicitIndent = int(c - '0')
		default:
			return nil, p.errAt(idx, "invalid block scalar header %q", header)
		}
	}
	contentIndent := -1
	if explicitIndent > 0 {
		contentIndent = indent + explicitIndent
	}
	var body []string
	i := idx + 1
	maxLeadingBlank := 0
	for ; i < len(p.lines); i++ {
		l := p.lines[i]
		if strings.TrimLeft(l, " ") == "" {
			if contentIndent < 0 && len(l) > maxLeadingBlank {
				maxLeadingBlank = len(l)
			}
			if contentIndent >= 0 && len(l) > contentIndent {
				body = append(body, l[contentIndent:])
			} else {
				body = append(body, "")
			}
			continue
		}
		ind := indentOf(l)
		if contentIndent < 0 {
			if ind <= indent {
				break
			}
			if maxLeadingBlank > ind {
				return nil, p.errAt(i, "leading blank line of a block scalar is more indented than its content")
			}
			contentIndent = ind
		}
		if ind < contentIndent {
			break
		}
		body = append(body, l[contentIndent:])
	}
	p.pos = i
	// Trailing blank lines are subject to chomping.
	trailing := 0
	for trailing < len(body) && body[len(body)-1-trailing] == "" {
		trailing++
	}
	content := body[:len(body)-trailing]
	value := strings.Join(content, "\n")
	switch chomp {
	case '-':
	case '+':
		if len(content) > 0 {
			value += "\n"
		}
		value += strings.Repeat("\n", trailing)
	default:
		if len(content) > 0 {
			value += "\n"
		}
	}
	n, err := p.newNode(idx, yamlScalar)
	if err != nil {
		return nil, err
	}
	n.style = styleLiteral
	n.value = value
	return n, nil
}

// parseFlow parses a single-line flow collection starting at s[i], which is
// '{' or '['. It returns the node and the index just past the closing bracket.
func (p *yamlParser) parseFlow(idx int, s string, i, depth int) (*yamlNode, int, error) {
	if depth > maxYAMLDepth {
		return nil, 0, p.errAt(idx, "nesting deeper than %d levels", maxYAMLDepth)
	}
	open := s[i]
	closeCh := byte('}')
	kind := yamlMapping
	if open == '[' {
		closeCh = ']'
		kind = yamlSequence
	}
	n, err := p.newNode(idx, kind)
	if err != nil {
		return nil, 0, err
	}
	i++
	skip := func() {
		for i < len(s) && s[i] == ' ' {
			i++
		}
	}
	skip()
	if i < len(s) && s[i] == closeCh {
		return n, i + 1, nil
	}
	for {
		skip()
		if i >= len(s) {
			return nil, 0, p.errAt(idx, "unterminated flow collection (multi-line flow collections are not supported)")
		}
		if kind == yamlMapping {
			key, next, err := p.readFlowScalar(idx, s, i, true)
			if err != nil {
				return nil, 0, err
			}
			if key.style == stylePlain && plainResolvesToNonString(key.value) {
				return nil, 0, p.errAt(idx, "flow mapping key %q is not a string in YAML", key.value)
			}
			if key.value == "<<" || key.value == "__proto__" {
				return nil, 0, p.errAt(idx, "mapping key %q is not allowed", key.value)
			}
			i = next
			if i+1 >= len(s) || s[i] != ':' || s[i+1] != ' ' {
				return nil, 0, p.errAt(idx, "expected ': ' after flow mapping key")
			}
			i += 2
			skip()
			val, next, err := p.readFlowValue(idx, s, i, depth)
			if err != nil {
				return nil, 0, err
			}
			i = next
			for _, pr := range n.pairs {
				if pr.key == key.value {
					return nil, 0, p.errAt(idx, "duplicate mapping key %q", key.value)
				}
			}
			n.pairs = append(n.pairs, yamlPair{key: key.value, line: p.first + idx, val: val})
		} else {
			val, next, err := p.readFlowValue(idx, s, i, depth)
			if err != nil {
				return nil, 0, err
			}
			i = next
			n.items = append(n.items, val)
		}
		skip()
		if i >= len(s) {
			return nil, 0, p.errAt(idx, "unterminated flow collection (multi-line flow collections are not supported)")
		}
		switch s[i] {
		case closeCh:
			return n, i + 1, nil
		case ',':
			i++
			skip()
			if i < len(s) && (s[i] == closeCh || s[i] == ',') {
				return nil, 0, p.errAt(idx, "empty entry in flow collection")
			}
		default:
			return nil, 0, p.errAt(idx, "unexpected %q in flow collection", s[i])
		}
	}
}

func (p *yamlParser) readFlowValue(idx int, s string, i, depth int) (*yamlNode, int, error) {
	if i < len(s) && (s[i] == '{' || s[i] == '[') {
		return p.parseFlow(idx, s, i, depth+1)
	}
	return p.readFlowScalar(idx, s, i, false)
}

// readFlowScalar reads a quoted or plain scalar inside a flow collection. A
// plain scalar ends at a flow indicator or at ':' followed by a space.
func (p *yamlParser) readFlowScalar(idx int, s string, i int, isKey bool) (*yamlNode, int, error) {
	if i >= len(s) {
		return nil, 0, p.errAt(idx, "unterminated flow collection")
	}
	n, err := p.newNode(idx, yamlScalar)
	if err != nil {
		return nil, 0, err
	}
	switch s[i] {
	case '\'', '"':
		val, end, err := readQuoted(s[i:])
		if err != nil {
			return nil, 0, p.errAt(idx, "%v", err)
		}
		n.value = val
		n.style = styleSingle
		if s[i] == '"' {
			n.style = styleDouble
		}
		return n, i + end, nil
	case '&', '*', '!':
		return nil, 0, p.errAt(idx, "anchors, aliases and tags are not supported")
	case '?':
		if i+1 < len(s) && s[i+1] == ' ' {
			return nil, 0, p.errAt(idx, "explicit keys in flow collections are not supported")
		}
	}
	start := i
	for i < len(s) {
		c := s[i]
		if c == ',' || c == '[' || c == ']' || c == '{' || c == '}' {
			break
		}
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || strings.IndexByte(",[]{}", s[i+1]) >= 0) {
			break
		}
		if c == '#' && i > start && s[i-1] == ' ' {
			return nil, 0, p.errAt(idx, "comments inside flow collections are not supported")
		}
		i++
	}
	raw := strings.TrimRight(s[start:i], " ")
	if raw == "" {
		return nil, 0, p.errAt(idx, "empty scalar in flow collection")
	}
	if err := checkPlainScalar(raw, true); err != nil {
		return nil, 0, p.errAt(idx, "%v", err)
	}
	if !isKey && i < len(s) && s[i] == ':' {
		return nil, 0, p.errAt(idx, "implicit mapping inside a flow sequence or value is not supported")
	}
	n.value = raw
	return n, i, nil
}

// looksLikeMappingEntry reports whether s (a value that starts with a
// non-space character) is a "key: value" or "key:" entry rather than a scalar.
func looksLikeMappingEntry(s string) bool {
	switch s[0] {
	case '{', '[', '|', '>', '#':
		return false
	case '\'', '"':
		_, n, err := readQuoted(s)
		if err != nil {
			return false
		}
		rest := s[n:]
		return rest == ":" || strings.HasPrefix(rest, ": ")
	}
	plain := stripYAMLComment(s)
	return strings.Contains(plain, ": ") || strings.HasSuffix(strings.TrimRight(plain, " "), ":")
}

// stripYAMLComment removes a trailing comment from a plain (unquoted) line
// fragment. A comment starts at '#' preceded by a space or at position 0.
func stripYAMLComment(s string) string {
	if strings.HasPrefix(s, "#") {
		return ""
	}
	if i := strings.Index(s, " #"); i >= 0 {
		return s[:i]
	}
	return s
}

func checkTrailing(rest string) error {
	t := strings.TrimLeft(rest, " ")
	if t == "" {
		return nil
	}
	if t[0] == '#' && len(t) < len(rest) {
		return nil
	}
	return fmt.Errorf("unexpected text %q after value", t)
}

// checkPlainScalar applies YAML's rules for the first character of a plain
// scalar and refuses the indicators this reader does not implement.
func checkPlainScalar(s string, flow bool) error {
	if s == "" {
		return errors.New("empty plain scalar")
	}
	switch c := s[0]; c {
	case '-', '?', ':':
		if len(s) == 1 || s[1] == ' ' || (flow && strings.IndexByte(",[]{}", s[1]) >= 0) {
			return fmt.Errorf("plain scalar %q starts with the indicator %q", s, c)
		}
	case ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`':
		return fmt.Errorf("plain scalar %q starts with the reserved indicator %q", s, c)
	}
	return nil
}

// readQuoted reads a single-line single- or double-quoted scalar at the start
// of s and returns its value and the index just past the closing quote.
func readQuoted(s string) (string, int, error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if q == '\'' {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), i + 1, nil
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			if i+1 >= len(s) {
				return "", 0, errors.New("escaped line breaks in double-quoted scalars are not supported")
			}
			r, n, err := decodeYAMLEscape(s[i+1:])
			if err != nil {
				return "", 0, err
			}
			b.WriteRune(r)
			i += n
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, errors.New("unterminated quoted scalar (multi-line quoted scalars are not supported)")
}

// decodeYAMLEscape decodes the escape sequence at the start of s (after the
// backslash) and returns the rune and the number of bytes consumed.
func decodeYAMLEscape(s string) (rune, int, error) {
	simple := map[byte]rune{
		'0': 0, 'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, 'e': 27,
		' ': ' ', '"': '"', '/': '/', '\\': '\\', 'N': 0x85, '_': 0xA0, 'L': 0x2028, 'P': 0x2029,
	}
	var r rune
	n := 1
	if v, ok := simple[s[0]]; ok {
		r = v
	} else {
		width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[0]]
		if width == 0 || len(s) < 1+width {
			return 0, 0, fmt.Errorf("invalid escape sequence \\%c in double-quoted scalar", s[0])
		}
		v, err := strconv.ParseUint(s[1:1+width], 16, 32)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid escape sequence \\%s", s[:1+width])
		}
		r = rune(v)
		n += width
	}
	if !utf8.ValidRune(r) {
		return 0, 0, fmt.Errorf("escape sequence decodes to an invalid code point %U", r)
	}
	if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7F || (r >= 0x80 && r <= 0x9F && r != 0x85) {
		return 0, 0, fmt.Errorf("escape sequence decodes to the control character %U", r)
	}
	return r, n, nil
}

var (
	// js-yaml 4 (pnpm 9 and 10) default schema and js-yaml 5 core schema
	// (pnpm 11 and later) implicit types. A plain scalar matching any of
	// these is not a string to at least one pnpm reader.
	yamlFloatJS4  = regexp.MustCompile(`^(?:[-+]?(?:[0-9][0-9_]*)(?:\.[0-9_]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9_]+(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`)
	yamlFloatCore = regexp.MustCompile(`^(?:[-+]?[0-9]+(?:\.[0-9]*)?(?:[eE][-+]?[0-9]+)?|[-+]?\.[0-9]+(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`)
	yamlIntCore   = regexp.MustCompile(`^(?:[-+]?0b[01]+|[-+]?0o[0-7]+|[-+]?0x[0-9a-fA-F]+|[-+]?[0-9]+)$`)
	yamlDate      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	yamlTimestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ ]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ ]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?$`)
)

func isYAMLNull(s string) bool {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return true
	}
	return false
}

func yamlBool(s string) (bool, bool) {
	switch s {
	case "true", "True", "TRUE":
		return true, true
	case "false", "False", "FALSE":
		return false, true
	}
	return false, false
}

// plainResolvesToNonString reports whether a plain scalar would be read by
// any pnpm version as a null, boolean, number, timestamp or merge key.
func plainResolvesToNonString(s string) bool {
	if isYAMLNull(s) || s == "<<" {
		return true
	}
	if _, ok := yamlBool(s); ok {
		return true
	}
	switch c := s[0]; {
	case c >= '0' && c <= '9', c == '-', c == '+', c == '.':
	default:
		return false
	}
	return isJS4Integer(s) || (yamlFloatJS4.MatchString(s) && !strings.HasSuffix(s, "_")) ||
		yamlFloatCore.MatchString(s) || yamlIntCore.MatchString(s) ||
		yamlDate.MatchString(s) || yamlTimestamp.MatchString(s)
}

// isJS4Integer ports js-yaml 4's resolveYamlInteger, which also accepts
// underscores between digits.
func isJS4Integer(s string) bool {
	i := 0
	if s[0] == '-' || s[0] == '+' {
		i++
	}
	if i >= len(s) {
		return false
	}
	digitsWith := func(rest string, ok func(byte) bool) bool {
		has := false
		for j := 0; j < len(rest); j++ {
			if rest[j] == '_' {
				continue
			}
			if !ok(rest[j]) {
				return false
			}
			has = true
		}
		return has && rest[len(rest)-1] != '_'
	}
	if s[i] == '0' {
		if i+1 == len(s) {
			return true
		}
		switch s[i+1] {
		case 'b':
			return digitsWith(s[i+2:], func(c byte) bool { return c == '0' || c == '1' })
		case 'x':
			return digitsWith(s[i+2:], func(c byte) bool {
				return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			})
		case 'o':
			return digitsWith(s[i+2:], func(c byte) bool { return c >= '0' && c <= '7' })
		}
	}
	if s[i] == '_' {
		return false
	}
	return digitsWith(s[i:], func(c byte) bool { return c >= '0' && c <= '9' })
}

// Typed accessors used by the pnpm schema layer.

func (n *yamlNode) str(what string) (string, error) {
	if n == nil {
		return "", fmt.Errorf("%s is missing", what)
	}
	if n.kind != yamlScalar {
		return "", fmt.Errorf("line %d: %s must be a string", n.line, what)
	}
	if n.style == styleLiteral {
		return "", fmt.Errorf("line %d: %s must be a single-line string", n.line, what)
	}
	if n.style == stylePlain && plainResolvesToNonString(n.value) {
		return "", fmt.Errorf("line %d: %s must be a string, found %q", n.line, what, n.value)
	}
	return n.value, nil
}

func (n *yamlNode) boolean(what string) (bool, error) {
	if n == nil || n.kind != yamlScalar || n.style != stylePlain {
		return false, fmt.Errorf("%s must be a boolean", what)
	}
	v, ok := yamlBool(n.value)
	if !ok {
		return false, fmt.Errorf("line %d: %s must be a boolean, found %q", n.line, what, n.value)
	}
	return v, nil
}

// mapping returns the node's pairs, treating an explicit empty flow mapping
// as empty. A missing node yields no pairs.
func (n *yamlNode) mapping(what string) ([]yamlPair, error) {
	if n == nil {
		return nil, nil
	}
	if n.kind != yamlMapping {
		return nil, fmt.Errorf("line %d: %s must be a mapping", n.line, what)
	}
	return n.pairs, nil
}
