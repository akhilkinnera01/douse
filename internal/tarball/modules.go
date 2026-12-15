package tarball

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/lexer"
)

// Unclassified members can precede their importers. Keep their bytes in one
// private scratch file and follow the module graph only after the archive ends.
const maxModuleReferenceBytes = 2 << 20

type moduleLocation struct {
	offset int64
	size   int
}
type moduleGraph struct {
	limits            Limits
	file              *os.File
	size              int64
	referenceBytes    int64
	locations         map[string]moduleLocation
	oversized         map[string]int64
	oversizedInert    map[string]bool
	wanted            map[string]bool
	queue             []string
	patterns          map[string]bool
	selfName          string
	selfDir           string
	selfSpecs         map[string]bool
	hasDynamicRequire bool
	dynamicExpanded   bool
	err               error
}

// isOversizedSafeAsset reports whether an oversized (>MaxSingleFileBytes)
// non-binary file may be skipped without buffering. Every accepted file MUST be
// provably unparseable by V8/Node.js CommonJS and ESM at its prefix so neither
// direct nor dynamic require() can execute a >MaxSingleFileBytes polyglot:
//   - .map / .tsbuildinfo must begin with a strict JSON object key/colon prefix
//     (`{"<key>":<val>}`), which unconditionally throws SyntaxError (`Unexpected
//     token ':'`) in V8 statement/module position.
//   - Binary media, font, and PDF formats must match real container/header
//     fields AND hit a V8-fatal syntax byte before any comment, string,
//     template, shebang, or line terminator can open.
//
// MP4 and AVIF are not accepted: their first four bytes are a box size the
// publisher chooses freely, so nothing fixed stands before the bytes that
// decide how V8 reads the file.
func isOversizedSafeAsset(_ string, ext string, head []byte, totalSize int64) bool {
	switch ext {
	case ".map", ".tsbuildinfo":
		return isStrictJSONObjectPrefix(head)
	case ".png":
		return bytes.HasPrefix(head, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) && hasFatalJSSyntaxPrefix(head)
	case ".jpg", ".jpeg":
		return len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff && hasFatalJSSyntaxPrefix(head)
	case ".gif":
		return len(head) >= 13 &&
			(bytes.HasPrefix(head, []byte("GIF87a")) || bytes.HasPrefix(head, []byte("GIF89a"))) &&
			hasFatalJSSyntaxPrefix(head)
	case ".webp":
		return len(head) >= 12 &&
			bytes.HasPrefix(head, []byte("RIFF")) &&
			bytes.Equal(head[8:12], []byte("WEBP")) &&
			uint64(binary.LittleEndian.Uint32(head[4:8]))+8 == uint64(totalSize) &&
			hasFatalJSSyntaxPrefix(head)
	case ".wav":
		return len(head) >= 12 &&
			bytes.HasPrefix(head, []byte("RIFF")) &&
			bytes.Equal(head[8:12], []byte("WAVE")) &&
			uint64(binary.LittleEndian.Uint32(head[4:8]))+8 == uint64(totalSize) &&
			hasFatalJSSyntaxPrefix(head)
	case ".pdf":
		return len(head) >= 8 &&
			bytes.HasPrefix(head, []byte("%PDF-")) &&
			(head[5] == '1' || head[5] == '2') && head[6] == '.' &&
			hasFatalJSSyntaxPrefix(head)
	case ".woff":
		return len(head) >= 44 &&
			bytes.HasPrefix(head, []byte("wOFF")) &&
			isValidSFNTFlavor(head[4:8]) &&
			hasFatalJSSyntaxPrefix(head)
	case ".woff2":
		return len(head) >= 48 &&
			bytes.HasPrefix(head, []byte("wOF2")) &&
			isValidSFNTFlavor(head[4:8]) &&
			hasFatalJSSyntaxPrefix(head)
	case ".ttf":
		return bytes.HasPrefix(head, []byte{0x00, 0x01, 0x00, 0x00}) && hasFatalJSSyntaxPrefix(head)
	case ".otf":
		return len(head) >= 12 && bytes.HasPrefix(head, []byte("OTTO")) && hasFatalJSSyntaxPrefix(head)
	case ".webm":
		return bytes.HasPrefix(head, []byte{0x1a, 0x45, 0xdf, 0xa3}) && hasFatalJSSyntaxPrefix(head)
	case ".ogg":
		return len(head) >= 5 && bytes.HasPrefix(head, []byte("OggS")) && head[4] == 0x00 && hasFatalJSSyntaxPrefix(head)
	case ".mp3":
		if len(head) >= 2 && head[0] == 0xff && (head[1]&0xe0) == 0xe0 {
			return hasFatalJSSyntaxPrefix(head)
		}
		return len(head) >= 10 &&
			bytes.HasPrefix(head, []byte("ID3")) &&
			(head[3] == 0x02 || head[3] == 0x03 || head[3] == 0x04) &&
			head[4] == 0x00 &&
			hasFatalJSSyntaxPrefix(head)
	case ".bmp":
		return len(head) >= 14 &&
			head[0] == 'B' && head[1] == 'M' &&
			uint64(binary.LittleEndian.Uint32(head[2:6])) == uint64(totalSize) &&
			head[6] == 0 && head[7] == 0 && head[8] == 0 && head[9] == 0 &&
			hasFatalJSSyntaxPrefix(head)
	case ".ico":
		return bytes.HasPrefix(head, []byte{0x00, 0x00, 0x01, 0x00}) && hasFatalJSSyntaxPrefix(head)
	default:
		return false
	}
}

func isValidSFNTFlavor(b []byte) bool {
	return len(b) == 4 && (bytes.Equal(b, []byte{0x00, 0x01, 0x00, 0x00}) ||
		bytes.Equal(b, []byte("OTTO")) ||
		bytes.Equal(b, []byte("true")))
}

// isStrictJSONObjectPrefix verifies that head begins (after optional UTF-8 BOM
// and strict RFC 8259 whitespace) with `{"<valid-json-string>":<value-start>`.
// In ECMAScript/V8 CommonJS and ESM top-level statement position, leading `{`
// opens a BlockStatement and a string literal followed by `:` is unconditionally
// a SyntaxError (`Unexpected token ':'`), preventing execution of the file.
func isStrictJSONObjectPrefix(head []byte) bool {
	i := 0
	if len(head) >= 3 && head[0] == 0xef && head[1] == 0xbb && head[2] == 0xbf {
		i = 3
	}
	skipWS := func() {
		for i < len(head) {
			switch head[i] {
			case ' ', '\t', '\r', '\n':
				i++
			default:
				return
			}
		}
	}
	skipWS()
	if i >= len(head) || head[i] != '{' {
		return false
	}
	i++
	skipWS()
	if i >= len(head) || head[i] != '"' {
		return false
	}
	i++
	closed := false
	for i < len(head) {
		b := head[i]
		if b == '"' {
			i++
			closed = true
			break
		}
		if b < 0x20 {
			return false
		}
		if b == '\\' {
			i++
			if i >= len(head) {
				return false
			}
			switch head[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+4 >= len(head) {
					return false
				}
				for j := 1; j <= 4; j++ {
					c := head[i+j]
					if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
						return false
					}
				}
				i += 5
			default:
				return false
			}
			continue
		}
		i++
	}
	if !closed {
		return false
	}
	skipWS()
	if i >= len(head) || head[i] != ':' {
		return false
	}
	i++
	skipWS()
	if i >= len(head) {
		return false
	}
	switch head[i] {
	case '"', '{', '[', '-', 't', 'f', 'n':
		return true
	default:
		return head[i] >= '0' && head[i] <= '9'
	}
}

// hasFatalJSSyntaxPrefix reports whether head reaches a byte that V8/ECMAScript
// unconditionally rejects as a SyntaxError before any JS comment, string,
// template literal, regex, shebang, HTML comment, escape, or line terminator
// can open.
func hasFatalJSSyntaxPrefix(head []byte) bool {
	if len(head) == 0 {
		return false
	}
	if len(head) >= 3 && head[0] == 0xef && head[1] == 0xbb && head[2] == 0xbf {
		head = head[3:]
		if len(head) == 0 {
			return false
		}
	}
	if head[0] == '%' {
		return true
	}
	lineStart := true
	for i := 0; i < len(head); i++ {
		if rejectedOutsideLiterals(head[i:]) {
			return true
		}
		b := head[i]
		if b >= utf8.RuneSelf {
			// Valid non-ASCII UTF-8 (could be Unicode identifier or line
			// separator U+2028/U+2029), or a sequence cut off by the end of
			// head that later bytes could complete as either.
			return false
		}
		switch b {
		case '/', '<', '#', '\\', '\'', '"', '`', '\n', '\r':
			// Any of these could open a comment, string, template, regex, shebang,
			// HTML comment, escape, or end the first line before a fatal byte.
			// '<' covers the Annex B `<!--` comment, valid anywhere in a script.
			return false
		case '-':
			// Annex B `-->` is a comment when only whitespace precedes it on its
			// line, and V8 treats the start of the source as a line start.
			if lineStart {
				return false
			}
		case ' ', '\t', '\v', '\f':
			continue
		}
		lineStart = false
	}
	return false
}

// rejectedOutsideLiterals reports whether the character at the start of b is
// one V8 rejects anywhere outside a comment, string, template or regular
// expression: an ASCII control other than whitespace and line terminators,
// DEL, or an invalid UTF-8 sequence (which Node.js decodes to U+FFFD). A
// multi-byte sequence cut off by the end of b is undecided and reports false,
// since the bytes after it could complete U+2028 or U+2029, which end a line.
func rejectedOutsideLiterals(b []byte) bool {
	c := b[0]
	if c < utf8.RuneSelf {
		return (c < 0x20 && c != '\t' && c != '\n' && c != '\v' && c != '\f' && c != '\r') || c == 0x7f
	}
	if !utf8.FullRune(b) {
		return false
	}
	r, size := utf8.DecodeRune(b)
	return r == utf8.RuneError && size == 1
}

// opensWithSyntaxError reports whether V8 rejects head by its opening tokens
// alone, whatever the bytes after them hold: a strict JSON object prefix in a
// .map or .tsbuildinfo file, a leading '%', or at most one ASCII identifier or
// number (such as GIF89a or OggS) followed by a character no token accepts.
// hasFatalJSSyntaxPrefix proves more files, but only by walking header bytes
// the publisher chose, which holds only while it knows every way a comment,
// string or template can open. Oversized files a computed require could load
// must pass this stronger test instead.
func opensWithSyntaxError(ext string, head []byte) bool {
	if ext == ".map" || ext == ".tsbuildinfo" {
		return isStrictJSONObjectPrefix(head)
	}
	if len(head) > 0 && head[0] == '%' {
		return true
	}
	i := 0
	for i < len(head) && isASCIIAlnum(head[i]) {
		i++
	}
	return i < len(head) && rejectedOutsideLiterals(head[i:])
}

func isASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func newModuleGraph(limits Limits) *moduleGraph {
	return &moduleGraph{limits: limits, locations: map[string]moduleLocation{}, wanted: map[string]bool{}}
}

// markOversized records an oversized file that was skipped without analysis.
// inert says that its opening bytes alone are a syntax error, so it may sit
// beside a computed require; any other oversized file fails closed when the
// package has one.
func (g *moduleGraph) markOversized(name string, size int64, inert bool) {
	if g.oversized == nil {
		g.oversized = make(map[string]int64, 4)
	}
	g.oversized[name] = size
	if inert {
		if g.oversizedInert == nil {
			g.oversizedInert = make(map[string]bool, 4)
		}
		g.oversizedInert[name] = true
	}
}

func (g *moduleGraph) close() {
	if g.file != nil {
		g.file.Close()
		os.Remove(g.file.Name())
	}
}

func (g *moduleGraph) save(name string, data []byte) error {
	if g.file == nil {
		var err error
		g.file, err = os.CreateTemp(g.limits.ScratchDir, "douse-modules-*")
		if err != nil {
			return fmt.Errorf("stage archive modules: %w", err)
		}
	}
	if _, err := g.file.Write(data); err != nil {
		return fmt.Errorf("stage archive module: %w", err)
	}
	g.locations[name] = moduleLocation{g.size, len(data)}
	g.size += int64(len(data))
	return nil
}

func (g *moduleGraph) want(name string) {
	if sourceExtensions[strings.ToLower(path.Ext(name))] && !isTypeScriptDeclarationFile(name) {
		return
	}
	if g.err != nil || g.wanted[name] {
		return
	}
	g.referenceBytes += int64(len(name) + 128) // path, map entry, and work queue
	if g.referenceBytes > maxModuleReferenceBytes || len(name) > maxArchivePathLen || len(g.wanted) >= g.limits.MaxFiles*4 {
		g.err = fmt.Errorf("%w: module references exceed inspection limits", ErrLimitExceeded)
		return
	}
	g.wanted[name] = true
	g.queue = append(g.queue, name)
}

// wantRunnable queues every staged file that match accepts and that Node.js
// could run as JavaScript, reading each through scratch. Node.js CommonJS
// runs a file as JavaScript whatever its extension (.txt, .md, LICENSE,
// dotfiles, .dat, .d.ts), even with invalid UTF-8 or control bytes inside
// its comments or strings.
func (g *moduleGraph) wantRunnable(match func(string) bool, scratch *[]byte) error {
	if len(g.locations) == 0 || g.file == nil {
		return nil
	}
	names := make([]string, 0, len(g.locations))
	for name := range g.locations {
		if !g.wanted[name] && match(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		member := g.locations[name]
		if cap(*scratch) < member.size {
			*scratch = make([]byte, member.size)
		}
		data := (*scratch)[:member.size]
		if _, err := g.file.ReadAt(data, member.offset); err != nil {
			return err
		}
		if lexer.MayBeExecutableJS(data) {
			g.want(name)
		}
	}
	return nil
}

// isBundledPath reports whether name lies in a node_modules directory of the
// package, where npm puts bundled dependencies.
func isBundledPath(name string) bool {
	return strings.HasPrefix(name, "node_modules/") || strings.Contains(name, "/node_modules/")
}

// Manifest exports can be conditional objects or fallback arrays. Object
// keys in a browser map may themselves name local modules.
func manifestStrings(raw json.RawMessage, browser bool, visit func(string)) error {
	if len(raw) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("%w: nested module mappings", ErrLimitExceeded)
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case string:
			visit(v)
		case json.Delim:
			for d.More() {
				if v == '{' {
					k, err := d.Token()
					if err != nil {
						return err
					}
					if key, ok := k.(string); ok && browser && strings.HasPrefix(key, "./") {
						visit(key)
					}
				}
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	return walk(0)
}

// root queues a module that a package.json in dir names as an entry point,
// or keeps it as a pattern if it holds a "*".
func (g *moduleGraph) root(dir, raw string) {
	raw = strings.TrimSpace(raw)
	if g.err != nil || raw == "" || strings.HasPrefix(raw, "/") {
		return
	}
	// A directory's "main" may climb out of that directory, but no entry
	// point leaves the package.
	name := path.Join(dir, raw)
	top, _, _ := strings.Cut(dir, "/")
	if name == dir || (top == "." && (name == ".." || strings.HasPrefix(name, "../"))) || (top != "." && !strings.HasPrefix(name, top+"/")) {
		return
	}
	if strings.Contains(name, "*") {
		if !g.patterns[name] {
			g.referenceBytes += int64(len(name) + 128)
			if g.referenceBytes > maxModuleReferenceBytes || len(name) > maxArchivePathLen {
				g.err = fmt.Errorf("%w: export patterns exceed inspection limits", ErrLimitExceeded)
				return
			}
			if g.patterns == nil {
				g.patterns = map[string]bool{}
			}
			g.patterns[name] = true
		}
		return
	}
	g.want(name)
}

// bare follows a bare specifier that names the package itself, such as
// require("pkg/lib/core.dat"). Installed, the package sits in a node_modules
// directory, so Node.js finds it there and loads the file the subpath names.
// Until the root package.json is read, a specifier with a subpath waits.
func (g *moduleGraph) bare(spec string) {
	if g.selfName != "" {
		if sub, ok := strings.CutPrefix(spec, g.selfName+"/"); ok {
			g.root(g.selfDir, sub)
		}
		return
	}
	if g.err != nil || !strings.Contains(spec, "/") || g.selfSpecs[spec] {
		return
	}
	g.referenceBytes += int64(len(spec) + 128)
	if g.referenceBytes > maxModuleReferenceBytes {
		g.err = fmt.Errorf("%w: module references exceed inspection limits", ErrLimitExceeded)
		return
	}
	if g.selfSpecs == nil {
		g.selfSpecs = map[string]bool{}
	}
	g.selfSpecs[spec] = true
}

// setSelf records the root package.json's name and directory, and follows
// the specifiers that waited for them.
func (g *moduleGraph) setSelf(name, dir string) {
	if name == "" || g.selfName != "" {
		return
	}
	g.selfName, g.selfDir = name, dir
	specs := slices.Sorted(maps.Keys(g.selfSpecs))
	g.selfSpecs = nil
	for _, spec := range specs {
		g.bare(spec)
	}
}

// manifestEntryPoints queues the entry points any package.json in the archive
// names, relative to its directory. Node.js loads a directory's "main" when a
// require names the directory, resolves a "#" specifier through the nearest
// "imports", and loads a bundled dependency through its own fields. Every
// copy of a repeated key counts, since tools disagree on which one wins, and
// a package.json that is not valid JSON names nothing: Node.js fails to read
// it.
func (g *moduleGraph) manifestEntryPoints(dir string, data []byte) error {
	if !json.Valid(data) {
		return nil
	}
	return jsonobj.Members(data, func(key string, value []byte) error {
		switch key {
		case "main", "module", "bin", "exports", "imports", "browser":
			return manifestStrings(value, key == "browser", func(raw string) { g.root(dir, raw) })
		}
		return nil
	})
}

func (g *moduleGraph) resolve(r *Result, dir string, keep bool) error {
	// The manifest supplies roots even when it is the last tar entry.
	g.setSelf(r.PackageJSON.Name, dir)
	root := func(raw string) { g.root(dir, raw) }
	root(string(r.PackageJSON.Main))
	root(string(r.PackageJSON.Module))
	if err := manifestStrings(r.PackageJSON.Bin, false, root); err != nil {
		return err
	}
	if err := manifestStrings(r.PackageJSON.Exports, false, root); err != nil {
		return err
	}
	if err := manifestStrings(r.PackageJSON.Browser, true, root); err != nil {
		return err
	}
	if int64(len(g.patterns))*int64(len(g.locations)+len(g.oversized)) > 1_000_000 {
		return fmt.Errorf("%w: too many export pattern comparisons", ErrLimitExceeded)
	}
	for pattern := range g.patterns {
		prefix, suffix, _ := strings.Cut(pattern, "*")
		for name := range g.locations {
			if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
				g.want(name)
			}
		}
		for name := range g.oversized {
			// Source maps (.map) matched only by a wildcard export (e.g. "./*": "./dist/*")
			// are not executable modules; explicit imports still fail closed via g.queue below.
			if strings.EqualFold(path.Ext(name), ".map") {
				continue
			}
			if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
				g.want(name)
			}
		}
	}
	var scratch []byte
	expandDynamic := func() error {
		if !g.hasDynamicRequire || g.dynamicExpanded {
			return nil
		}
		g.dynamicExpanded = true
		// A computed require can load any file in the package, so an oversized
		// file whose opening bytes alone are not a syntax error is wanted, and
		// the queue below fails closed on it.
		if len(g.oversized) > 0 {
			overNames := make([]string, 0, len(g.oversized))
			for name := range g.oversized {
				if !g.oversizedInert[name] && !g.wanted[name] {
					overNames = append(overNames, name)
				}
			}
			slices.Sort(overNames)
			for _, name := range overNames {
				g.want(name)
			}
		}
		return g.wantRunnable(func(string) bool { return true }, &scratch)
	}
	// A bare require such as require("helper/core.dat") loads any file of a
	// bundled dependency, so each one that could run is analysed, and the
	// queue below fails closed on an oversized one not proven safe, as it
	// does for a computed require.
	var bundledOver []string
	for name := range g.oversized {
		if isBundledPath(name) && !g.oversizedInert[name] && !g.wanted[name] {
			bundledOver = append(bundledOver, name)
		}
	}
	slices.Sort(bundledOver)
	for _, name := range bundledOver {
		g.want(name)
	}
	if err := g.wantRunnable(isBundledPath, &scratch); err != nil {
		return err
	}
	if err := expandDynamic(); err != nil {
		return err
	}
	for i := 0; i < len(g.queue); i++ {
		if g.err != nil {
			return g.err
		}
		name := g.queue[i]
		if size, over := g.oversized[name]; over {
			return fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, name, size, g.limits.MaxSingleFileBytes)
		}
		// An executable under bin/ may already have been counted and retained.
		if _, ok := r.SourceFiles[name]; keep && ok {
			if r.ReachableFiles == nil {
				r.ReachableFiles = map[string]bool{}
			}
			r.ReachableFiles[name] = true
			continue
		}
		member, ok := g.locations[name]
		if !ok {
			continue
		}
		if keep || cap(scratch) < member.size {
			scratch = make([]byte, member.size)
		}
		data := scratch[:member.size]
		if _, err := g.file.ReadAt(data, member.offset); err != nil {
			return err
		}
		tokCount, err := r.Stats.addSource(name, data, g.limits, g)
		if err != nil {
			return err
		}
		if keep {
			if r.ReachableFiles == nil {
				r.ReachableFiles = map[string]bool{}
			}
			r.ReachableFiles[name] = true
			r.SourceFiles[name] = data
			if r.FileTokenCounts == nil {
				r.FileTokenCounts = make(map[string]int, 16)
			}
			r.FileTokenCounts[name] = tokCount
		}
		if g.hasDynamicRequire && !g.dynamicExpanded {
			if err := expandDynamic(); err != nil {
				return err
			}
		}
	}
	return g.err
}
