package tarball

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/lexer"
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
	wanted            map[string]bool
	queue             []string
	hasDynamicRequire bool
	dynamicExpanded   bool
	err               error
}

// isOversizedSafeAsset reports whether an oversized (>MaxSingleFileBytes)
// non-binary file may be skipped without buffering. Only verified JSON source
// maps / tsbuildinfo (starting with '{', which V8 cannot execute as a CommonJS
// statement) and binary media/font/PDF assets matching their real magic bytes
// are accepted. Text/markdown/unknown extensions (.txt, .md, .dat, etc.) and
// spoofed headers fail closed with ErrLimitExceeded.
func isOversizedSafeAsset(_ string, ext string, head []byte) bool {
	switch ext {
	case ".map", ".tsbuildinfo":
		trimmed := bytes.TrimSpace(head)
		return len(trimmed) > 0 && trimmed[0] == '{'
	case ".png":
		return bytes.HasPrefix(head, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	case ".jpg", ".jpeg":
		return len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff
	case ".gif":
		return bytes.HasPrefix(head, []byte("GIF87a")) || bytes.HasPrefix(head, []byte("GIF89a"))
	case ".webp":
		return len(head) >= 12 && bytes.HasPrefix(head, []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP"))
	case ".wav":
		return len(head) >= 12 && bytes.HasPrefix(head, []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WAVE"))
	case ".pdf":
		return bytes.HasPrefix(head, []byte("%PDF-"))
	case ".woff":
		return bytes.HasPrefix(head, []byte("wOFF"))
	case ".woff2":
		return bytes.HasPrefix(head, []byte("wOF2"))
	case ".ttf":
		return bytes.HasPrefix(head, []byte{0x00, 0x01, 0x00, 0x00})
	case ".otf":
		return bytes.HasPrefix(head, []byte("OTTO"))
	case ".mp4", ".avif":
		return len(head) >= 8 && bytes.Equal(head[4:8], []byte("ftyp"))
	case ".webm":
		return bytes.HasPrefix(head, []byte{0x1a, 0x45, 0xdf, 0xa3})
	case ".ogg":
		return bytes.HasPrefix(head, []byte("OggS"))
	case ".mp3":
		return bytes.HasPrefix(head, []byte("ID3")) || (len(head) >= 2 && head[0] == 0xff && (head[1]&0xe0) == 0xe0)
	case ".bmp":
		return len(head) >= 14 && head[0] == 'B' && head[1] == 'M' && head[6] == 0 && head[7] == 0 && head[8] == 0 && head[9] == 0
	case ".ico":
		return bytes.HasPrefix(head, []byte{0x00, 0x00, 0x01, 0x00})
	default:
		return false
	}
}

func newModuleGraph(limits Limits) *moduleGraph {
	return &moduleGraph{limits: limits, locations: map[string]moduleLocation{}, wanted: map[string]bool{}}
}

func (g *moduleGraph) markOversized(name string, size int64) {
	if g.oversized == nil {
		g.oversized = make(map[string]int64, 4)
	}
	g.oversized[name] = size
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
		g.file, err = os.CreateTemp(g.limits.ScratchDir, "capgate-modules-*")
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

func (g *moduleGraph) resolve(r *Result, dir string, keep bool) error {
	// The manifest supplies roots even when it is the last tar entry.
	patterns := map[string]bool{}
	root := func(raw string) {
		if g.err != nil || raw == "" || raw == "." || strings.HasPrefix(raw, "/") {
			return
		}
		rel := normalizeBinTarget(raw)
		if rel == "" {
			return
		}
		name := path.Join(dir, rel)
		if strings.Contains(name, "*") {
			if !patterns[name] {
				g.referenceBytes += int64(len(name) + 128)
				if g.referenceBytes > maxModuleReferenceBytes || len(name) > maxArchivePathLen {
					g.err = fmt.Errorf("%w: export patterns exceed inspection limits", ErrLimitExceeded)
					return
				}
				patterns[name] = true
			}
			return
		}
		g.want(name)
	}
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
	if int64(len(patterns))*int64(len(g.locations)+len(g.oversized)) > 1_000_000 {
		return fmt.Errorf("%w: too many export pattern comparisons", ErrLimitExceeded)
	}
	for pattern := range patterns {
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
		if len(g.locations) == 0 || g.file == nil {
			return nil
		}
		names := make([]string, 0, len(g.locations))
		for name := range g.locations {
			if !g.wanted[name] {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			member := g.locations[name]
			if cap(scratch) < member.size {
				scratch = make([]byte, member.size)
			}
			data := scratch[:member.size]
			if _, err := g.file.ReadAt(data, member.offset); err != nil {
				return err
			}
			// Any file Node.js CommonJS could execute as JS—regardless of
			// extension (.txt, .md, LICENSE, dotfiles, .dat, .d.ts) or invalid
			// UTF-8 / control bytes inside comments or strings—must be inspected.
			if lexer.MayBeExecutableJS(data) {
				g.want(name)
			}
		}
		return nil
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
