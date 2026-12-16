// Package tarball provides a streaming, zip-bomb-safe and traversal-safe
// inspector for npm .tgz package archives using only the Go standard library.
package tarball

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/lexer"
	"github.com/akhilkinnera01/douse/internal/model"
)

// pooledGzipReader pairs a *gzip.Reader with a reusable *bufio.Reader.
// Because *bufio.Reader implements flate.Reader (io.Reader + io.ByteReader),
// both gzip.Reader.r and flate.decompressor.r point strictly to br and never
// directly to the caller's underlying reader. Resetting br to nil and zeroing
// gz.Header on release severs all references to input buffers, file handles,
// and attacker-controlled gzip headers while eliminating per-call bufio.Reader
// allocations.
type pooledGzipReader struct {
	gz *gzip.Reader
	br *bufio.Reader
}

var gzipReaderPool sync.Pool

var streamCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

const streamBinaryThreshold int64 = 64 << 10

func acquireGzipReader(r io.Reader) (*pooledGzipReader, error) {
	if v := gzipReaderPool.Get(); v != nil {
		p := v.(*pooledGzipReader)
		p.br.Reset(r)
		if err := p.gz.Reset(p.br); err != nil {
			// Detach and discard on error so neither the failed input reader
			// nor any custom z.err value can be retained in the pool.
			p.br.Reset(nil)
			p.gz.Header = gzip.Header{}
			return nil, err
		}
		return p, nil
	}
	br := bufio.NewReaderSize(r, 4<<10)
	gz, err := gzip.NewReader(br)
	if err != nil {
		br.Reset(nil)
		return nil, err
	}
	return &pooledGzipReader{gz: gz, br: br}, nil
}

func releaseGzipReader(p *pooledGzipReader, reuse bool) {
	if p == nil {
		return
	}
	_ = p.gz.Close()
	p.br.Reset(nil)
	p.gz.Header = gzip.Header{}
	if reuse {
		gzipReaderPool.Put(p)
	}
}

const (
	// DefaultMaxCompressedBytes caps compressed .tgz input at 48 MiB
	// (accommodates large mainstream packages such as next@16 while still bounding memory).
	DefaultMaxCompressedBytes int64 = 48 << 20
	// DefaultMaxUncompressedBytes caps total decompressed archive bytes at 256 MiB.
	DefaultMaxUncompressedBytes int64 = 256 << 20
	// DefaultMaxFiles caps total archive entries at 12,000
	// (accommodates fine-grained utility libraries such as date-fns).
	DefaultMaxFiles = 12000
	// DefaultMaxSingleFileBytes caps any single extracted file at 16 MiB
	// (accommodates large compiler bundles such as typescript/lib/typescript.js).
	DefaultMaxSingleFileBytes int64 = 16 << 20
	// DefaultMaxFileTokens caps the lexer tokens of any one source file at 4M.
	// Analysis holds every token of a file at once, so this, not the file's
	// size, bounds its working set: 16 MiB of "a;" compresses to 16 KiB and
	// lexes to 8M tokens. The largest file in a sample of 31 large npm
	// packages had 2.79M tokens (babylonjs's babylon.es5.js, 13.1 MiB); the
	// densest large bundle there would reach 4M at about 10 MiB.
	DefaultMaxFileTokens = 4_000_000
	// DefaultMaxArchiveTokens caps lexer tokens summed over all source files
	// at 32M, bounding total analysis work. The largest archive in the same
	// sample held 15.2M (next@16).
	DefaultMaxArchiveTokens int64 = 32_000_000
)

// maxArchivePathLen caps the length of an entry's path. Inspect and Scan keep
// the path of every entry, so without a cap a 223 KB tarball of 200 entries
// with 1 MB paths grew the heap by 382 MiB. macOS accepts no longer path,
// so such a package could not be installed there anyway; the longest among
// 31 large npm packages was 137 bytes.
const maxArchivePathLen = 1024

var (
	// ErrLimitExceeded indicates an archive exceeded a configured size or file count limit.
	ErrLimitExceeded = errors.New("tarball limit exceeded")
	// ErrPathTraversal indicates an archive contained an unsafe path, symlink, or hardlink.
	ErrPathTraversal = errors.New("tarball path traversal rejected")
	// ErrUnsupportedEntry indicates an archive contained a disallowed tar entry type.
	ErrUnsupportedEntry = errors.New("tarball unsupported entry type")
	// ErrDuplicatePath indicates an archive contained duplicate normalized file paths,
	// which can cause differential extraction ambiguity between scanner and npm/tar.
	ErrDuplicatePath = errors.New("tarball duplicate archive path rejected")
	// ErrAmbiguousManifest indicates package.json repeated a key that decides what
	// npm installs or Node.js runs, which tools resolve to different copies.
	ErrAmbiguousManifest = errors.New("tarball ambiguous package.json rejected")
)

// Limits bounds compressed size, decompressed size, file count, per-file
// size, and the lexer tokens handed to analysis per file and per archive.
// Any field <= 0 falls back to its default value.
type Limits struct {
	ScratchDir           string `json:"-"`
	MaxCompressedBytes   int64
	MaxUncompressedBytes int64
	MaxFiles             int
	MaxSingleFileBytes   int64
	MaxFileTokens        int
	MaxArchiveTokens     int64
}

// DefaultLimits returns the default strict security limits for npm tarball inspection.
func DefaultLimits() Limits {
	return Limits{
		MaxCompressedBytes:   DefaultMaxCompressedBytes,
		MaxUncompressedBytes: DefaultMaxUncompressedBytes,
		MaxFiles:             DefaultMaxFiles,
		MaxSingleFileBytes:   DefaultMaxSingleFileBytes,
		MaxFileTokens:        DefaultMaxFileTokens,
		MaxArchiveTokens:     DefaultMaxArchiveTokens,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxCompressedBytes <= 0 {
		l.MaxCompressedBytes = d.MaxCompressedBytes
	}
	if l.MaxUncompressedBytes <= 0 {
		l.MaxUncompressedBytes = d.MaxUncompressedBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxSingleFileBytes <= 0 {
		l.MaxSingleFileBytes = d.MaxSingleFileBytes
	}
	if l.MaxFileTokens <= 0 {
		l.MaxFileTokens = d.MaxFileTokens
	}
	if l.MaxArchiveTokens <= 0 {
		l.MaxArchiveTokens = d.MaxArchiveTokens
	}
	return l
}

// Only string-valued entry points select files. Some npm packages use false
// to indicate that the default entry point is unavailable.
type moduleEntry string

func (entry *moduleEntry) UnmarshalJSON(raw []byte) error {
	*entry = ""
	if len(raw) > 0 && raw[0] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		*entry = moduleEntry(value)
	}
	return nil
}

// PlatformList decodes package.json "os" and "cpu" selectors, tolerating
// single-string values or malformed non-string entries without failing manifest
// parsing.
type PlatformList []string

func (p *PlatformList) UnmarshalJSON(raw []byte) error {
	*p = nil
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil
		}
		for _, it := range items {
			var s string
			if err := json.Unmarshal(it, &s); err == nil {
				if s = strings.TrimSpace(s); s != "" {
					*p = append(*p, s)
				}
			}
		}
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			if s = strings.TrimSpace(s); s != "" {
				*p = []string{s}
			}
		}
	}
	return nil
}

// PeerDependencyMap decodes package.json's peerDependencies as arborist
// reads it: the entries of Object.entries(value) for an object or an array,
// whose elements are named by their indexes ("0", "1" and so on), keeping
// those whose spec is a string. Arborist ignores any other value and throws
// on a spec that is not a string, so none of them installs anything, and
// none makes the whole manifest unreadable here.
type PeerDependencyMap map[string]string

func (m *PeerDependencyMap) UnmarshalJSON(raw []byte) error {
	*m = nil
	trimmed := bytes.TrimSpace(raw)
	var entries map[string]json.RawMessage
	switch {
	case len(trimmed) == 0:
		return nil
	case trimmed[0] == '{':
		if json.Unmarshal(trimmed, &entries) != nil {
			return nil
		}
	case trimmed[0] == '[':
		var elems []json.RawMessage
		if json.Unmarshal(trimmed, &elems) != nil {
			return nil
		}
		entries = make(map[string]json.RawMessage, len(elems))
		for i, elem := range elems {
			entries[strconv.Itoa(i)] = elem
		}
	default:
		return nil
	}
	for name, spec := range entries {
		var s string
		if len(spec) == 0 || spec[0] != '"' || json.Unmarshal(spec, &s) != nil {
			continue
		}
		if *m == nil {
			*m = make(PeerDependencyMap, len(entries))
		}
		(*m)[name] = s
	}
	return nil
}

// PackageJSON holds the security-relevant fields extracted from package/package.json.
type PackageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	OS                   PlatformList      `json:"os,omitempty"`
	CPU                  PlatformList      `json:"cpu,omitempty"`
	Main                 moduleEntry       `json:"main,omitempty"`
	Module               moduleEntry       `json:"module,omitempty"`
	Exports              json.RawMessage   `json:"exports,omitempty"`
	Browser              json.RawMessage   `json:"browser,omitempty"`
	Bin                  json.RawMessage   `json:"bin,omitempty"`
	Directories          json.RawMessage   `json:"directories,omitempty"`
	Scripts              map[string]string `json:"scripts,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	PeerDependencies     PeerDependencyMap `json:"peerDependencies,omitempty"`
	PeerDependenciesMeta json.RawMessage   `json:"peerDependenciesMeta,omitempty"`
	Gypfile              bool              `json:"gypfile,omitempty"`
}

// HasPlatformTarget reports whether package.json declares at least one
// positive target OS and at least one positive target CPU (e.g. "os":["linux"],
// "cpu":["x64"]), as used by npm platform-specific native-binary packages.
func (p PackageJSON) HasPlatformTarget() bool {
	return hasPositiveSelector(p.OS) && hasPositiveSelector(p.CPU)
}

func hasPositiveSelector(list PlatformList) bool {
	for _, item := range list {
		if item != "" && !strings.HasPrefix(item, "!") {
			return true
		}
	}
	return false
}

// Result contains all metadata, source files, native/WASM indicators, and
// agent/MCP artifacts extracted from a streaming .tgz inspection.
type Result struct {
	PackageJSON     PackageJSON
	HasPackage      bool
	HasBindingGyp   bool
	BinaryDigests   map[string]string
	NativeBinaries  []string
	WasmModules     []string
	ReachableFiles  map[string]bool
	SourceFiles     map[string][]byte
	FileTokenCounts map[string]int
	MCPArtifacts    []model.MCPArtifact
	FileCount       int
	TotalBytes      int64
	Stats           Stats
}

// Stats describes what an archive hands to analysis. Inspect reports it in
// Result.Stats; Scan computes the same numbers without keeping file
// contents, so a caller can size memory before Inspect holds the sources.
type Stats struct {
	// ScratchBytes and ModuleReferenceBytes cover archive staging and module resolution.
	ScratchBytes         int64
	ModuleReferenceBytes int64
	// RetainedBytes counts what Inspect keeps in memory: the path of every
	// entry but a directory, and the contents of source files and agent
	// artifacts.
	RetainedBytes int64
	// Entries counts the entries whose paths RetainedBytes includes.
	Entries int
	// SourceFiles counts the files kept for analysis (Result.SourceFiles).
	SourceFiles int
	// SourceBytes and SourceTokens sum the sizes of those files and
	// lexer.CountTokens over them.
	SourceBytes  int64
	SourceTokens int64
	// MaxFileTokens and MaxFileBytes are the largest token count and the
	// largest size among those files, not necessarily from the same file.
	MaxFileTokens int
	MaxFileBytes  int64
	// ManifestBytes is the size of the largest package.json at the root of
	// the archive, which bounds the one Inspect decodes. ArtifactBytes sums
	// the sizes of the agent artifacts, whose text Inspect searches for URLs.
	ManifestBytes int64
	ArtifactBytes int64
}

var (
	urlPattern = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `\]\)]+`)

	agentArtifactNames = map[string]string{
		"skill.md":                "SKILL.md",
		"agents.md":               "AGENTS.md",
		"claude.md":               "CLAUDE.md",
		"gemini.md":               "GEMINI.md",
		"mcp.json":                "mcp.json",
		".mcp.json":               ".mcp.json",
		".cursorrules":            ".cursorrules",
		".windsurfrules":          ".windsurfrules",
		"copilot-instructions.md": "copilot-instructions.md",
		"llms.txt":                "llms.txt",
		"llms-full.txt":           "llms-full.txt",
	}

	sourceExtensions = map[string]bool{
		".js":  true,
		".ts":  true,
		".mjs": true,
		".cjs": true,
		".jsx": true,
		".tsx": true,
		".mts": true,
		".cts": true,
	}
)

// InspectBytes is a convenience wrapper around Inspect for an in-memory .tgz buffer.
func InspectBytes(data []byte, limits Limits) (*Result, error) {
	return Inspect(bytes.NewReader(data), limits)
}

// Inspect streams a .tgz archive from r, enforcing zip-bomb limits and path
// traversal checks, and extracts package metadata, JS/TS/MJS/CJS sources,
// binding.gyp presence, and bundled agent/MCP artifacts. Every source file it
// keeps is counted with lexer.CountTokens, and an archive over the token
// limits fails with ErrLimitExceeded before anything analyzes it.
func Inspect(r io.Reader, limits Limits) (*Result, error) {
	return inspect(r, limits, true)
}

// ScanBytes is a convenience wrapper around Scan for an in-memory .tgz buffer.
func ScanBytes(data []byte, limits Limits) (Stats, error) {
	return Scan(bytes.NewReader(data), limits)
}

// Scan walks a .tgz archive under the same limits as Inspect and returns the
// Stats Inspect would report. Scan reads manifest roots to discover reachable
// modules and leaves fingerprint and artifact extraction to Inspect.
func Scan(r io.Reader, limits Limits) (Stats, error) {
	res, err := inspect(r, limits, false)
	if err != nil {
		return Stats{}, err
	}
	return res.Stats, nil
}

// ScanMemory bounds the memory Scan holds beyond its input under limits: the
// contents of one file and the lexer's state while counting its tokens, the
// path of every entry, and the state of the gzip and tar readers, which
// read a special tar entry such as a PAX header of up to 1 MiB whole.
func ScanMemory(limits Limits) int64 {
	const perEntry = 448 // map entry and allocation slack of each path
	const readers = 4 << 20
	limits = limits.withDefaults()
	return 3*limits.MaxSingleFileBytes + limits.MaxSingleFileBytes/4 + maxModuleReferenceBytes +
		int64(limits.MaxFiles)*(maxArchivePathLen+perEntry) + readers
}

// inspect implements Inspect, and Scan when keep is false: Scan reads only
// what token counting needs, into one reused buffer, and keeps nothing.
func inspect(r io.Reader, limits Limits, keep bool) (_ *Result, retErr error) {
	if r == nil {
		return nil, errors.New("tarball: nil reader")
	}
	limits = limits.withDefaults()

	compLR := io.LimitReader(r, limits.MaxCompressedBytes+1).(*io.LimitedReader)
	pgz, err := acquireGzipReader(compLR)
	if err != nil {
		if compLR.N <= 0 {
			return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
		}
		return nil, fmt.Errorf("tarball: invalid gzip stream: %w", err)
	}
	defer func() {
		releaseGzipReader(pgz, retErr == nil)
	}()

	uncompLR := io.LimitReader(pgz.gz, limits.MaxUncompressedBytes+1).(*io.LimitedReader)
	tarBR := bufio.NewReaderSize(uncompLR, 512)
	firstBlock, _ := tarBR.Peek(512)
	if compLR.N <= 0 {
		return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
	}
	if uncompLR.N <= 0 {
		return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
	}
	firstBlockIsGlobalPAX := len(firstBlock) >= 512 && firstBlock[156] == tar.TypeXGlobalHeader
	tr := tar.NewReader(tarBR)

	graph := newModuleGraph(limits)
	defer graph.close()
	res := &Result{}
	if keep {
		res.SourceFiles = make(map[string][]byte)
	}

	type seenTarEntry struct {
		typeflag byte
		mode     int64
		size     int64
		sha256   [sha256.Size]byte
	}
	var (
		entryCount       int
		fallbackPkgBytes []byte
		exactPkgFound    bool
		manifestDir      string
		seenPaths        = make(map[string]seenTarEntry)
		scratch          []byte
		streamBufPtr     *[]byte
	)
	defer func() {
		if streamBufPtr != nil {
			streamCopyBufPool.Put(streamBufPtr)
		}
	}()
	getStreamBuf := func() []byte {
		if streamBufPtr == nil {
			streamBufPtr = streamCopyBufPool.Get().(*[]byte)
		}
		return *streamBufPtr
	}

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if compLR.N <= 0 {
			return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
		}
		if uncompLR.N <= 0 {
			return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("tarball: read tar header: %w", err)
		}

		entryCount++
		if entryCount > limits.MaxFiles {
			return nil, fmt.Errorf("%w: archive exceeds max entries (%d)", ErrLimitExceeded, limits.MaxFiles)
		}
		if len(hdr.Name) > maxArchivePathLen {
			return nil, fmt.Errorf("%w: entry path of %d bytes exceeds limit %d", ErrLimitExceeded, len(hdr.Name), maxArchivePathLen)
		}

		if hdr.Typeflag == tar.TypeXGlobalHeader {
			// Only accept a git-archive-style PAX global header when it is the
			// very first 512-byte tar block (no preceding x/L/K header that
			// node-tar would carry across meta entries) and carries exclusively
			// a hex commit hash comment (no global size/path or embedded newline
			// that node-tar's PAX splitter would reinterpret).
			if entryCount == 1 && firstBlockIsGlobalPAX && isGitArchivePAXGlobalHeader(hdr) {
				continue
			}
			return nil, fmt.Errorf("%w: %q has disallowed PAX global header", ErrUnsupportedEntry, hdr.Name)
		}

		// node-tar splits PAX extended header records on '\n' (pax.js), while
		// Go's archive/tar permits '\n' inside non-path PAX values. Reject any
		// PAX key or value containing '\n' so an archive cannot smuggle hidden
		// PAX fields (such as size=0) to npm.
		for k, v := range hdr.PAXRecords {
			if strings.ContainsRune(k, '\n') || strings.ContainsRune(v, '\n') {
				return nil, fmt.Errorf("%w: %q has newline in PAX record %q", ErrUnsupportedEntry, hdr.Name, k)
			}
		}

		// node-tar coerces a regular-file entry whose raw name ends in '/' into
		// a 0-byte directory and parses its body as subsequent tar headers,
		// whereas Go keeps it as TypeReg and path.Clean strips the slash.
		if hdr.Typeflag != tar.TypeDir && strings.HasSuffix(hdr.Name, "/") {
			return nil, fmt.Errorf("%w: non-directory entry %q has trailing slash", ErrUnsupportedEntry, hdr.Name)
		}

		cleanName, err := validateArchivePath(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil {
			return nil, err
		}

		if hdr.Typeflag != tar.TypeDir {
			res.Stats.RetainedBytes += int64(len(cleanName))
			res.Stats.Entries++
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			// node-tar forces size=0 on directories and parses any following
			// bytes as tar headers, whereas Go's archive/tar skips hdr.Size
			// bytes. Reject directories with non-zero size to prevent hiding
			// entries inside a directory body (including V7 NUL-type trailing-/
			// entries that Go converts to TypeDir).
			if hdr.Size != 0 {
				return nil, fmt.Errorf("%w: directory %q has non-zero size %d", ErrUnsupportedEntry, hdr.Name, hdr.Size)
			}
			continue

		case tar.TypeSymlink:
			if _, dup := seenPaths[cleanName]; dup {
				return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
			}
			seenPaths[cleanName] = seenTarEntry{typeflag: tar.TypeSymlink}
			if err := validateSymlink(cleanName, hdr.Linkname); err != nil {
				return nil, err
			}
			continue

		case tar.TypeLink:
			if _, dup := seenPaths[cleanName]; dup {
				return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
			}
			seenPaths[cleanName] = seenTarEntry{typeflag: tar.TypeLink}
			if err := validateHardlink(cleanName, hdr.Linkname); err != nil {
				return nil, err
			}
			continue

		case tar.TypeReg:
			// node-tar rejects regular files with a linkpath and skips the
			// header without consuming the body (desynchronizing the stream).
			if hdr.Linkname != "" {
				return nil, fmt.Errorf("%w: regular file %q has disallowed link target %q", ErrUnsupportedEntry, hdr.Name, hdr.Linkname)
			}
			if prev, dup := seenPaths[cleanName]; dup {
				// Some real npm publishers (e.g. agent-base, https-proxy-agent,
				// @rollup/pluginutils, dedent) pack both `package/./dist/x` and
				// `package/dist/x` with identical bytes and file mode. Accept a
				// duplicate regular-file path only when type, permission mode,
				// size, and SHA-256 bytes match identically while still charging
				// archive stream and byte limits.
				if prev.typeflag != tar.TypeReg || (hdr.Mode&0o7777) != prev.mode || hdr.Size != prev.size {
					return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
				}
				if hdr.Size < 0 || hdr.Size > limits.MaxUncompressedBytes {
					return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, cleanName, hdr.Size, limits.MaxUncompressedBytes)
				}
				h := sha256.New()
				sbuf := getStreamBuf()
				copied, err := io.CopyBuffer(h, tr, sbuf)
				if compLR.N <= 0 {
					return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
				}
				if uncompLR.N <= 0 {
					return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
				}
				if err != nil {
					return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
				}
				res.Stats.ScratchBytes = max(res.Stats.ScratchBytes, min(copied, int64(len(sbuf))))
				res.TotalBytes += copied
				if res.TotalBytes > limits.MaxUncompressedBytes {
					return nil, fmt.Errorf("%w: total file bytes %d exceeds limit %d", ErrLimitExceeded, res.TotalBytes, limits.MaxUncompressedBytes)
				}
				var dupSum [sha256.Size]byte
				h.Sum(dupSum[:0])
				if copied != prev.size || dupSum != prev.sha256 {
					return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
				}
				continue
			}
			// Handled below; recorded in seenPaths once its bytes are hashed.

		default:
			return nil, fmt.Errorf("%w: %q has type %q", ErrUnsupportedEntry, hdr.Name, hdr.Typeflag)
		}

		if hdr.Size < 0 || hdr.Size > limits.MaxUncompressedBytes {
			return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, cleanName, hdr.Size, limits.MaxUncompressedBytes)
		}

		res.FileCount++
		base := path.Base(cleanName)
		ext := strings.ToLower(path.Ext(cleanName))

		isExactPkg := cleanName == "package/package.json"
		isTopLevelPkg := !exactPkgFound && isRootPackageJSON(cleanName)
		isBindingGyp := strings.EqualFold(base, "binding.gyp")
		canonicalArtifact, isArtifact := matchAgentArtifact(cleanName, base)
		isSource := sourceExtensions[ext] && !isTypeScriptDeclarationFile(cleanName)
		isExecCandidate := (ext == "" || strings.Contains(strings.ToLower(cleanName), "/bin/")) && hdr.Size > 2 && hdr.Size <= 512*1024

		if isBindingGyp {
			res.HasBindingGyp = true
		}

		if hdr.Size > limits.MaxSingleFileBytes {
			// Source files, manifests, and MCP artifacts must fit within the
			// single-file memory ceiling because analysis inspects their full text.
			if isSource || isExactPkg || isTopLevelPkg || isArtifact {
				return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, cleanName, hdr.Size, limits.MaxSingleFileBytes)
			}
			// Large native/WASM binaries (e.g. @next/swc, rolldown, sharp, tsgo)
			// and unimported assets (e.g. >16 MiB .js.map files) are classified
			// from their first 512 bytes and streamed in 32 KiB chunks without
			// buffering the file in memory.
			var headBuf [512]byte
			headLen := min(hdr.Size, int64(len(headBuf)))
			if _, err := io.ReadFull(tr, headBuf[:headLen]); err != nil {
				if compLR.N <= 0 {
					return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
				}
				if uncompLR.N <= 0 {
					return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
				}
				return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
			}
			head := headBuf[:headLen]
			format := binaryFormatSize(head, hdr.Size)
			if format == "pe" && !hasFatalJSSyntaxPrefix(head) {
				// Reject plain-text/JS polyglots starting with ASCII "MZ"
				// (e.g. `MZ: module.exports = 42;`) when oversized rather than
				// treating them as Windows PE binaries.
				format = ""
			}
			isWasm := ext == ".wasm" || format == "wasm"
			isBinary := isWasm || ext == ".node" || format != ""
			safeAsset := !isBinary && !bytes.HasPrefix(head, []byte("#!")) && !strings.Contains(strings.ToLower(cleanName), "/bin/") && isOversizedSafeAsset(cleanName, ext, head, hdr.Size)
			if !isBinary && !safeAsset {
				return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, cleanName, hdr.Size, limits.MaxSingleFileBytes)
			}
			hasher := sha256.New()
			_, _ = hasher.Write(head)
			sbuf := getStreamBuf()
			copied, err := io.CopyBuffer(hasher, tr, sbuf)
			if compLR.N <= 0 {
				return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
			}
			if uncompLR.N <= 0 {
				return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
			}
			if err != nil {
				return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
			}
			n := headLen + copied
			var sum [sha256.Size]byte
			hasher.Sum(sum[:0])
			seenPaths[cleanName] = seenTarEntry{
				typeflag: tar.TypeReg,
				mode:     hdr.Mode & 0o7777,
				size:     hdr.Size,
				sha256:   sum,
			}
			res.Stats.ScratchBytes = max(res.Stats.ScratchBytes, min(n, int64(len(sbuf))))
			res.TotalBytes += n
			if res.TotalBytes > limits.MaxUncompressedBytes {
				return nil, fmt.Errorf("%w: total file bytes %d exceeds limit %d", ErrLimitExceeded, res.TotalBytes, limits.MaxUncompressedBytes)
			}
			if isBinary && keep {
				if res.BinaryDigests == nil {
					res.BinaryDigests = make(map[string]string)
				}
				res.BinaryDigests[cleanName] = hex.EncodeToString(sum[:])
				if isWasm {
					res.WasmModules = append(res.WasmModules, cleanName)
				} else {
					res.NativeBinaries = append(res.NativeBinaries, cleanName)
				}
			} else if !isBinary && ext != ".json" {
				// Record oversized non-binary files so moduleGraph fails closed
				// if package.json or any script imports them, or if a computed
				// require exists and their opening bytes alone are not a
				// syntax error.
				graph.markOversized(cleanName, hdr.Size, opensWithSyntaxError(ext, head))
			}
			continue
		}
		var prefix []byte
		var prefixBuf [512]byte
		if hdr.Size > streamBinaryThreshold && !(isSource || isExactPkg || isTopLevelPkg || isRootPackageJSON(cleanName) || isArtifact) {
			headLen := min(hdr.Size, int64(len(prefixBuf)))
			if _, err := io.ReadFull(tr, prefixBuf[:headLen]); err != nil {
				if compLR.N <= 0 {
					return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
				}
				if uncompLR.N <= 0 {
					return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
				}
				return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
			}
			head := prefixBuf[:headLen]
			format := binaryFormatSize(head, hdr.Size)
			isWasm := ext == ".wasm" || format == "wasm"
			isBinary := isWasm || ext == ".node" || format != ""
			if isBinary {
				hasher := sha256.New()
				_, _ = hasher.Write(head)
				sbuf := getStreamBuf()
				copied, err := io.CopyBuffer(hasher, tr, sbuf)
				if compLR.N <= 0 {
					return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
				}
				if uncompLR.N <= 0 {
					return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
				}
				if err != nil {
					return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
				}
				n := headLen + copied
				var sum [sha256.Size]byte
				hasher.Sum(sum[:0])
				seenPaths[cleanName] = seenTarEntry{
					typeflag: tar.TypeReg,
					mode:     hdr.Mode & 0o7777,
					size:     hdr.Size,
					sha256:   sum,
				}
				res.Stats.ScratchBytes = max(res.Stats.ScratchBytes, min(n, int64(len(sbuf))))
				res.TotalBytes += n
				if res.TotalBytes > limits.MaxUncompressedBytes {
					return nil, fmt.Errorf("%w: total file bytes %d exceeds limit %d", ErrLimitExceeded, res.TotalBytes, limits.MaxUncompressedBytes)
				}
				if keep {
					if res.BinaryDigests == nil {
						res.BinaryDigests = make(map[string]string)
					}
					res.BinaryDigests[cleanName] = hex.EncodeToString(sum[:])
					if isWasm {
						res.WasmModules = append(res.WasmModules, cleanName)
					} else {
						res.NativeBinaries = append(res.NativeBinaries, cleanName)
					}
				}
				continue
			}
			prefix = head
		}
		reuse := !keep || !(isSource || isExecCandidate || isArtifact || isExactPkg || isTopLevelPkg)
		var buf []byte
		if reuse {
			// A larger file replaces the scratch buffer rather than being
			// read while it is still held.
			if int64(cap(scratch)) < hdr.Size {
				scratch = nil
			}
			buf = scratch
		}
		entryReader := io.Reader(tr)
		if len(prefix) > 0 {
			entryReader = io.MultiReader(bytes.NewReader(prefix), tr)
		}
		n, content, err := readBoundedEntry(entryReader, hdr.Size, limits.MaxSingleFileBytes, true, buf)
		if reuse && cap(content) > cap(scratch) {
			scratch = content
		}
		if compLR.N <= 0 {
			return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
		}
		if uncompLR.N <= 0 {
			return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
		}
		if err != nil {
			if errors.Is(err, ErrLimitExceeded) {
				return nil, fmt.Errorf("%w: file %q exceeds max single file size %d", ErrLimitExceeded, cleanName, limits.MaxSingleFileBytes)
			}
			return nil, fmt.Errorf("tarball: read file %q: %w", cleanName, err)
		}

		sum := sha256.Sum256(content)
		seenPaths[cleanName] = seenTarEntry{
			typeflag: tar.TypeReg,
			mode:     hdr.Mode & 0o7777,
			size:     hdr.Size,
			sha256:   sum,
		}
		format := binaryFormat(content)
		isWasm := ext == ".wasm" || format == "wasm"
		isBinary := isWasm || ext == ".node" || format != ""
		if isBinary && keep {
			if res.BinaryDigests == nil {
				res.BinaryDigests = make(map[string]string)
			}
			res.BinaryDigests[cleanName] = hex.EncodeToString(sum[:])
			if isWasm {
				res.WasmModules = append(res.WasmModules, cleanName)
			} else {
				res.NativeBinaries = append(res.NativeBinaries, cleanName)
			}
		}
		res.Stats.ScratchBytes = max(res.Stats.ScratchBytes, n)
		res.TotalBytes += n
		if res.TotalBytes > limits.MaxUncompressedBytes {
			return nil, fmt.Errorf("%w: total file bytes %d exceeds limit %d", ErrLimitExceeded, res.TotalBytes, limits.MaxUncompressedBytes)
		}

		if isExactPkg {
			manifestDir = path.Dir(cleanName)
			pj, err := decodeManifest(content, keep)
			if err != nil {
				return nil, fmt.Errorf("tarball: parse %s: %w", cleanName, err)
			}
			res.PackageJSON = pj
			res.HasPackage = true
			exactPkgFound = true
			fallbackPkgBytes = nil
			graph.setSelf(pj.Name, manifestDir)
		} else if isTopLevelPkg && fallbackPkgBytes == nil {
			manifestDir = path.Dir(cleanName)
			fallbackPkgBytes = bytes.Clone(content)
		}
		if path.Base(cleanName) == "package.json" {
			if err := graph.manifestEntryPoints(path.Dir(cleanName), content); err != nil {
				return nil, fmt.Errorf("tarball: parse %s: %w", cleanName, err)
			}
		}

		if !isBinary && (isSource || (isExecCandidate && (bytes.HasPrefix(content, []byte("#!")) || strings.Contains(strings.ToLower(cleanName), "/bin/")))) {
			tokCount, err := res.Stats.addSource(cleanName, content, limits, graph)
			if err != nil {
				return nil, err
			}
			if keep {
				res.SourceFiles[cleanName] = content
				if res.FileTokenCounts == nil {
					res.FileTokenCounts = make(map[string]int, 16)
				}
				res.FileTokenCounts[cleanName] = tokCount
			}
		} else if !isBinary && ext != ".json" {
			if err := graph.save(cleanName, content); err != nil {
				return nil, err
			}
		}

		if isRootPackageJSON(cleanName) {
			res.Stats.ManifestBytes = max(res.Stats.ManifestBytes, n)
		}
		if isArtifact {
			res.Stats.RetainedBytes += n
			res.Stats.ArtifactBytes += n
		}
		if keep && isArtifact {
			text := string(content)
			res.MCPArtifacts = append(res.MCPArtifacts, model.MCPArtifact{
				Source:  canonicalArtifact,
				Path:    cleanName,
				Content: text,
				URLs:    extractURLs(text),
			})
		}
	}

	// Drain trailing uncompressed padding and compressed bytes within limits so
	// trailing zip-bombs or oversized payloads after the tar EOF marker are caught.
	_, err = io.Copy(io.Discard, uncompLR)
	if compLR.N <= 0 {
		return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
	}
	if uncompLR.N <= 0 {
		return nil, fmt.Errorf("%w: uncompressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxUncompressedBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("tarball: verify uncompressed trailer: %w", err)
	}
	_, err = io.Copy(io.Discard, compLR)
	if compLR.N <= 0 {
		return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("tarball: verify compressed trailer: %w", err)
	}

	if !exactPkgFound && fallbackPkgBytes != nil {
		pj, err := decodeManifest(fallbackPkgBytes, keep)
		if err != nil {
			return nil, fmt.Errorf("tarball: parse package.json: %w", err)
		}
		res.PackageJSON = pj
		res.HasPackage = true
	}

	scratch = nil
	if err := graph.resolve(res, manifestDir, keep); err != nil {
		return nil, err
	}
	res.Stats.ModuleReferenceBytes = graph.referenceBytes
	return res, nil
}

// addSource counts the tokens of a source file kept for analysis and
// enforces the token limits on it.
func (st *Stats) addSource(name string, content []byte, limits Limits, graph *moduleGraph) (int, error) {
	tokens := lexer.CountModuleTokensWithDynamic(content, func(target string) {
		if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
			graph.want(path.Join(path.Dir(name), target))
		} else {
			graph.bare(target)
		}
	}, func() {
		graph.hasDynamicRequire = true
	})
	if graph.err != nil {
		return 0, graph.err
	}
	if tokens > limits.MaxFileTokens {
		return 0, fmt.Errorf("%w: file %q has %d tokens, limit %d", ErrLimitExceeded, name, tokens, limits.MaxFileTokens)
	}
	st.SourceTokens += int64(tokens)
	if st.SourceTokens > limits.MaxArchiveTokens {
		return 0, fmt.Errorf("%w: source files exceed %d tokens", ErrLimitExceeded, limits.MaxArchiveTokens)
	}
	st.SourceFiles++
	st.SourceBytes += int64(len(content))
	st.RetainedBytes += int64(len(content))
	st.MaxFileTokens = max(st.MaxFileTokens, tokens)
	st.MaxFileBytes = max(st.MaxFileBytes, int64(len(content)))
	return tokens, nil
}

// readBoundedEntry reads the current tar entry of the given header size,
// which the caller has checked against maxBytes. With keep it returns the
// content, reusing buf when it is large enough; the tar reader yields
// exactly size bytes, so reading into an exact buffer avoids the discarded
// copies of a growing one.
func readBoundedEntry(r io.Reader, size, maxBytes int64, keep bool, buf []byte) (int64, []byte, error) {
	if !keep {
		lr := io.LimitReader(r, maxBytes+1)
		n, err := io.Copy(io.Discard, lr)
		if err != nil {
			return n, nil, err
		}
		if n > maxBytes {
			return n, nil, ErrLimitExceeded
		}
		return n, nil, nil
	}
	if size < 0 || size > maxBytes {
		return 0, nil, ErrLimitExceeded
	}
	if int64(cap(buf)) < size {
		buf = make([]byte, size)
	}
	data := buf[:size]
	n, err := io.ReadFull(r, data)
	if err != nil {
		return int64(n), nil, err
	}
	return int64(n), data, nil
}

func validateArchivePath(raw string, isDir bool) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: invalid archive path %q", ErrPathTraversal, raw)
	}
	if strings.HasPrefix(raw, "/") || hasWindowsDrive(raw) {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal in %q", ErrPathTraversal, raw)
		}
	}

	clean := path.Clean(raw)
	clean = strings.TrimPrefix(clean, "./")
	if clean == "." {
		if isDir {
			return ".", nil
		}
		return "", fmt.Errorf("%w: invalid file path %q", ErrPathTraversal, raw)
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: unsafe normalized path %q", ErrPathTraversal, raw)
	}
	return clean, nil
}

func validateSymlink(cleanName, linkname string) error {
	if linkname == "" || strings.ContainsRune(linkname, '\x00') || strings.ContainsRune(linkname, '\\') {
		return fmt.Errorf("%w: invalid symlink target %q for %q", ErrPathTraversal, linkname, cleanName)
	}
	if strings.HasPrefix(linkname, "/") || hasWindowsDrive(linkname) {
		return fmt.Errorf("%w: absolute symlink target %q for %q", ErrPathTraversal, linkname, cleanName)
	}

	resolved := path.Clean(path.Join(path.Dir(cleanName), linkname))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return fmt.Errorf("%w: symlink %q -> %q escapes archive root", ErrPathTraversal, cleanName, linkname)
	}

	if top, _, hasTop := strings.Cut(cleanName, "/"); hasTop {
		if resolved != top && !strings.HasPrefix(resolved, top+"/") {
			return fmt.Errorf("%w: symlink %q -> %q escapes package root %q", ErrPathTraversal, cleanName, linkname, top)
		}
	}
	return nil
}

func validateHardlink(cleanName, linkname string) error {
	cleanTarget, err := validateArchivePath(linkname, false)
	if err != nil {
		return fmt.Errorf("%w: hardlink %q -> %q: %v", ErrPathTraversal, cleanName, linkname, err)
	}
	if top, _, hasTop := strings.Cut(cleanName, "/"); hasTop {
		if cleanTarget != top && !strings.HasPrefix(cleanTarget, top+"/") {
			return fmt.Errorf("%w: hardlink %q -> %q escapes package root %q", ErrPathTraversal, cleanName, linkname, top)
		}
	}
	return nil
}

// isGitArchivePAXGlobalHeader reports whether hdr is the exact PAX global
// extended header written by `git archive` (used by GitHub release tarballs
// such as busboy@1.6.0 and streamsearch@1.1.0): a single "comment" record
// holding a 40- or 64-character lowercase hex commit hash, with zero payload
// size. Any other key (such as "size") or character (such as '\n') is rejected.
func isGitArchivePAXGlobalHeader(hdr *tar.Header) bool {
	if hdr == nil || hdr.Size != 0 || len(hdr.PAXRecords) != 1 {
		return false
	}
	comment, ok := hdr.PAXRecords["comment"]
	if !ok || (len(comment) != 40 && len(comment) != 64) {
		return false
	}
	for i := 0; i < len(comment); i++ {
		c := comment[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasWindowsDrive(p string) bool {
	if len(p) < 2 {
		return false
	}
	c := p[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[1] == ':'
}

func isRootPackageJSON(cleanName string) bool {
	if cleanName == "package.json" {
		return true
	}
	dir, file, ok := strings.Cut(cleanName, "/")
	return ok && file == "package.json" && dir != "node_modules"
}

func isTypeScriptDeclarationFile(cleanName string) bool {
	lower := strings.ToLower(cleanName)
	return strings.HasSuffix(lower, ".d.ts") ||
		strings.HasSuffix(lower, ".d.mts") ||
		strings.HasSuffix(lower, ".d.cts")
}

func matchAgentArtifact(cleanName, base string) (string, bool) {
	lowerBase := strings.ToLower(base)
	if canonical, ok := agentArtifactNames[lowerBase]; ok {
		return canonical, true
	}
	lowerPath := strings.ToLower(cleanName)
	if strings.Contains(lowerPath, "/.cursor/rules/") && strings.HasSuffix(lowerBase, ".mdc") {
		return base, true
	}
	return "", false
}

func extractURLs(content string) []string {
	matches := urlPattern.FindAllString(content, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		u := strings.TrimRight(m, ".,;:")
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func binaryFormat(data []byte) string {
	return binaryFormatSize(data, int64(len(data)))
}

func binaryFormatSize(data []byte, totalSize int64) string {
	if bytes.HasPrefix(data, []byte("MZ")) {
		return "pe"
	}
	if len(data) >= 20 && totalSize >= 20 {
		magic16 := binary.BigEndian.Uint16(data[:2])
		if magic16 == 0x01df || (magic16 == 0x01f7 && len(data) >= 24 && totalSize >= 24) {
			nscns := binary.BigEndian.Uint16(data[2:4])
			if nscns > 0 && nscns <= 4096 {
				return "xcoff"
			}
		}
	}
	if len(data) < 4 {
		return ""
	}
	switch binary.BigEndian.Uint32(data) {
	case 0x7f454c46:
		return "elf"
	case 0x0061736d:
		return "wasm"
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe:
		return "mach-o"
	case 0xcafebabe, 0xcafebabf, 0xbebafeca, 0xbfbafeca:
		// Java class files share the big-endian fat header magic. Check the
		// architecture table fits before classifying that format.
		if len(data) < 8 || totalSize < 8 {
			return ""
		}
		var order binary.ByteOrder = binary.BigEndian
		if data[0] != 0xca {
			order = binary.LittleEndian
		}
		entrySize := int64(20)
		if order.Uint32(data) == 0xcafebabf {
			entrySize = 32
		}
		n := order.Uint32(data[4:8])
		if n != 0 && uint64(n) <= uint64((totalSize-8)/entrySize) {
			return "mach-o"
		}
	}
	return ""
}

// manifestKeys are the package.json members that decide which files Node.js
// loads, which lifecycle scripts npm runs, and which other packages it
// installs. A manifest may not repeat one of them: JSON.parse and npm keep
// the last copy, Node.js's own package.json reader keeps the last copy of
// the type it expects, and bundlers such as esbuild keep the first.
var manifestKeys = map[string]bool{
	"name": true, "version": true, "type": true,
	"main": true, "module": true, "browser": true, "exports": true, "imports": true,
	"bin": true, "directories": true, "scripts": true, "gypfile": true,
	"dependencies": true, "optionalDependencies": true, "peerDependencies": true,
	"peerDependenciesMeta": true, "bundleDependencies": true, "bundledDependencies": true,
	"os": true, "cpu": true,
}

// manifestFields gives the index of each PackageJSON field by the key in its
// json tag. decodeManifest fills every one of them, so a field added to
// PackageJSON is read by its exact key with no other change, as json.Unmarshal
// read every field before.
var manifestFields = func() map[string]int {
	typ := reflect.TypeFor[PackageJSON]()
	fields := make(map[string]int, typ.NumField())
	for i := range typ.NumField() {
		if key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); key != "" && key != "-" {
			fields[key] = i
		}
	}
	return fields
}()

// moduleRootKeys are the members Scan decodes: the ones that select module
// roots. Large dependency maps belong to the separately budgeted inspection
// step.
var moduleRootKeys = map[string]bool{"main": true, "module": true, "exports": true, "browser": true, "bin": true}

// decodeManifest reads package.json as npm and Node.js do, with JSON.parse's
// exact keys. Struct decoding with encoding/json would not do: it matches
// keys case-insensitively, so a later "Scripts": null erased the "scripts"
// npm runs and a "Main" key replaced the "main" Node.js loads. A repeat of a
// key it decodes, or of one manifestKeys lists, is an error.
func decodeManifest(data []byte, keep bool) (PackageJSON, error) {
	var pj PackageJSON
	fields := reflect.ValueOf(&pj).Elem()
	seen := make(map[string]bool, len(manifestKeys))
	err := jsonobj.Members(data, func(key string, value []byte) error {
		i, decoded := manifestFields[key]
		if !decoded && !manifestKeys[key] {
			return nil
		}
		if seen[key] {
			return fmt.Errorf("%w: key %q appears more than once", ErrAmbiguousManifest, key)
		}
		seen[key] = true
		if !decoded || (!keep && !moduleRootKeys[key]) {
			return nil
		}
		return json.Unmarshal(value, fields.Field(i).Addr().Interface())
	})
	return pj, err
}
