// Package tarball provides a streaming, zip-bomb-safe and traversal-safe
// inspector for npm .tgz package archives using only the Go standard library.
package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/model"
)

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
)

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
)

// Limits bounds compressed size, decompressed size, file count, and per-file size.
// Any field <= 0 falls back to its default value.
type Limits struct {
	MaxCompressedBytes   int64
	MaxUncompressedBytes int64
	MaxFiles             int
	MaxSingleFileBytes   int64
}

// DefaultLimits returns the default strict security limits for npm tarball inspection.
func DefaultLimits() Limits {
	return Limits{
		MaxCompressedBytes:   DefaultMaxCompressedBytes,
		MaxUncompressedBytes: DefaultMaxUncompressedBytes,
		MaxFiles:             DefaultMaxFiles,
		MaxSingleFileBytes:   DefaultMaxSingleFileBytes,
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
	return l
}

// PackageJSON holds the security-relevant fields extracted from package/package.json.
type PackageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Bin                  json.RawMessage   `json:"bin,omitempty"`
	Scripts              map[string]string `json:"scripts,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	Gypfile              bool              `json:"gypfile,omitempty"`
}

// BinTargets returns normalized archive-relative paths declared in package.json "bin".
func (p PackageJSON) BinTargets() []string {
	if len(bytes.TrimSpace(p.Bin)) == 0 {
		return nil
	}
	var single string
	if err := json.Unmarshal(p.Bin, &single); err == nil {
		if norm := normalizeBinTarget(single); norm != "" {
			return []string{norm}
		}
		return nil
	}
	var multi map[string]string
	if err := json.Unmarshal(p.Bin, &multi); err == nil {
		var out []string
		for _, v := range multi {
			if norm := normalizeBinTarget(v); norm != "" {
				out = append(out, norm)
			}
		}
		return out
	}
	return nil
}

func normalizeBinTarget(raw string) string {
	cleaned := path.Clean(strings.TrimSpace(raw))
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

// Result contains all metadata, source files, native/WASM indicators, and
// agent/MCP artifacts extracted from a streaming .tgz inspection.
type Result struct {
	PackageJSON    PackageJSON
	HasPackage     bool
	HasBindingGyp  bool
	NativeBinaries []string
	WasmModules    []string
	SourceFiles    map[string][]byte
	MCPArtifacts   []model.MCPArtifact
	FileCount      int
	TotalBytes     int64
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
// binding.gyp presence, and bundled agent/MCP artifacts.
func Inspect(r io.Reader, limits Limits) (*Result, error) {
	if r == nil {
		return nil, errors.New("tarball: nil reader")
	}
	limits = limits.withDefaults()

	compLR := io.LimitReader(r, limits.MaxCompressedBytes+1).(*io.LimitedReader)
	gz, err := gzip.NewReader(compLR)
	if err != nil {
		if compLR.N <= 0 {
			return nil, fmt.Errorf("%w: compressed stream exceeds %d bytes", ErrLimitExceeded, limits.MaxCompressedBytes)
		}
		return nil, fmt.Errorf("tarball: invalid gzip stream: %w", err)
	}
	defer gz.Close()

	uncompLR := io.LimitReader(gz, limits.MaxUncompressedBytes+1).(*io.LimitedReader)
	tr := tar.NewReader(uncompLR)

	res := &Result{
		SourceFiles: make(map[string][]byte),
	}

	var (
		entryCount       int
		fallbackPkgBytes []byte
		exactPkgFound    bool
		seenPaths        = make(map[string]bool)
	)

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

		cleanName, err := validateArchivePath(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil {
			return nil, err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			continue

		case tar.TypeSymlink:
			if seenPaths[cleanName] {
				return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
			}
			seenPaths[cleanName] = true
			if err := validateSymlink(cleanName, hdr.Linkname); err != nil {
				return nil, err
			}
			continue

		case tar.TypeLink:
			if seenPaths[cleanName] {
				return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
			}
			seenPaths[cleanName] = true
			if err := validateHardlink(cleanName, hdr.Linkname); err != nil {
				return nil, err
			}
			continue

		case tar.TypeReg, tar.TypeRegA:
			if seenPaths[cleanName] {
				return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, cleanName)
			}
			seenPaths[cleanName] = true
			// Handled below.

		default:
			return nil, fmt.Errorf("%w: %q has type %q", ErrUnsupportedEntry, hdr.Name, hdr.Typeflag)
		}

		if hdr.Size < 0 || hdr.Size > limits.MaxSingleFileBytes {
			return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrLimitExceeded, cleanName, hdr.Size, limits.MaxSingleFileBytes)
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
		if ext == ".node" {
			res.NativeBinaries = append(res.NativeBinaries, cleanName)
		}
		if ext == ".wasm" {
			res.WasmModules = append(res.WasmModules, cleanName)
		}

		needsContent := isExactPkg || isTopLevelPkg || isArtifact || isSource || isExecCandidate
		n, content, err := readBoundedEntry(tr, limits.MaxSingleFileBytes, needsContent)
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

		res.TotalBytes += n
		if res.TotalBytes > limits.MaxUncompressedBytes {
			return nil, fmt.Errorf("%w: total file bytes %d exceeds limit %d", ErrLimitExceeded, res.TotalBytes, limits.MaxUncompressedBytes)
		}

		if isExactPkg {
			var pj PackageJSON
			if err := json.Unmarshal(content, &pj); err != nil {
				return nil, fmt.Errorf("tarball: parse %s: %w", cleanName, err)
			}
			res.PackageJSON = pj
			res.HasPackage = true
			exactPkgFound = true
			fallbackPkgBytes = nil
		} else if isTopLevelPkg && fallbackPkgBytes == nil {
			fallbackPkgBytes = content
		}

		if isSource || (isExecCandidate && (bytes.HasPrefix(content, []byte("#!")) || strings.Contains(strings.ToLower(cleanName), "/bin/"))) {
			res.SourceFiles[cleanName] = content
		}

		if isArtifact {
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
		var pj PackageJSON
		if err := json.Unmarshal(fallbackPkgBytes, &pj); err != nil {
			return nil, fmt.Errorf("tarball: parse package.json: %w", err)
		}
		res.PackageJSON = pj
		res.HasPackage = true
	}

	return res, nil
}

func readBoundedEntry(r io.Reader, maxBytes int64, keep bool) (int64, []byte, error) {
	lr := io.LimitReader(r, maxBytes+1)
	if !keep {
		n, err := io.Copy(io.Discard, lr)
		if err != nil {
			return n, nil, err
		}
		if n > maxBytes {
			return n, nil, ErrLimitExceeded
		}
		return n, nil, nil
	}
	data, err := io.ReadAll(lr)
	n := int64(len(data))
	if err != nil {
		return n, nil, err
	}
	if n > maxBytes {
		return n, nil, ErrLimitExceeded
	}
	return n, data, nil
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
