package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// resolveGitCommit resolves rev, which validateGitRef has accepted, to the
// full hash of the commit it names in the repository at repoRoot.
func resolveGitCommit(repoRoot, rev string) (string, error) {
	out, errOut, err := runGit(repoRoot, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve git ref %q: %s", rev, gitMessage(errOut, err))
	}
	return strings.TrimSpace(string(out)), nil
}

// readGitTreeBlob reads relPath, a path from the repository root with
// forward slashes, as the tree of commit holds it, so that what douse reads
// is what was committed, not what the working tree holds now. found is false
// when the tree has no such path. The path must name a regular file, not a
// symlink or a submodule, of at most maxBytes. name describes the file in
// errors.
func readGitTreeBlob(repoRoot, commit, relPath string, maxBytes int64, name string) (data []byte, found bool, err error) {
	out, errOut, err := runGit(repoRoot, "--literal-pathspecs", "ls-tree", "-z", "--full-tree", commit, "--", relPath)
	if err != nil {
		return nil, false, fmt.Errorf("look up %s: %s", name, gitMessage(errOut, err))
	}
	var mode, kind, object string
	for _, rec := range bytes.Split(out, []byte{0}) {
		meta, path, ok := bytes.Cut(rec, []byte{'\t'})
		if !ok || string(path) != relPath {
			continue
		}
		fields := strings.Fields(string(meta))
		if len(fields) != 3 {
			return nil, false, fmt.Errorf("look up %s: unexpected git ls-tree output", name)
		}
		mode, kind, object = fields[0], fields[1], fields[2]
	}
	if object == "" {
		return nil, false, nil
	}
	if kind != "blob" || (mode != "100644" && mode != "100755") {
		return nil, false, fmt.Errorf("%s is not a regular file", name)
	}
	out, errOut, err = runGit(repoRoot, "cat-file", "-s", object)
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %s", name, gitMessage(errOut, err))
	}
	if size, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err != nil || size > maxBytes {
		return nil, false, fmt.Errorf("%s is larger than the %d bytes allowed", name, maxBytes)
	}
	data, errOut, err = runGit(repoRoot, "cat-file", "blob", object)
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %s", name, gitMessage(errOut, err))
	}
	return data, true, nil
}
