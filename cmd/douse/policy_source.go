package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/akhilkinnera01/douse/internal/policy"
)

// maxPolicyFileBytes caps a policy file read from a git revision, as project
// approvals files are capped.
const maxPolicyFileBytes = 4 << 20

// policyRefFlagUsage describes --policy-ref, which douse start, douse run and
// douse lockdiff share.
const policyRefFlagUsage = "git revision to read the --policy file from instead of the working tree, such as a commit of a central policy repository or the --base ref (off when empty)"

// readPolicySource reads the policy file at path, from the git revision ref
// when ref is set and from disk otherwise, and records where it was read and
// the SHA-256 of the bytes that douse parses.
func readPolicySource(path, ref string) ([]byte, policy.Source, error) {
	if ref == "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, policy.Source{}, fmt.Errorf("policy: read %s: %w", path, err)
		}
		return data, policy.Source{Path: path, SHA256: sha256Hex(data)}, nil
	}
	if err := validateGitRef(ref); err != nil {
		return nil, policy.Source{}, fmt.Errorf("policy ref: %w", err)
	}
	repoRoot, relPath, err := locatePolicyFile(path)
	if err != nil {
		return nil, policy.Source{}, err
	}
	src := policy.Source{Path: relPath, Revision: ref}
	if src.Commit, err = resolveGitCommit(repoRoot, ref); err != nil {
		return nil, src, fmt.Errorf("policy: %w", err)
	}
	data, found, err := readGitTreeBlob(repoRoot, src.Commit, relPath, maxPolicyFileBytes, src.String())
	if err != nil {
		return nil, src, fmt.Errorf("policy: %w", err)
	}
	if !found {
		return nil, src, fmt.Errorf("policy: %s does not exist", src)
	}
	src.SHA256 = sha256Hex(data)
	return data, src, nil
}

// locatePolicyFile finds the git repository that holds the policy file at
// path, relative to the current directory, and the file's path from the
// repository root. The file need not be in the working tree, since it is
// read from a revision: a change under review may have deleted it.
func locatePolicyFile(path string) (repoRoot, relPath string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("resolve policy path %s: %w", path, err)
	}
	// Start from the nearest directory that exists, with symlinks resolved
	// so that the path matches the root that git reports.
	dir, rest := filepath.Dir(abs), filepath.Base(abs)
	for {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = parent
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	out, errOut, err := runGit(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", fmt.Errorf("--policy-ref reads the policy file from git, and %s is not in a git repository: %s", path, gitMessage(errOut, err))
	}
	root := strings.TrimSpace(string(out))
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	rel, err := filepath.Rel(root, filepath.Join(dir, rest))
	if err != nil {
		return "", "", fmt.Errorf("compute repo-relative path for %s: %w", path, err)
	}
	rel = filepath.ToSlash(rel)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", "", fmt.Errorf("policy file %s is outside git repository %s", path, root)
	}
	return root, rel, nil
}

// policyRef returns the --policy-ref value of a command that has the flag,
// and checks that it comes with --policy.
func policyRef(fs *flag.FlagSet, policyPath string) (string, error) {
	if fs == nil {
		return "", nil
	}
	f := fs.Lookup("policy-ref")
	if f == nil {
		return "", nil
	}
	ref := f.Value.String()
	if ref != "" && strings.TrimSpace(policyPath) == "" {
		return "", errors.New("--policy-ref names the revision to read the --policy file from, and needs --policy")
	}
	return ref, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// describePolicySource names the policy file a check enforces, as douse
// start, douse run and douse lockdiff print it.
func describePolicySource(src policy.Source) string {
	return fmt.Sprintf("Policy: %s, sha256 %s", src, src.SHA256)
}
