package policy

import "fmt"

// Source records which policy file an engine enforces, so that reports and
// logs name the exact policy that a decision was made under: where the file
// was read, and the SHA-256 of the bytes that were parsed.
type Source struct {
	// Path is the file's path: as given for a file on disk, relative to the
	// repository root for a file read from a git revision.
	Path string `json:"path"`
	// Revision is the git revision the file was read at, as given, such as
	// a tag or commit of a central policy repository. It is empty for a file
	// on disk.
	Revision string `json:"revision,omitempty"`
	// Commit is the full hash of the commit that Revision resolved to.
	Commit string `json:"commit,omitempty"`
	// SHA256 is the hex SHA-256 of the file's bytes.
	SHA256 string `json:"sha256"`
}

// String names the source as project approvals name theirs: the path, and
// for a git revision the revision and its abbreviated commit, as in
// "douse-policy.json at v3 (1a2b3c4d5e6f)".
func (s Source) String() string {
	if s.Revision == "" {
		return s.Path
	}
	if s.Commit == "" {
		return s.Path + " at " + s.Revision
	}
	commit := s.Commit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	return fmt.Sprintf("%s at %s (%s)", s.Path, s.Revision, commit)
}
