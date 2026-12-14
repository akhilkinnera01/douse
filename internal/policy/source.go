package policy

// Source records which policy file an engine enforces, so that reports and
// logs name the exact policy that a decision was made under: where the file
// was read, and the SHA-256 of the bytes that were parsed.
type Source struct {
	// Path is the file's path, as given.
	Path string `json:"path"`
	// SHA256 is the hex SHA-256 of the file's bytes.
	SHA256 string `json:"sha256"`
}

// String names the source in reports and logs.
func (s Source) String() string {
	return s.Path
}
