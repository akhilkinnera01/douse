// Package approvals reads and writes the project approvals file, a reviewed
// list of exact package releases that a team has approved by SHA-512, and
// decides which approval covers a release, for the registry proxy and
// lockdiff alike.
//
// A project approval names a package, an exact version and the SHA-512 of
// the tarball that was reviewed, with the reason, who approved it, when, and
// when the approval expires. It is honored only when it comes from a trusted
// source: a git revision such as the default branch, or a file the operator
// names. A copy of the file that is not trusted, such as the one in a pull
// request under review, is only read to report what it would add.
package approvals

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultPath is where a repository keeps its project approvals,
	// relative to the repository root.
	DefaultPath = "douse-approvals.json"
	// SchemaVersion is the schema_version this release reads and writes.
	SchemaVersion = 1
	// MaxFileBytes bounds the size of a project approvals file.
	MaxFileBytes = 4 << 20

	maxPackageLen    = 214
	maxVersionLen    = 256
	maxApprovedByLen = 256
	maxReasonLen     = 2048
	maxReferenceLen  = 2048
)

// File is a project approvals file.
type File struct {
	SchemaVersion int     `json:"schema_version"`
	Approvals     []Entry `json:"approvals"`
}

// Entry approves one exact release: the tarball of Package at Version whose
// SHA-512 is SHA512, until ExpiresAt.
type Entry struct {
	Package string `json:"package"`
	Version string `json:"version"`
	// SHA512 is the lowercase hex SHA-512 of the reviewed tarball.
	SHA512 string `json:"sha512"`
	// Reason says why the release was approved.
	Reason string `json:"reason"`
	// ApprovedBy names who reviewed and approved the release.
	ApprovedBy string    `json:"approved_by"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	// Reference optionally points to the review, such as a ticket or a pull
	// request.
	Reference string `json:"reference,omitempty"`
}

// The keys a file may hold, spelled exactly.
var (
	fileKeys  = []string{"schema_version", "approvals"}
	entryKeys = []string{"package", "version", "sha512", "reason", "approved_by", "created_at", "expires_at", "reference"}
)

// Parse reads a project approvals file. It is strict, so that what a
// reviewer reads is what douse applies: the file must be UTF-8 JSON whose
// keys are the ones this schema defines, each spelled exactly and given
// once, with no escaped characters and nothing after the object, and every
// entry must be complete and valid. Two entries for one release are refused.
func Parse(data []byte) (*File, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("approvals file is %d bytes, more than the %d allowed", len(data), MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("approvals file is not valid UTF-8")
	}
	if err := checkStructure(data); err != nil {
		return nil, fmt.Errorf("approvals file: %w", err)
	}
	if err := checkNoUnicodeEscapes(data); err != nil {
		return nil, fmt.Errorf("approvals file: %w", err)
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("approvals file: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Validate checks the schema version, every entry, and that no two entries
// approve the same release.
func (f *File) Validate() error {
	switch f.SchemaVersion {
	case SchemaVersion:
	case 0:
		return errors.New("approvals file has no schema_version")
	default:
		return fmt.Errorf("approvals file has schema_version %d; this douse reads schema_version %d", f.SchemaVersion, SchemaVersion)
	}
	seen := make(map[string]int, len(f.Approvals))
	for i, e := range f.Approvals {
		if err := e.Validate(); err != nil {
			if e.Package != "" && e.Version != "" {
				return fmt.Errorf("approval %d (%s@%s): %w", i+1, e.Package, e.Version, err)
			}
			return fmt.Errorf("approval %d: %w", i+1, err)
		}
		k := releaseKey(e.Package, e.Version)
		if j, dup := seen[k]; dup {
			return fmt.Errorf("approvals %d and %d both approve %s@%s; keep one entry per release", j+1, i+1, e.Package, e.Version)
		}
		seen[k] = i
	}
	return nil
}

// Validate checks that e names a valid package and exact version, carries a
// SHA-512 in lowercase hex, a reason and an approver, and expires after it
// was created.
func (e Entry) Validate() error {
	if err := ValidatePackageName(e.Package); err != nil {
		return err
	}
	if !ValidVersion(e.Version) {
		return fmt.Errorf("version %q is not an exact semver version", e.Version)
	}
	if !ValidSHA512(e.SHA512) {
		return errors.New("sha512 must be the tarball's SHA-512 as 128 lowercase hex characters")
	}
	if err := checkText("reason", e.Reason, maxReasonLen, true); err != nil {
		return err
	}
	if err := checkText("approved_by", e.ApprovedBy, maxApprovedByLen, true); err != nil {
		return err
	}
	if err := checkText("reference", e.Reference, maxReferenceLen, false); err != nil {
		return err
	}
	if e.CreatedAt.IsZero() {
		return errors.New("created_at is required")
	}
	if e.ExpiresAt.IsZero() {
		return errors.New("expires_at is required")
	}
	if !e.ExpiresAt.After(e.CreatedAt) {
		return errors.New("expires_at must be after created_at")
	}
	return nil
}

// Expired reports whether e no longer approves anything at now. An approval
// still holds at the instant it expires, as a local approval does.
func (e Entry) Expired(now time.Time) bool {
	return now.After(e.ExpiresAt)
}

// Marshal returns f as it is written to disk: indented by two spaces, its
// entries sorted by package, version precedence and digest, and ending with
// a newline, so that the same approvals always give the same bytes and a
// change to one entry shows as a small diff. It refuses an invalid file.
func (f *File) Marshal() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	out := File{SchemaVersion: f.SchemaVersion, Approvals: slices.Clone(f.Approvals)}
	if out.Approvals == nil {
		out.Approvals = []Entry{}
	}
	slices.SortFunc(out.Approvals, compareEntries)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Find returns the entry that approves pkg@version.
func (f *File) Find(pkg, version string) (Entry, bool) {
	for _, e := range f.Approvals {
		if e.Package == pkg && e.Version == version {
			return e, true
		}
	}
	return Entry{}, false
}

// Put adds e, or replaces the entry that approves the same release, and
// returns the entry it replaced.
func (f *File) Put(e Entry) (old Entry, replaced bool) {
	for i, cur := range f.Approvals {
		if cur.Package == e.Package && cur.Version == e.Version {
			f.Approvals[i] = e
			return cur, true
		}
	}
	f.Approvals = append(f.Approvals, e)
	return Entry{}, false
}

// Remove deletes the entry that approves pkg@version and returns it.
func (f *File) Remove(pkg, version string) (Entry, bool) {
	for i, cur := range f.Approvals {
		if cur.Package == pkg && cur.Version == version {
			f.Approvals = slices.Delete(f.Approvals, i, i+1)
			return cur, true
		}
	}
	return Entry{}, false
}

func releaseKey(pkg, version string) string {
	return pkg + "@" + version
}

func compareEntries(a, b Entry) int {
	if c := strings.Compare(a.Package, b.Package); c != 0 {
		return c
	}
	if c := compareVersions(a.Version, b.Version); c != 0 {
		return c
	}
	if c := strings.Compare(a.Version, b.Version); c != 0 {
		return c
	}
	return strings.Compare(a.SHA512, b.SHA512)
}

// checkStructure walks the JSON tokens of data and checks that it is one
// object with only the keys of the schema, each given once and spelled
// exactly, whose approvals value is an array of objects with only the keys
// of an entry. encoding/json alone would match keys without regard to case
// and keep the last of two equal keys, so a reviewer could read one value
// while douse applied another.
func checkStructure(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := expectDelim(dec, '{', "the file must hold a JSON object"); err != nil {
		return err
	}
	seen := make(map[string]bool, len(fileKeys))
	for dec.More() {
		key, err := objectKey(dec, fileKeys, seen, "")
		if err != nil {
			return err
		}
		if key == "approvals" {
			if err := checkEntries(dec); err != nil {
				return err
			}
			continue
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	if err := expectDelim(dec, '}', "the JSON object is not closed"); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("content follows the JSON object")
	}
	return nil
}

func checkEntries(dec *json.Decoder) error {
	if err := expectDelim(dec, '[', "approvals must be a JSON array"); err != nil {
		return err
	}
	for i := 1; dec.More(); i++ {
		if err := expectDelim(dec, '{', fmt.Sprintf("approval %d must be a JSON object", i)); err != nil {
			return err
		}
		seen := make(map[string]bool, len(entryKeys))
		where := fmt.Sprintf("approval %d: ", i)
		for dec.More() {
			if _, err := objectKey(dec, entryKeys, seen, where); err != nil {
				return err
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
		}
		if err := expectDelim(dec, '}', where+"the JSON object is not closed"); err != nil {
			return err
		}
	}
	return expectDelim(dec, ']', "approvals array is not closed")
}

func expectDelim(dec *json.Decoder, want json.Delim, msg string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return errors.New(msg)
	}
	return nil
}

func objectKey(dec *json.Decoder, allowed []string, seen map[string]bool, where string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("%sexpected an object key", where)
	}
	if !slices.Contains(allowed, key) {
		return "", fmt.Errorf("%sunknown key %q", where, key)
	}
	if seen[key] {
		return "", fmt.Errorf("%skey %q is given twice", where, key)
	}
	seen[key] = true
	return key, nil
}

// checkNoUnicodeEscapes refuses \u escapes, which let a file spell a value
// differently from how a reviewer reads it. Marshal writes none: it refuses
// the control and format characters that encoding/json escapes this way.
// data is valid JSON, so every backslash starts an escape inside a string.
func checkNoUnicodeEscapes(data []byte) error {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		if i+1 < len(data) && data[i+1] == 'u' {
			return errors.New(`a \u escape is not allowed; write the character itself`)
		}
		i++
	}
	return nil
}

// checkText checks a free-text field: present when required, at most max
// bytes, without white space at either end, and without control, format or
// line separator characters, which could hide or reorder text in a review
// or a terminal.
func checkText(field, s string, max int, required bool) error {
	if s == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(s) > max {
		return fmt.Errorf("%s is %d bytes, more than the %d allowed", field, len(s), max)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("%s must not start or end with white space", field)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return fmt.Errorf("%s contains the character %U, which is not allowed", field, r)
		}
	}
	return nil
}

// ValidatePackageName checks an npm package name: unscoped, or @scope/name,
// at most 214 bytes, with each part made of the characters npm keeps
// unescaped in a URL and not starting with a dot or an underscore. Names
// with capital letters, which only older packages have, are accepted.
func ValidatePackageName(name string) error {
	if name == "" {
		return errors.New("package is required")
	}
	if len(name) > maxPackageLen {
		return fmt.Errorf("package name is %d bytes, more than the %d npm allows", len(name), maxPackageLen)
	}
	parts := []string{name}
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, base, found := strings.Cut(rest, "/")
		if !found {
			return fmt.Errorf("scoped package name %q must have the form @scope/name", name)
		}
		parts = []string{scope, base}
	}
	for _, p := range parts {
		if !validNamePart(p) {
			return fmt.Errorf("package name %q is not a valid npm package name", name)
		}
	}
	return nil
}

func validNamePart(p string) bool {
	if p == "" || p[0] == '.' || p[0] == '_' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~!*'()", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// ValidSHA512 reports whether s is a SHA-512 digest as 128 lowercase hex
// characters, the form douse records and prints.
func ValidSHA512(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// NormalizeSHA512 returns the lowercase hex form of a SHA-512 digest given
// as hex in either case or as a lockfile integrity value (sha512-<base64>).
func NormalizeSHA512(s string) (string, error) {
	s = strings.TrimSpace(s)
	if b64, ok := strings.CutPrefix(s, "sha512-"); ok {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 64 {
			return "", fmt.Errorf("%q is not a SHA-512 integrity value", s)
		}
		return hex.EncodeToString(raw), nil
	}
	if lower := strings.ToLower(s); ValidSHA512(lower) {
		return lower, nil
	}
	return "", fmt.Errorf("%q is not a SHA-512 digest (128 hex characters or sha512-<base64>)", s)
}

// semver is a parsed SemVer 2.0.0 version.
type semver struct {
	major, minor, patch uint64
	pre                 []string
}

// ValidVersion reports whether v is an exact SemVer 2.0.0 version, as npm
// records it: no range, no leading "v" or "=", and no white space.
func ValidVersion(v string) bool {
	_, ok := parseSemver(v)
	return ok
}

func parseSemver(v string) (semver, bool) {
	if v == "" || len(v) > maxVersionLen {
		return semver{}, false
	}
	rest, build, hasBuild := strings.Cut(v, "+")
	if hasBuild && !validIdentifiers(build, false) {
		return semver{}, false
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	if hasPre && !validIdentifiers(pre, true) {
		return semver{}, false
	}
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return semver{}, false
	}
	var out semver
	for i, n := range nums {
		if !validNumeric(n) {
			return semver{}, false
		}
		x, err := strconv.ParseUint(n, 10, 64)
		if err != nil {
			return semver{}, false
		}
		switch i {
		case 0:
			out.major = x
		case 1:
			out.minor = x
		default:
			out.patch = x
		}
	}
	if hasPre {
		out.pre = strings.Split(pre, ".")
	}
	return out, true
}

// validIdentifiers checks dot-separated prerelease or build identifiers:
// each non-empty and made of ASCII letters, digits and hyphens, and, for a
// prerelease, numeric ones without leading zeros.
func validIdentifiers(s string, prerelease bool) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		numeric := true
		for i := 0; i < len(id); i++ {
			c := id[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				numeric = false
			default:
				return false
			}
		}
		if prerelease && numeric && !validNumeric(id) {
			return false
		}
	}
	return true
}

// validNumeric checks a numeric identifier: digits only, without a leading
// zero unless it is zero.
func validNumeric(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// compareVersions orders two versions by SemVer precedence. A version that
// does not parse sorts after every one that does.
func compareVersions(a, b string) int {
	va, okA := parseSemver(a)
	vb, okB := parseSemver(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return 1
	case !okB:
		return -1
	}
	for _, d := range [][2]uint64{{va.major, vb.major}, {va.minor, vb.minor}, {va.patch, vb.patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(va.pre) == 0 && len(vb.pre) == 0:
		return 0
	case len(va.pre) == 0:
		return 1
	case len(vb.pre) == 0:
		return -1
	}
	for i := 0; i < len(va.pre) && i < len(vb.pre); i++ {
		if c := compareIdentifiers(va.pre[i], vb.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(va.pre) < len(vb.pre):
		return -1
	case len(va.pre) > len(vb.pre):
		return 1
	}
	return 0
}

func compareIdentifiers(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		}
		return 0
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}
