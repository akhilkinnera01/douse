package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
)

const approvalsUsage = `usage:
  douse approvals add (<pkg>@<ver> | <review-id>) --reason "..." [--sha512 <hex>] [--ttl 90d | --expires YYYY-MM-DD] [--by name] [--reference URL] [--replace] [--file douse-approvals.json] [--data-dir ~/.douse]
  douse approvals list [--ref <git-ref>] [--file douse-approvals.json] [--json]
  douse approvals revoke (<pkg>@<ver> | <review-id>) [--file douse-approvals.json]`

// defaultApprovalTTL is how long a project approval lasts unless --ttl or
// --expires says otherwise.
const defaultApprovalTTL = "90d"

const approvalsFileFlagUsage = "project approvals file (default: douse-approvals.json at the root of the git repository)"

func runApprovals(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(approvalsUsage)
	}
	switch args[0] {
	case "add":
		return runApprovalsAdd(args[1:], stdout, stderr)
	case "list":
		return runApprovalsList(args[1:], stdout, stderr)
	case "revoke":
		return runApprovalsRevoke(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, approvalsUsage)
		return nil
	default:
		return fmt.Errorf("unknown approvals command %q\n%s", args[0], approvalsUsage)
	}
}

func runApprovalsAdd(args []string, stdout, stderr io.Writer) error {
	defaultDataDir, err := store.DefaultDir()
	if err != nil {
		defaultDataDir = ".douse"
	}
	flags := flag.NewFlagSet("approvals add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	sha512Flag := flags.String("sha512", "", "SHA-512 of the reviewed tarball, as hex or as an npm integrity string (default: the digest douse recorded for the release)")
	reason := flags.String("reason", "", "why the release is approved (required)")
	by := flags.String("by", "", "who reviewed and approved the release (default: git user.name, else the current user)")
	ttl := flags.String("ttl", defaultApprovalTTL, "how long the approval lasts, in days (90d) or as a duration (2160h)")
	expires := flags.String("expires", "", "when the approval expires, as a date (2027-03-01, at 00:00 UTC) or an RFC 3339 time, in place of --ttl")
	reference := flags.String("reference", "", "optional ticket or review that the approval comes from")
	replace := flags.Bool("replace", false, "replace an approval of another SHA-512 for the same release")
	file := flags.String("file", "", approvalsFileFlagUsage)
	dataDir := flags.String("data-dir", defaultDataDir, "data directory to resolve a review ID or a recorded SHA-512 from")

	pos, err := parseInterspersedFlags(flags, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New(approvalsUsage)
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("douse approvals add: --reason is required: say what was reviewed and why the release is safe")
	}
	set := setFlags(flags)
	if set["ttl"] && set["expires"] {
		return errors.New("douse approvals add: pass --ttl or --expires, not both")
	}

	now := time.Now().UTC().Truncate(time.Second)
	expiresAt, err := approvalExpiry(now, *ttl, *expires)
	if err != nil {
		return err
	}

	// The local store is opened only to resolve a review ID or a recorded
	// digest, so that approving a given digest leaves the data directory as
	// it is.
	var st *store.Store
	openStore := func() (*store.Store, error) {
		if st != nil {
			return st, nil
		}
		opened, err := store.New(*dataDir)
		if err != nil {
			return nil, err
		}
		st = opened
		return st, nil
	}
	spec := strings.TrimSpace(pos[0])
	var pkg, ver string
	reviewID := model.IsReviewID(spec)
	if reviewID {
		s, err := openStore()
		if err != nil {
			return err
		}
		events, err := s.QueryAudit(0)
		if err != nil {
			return err
		}
		var found bool
		if pkg, ver, found, err = lookupPackageByReviewID(s, events, spec); err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no recorded decision matching review ID %s in %s", spec, *dataDir)
		}
	} else if pkg, ver, err = parsePkgVersion(spec); err != nil {
		return err
	}

	digest := ""
	resolvedFromStore := false
	if strings.TrimSpace(*sha512Flag) != "" {
		if digest, err = approvals.NormalizeSHA512(*sha512Flag); err != nil {
			return fmt.Errorf("--sha512: %w", err)
		}
	} else {
		s, err := openStore()
		if err != nil {
			return err
		}
		if digest, err = resolveRecordedSHA512(s, pkg, ver, *dataDir); err != nil {
			return err
		}
		resolvedFromStore = true
	}
	if reviewID && !model.MatchReviewID(pkg, ver, digest, spec) {
		return fmt.Errorf("review ID %s does not name %s@%s with SHA-512 %s; pass the reviewed digest with --sha512", spec, pkg, ver, approvalDigest(digest))
	}

	path, err := approvalsFilePath(*file)
	if err != nil {
		return err
	}
	f, err := readApprovalsFile(path)
	if err != nil {
		return err
	}
	if f == nil {
		f = &approvals.File{SchemaVersion: approvals.SchemaVersion}
	}
	approver := strings.TrimSpace(*by)
	if approver == "" {
		approver = defaultApprover()
	}
	entry := approvals.Entry{
		Package:    pkg,
		Version:    ver,
		SHA512:     digest,
		Reason:     strings.TrimSpace(*reason),
		ApprovedBy: approver,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		Reference:  strings.TrimSpace(*reference),
	}
	if err := entry.Validate(); err != nil {
		return fmt.Errorf("douse approvals add: %w", err)
	}
	if cur, ok := f.Find(pkg, ver); ok && cur.SHA512 != digest && !*replace {
		return fmt.Errorf("%s already approves %s@%s with SHA-512 %s; a version's tarball does not change on the registry, so check where SHA-512 %s comes from, and pass --replace to approve it instead",
			path, pkg, ver, approvalDigest(cur.SHA512), approvalDigest(digest))
	}
	_, renewed := f.Put(entry)
	if err := writeApprovalsFile(path, f); err != nil {
		return err
	}

	if resolvedFromStore {
		fmt.Fprintf(stdout, "Resolved recorded SHA-512 for %s@%s from %s (%s)\n", pkg, ver, *dataDir, shortExplainHash(digest))
	}
	verb := "Approved"
	if renewed {
		verb = "Updated the approval of"
	}
	fmt.Fprintf(stdout, "%s %s@%s in %s (review_id=%s, sha512=%s, by=%s, expires=%s)\n",
		verb, pkg, ver, path, model.ReviewID(pkg, ver, digest), digest, approver, expiresAt.Format(time.RFC3339))
	fmt.Fprintln(stdout, "Commit the file in a change of its own: checks honor the approval once that change is on the revision they trust.")
	return nil
}

func runApprovalsList(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("approvals list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	ref := flags.String("ref", "", "list the file at this git revision instead of the working tree")
	file := flags.String("file", "", approvalsFileFlagUsage)
	jsonOut := flags.Bool("json", false, "output JSON")
	pos, err := parseInterspersedFlags(flags, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New(approvalsUsage)
	}

	var (
		f      *approvals.File
		source string
	)
	if *ref != "" {
		loc, err := locateApprovals(".", *file)
		if err != nil {
			return err
		}
		var src approvals.Source
		if f, src, err = readApprovalsAt(loc, *ref); err != nil {
			return err
		}
		source = src.String()
	} else {
		if source, err = approvalsFilePath(*file); err != nil {
			return err
		}
		if f, err = readApprovalsFile(source); err != nil {
			return err
		}
	}

	now := time.Now().UTC()
	type listedApproval struct {
		approvals.Entry
		ReviewID string `json:"review_id"`
		Expired  bool   `json:"expired"`
	}
	list := struct {
		Source    string           `json:"source"`
		Found     bool             `json:"found"`
		Approvals []listedApproval `json:"approvals"`
	}{Source: source, Found: f != nil, Approvals: []listedApproval{}}
	if f != nil {
		for _, e := range f.Approvals {
			list.Approvals = append(list.Approvals, listedApproval{Entry: e, ReviewID: model.ReviewID(e.Package, e.Version, e.SHA512), Expired: e.Expired(now)})
		}
	}
	if *jsonOut {
		return writePrettyJSON(stdout, list)
	}
	if !list.Found {
		fmt.Fprintf(stdout, "No project approvals: there is no %s\n", source)
		return nil
	}
	fmt.Fprintf(stdout, "%s: %d approval(s)\n", source, len(list.Approvals))
	for _, a := range list.Approvals {
		state := "expires"
		if a.Expired {
			state = "EXPIRED"
		}
		fmt.Fprintf(stdout, "  %s@%s [%s] sha512=%s by %s, %s %s: %s", a.Package, a.Version, a.ReviewID, approvalDigest(a.SHA512),
			a.ApprovedBy, state, a.ExpiresAt.UTC().Format(time.RFC3339), a.Reason)
		if a.Reference != "" {
			fmt.Fprintf(stdout, " (%s)", a.Reference)
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func runApprovalsRevoke(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("approvals revoke", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", approvalsFileFlagUsage)
	pos, err := parseInterspersedFlags(flags, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New(approvalsUsage)
	}
	path, err := approvalsFilePath(*file)
	if err != nil {
		return err
	}
	f, err := readApprovalsFile(path)
	if err != nil {
		return err
	}
	spec := strings.TrimSpace(pos[0])
	var pkg, ver string
	if model.IsReviewID(spec) {
		if f != nil {
			for _, e := range f.Approvals {
				if model.MatchReviewID(e.Package, e.Version, e.SHA512, spec) {
					pkg, ver = e.Package, e.Version
					break
				}
			}
		}
		if pkg == "" {
			return fmt.Errorf("%s holds no approval with review ID %s", path, spec)
		}
	} else if pkg, ver, err = parsePkgVersion(spec); err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%s holds no approval of %s@%s: the file does not exist", path, pkg, ver)
	}
	removed, ok := f.Remove(pkg, ver)
	if !ok {
		return fmt.Errorf("%s holds no approval of %s@%s", path, pkg, ver)
	}
	if err := writeApprovalsFile(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Revoked the approval of %s@%s (sha512=%s) in %s\n", pkg, ver, removed.SHA512, path)
	fmt.Fprintln(stdout, "Commit the file: checks stop honoring the approval once that change is on the revision they trust.")
	return nil
}

// setFlags returns the names of the flags that the command line set.
func setFlags(flags *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

// approvalExpiry returns when an approval created at now expires: at the
// time --expires gives, or after the --ttl, which is a Go duration or a
// whole number of days such as 90d.
func approvalExpiry(now time.Time, ttl, expires string) (time.Time, error) {
	var at time.Time
	if expires = strings.TrimSpace(expires); expires != "" {
		var err error
		if at, err = time.Parse(time.DateOnly, expires); err != nil {
			if at, err = time.Parse(time.RFC3339, expires); err != nil {
				return time.Time{}, fmt.Errorf("--expires %q: give a date such as 2027-03-01 or an RFC 3339 time", expires)
			}
		}
		at = at.UTC()
	} else {
		d, err := parseApprovalTTL(ttl)
		if err != nil {
			return time.Time{}, err
		}
		at = now.Add(d)
	}
	if !at.After(now) {
		return time.Time{}, fmt.Errorf("the approval would expire at %s, which is not after now", at.Format(time.RFC3339))
	}
	return at, nil
}

func parseApprovalTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 || n > 36500 {
			return 0, fmt.Errorf("--ttl %q: give a whole number of days such as 90d, or a duration such as 2160h", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--ttl %q: give a whole number of days such as 90d, or a duration such as 2160h", s)
	}
	return d, nil
}

// defaultApprover names who approves a release when --by does not: the
// name git records for the user's commits, or else the current user.
func defaultApprover() string {
	if out, _, err := runGit(".", "config", "user.name"); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" {
			return name
		}
	}
	return currentUser()
}

// approvalsFilePath returns the project approvals file that the approvals
// commands read and write: file, or douse-approvals.json at the root of the
// git repository that holds the current directory, or in the current
// directory outside a repository.
func approvalsFilePath(file string) (string, error) {
	if file != "" {
		return file, nil
	}
	if out, _, err := runGit(".", "rev-parse", "--show-toplevel"); err == nil {
		if root := strings.TrimSpace(string(out)); root != "" {
			return filepath.Join(filepath.FromSlash(root), approvals.DefaultPath), nil
		}
	}
	return approvals.DefaultPath, nil
}

// readApprovalsFile reads the project approvals file at path on disk. A
// missing file holds no approvals, and nil is returned for it.
func readApprovalsFile(path string) (*approvals.File, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, approvals.MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	f, err := approvals.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// writeApprovalsFile replaces the file at path with f, written as
// approvals.File.Marshal writes it, so that a reader never sees part of it.
func writeApprovalsFile(path string, f *approvals.File) error {
	data, err := f.Marshal()
	if err != nil {
		return err
	}
	perm := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".douse-approvals-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	keep = true
	return nil
}

// approvalsLocation is a project approvals file in a git repository.
type approvalsLocation struct {
	// repoRoot is the root of the repository, with symlinks resolved.
	repoRoot string
	// relPath is the file's path from the root, with forward slashes.
	relPath string
	// diskPath is where the working tree keeps the file.
	diskPath string
}

// locateApprovals finds the project approvals file in the git repository
// that holds dir: file, a path relative to the current directory, or when
// file is empty douse-approvals.json at the root of the repository.
func locateApprovals(dir, file string) (approvalsLocation, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return approvalsLocation{}, err
	}
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolved
	}
	out, errOut, err := runGit(absDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return approvalsLocation{}, fmt.Errorf("project approvals are read from git, and %s is not in a git repository: %s", dir, gitMessage(errOut, err))
	}
	root := strings.TrimSpace(string(out))
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if file == "" {
		return approvalsLocation{repoRoot: root, relPath: approvals.DefaultPath, diskPath: filepath.Join(root, approvals.DefaultPath)}, nil
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return approvalsLocation{}, fmt.Errorf("resolve project approvals path %s: %w", file, err)
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		abs = filepath.Join(resolvedDir, filepath.Base(abs))
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return approvalsLocation{}, fmt.Errorf("compute repo-relative path for %s: %w", file, err)
	}
	rel = filepath.ToSlash(rel)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return approvalsLocation{}, fmt.Errorf("project approvals file %s is outside git repository %s", file, root)
	}
	return approvalsLocation{repoRoot: root, relPath: rel, diskPath: abs}, nil
}

// readApprovalsAt reads the project approvals file that the git revision rev
// holds. A revision without the file holds no approvals, and nil is
// returned for it. The file must be a regular file in the revision's tree,
// not a symlink or a submodule.
func readApprovalsAt(loc approvalsLocation, rev string) (*approvals.File, approvals.Source, error) {
	src := approvals.Source{Path: loc.relPath, Revision: rev}
	if err := validateGitRef(rev); err != nil {
		return nil, src, fmt.Errorf("approvals ref: %w", err)
	}
	out, errOut, err := runGit(loc.repoRoot, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return nil, src, fmt.Errorf("resolve git ref %q: %s", rev, gitMessage(errOut, err))
	}
	src.Commit = strings.TrimSpace(string(out))

	out, errOut, err = runGit(loc.repoRoot, "--literal-pathspecs", "ls-tree", "-z", "--full-tree", src.Commit, "--", loc.relPath)
	if err != nil {
		return nil, src, fmt.Errorf("look up %s: %s", src, gitMessage(errOut, err))
	}
	var mode, kind, object string
	for _, rec := range bytes.Split(out, []byte{0}) {
		meta, path, ok := bytes.Cut(rec, []byte{'\t'})
		if !ok || string(path) != loc.relPath {
			continue
		}
		fields := strings.Fields(string(meta))
		if len(fields) != 3 {
			return nil, src, fmt.Errorf("look up %s: unexpected git ls-tree output", src)
		}
		mode, kind, object = fields[0], fields[1], fields[2]
	}
	if object == "" {
		return nil, src, nil
	}
	if kind != "blob" || (mode != "100644" && mode != "100755") {
		return nil, src, fmt.Errorf("%s is not a regular file", src)
	}
	out, errOut, err = runGit(loc.repoRoot, "cat-file", "-s", object)
	if err != nil {
		return nil, src, fmt.Errorf("read %s: %s", src, gitMessage(errOut, err))
	}
	if size, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err != nil || size > approvals.MaxFileBytes {
		return nil, src, fmt.Errorf("%s is larger than the %d bytes allowed", src, approvals.MaxFileBytes)
	}
	data, errOut, err := runGit(loc.repoRoot, "cat-file", "blob", object)
	if err != nil {
		return nil, src, fmt.Errorf("read %s: %s", src, gitMessage(errOut, err))
	}
	f, err := approvals.Parse(data)
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	return f, src, nil
}

// approvalDigest abbreviates a SHA-512 as the reasons that name project
// approvals do.
func approvalDigest(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func gitMessage(stderr string, err error) string {
	if msg := strings.TrimSpace(stderr); msg != "" {
		return msg
	}
	return err.Error()
}
