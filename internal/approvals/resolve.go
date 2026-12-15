package approvals

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// Source says where a copy of the project approvals file was read from.
type Source struct {
	// Path is the file's path: as given for a file on disk, relative to the
	// repository root for a file read from a git revision.
	Path string
	// Revision is the git revision the file was read at, as given, such as
	// origin/main. It is empty for a file on disk.
	Revision string
	// Commit is the full hash of the commit that Revision resolved to.
	Commit string
}

// String names the source for reasons and reports: the path, and for a git
// revision the revision and its abbreviated commit, as in
// "douse-approvals.json at origin/main (1a2b3c4d5e6f)".
func (s Source) String() string {
	if s.Revision == "" {
		return s.Path
	}
	if s.Commit == "" {
		return s.Path + " at " + s.Revision
	}
	return fmt.Sprintf("%s at %s (%s)", s.Path, s.Revision, shortHash(s.Commit))
}

// Project holds the project approvals that a check honors, read from a
// trusted source, and, for reporting only, the entries of an untrusted copy
// of the file that the trusted source does not hold.
type Project struct {
	trusted   Source
	found     bool
	entries   map[string]Entry
	untrusted Source
	pending   map[string]Entry
}

// NewProject returns the approvals of trusted, read from src. A nil trusted
// means that src holds no approvals file, which approves nothing.
//
// untrusted, when not nil, is a copy of the file that may not approve
// anything, read from untrustedSrc: the working tree, or the head of the
// change under review. Each of its entries that trusted does not hold as it
// is, field for field, is pending: it is reported where it names a release
// that is checked, and listed in Summary, but never honored. A change can
// therefore not approve its own dependencies, nor extend or renew an
// approval; what it adds applies once it is part of the trusted source.
func NewProject(trusted *File, src Source, untrusted *File, untrustedSrc Source) *Project {
	p := &Project{trusted: src, found: trusted != nil, entries: map[string]Entry{}}
	if trusted != nil {
		for _, e := range trusted.Approvals {
			p.entries[releaseKey(e.Package, e.Version)] = e
		}
	}
	if untrusted != nil {
		p.untrusted = untrustedSrc
		for _, e := range untrusted.Approvals {
			k := releaseKey(e.Package, e.Version)
			if cur, ok := p.entries[k]; ok && sameEntry(cur, e) {
				continue
			}
			if p.pending == nil {
				p.pending = map[string]Entry{}
			}
			p.pending[k] = e
		}
	}
	return p
}

func sameEntry(a, b Entry) bool {
	return a.Package == b.Package && a.Version == b.Version && a.SHA512 == b.SHA512 &&
		a.Reason == b.Reason && a.ApprovedBy == b.ApprovedBy && a.Reference == b.Reference &&
		a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

// Source returns where the trusted approvals were read from.
func (p *Project) Source() Source { return p.trusted }

// Lookup returns the project approval that covers pkg@version with digest
// sha512 at now, as the record the policy engine takes, or nil and the
// reasons why none covers it: an entry that has expired or approves another
// digest, or one that only the untrusted copy holds. An empty sha512 means
// that no digest is pinned for the tarball, as for a lockfile entry without
// an integrity hash, and then nothing covers it. The reasons are added to
// the reason of the release's own decision, so they do not repeat its name.
func (p *Project) Lookup(pkg, version, sha512 string, now time.Time) (*model.ApprovalRecord, []string) {
	if p == nil {
		return nil, nil
	}
	k := releaseKey(pkg, version)
	var notes []string
	if e, ok := p.entries[k]; ok {
		switch {
		case sha512 == "":
			notes = append(notes, fmt.Sprintf("the project approval in %s needs this tarball's SHA-512, and none is pinned for it", p.trusted))
		case e.SHA512 != sha512:
			notes = append(notes, fmt.Sprintf("the project approval in %s approves SHA-512 %s, not this tarball's %s", p.trusted, shortHash(e.SHA512), shortHash(sha512)))
		case e.Expired(now):
			notes = append(notes, fmt.Sprintf("the project approval in %s expired at %s", p.trusted, e.ExpiresAt.UTC().Format(time.RFC3339)))
		default:
			exp := e.ExpiresAt
			return &model.ApprovalRecord{
				Package:    e.Package,
				Version:    e.Version,
				SHA512:     e.SHA512,
				ApprovedBy: e.ApprovedBy,
				Reason:     e.Reason,
				ApprovedAt: e.CreatedAt,
				ExpiresAt:  &exp,
				Source:     p.trusted.String(),
			}, nil
		}
	}
	if e, ok := p.pending[k]; ok {
		notes = append(notes, fmt.Sprintf("the project approval of SHA-512 %s in %s is not honored until it is in %s", shortHash(e.SHA512), p.untrusted, p.trusted))
	}
	return nil, notes
}

// Summary describes the project approvals a check used.
type Summary struct {
	// Source names where the trusted approvals were read from, and Path is
	// the file's path there.
	Source string `json:"source"`
	Path   string `json:"path"`
	// Found is false when the trusted source holds no approvals file.
	Found bool `json:"found"`
	// Entries counts the trusted entries, and Expired those of them that
	// have expired.
	Entries int `json:"entries"`
	Expired int `json:"expired"`
	// PendingSource names the untrusted copy, and Pending lists its entries
	// that the trusted source does not hold, sorted.
	PendingSource string  `json:"pending_source,omitempty"`
	Pending       []Entry `json:"pending,omitempty"`
}

// Summary describes p at now.
func (p *Project) Summary(now time.Time) Summary {
	s := Summary{Source: p.trusted.String(), Path: p.trusted.Path, Found: p.found, Entries: len(p.entries)}
	for _, e := range p.entries {
		if e.Expired(now) {
			s.Expired++
		}
	}
	if len(p.pending) > 0 {
		s.PendingSource = p.untrusted.String()
		for _, e := range p.pending {
			s.Pending = append(s.Pending, e)
		}
		slices.SortFunc(s.Pending, compareEntries)
	}
	return s
}

// LocalLookup returns the approval in the workstation's own ledger for
// pkg@version, or nil when there is none.
type LocalLookup func(pkg, version string) (*model.ApprovalRecord, error)

// Resolver finds the approval that covers an exact release. An approval in
// the local ledger comes first, as it did before project approvals existed,
// then a project approval. Neither can lift a blocklist match or an OSV
// malware advisory: the policy engine refuses those first.
type Resolver struct {
	Local   LocalLookup
	Project *Project
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

// Resolution is the approval to give the policy engine for a release, and
// notes on the project approvals that name the release but do not cover it.
type Resolution struct {
	// Approval is the approval that covers the release. When none does, it
	// is the local approval of the release, if there is one, which the
	// policy engine then refuses itself, as it did before project approvals
	// existed.
	Approval *model.ApprovalRecord
	// Notes says why project approvals for the release do not cover it.
	Notes []string
}

// Resolve returns the approval for pkg@version with digest sha512. The
// error is the local ledger's.
func (r Resolver) Resolve(pkg, version, sha512 string) (Resolution, error) {
	now := r.now()
	var local *model.ApprovalRecord
	if r.Local != nil {
		var err error
		if local, err = r.Local(pkg, version); err != nil {
			return Resolution{}, err
		}
		if Covers(local, pkg, version, sha512, now) {
			return Resolution{Approval: local}, nil
		}
	}
	rec, notes := r.Project.Lookup(pkg, version, sha512, now)
	if rec == nil {
		rec = local
	}
	return Resolution{Approval: rec, Notes: notes}, nil
}

// Covering returns the approval that covers pkg@version with digest sha512,
// or nil. A local ledger that cannot be read counts as approving nothing.
func (r Resolver) Covering(pkg, version, sha512 string) *model.ApprovalRecord {
	res, err := r.Resolve(pkg, version, sha512)
	if err != nil || !Covers(res.Approval, pkg, version, sha512, r.now()) {
		return nil
	}
	return res.Approval
}

// Approves reports whether an approval covers pkg@version with digest
// sha512. A local ledger that cannot be read counts as approving nothing.
func (r Resolver) Approves(pkg, version, sha512 string) bool {
	return r.Covering(pkg, version, sha512) != nil
}

// ApprovesProject reports whether a project approval covers pkg@version
// with digest sha512, leaving the local ledger aside.
func (r Resolver) ApprovesProject(pkg, version, sha512 string) bool {
	rec, _ := r.Project.Lookup(pkg, version, sha512, r.now())
	return rec != nil
}

func (r Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Covers reports whether rec approves pkg@version with digest sha512 at
// now: the check the policy engine makes before it honors an approval.
func Covers(rec *model.ApprovalRecord, pkg, version, sha512 string, now time.Time) bool {
	return rec != nil && sha512 != "" && rec.SHA512 == sha512 && !rec.IsExpired(now) &&
		(rec.Package == "" || rec.Package == pkg) && (rec.Version == "" || rec.Version == version)
}

// NotesFor returns the notes to add to the reason of a decision: none for
// a release that is allowed on the fast lane or by an approval, the notes
// of res otherwise, and, for a release that a project approval covers but
// that is quarantined anyway, by the blocklist, an OSV malware advisory or
// a lockfile integrity finding, a note that the approval does not lift it.
func (res Resolution) NotesFor(decision model.DecisionKind) []string {
	switch decision {
	case model.DecisionAllowFastLane, model.DecisionAllowApproved:
		return nil
	}
	notes := slices.Clone(res.Notes)
	if decision == model.DecisionQuarantine && res.Approval != nil && res.Approval.Source != "" {
		notes = append(notes, fmt.Sprintf("the project approval of this digest in %s does not lift this finding", res.Approval.Source))
	}
	return notes
}

// WithNotes returns reason followed by notes, separated as the policy
// engine separates the parts of a reason.
func WithNotes(reason string, notes []string) string {
	if len(notes) == 0 {
		return reason
	}
	if reason == "" {
		return strings.Join(notes, "; ")
	}
	return reason + "; " + strings.Join(notes, "; ")
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
