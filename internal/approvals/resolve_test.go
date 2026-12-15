package approvals

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

var (
	trustedSrc   = Source{Path: DefaultPath, Revision: "origin/main", Commit: "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"}
	untrustedSrc = Source{Path: DefaultPath}
	beforeExpiry = created.Add(24 * time.Hour)
)

func fileOf(entries ...Entry) *File {
	return &File{SchemaVersion: SchemaVersion, Approvals: entries}
}

func TestSourceString(t *testing.T) {
	cases := []struct {
		src  Source
		want string
	}{
		{Source{Path: "douse-approvals.json"}, "douse-approvals.json"},
		{Source{Path: "ci/approvals.json", Revision: "origin/main"}, "ci/approvals.json at origin/main"},
		{trustedSrc, "douse-approvals.json at origin/main (1a2b3c4d5e6f)"},
		{Source{Path: "douse-approvals.json", Revision: "HEAD", Commit: "abc12"}, "douse-approvals.json at HEAD (abc12)"},
	}
	for _, tc := range cases {
		if got := tc.src.String(); got != tc.want {
			t.Fatalf("%+v.String() = %q, want %q", tc.src, got, tc.want)
		}
	}
}

func TestLookupHonorsOnlyAnExactCurrentTrustedEntry(t *testing.T) {
	e := testEntry("pkg", "1.0.0")
	p := NewProject(fileOf(e, testEntry("other", "2.0.0")), trustedSrc, nil, Source{})

	rec, notes := p.Lookup("pkg", "1.0.0", e.SHA512, beforeExpiry)
	if rec == nil || len(notes) != 0 {
		t.Fatalf("Lookup = %+v, %v; want the approval", rec, notes)
	}
	if rec.Package != "pkg" || rec.Version != "1.0.0" || rec.SHA512 != e.SHA512 || rec.ApprovedBy != "alice" ||
		rec.Reason != e.Reason || !rec.ApprovedAt.Equal(created) || rec.ExpiresAt == nil || !rec.ExpiresAt.Equal(expires) ||
		rec.Source != "douse-approvals.json at origin/main (1a2b3c4d5e6f)" {
		t.Fatalf("record = %+v", rec)
	}
	// The record is a copy: changing it changes nothing in the project.
	*rec.ExpiresAt = created
	if again, _ := p.Lookup("pkg", "1.0.0", e.SHA512, beforeExpiry); again == nil || !again.ExpiresAt.Equal(expires) {
		t.Fatal("Lookup shares the expiry with its caller")
	}
	// It still holds at the instant it expires, as a local approval does.
	if rec, _ := p.Lookup("pkg", "1.0.0", e.SHA512, expires); rec == nil {
		t.Fatal("approval refused at its expiry instant")
	}

	cases := []struct {
		name, pkg, version, sha string
		now                     time.Time
		note                    string
	}{
		{"expired", "pkg", "1.0.0", e.SHA512, expires.Add(time.Second),
			"the project approval in douse-approvals.json at origin/main (1a2b3c4d5e6f) expired at 2027-03-14T10:00:00Z"},
		{"another digest", "pkg", "1.0.0", digestOf("republished"), beforeExpiry,
			"the project approval in douse-approvals.json at origin/main (1a2b3c4d5e6f) approves SHA-512 " + e.SHA512[:12] + ", not this tarball's " + digestOf("republished")[:12]},
		{"unverified digest", "pkg", "1.0.0", "", beforeExpiry,
			"the project approval in douse-approvals.json at origin/main (1a2b3c4d5e6f) needs this tarball's SHA-512, and none is pinned for it"},
		{"another version", "pkg", "1.0.1", e.SHA512, beforeExpiry, ""},
		{"another package", "pkg2", "1.0.0", e.SHA512, beforeExpiry, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, notes := p.Lookup(tc.pkg, tc.version, tc.sha, tc.now)
			if rec != nil {
				t.Fatalf("Lookup = %+v, want no approval", rec)
			}
			var want []string
			if tc.note != "" {
				want = []string{tc.note}
			}
			if !slices.Equal(notes, want) {
				t.Fatalf("notes = %q, want %q", notes, want)
			}
		})
	}
}

// A copy of the file that is not trusted, such as the one in a pull
// request, never approves anything: what it adds or changes is reported as
// pending, and an entry it removes or shortens still holds as the trusted
// source has it.
func TestUntrustedCopyNeverApproves(t *testing.T) {
	kept := testEntry("kept", "1.0.0")
	removed := testEntry("removed", "1.0.0")
	extended := testEntry("extended", "1.0.0")
	expired := testEntry("expired", "1.0.0")
	expired.ExpiresAt = created.Add(time.Hour)

	added := testEntry("evil", "1.0.1")
	extendedHead := extended
	extendedHead.ExpiresAt = extended.ExpiresAt.Add(365 * 24 * time.Hour)
	renewedHead := expired
	renewedHead.ExpiresAt = expires
	redigested := kept
	redigested.Package, redigested.SHA512 = "redigested", digestOf("other tarball")
	redigestedTrusted := testEntry("redigested", "1.0.0")

	trusted := fileOf(kept, removed, extended, expired, redigestedTrusted)
	head := fileOf(kept, extendedHead, renewedHead, added, redigested)
	p := NewProject(trusted, trustedSrc, head, untrustedSrc)
	now := beforeExpiry

	if rec, notes := p.Lookup("kept", "1.0.0", kept.SHA512, now); rec == nil || len(notes) != 0 {
		t.Fatalf("unchanged entry: %+v, %q", rec, notes)
	}
	if rec, _ := p.Lookup("removed", "1.0.0", removed.SHA512, now); rec == nil {
		t.Fatal("an entry the untrusted copy removes stopped holding")
	}

	pending := "the project approval of SHA-512 " + added.SHA512[:12] + " in douse-approvals.json is not honored until it is in douse-approvals.json at origin/main (1a2b3c4d5e6f)"
	if rec, notes := p.Lookup("evil", "1.0.1", added.SHA512, now); rec != nil || !slices.Equal(notes, []string{pending}) {
		t.Fatalf("self-approval: %+v, %q", rec, notes)
	}

	rec, notes := p.Lookup("extended", "1.0.0", extended.SHA512, extended.ExpiresAt.Add(time.Hour))
	if rec != nil || len(notes) != 2 || !strings.Contains(notes[0], "expired at 2027-03-14T10:00:00Z") || !strings.Contains(notes[1], "is not honored until") {
		t.Fatalf("extension in the untrusted copy: %+v, %q", rec, notes)
	}
	if rec, _ := p.Lookup("extended", "1.0.0", extended.SHA512, now); rec == nil || !rec.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatalf("extended entry before its trusted expiry: %+v", rec)
	}
	if rec, notes := p.Lookup("expired", "1.0.0", expired.SHA512, now); rec != nil || len(notes) != 2 {
		t.Fatalf("renewal in the untrusted copy: %+v, %q", rec, notes)
	}
	if rec, notes := p.Lookup("redigested", "1.0.0", redigested.SHA512, now); rec != nil || len(notes) != 2 ||
		!strings.Contains(notes[0], "approves SHA-512 "+redigestedTrusted.SHA512[:12]) || !strings.Contains(notes[1], "of SHA-512 "+redigested.SHA512[:12]+" in") {
		t.Fatalf("digest changed in the untrusted copy: %+v, %q", rec, notes)
	}

	sum := p.Summary(now)
	if sum.Source != trustedSrc.String() || sum.Path != DefaultPath || !sum.Found || sum.Entries != 5 || sum.Expired != 1 || sum.PendingSource != "douse-approvals.json" {
		t.Fatalf("Summary = %+v", sum)
	}
	var names []string
	for _, e := range sum.Pending {
		names = append(names, e.Package)
	}
	if want := []string{"evil", "expired", "extended", "redigested"}; !slices.Equal(names, want) {
		t.Fatalf("pending = %v, want %v", names, want)
	}
}

func TestNoTrustedFileApprovesNothing(t *testing.T) {
	added := testEntry("evil", "1.0.1")
	p := NewProject(nil, trustedSrc, fileOf(added), untrustedSrc)
	if rec, notes := p.Lookup("evil", "1.0.1", added.SHA512, beforeExpiry); rec != nil || len(notes) != 1 {
		t.Fatalf("Lookup = %+v, %q", rec, notes)
	}
	if sum := p.Summary(beforeExpiry); sum.Found || sum.Entries != 0 || len(sum.Pending) != 1 {
		t.Fatalf("Summary = %+v", sum)
	}
	var none *Project
	if rec, notes := none.Lookup("evil", "1.0.1", added.SHA512, beforeExpiry); rec != nil || notes != nil {
		t.Fatalf("nil project: %+v, %q", rec, notes)
	}
}

func TestResolverPrefersTheLocalLedger(t *testing.T) {
	e := testEntry("pkg", "1.0.0")
	project := NewProject(fileOf(e), trustedSrc, nil, Source{})
	now := func() time.Time { return beforeExpiry }
	localExpiry := beforeExpiry.Add(-time.Minute)
	ledger := map[string]*model.ApprovalRecord{}
	lookup := func(pkg, version string) (*model.ApprovalRecord, error) {
		if pkg == "broken" {
			return nil, errors.New("approvals.json: permission denied")
		}
		return ledger[pkg+"@"+version], nil
	}
	r := Resolver{Local: lookup, Project: project, Now: now}

	// Without a local approval, the project approval covers the release.
	res, err := r.Resolve("pkg", "1.0.0", e.SHA512)
	if err != nil || res.Approval == nil || res.Approval.Source == "" {
		t.Fatalf("Resolve = %+v, %v", res, err)
	}

	// A local approval that covers the release comes first, unchanged.
	local := &model.ApprovalRecord{Package: "pkg", Version: "1.0.0", SHA512: e.SHA512, ApprovedBy: "bob"}
	ledger["pkg@1.0.0"] = local
	if res, err := r.Resolve("pkg", "1.0.0", e.SHA512); err != nil || res.Approval != local || len(res.Notes) != 0 {
		t.Fatalf("Resolve with a local approval = %+v, %v", res, err)
	}

	// One that has expired or names another digest does not, and the
	// project approval still can.
	ledger["pkg@1.0.0"] = &model.ApprovalRecord{Package: "pkg", Version: "1.0.0", SHA512: e.SHA512, ExpiresAt: &localExpiry}
	if res, _ := r.Resolve("pkg", "1.0.0", e.SHA512); res.Approval == nil || res.Approval.Source == "" {
		t.Fatalf("expired local approval hid the project approval: %+v", res)
	}
	mismatched := &model.ApprovalRecord{Package: "pkg", Version: "1.0.0", SHA512: digestOf("other")}
	ledger["pkg@1.0.0"] = mismatched
	if res, _ := r.Resolve("pkg", "1.0.0", e.SHA512); res.Approval == nil || res.Approval.Source == "" {
		t.Fatalf("mismatched local approval hid the project approval: %+v", res)
	}

	// When nothing covers the release, the engine gets the local approval
	// as before, and refuses it itself.
	if res, _ := r.Resolve("pkg", "1.0.0", digestOf("third")); res.Approval != mismatched || len(res.Notes) != 1 {
		t.Fatalf("Resolve without a covering approval = %+v", res)
	}
	if r.Approves("pkg", "1.0.0", digestOf("third")) || r.Covering("pkg", "1.0.0", digestOf("third")) != nil {
		t.Fatal("a local approval of another digest was counted")
	}
	if rec := r.Covering("pkg", "1.0.0", e.SHA512); rec == nil || rec.Source == "" {
		t.Fatalf("Covering = %+v, want the project approval", rec)
	}

	// A local approval covers a release the project does not approve.
	other := &model.ApprovalRecord{Package: "solo", Version: "2.0.0", SHA512: digestOf("solo")}
	ledger["solo@2.0.0"] = other
	if !r.Approves("solo", "2.0.0", other.SHA512) || r.ApprovesProject("solo", "2.0.0", other.SHA512) {
		t.Fatal("Approves and ApprovesProject disagree on a local approval")
	}
	if !r.ApprovesProject("pkg", "1.0.0", e.SHA512) {
		t.Fatal("ApprovesProject missed the project approval")
	}
	if r.Approves("pkg", "1.0.0", "") {
		t.Fatal("an unverified digest was approved")
	}

	// A ledger that cannot be read is an error for Resolve and no approval
	// for Approves.
	if _, err := r.Resolve("broken", "1.0.0", e.SHA512); err == nil {
		t.Fatal("Resolve hid the ledger error")
	}
	if r.Approves("broken", "1.0.0", e.SHA512) {
		t.Fatal("Approves counted an unreadable ledger as an approval")
	}

	// Without a project or a ledger, nothing is approved.
	if res, err := (Resolver{}).Resolve("pkg", "1.0.0", e.SHA512); err != nil || res.Approval != nil || res.Notes != nil {
		t.Fatalf("empty resolver: %+v, %v", res, err)
	}
}

// The record Lookup returns passes the policy engine's own check, so the
// engine allows what the resolver says is covered and nothing else.
func TestProjectApprovalAllowsThroughThePolicyEngine(t *testing.T) {
	e := testEntry("native-fast", "2.0.0")
	p := NewProject(fileOf(e), trustedSrc, nil, Source{})
	opts := policy.DefaultOptions()
	opts.Now = func() time.Time { return beforeExpiry }
	engine := policy.NewEngine(opts)
	next := model.Fingerprint{Package: e.Package, Version: e.Version, SHA512: e.SHA512, HasBindingGyp: true, Capabilities: model.CapPhantomGyp | model.CapInstallHook}
	delta := model.DeltaReport{Added: next.Capabilities}

	rec, _ := p.Lookup(e.Package, e.Version, e.SHA512, beforeExpiry)
	if !Covers(rec, e.Package, e.Version, e.SHA512, beforeExpiry) {
		t.Fatal("Covers refused the record Lookup returned")
	}
	dec := engine.Evaluate(delta, next, nil, rec, nil)
	if dec.Decision != model.DecisionAllowApproved || dec.ApprovalSource != trustedSrc.String() ||
		!strings.HasSuffix(dec.Reason, "from project approvals in douse-approvals.json at origin/main (1a2b3c4d5e6f), expires 2027-03-14T10:00:00Z") {
		t.Fatalf("engine: %s %q (%q)", dec.Decision, dec.Reason, dec.ApprovalSource)
	}

	malware := delta
	malware.MalwareAdvisories = []string{"MAL-2026-1234"}
	malware.OSVStatus = model.OSVAnswered
	dec = engine.Evaluate(malware, next, nil, rec, nil)
	res := Resolution{Approval: rec}
	notes := res.NotesFor(dec.Decision)
	if dec.Decision != model.DecisionQuarantine || !slices.Equal(notes, []string{"the project approval of this digest in douse-approvals.json at origin/main (1a2b3c4d5e6f) does not lift this finding"}) {
		t.Fatalf("malware with a project approval: %s %q, notes %q", dec.Decision, dec.Reason, notes)
	}
}

func TestNotesFor(t *testing.T) {
	res := Resolution{Notes: []string{"expired"}}
	for _, d := range []model.DecisionKind{model.DecisionAllowFastLane, model.DecisionAllowApproved} {
		if notes := res.NotesFor(d); notes != nil {
			t.Fatalf("NotesFor(%s) = %q", d, notes)
		}
	}
	for _, d := range []model.DecisionKind{model.DecisionAllowWarn, model.DecisionQuarantine} {
		if notes := res.NotesFor(d); !slices.Equal(notes, []string{"expired"}) {
			t.Fatalf("NotesFor(%s) = %q", d, notes)
		}
	}
	// A local approval adds no note: the forensic lines already say what
	// an approval cannot lift.
	local := Resolution{Approval: &model.ApprovalRecord{SHA512: "x"}}
	if notes := local.NotesFor(model.DecisionQuarantine); len(notes) != 0 {
		t.Fatalf("local approval note: %q", notes)
	}
	if got := WithNotes("install hook introduced", []string{"a", "b"}); got != "install hook introduced; a; b" {
		t.Fatalf("WithNotes = %q", got)
	}
	if got := WithNotes("", []string{"a"}); got != "a" {
		t.Fatalf("WithNotes empty reason = %q", got)
	}
	if got := WithNotes("reason", nil); got != "reason" {
		t.Fatalf("WithNotes without notes = %q", got)
	}
}
