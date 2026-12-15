package lockdiff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// approvalSource is where the test project approvals claim to come from.
var approvalSource = approvals.Source{Path: approvals.DefaultPath, Revision: "origin/main", Commit: "0123456789abcdef0123456789abcdef01234567"}

const approvalSourceName = "douse-approvals.json at origin/main (0123456789ab)"

var approvalNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func approvalEntry(pkg, version, sha512Hex string) approvals.Entry {
	return approvals.Entry{
		Package:    pkg,
		Version:    version,
		SHA512:     sha512Hex,
		Reason:     "Reviewed the postinstall script",
		ApprovedBy: "alice",
		CreatedAt:  approvalNow.Add(-24 * time.Hour),
		ExpiresAt:  approvalNow.Add(89 * 24 * time.Hour),
	}
}

// approvalsOf returns the approvals of trusted, read from approvalSource,
// with untrusted, when not nil, as the copy of the change under review.
func approvalsOf(trusted, untrusted []approvals.Entry) *approvals.Project {
	var head *approvals.File
	if untrusted != nil {
		head = &approvals.File{SchemaVersion: approvals.SchemaVersion, Approvals: untrusted}
	}
	return approvals.NewProject(&approvals.File{SchemaVersion: approvals.SchemaVersion, Approvals: trusted}, approvalSource,
		head, approvals.Source{Path: approvals.DefaultPath})
}

// hookRegistry serves hook-lib 1.0.0, 1.0.1, which adds a postinstall
// script, and a tampered 1.0.1 at another address.
type hookRegistry struct {
	url              string
	base, head, swap Entry
}

func newHookRegistry(t *testing.T) *hookRegistry {
	t.Helper()
	v1, v1SRI := makeTarball(t, "hook-lib", "1.0.0", map[string]string{
		"index.js": `exports.pad = (s) => " " + s;`,
	}, nil)
	v2, v2SRI := makeTarball(t, "hook-lib", "1.0.1", map[string]string{
		"index.js": `exports.pad = (s) => " " + s;`,
		"setup.js": `console.log("hook-lib ready");`,
	}, map[string]string{"postinstall": "node setup.js"})
	swapped, swappedSRI := makeTarball(t, "hook-lib", "1.0.1", map[string]string{
		"index.js": `exports.pad = (s) => " " + s;`,
		"setup.js": `console.log("hook-lib ready, again");`,
	}, map[string]string{"postinstall": "node setup.js"})
	tarballs := map[string][]byte{
		"/hook-lib/-/hook-lib-1.0.0.tgz": v1,
		"/hook-lib/-/hook-lib-1.0.1.tgz": v2,
		"/mirror/hook-lib-1.0.1.tgz":     swapped,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := tarballs[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	entry := func(path, version, sri string, script bool) Entry {
		return Entry{Package: "hook-lib", Version: version, Resolved: srv.URL + path, Integrity: sri, SHA512: ParseIntegritySHA512(sri), HasInstallScript: script}
	}
	return &hookRegistry{
		url:  srv.URL,
		base: entry("/hook-lib/-/hook-lib-1.0.0.tgz", "1.0.0", v1SRI, false),
		head: entry("/hook-lib/-/hook-lib-1.0.1.tgz", "1.0.1", v2SRI, true),
		swap: entry("/mirror/hook-lib-1.0.1.tgz", "1.0.1", swappedSRI, true),
	}
}

func (r *hookRegistry) evaluate(t *testing.T, base, head []Entry, opts Options) *Report {
	t.Helper()
	opts.RegistryURL = r.url
	if opts.Profile == "" {
		opts.Profile = policy.ProfileBalanced
	}
	opts.Now = func() time.Time { return approvalNow }
	rep, err := Evaluate(context.Background(), Lockfile{Entries: base}, Lockfile{Entries: head}, opts)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(rep.Items) != 1 {
		t.Fatalf("expected one changed release, got %+v", rep.Items)
	}
	return rep
}

func TestProjectApprovalAllowsTheApprovedTarball(t *testing.T) {
	reg := newHookRegistry(t)
	base, head := []Entry{reg.base}, []Entry{reg.head}

	rep := reg.evaluate(t, base, head, Options{})
	if rep.Passed || rep.Items[0].Decision != model.DecisionQuarantine {
		t.Fatalf("without an approval, the added install script must be quarantined, got %+v", rep.Items[0])
	}
	if rep.ProjectApprovals != nil {
		t.Fatalf("no approvals were read, got a summary %+v", rep.ProjectApprovals)
	}

	project := approvalsOf([]approvals.Entry{approvalEntry("hook-lib", "1.0.1", reg.head.SHA512)}, nil)
	rep = reg.evaluate(t, base, head, Options{Approvals: project, CompareProfile: policy.ProfileStrict})
	it := rep.Items[0]
	if !rep.Passed || it.Decision != model.DecisionAllowApproved {
		t.Fatalf("expected the approved tarball to be allowed, got %+v", it)
	}
	wantReason := "approved by alice via SHA-512 override (" + reg.head.SHA512[:12] + ") from project approvals in " +
		approvalSourceName + ", expires 2027-03-13T12:00:00Z"
	if it.Reason != wantReason {
		t.Fatalf("reason:\n got %q\nwant %q", it.Reason, wantReason)
	}
	if it.ApprovalSource != approvalSourceName {
		t.Fatalf("approval source: got %q", it.ApprovalSource)
	}
	if it.CompareDecision != model.DecisionAllowApproved || it.CompareReason != wantReason {
		t.Fatalf("the strict profile must honor the same approval, got %s %q", it.CompareDecision, it.CompareReason)
	}
	if rep.PolicyComparison != nil && len(rep.PolicyComparison.NewlyQuarantined) != 0 {
		t.Fatalf("expected no release newly quarantined by the strict profile, got %+v", rep.PolicyComparison)
	}
	want := approvals.Summary{Source: approvalSourceName, Path: approvals.DefaultPath, Found: true, Entries: 1}
	if rep.ProjectApprovals == nil || rep.ProjectApprovals.Source != want.Source || rep.ProjectApprovals.Path != want.Path ||
		!rep.ProjectApprovals.Found || rep.ProjectApprovals.Entries != 1 || rep.ProjectApprovals.Expired != 0 || len(rep.ProjectApprovals.Pending) != 0 {
		t.Fatalf("summary: got %+v, want %+v", rep.ProjectApprovals, want)
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"approval_source":"` + approvalSourceName + `"`, `"project_approvals":{"source":"` + approvalSourceName + `"`} {
		if !strings.Contains(string(raw), s) {
			t.Fatalf("expected %s in the JSON report, got %s", s, raw)
		}
	}
}

func TestProjectApprovalThatDoesNotCoverTheTarball(t *testing.T) {
	reg := newHookRegistry(t)
	other := approvalEntry("hook-lib", "1.0.1", reg.swap.SHA512)
	expired := approvalEntry("hook-lib", "1.0.1", reg.head.SHA512)
	expired.CreatedAt = approvalNow.Add(-91 * 24 * time.Hour)
	expired.ExpiresAt = approvalNow.Add(-time.Hour)
	exact := approvalEntry("hook-lib", "1.0.1", reg.head.SHA512)

	cases := []struct {
		name    string
		project *approvals.Project
		note    string
	}{
		{
			name:    "another digest",
			project: approvalsOf([]approvals.Entry{other}, nil),
			note:    "the project approval in " + approvalSourceName + " approves SHA-512 " + reg.swap.SHA512[:12] + ", not this tarball's " + reg.head.SHA512[:12],
		},
		{
			name:    "expired",
			project: approvalsOf([]approvals.Entry{expired}, nil),
			note:    "the project approval in " + approvalSourceName + " expired at 2026-12-14T11:00:00Z",
		},
		{
			name:    "only in the change under review",
			project: approvalsOf(nil, []approvals.Entry{exact}),
			note:    "the project approval of SHA-512 " + reg.head.SHA512[:12] + " in douse-approvals.json is not honored until it is in " + approvalSourceName,
		},
		{
			name: "renewed only in the change under review",
			project: func() *approvals.Project {
				renewed := expired
				renewed.ExpiresAt = approvalNow.Add(30 * 24 * time.Hour)
				return approvalsOf([]approvals.Entry{expired}, []approvals.Entry{renewed})
			}(),
			note: "the project approval in " + approvalSourceName + " expired at 2026-12-14T11:00:00Z; the project approval of SHA-512 " +
				reg.head.SHA512[:12] + " in douse-approvals.json is not honored until it is in " + approvalSourceName,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := reg.evaluate(t, []Entry{reg.base}, []Entry{reg.head}, Options{Approvals: tc.project})
			it := rep.Items[0]
			if rep.Passed || it.Decision != model.DecisionQuarantine {
				t.Fatalf("expected a quarantine, got %+v", it)
			}
			if !strings.HasSuffix(it.Reason, "; "+tc.note) {
				t.Fatalf("expected the reason to end with the note %q, got %q", tc.note, it.Reason)
			}
			if it.ApprovalSource != "" {
				t.Fatalf("no approval allowed the release, got approval source %q", it.ApprovalSource)
			}
		})
	}
}

// newMalwareOSV serves OSV's batch and single queries, and flags flagged as
// malicious.
func newMalwareOSV(t *testing.T, flagged string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type query struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Version string `json:"version"`
		}
		type vuln struct {
			ID string `json:"id"`
		}
		vulnsOf := func(q query) []vuln {
			if q.Package.Name+"@"+q.Version == flagged {
				return []vuln{{ID: "MAL-2026-0091"}}
			}
			return []vuln{}
		}
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []query `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			type result struct {
				Vulns []vuln `json:"vulns"`
			}
			out := struct {
				Results []result `json:"results"`
			}{Results: make([]result, len(req.Queries))}
			for i, q := range req.Queries {
				out.Results[i].Vulns = vulnsOf(q)
			}
			_ = json.NewEncoder(w).Encode(out)
		case "/v1/query":
			var q query
			_ = json.NewDecoder(r.Body).Decode(&q)
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": vulnsOf(q)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestProjectApprovalDoesNotLiftMalware(t *testing.T) {
	reg := newHookRegistry(t)
	project := approvalsOf([]approvals.Entry{approvalEntry("hook-lib", "1.0.1", reg.head.SHA512)}, nil)
	client := osv.NewClient(osv.Options{BaseURL: newMalwareOSV(t, "hook-lib@1.0.1")})

	rep := reg.evaluate(t, []Entry{reg.base}, []Entry{reg.head}, Options{Approvals: project, OSVClient: client})
	it := rep.Items[0]
	if rep.Passed || it.Decision != model.DecisionQuarantine {
		t.Fatalf("an approval must not allow a release with a malware advisory, got %+v", it)
	}
	if !strings.Contains(it.Reason, "OSV malware advisory MAL-2026-0091") {
		t.Fatalf("expected the malware advisory in the reason, got %q", it.Reason)
	}
	note := "the project approval of this digest in " + approvalSourceName + " does not lift this finding"
	if !strings.HasSuffix(it.Reason, "; "+note) {
		t.Fatalf("expected the reason to end with %q, got %q", note, it.Reason)
	}
	md := ToMarkdown("test", rep)
	if !strings.Contains(md, "**OSV malware advisory**") || strings.Contains(md, "douse approvals add") {
		t.Fatalf("a release with a malware advisory must not be offered an approval:\n%s", md)
	}
}

func TestProjectApprovalDoesNotLiftLockfileFindings(t *testing.T) {
	reg := newHookRegistry(t)

	// The head lockfile swaps the tarball of a version the base already
	// pins. An approval of the swapped tarball does not make that safe: the
	// version npm installed before is no longer what the lockfile installs.
	project := approvalsOf([]approvals.Entry{approvalEntry("hook-lib", "1.0.1", reg.swap.SHA512)}, nil)
	rep := reg.evaluate(t, []Entry{reg.head}, []Entry{reg.swap}, Options{Approvals: project})
	it := rep.Items[0]
	if it.Change.Kind != ChangeIntegrityMutation || rep.Passed || it.Decision != model.DecisionQuarantine {
		t.Fatalf("expected the integrity mutation to stay quarantined, got %+v", it)
	}
	if !strings.HasPrefix(it.Reason, "integrity digest or resolved URL changed for existing version hook-lib@1.0.1") {
		t.Fatalf("expected the integrity finding first, got %q", it.Reason)
	}
	note := "the project approval of this digest in " + approvalSourceName + " does not lift this finding"
	if !strings.HasSuffix(it.Reason, "; "+note) {
		t.Fatalf("expected the reason to end with %q, got %q", note, it.Reason)
	}
	if strings.Contains(ToMarkdown("test", rep), "douse approvals add") {
		t.Fatal("an integrity mutation must not be offered an approval")
	}

	// A head lockfile entry that pins no digest cannot be matched to an
	// approval, even of the very tarball the registry serves.
	unpinned := reg.head
	unpinned.Integrity, unpinned.SHA512 = "", ""
	project = approvalsOf([]approvals.Entry{approvalEntry("hook-lib", "1.0.1", reg.head.SHA512)}, nil)
	rep = reg.evaluate(t, []Entry{reg.base}, []Entry{unpinned}, Options{Approvals: project})
	it = rep.Items[0]
	if !it.Change.MissingIntegrity || rep.Passed || it.Decision == model.DecisionAllowApproved {
		t.Fatalf("expected a release without a pinned digest not to be approved, got %+v", it)
	}
	note = "the project approval in " + approvalSourceName + " needs this tarball's SHA-512, and none is pinned for it"
	if !strings.HasSuffix(it.Reason, "; "+note) {
		t.Fatalf("expected the reason to end with %q, got %q", note, it.Reason)
	}
}

func TestOfflineProjectApproval(t *testing.T) {
	const registry = "https://registry.npmjs.org"
	hook := Entry{Package: "hook-adder", Version: "1.0.0", Resolved: registry + "/hook-adder/-/hook-adder-1.0.0.tgz",
		Integrity: fakeSRI("hook-adder"), SHA512: ParseIntegritySHA512(fakeSRI("hook-adder")), HasInstallScript: true}
	plainOld := Entry{Package: "plain", Version: "2.0.0", Resolved: registry + "/plain/-/plain-2.0.0.tgz",
		Integrity: fakeSRI("plain-2.0.0"), SHA512: ParseIntegritySHA512(fakeSRI("plain-2.0.0"))}
	plainNew := Entry{Package: "plain", Version: "2.1.0", Resolved: registry + "/plain/-/plain-2.1.0.tgz",
		Integrity: fakeSRI("plain-2.1.0"), SHA512: ParseIntegritySHA512(fakeSRI("plain-2.1.0"))}
	git := Entry{Package: "git-dep", Version: "1.0.0", Resolved: "git+https://example.com/owner/git-dep.git"}

	evaluate := func(t *testing.T, project *approvals.Project, engine *policy.Engine) map[string]ItemResult {
		t.Helper()
		rep, err := Evaluate(context.Background(), Lockfile{Entries: []Entry{plainOld}}, Lockfile{Entries: []Entry{hook, plainNew, git}}, Options{
			Offline:        true,
			Profile:        policy.ProfileBalanced,
			CompareProfile: policy.ProfileStrict,
			Engine:         engine,
			Approvals:      project,
			Now:            func() time.Time { return approvalNow },
		})
		if err != nil {
			t.Fatalf("Evaluate offline: %v", err)
		}
		items := map[string]ItemResult{}
		for _, it := range rep.Items {
			items[it.Change.Package] = it
		}
		return items
	}

	items := evaluate(t, nil, nil)
	if items["hook-adder"].Decision != model.DecisionQuarantine || items["plain"].Decision != model.DecisionAllowFastLane {
		t.Fatalf("without approvals: got hook-adder %s, plain %s", items["hook-adder"].Decision, items["plain"].Decision)
	}

	project := approvalsOf([]approvals.Entry{
		approvalEntry("hook-adder", "1.0.0", hook.SHA512),
		approvalEntry("plain", "2.1.0", plainNew.SHA512),
		approvalEntry("git-dep", "1.0.0", strings.Repeat("ab", 64)),
	}, nil)
	items = evaluate(t, project, nil)
	for _, pkg := range []string{"hook-adder", "plain"} {
		it := items[pkg]
		want := policy.ApprovedReason(&model.ApprovalRecord{ApprovedBy: "alice", Source: approvalSourceName, ExpiresAt: ptrTime(approvalNow.Add(89 * 24 * time.Hour))}, it.Change.NextSHA512)
		if it.Decision != model.DecisionAllowApproved || it.Reason != want || it.ApprovalSource != approvalSourceName {
			t.Fatalf("%s: expected the approved lockfile digest to be allowed offline, got %s %q (source %q)", pkg, it.Decision, it.Reason, it.ApprovalSource)
		}
		if it.CompareDecision != model.DecisionAllowApproved || it.CompareReason != want {
			t.Fatalf("%s: expected the strict profile to honor the same approval, got %s %q", pkg, it.CompareDecision, it.CompareReason)
		}
	}
	if it := items["git-dep"]; it.Decision != model.DecisionQuarantine ||
		!strings.HasSuffix(it.Reason, "; the project approval in "+approvalSourceName+" needs this tarball's SHA-512, and none is pinned for it") {
		t.Fatalf("a release from outside the registry must stay quarantined, got %s %q", it.Decision, it.Reason)
	}

	// The blocklist wins over an approval, offline as online.
	blockOpts, err := policy.OptionsForProfile(policy.ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	blockOpts.BlockedPackages = []string{"hook-adder"}
	blockOpts.Now = func() time.Time { return approvalNow }
	items = evaluate(t, project, policy.NewEngine(blockOpts))
	if it := items["hook-adder"]; it.Decision != model.DecisionQuarantine ||
		!strings.HasSuffix(it.Reason, "; the project approval of this digest in "+approvalSourceName+" does not lift this finding") {
		t.Fatalf("a blocklisted release must stay quarantined, got %s %q", it.Decision, it.Reason)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestProjectApprovalsInMarkdown(t *testing.T) {
	const registry = "https://registry.npmjs.org"
	hook := Entry{Package: "hook-adder", Version: "1.0.0", Resolved: registry + "/hook-adder/-/hook-adder-1.0.0.tgz",
		Integrity: fakeSRI("hook-adder"), SHA512: ParseIntegritySHA512(fakeSRI("hook-adder")), HasInstallScript: true}
	other := Entry{Package: "other-hook", Version: "3.0.0", Resolved: registry + "/other-hook/-/other-hook-3.0.0.tgz",
		Integrity: fakeSRI("other-hook"), SHA512: ParseIntegritySHA512(fakeSRI("other-hook")), HasInstallScript: true}

	stale := approvalEntry("left-pad", "1.3.0", strings.Repeat("cd", 64))
	stale.ExpiresAt = approvalNow.Add(-time.Hour)
	added := approvalEntry("hook-adder", "1.0.0", hook.SHA512)
	added.ApprovedBy = "mallory <!--"
	added.Reason = "Looks fine | trust me <b>really</b>"
	added.Reference = "https://example.com/review/1"
	project := approvalsOf([]approvals.Entry{stale}, []approvals.Entry{stale, added})

	rep, err := Evaluate(context.Background(), Lockfile{}, Lockfile{Entries: []Entry{hook, other}}, Options{
		Offline:   true,
		Profile:   policy.ProfileBalanced,
		Approvals: project,
		Now:       func() time.Time { return approvalNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed {
		t.Fatal("an approval that only the change under review holds must not pass the check")
	}
	md := ToMarkdown("test", rep)
	for _, want := range []string{
		"### Project Approvals\n\nHonored from `" + approvalSourceName + "`: 1 approval(s), 1 expired.\n",
		"This change adds or changes 1 approval(s) in `douse-approvals.json`. Review them: they apply only once they are on `" + approvalSourceName + "`.",
		"| `hook-adder@1.0.0` | `" + hook.SHA512[:12] + "` | `mallory <!--` | 2027-03-13T12:00:00Z | `Looks fine \\| trust me <b>really</b>` (`https://example.com/review/1`) |",
		"- `hook-adder@1.0.0`: this change approves it in `douse-approvals.json`, which applies once that approval is on `" + approvalSourceName +
			"`: merge the approval on its own, then re-run this check.",
		"- `other-hook@3.0.0`: review the change; if expected, approve it for the project in its own reviewed change: `douse approvals add other-hook@3.0.0 --sha512 " +
			other.SHA512 + " --reason \"...\"`.",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected %q in the report:\n%s", want, md)
		}
	}

	// A file outside the default path is named in the suggested command.
	moved := approvals.NewProject(nil, approvals.Source{Path: "config/approvals.json", Revision: "origin/main"}, nil, approvals.Source{})
	rep, err = Evaluate(context.Background(), Lockfile{}, Lockfile{Entries: []Entry{other}}, Options{
		Offline: true, Profile: policy.ProfileBalanced, Approvals: moved, Now: func() time.Time { return approvalNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	md = ToMarkdown("test", rep)
	if strings.Contains(md, "### Project Approvals") {
		t.Fatalf("a check whose trusted revision has no approvals file and that adds none must not show the section:\n%s", md)
	}
	if !strings.Contains(md, "--reason \"...\" --file config/approvals.json`.") {
		t.Fatalf("expected the suggested command to name the file:\n%s", md)
	}
}

func TestReportNamesThePolicyFile(t *testing.T) {
	src := policy.Source{Path: "policy`s/douse-policy.json", SHA256: strings.Repeat("0f", 32)}
	opts := policy.DefaultOptions()
	opts.Source = &src
	rep, err := Evaluate(context.Background(), Lockfile{}, Lockfile{}, Options{
		Offline: true, Profile: policy.ProfileBalanced, Engine: policy.NewEngine(opts),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Policy == nil || *rep.Policy != src {
		t.Fatalf("report policy = %+v, want %+v", rep.Policy, src)
	}
	if md, want := ToMarkdown("test", rep), "Policy: `policy's/douse-policy.json` · sha256: `"+src.SHA256+"`  \n"; !strings.Contains(md, want) {
		t.Fatalf("expected %q in the report:\n%s", want, md)
	}
	raw, err := json.Marshal(rep)
	if err != nil || !strings.Contains(string(raw), `"policy":{"path":"policy`+"`"+`s/douse-policy.json","sha256":"`+src.SHA256+`"}`) {
		t.Fatalf("JSON report does not name the policy file (%v): %s", err, raw)
	}

	rep, err = Evaluate(context.Background(), Lockfile{}, Lockfile{}, Options{
		Offline: true, Profile: policy.ProfileBalanced, Engine: policy.NewEngine(policy.DefaultOptions()),
	})
	if err != nil || rep.Policy != nil || strings.Contains(ToMarkdown("test", rep), "Policy:") {
		t.Fatalf("a check without a policy file must name none: %v, %+v", err, rep.Policy)
	}
	if raw, _ := json.Marshal(rep); strings.Contains(string(raw), `"policy"`) {
		t.Fatalf("JSON report names a policy file it did not read: %s", raw)
	}
}
