package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

func expectStanding(t *testing.T, label string, got RecordedVerdict, want VerdictStanding, why string) {
	t.Helper()
	if got.Standing != want {
		t.Fatalf("%s: standing %q (%s), want %q", label, got.Standing, got.Why, want)
	}
	if why != "" && !strings.Contains(got.Why, why) {
		t.Fatalf("%s: why %q, want it to mention %q", label, got.Why, why)
	}
	if want == VerdictCurrent && got.Why != "" {
		t.Fatalf("%s: a current verdict needs no explanation, got %q", label, got.Why)
	}
}

// The verdicts that requests through Douse record speak for a later run only
// under the same settings, with OSV's answer when that run asks OSV, and
// until something on record refuses the bytes.
func TestRecordedVerdictFollowsSettingsAndAdvisories(t *testing.T) {
	f := newVerdictFixture(t, "standing-demo")
	balanced := f.server(t, policy.ProfileBalanced, true, nil)
	verdict := func(srv *Server) RecordedVerdict { return srv.RecordedVerdict(f.pkg, f.version, f.sha512Hex) }

	expectStanding(t, "before any request", verdict(balanced), VerdictNone, "never judged")

	if code := f.fetch(t, balanced); code != http.StatusOK {
		t.Fatalf("cold fetch status %d", code)
	}
	got := verdict(balanced)
	expectStanding(t, "same settings", got, VerdictCurrent, "")
	if got.State != model.TrustAdmitted || got.DecidedAt.IsZero() {
		t.Fatalf("unexpected verdict details %+v", got)
	}
	expectStanding(t, "upper-case digest", balanced.RecordedVerdict(f.pkg, f.version, strings.ToUpper(f.sha512Hex)), VerdictCurrent, "")
	expectStanding(t, "other bytes", balanced.RecordedVerdict(f.pkg, f.version, strings.Repeat("0", 128)), VerdictNone, "other bytes")
	expectStanding(t, "no digest", balanced.RecordedVerdict(f.pkg, f.version, ""), VerdictNone, "no SHA-512")
	expectStanding(t, "other version", balanced.RecordedVerdict(f.pkg, "2.0.0", f.sha512Hex), VerdictNone, "never judged")

	strict := f.server(t, policy.ProfileStrict, true, nil)
	expectStanding(t, "another profile", verdict(strict), VerdictStale, "another policy")
	failOpen := f.server(t, policy.ProfileBalanced, true, nil, func(c *Config) { c.FailMode = FailOpen })
	expectStanding(t, "another fail mode", verdict(failOpen), VerdictStale, "another policy")
	undated := f.server(t, policy.ProfileBalanced, true, nil, func(c *Config) { c.AllowMissingPublishTimestamps = true })
	expectStanding(t, "missing publish times allowed", verdict(undated), VerdictStale, "another policy")
	blocking := f.server(t, policy.ProfileBalanced, true, func(o *policy.Options) {
		o.BlockedPackages = []string{f.pkg}
	})
	expectStanding(t, "blocklisted", verdict(blocking), VerdictRefused, "blocklist")

	// A verdict reached with OSV's answer speaks for a run without OSV, but
	// not the other way round.
	noOSV := f.server(t, policy.ProfileBalanced, false, nil)
	expectStanding(t, "run without OSV", verdict(noOSV), VerdictCurrent, "")
	if code := f.fetch(t, noOSV); code != http.StatusOK {
		t.Fatalf("fetch without OSV status %d", code)
	}
	expectStanding(t, "verdict without OSV, run without OSV", verdict(noOSV), VerdictCurrent, "")
	expectStanding(t, "verdict without OSV, run with OSV", verdict(balanced), VerdictStale, "without an answer from OSV")

	// OSV flags the version: the next request through Douse refuses it and
	// the record refuses the bytes for every later run, with or without OSV,
	// also after a restart.
	f.osvMalware.Store(true)
	flagged := f.server(t, policy.ProfileBalanced, true, nil)
	if code := f.fetch(t, flagged); code == http.StatusOK {
		t.Fatal("a version OSV flags as malware was served")
	}
	for name, srv := range map[string]*Server{
		"same run":                 flagged,
		"later run":                f.server(t, policy.ProfileBalanced, true, nil),
		"later run without OSV":    f.server(t, policy.ProfileBalanced, false, nil),
		"later run, other profile": f.server(t, policy.ProfileStrict, false, nil),
	} {
		expectStanding(t, name, verdict(srv), VerdictRefused, "MAL-2026-0001")
	}
}

// RecordedVerdict reads the record as it stands: each trust state, approval
// and missing piece of the settings gives its own standing.
func TestRecordedVerdictReadsEachRecord(t *testing.T) {
	f := newVerdictFixture(t, "record-demo")
	srv := f.server(t, policy.ProfileBalanced, true, nil)
	st := srv.cfg.Store
	sha := strings.Repeat("cd", 64)
	otherSHA := strings.Repeat("ef", 64)
	now := time.Now().UTC()
	past := now.Add(-time.Hour)

	type approval struct {
		sha     string
		expires *time.Time
	}
	cases := []struct {
		name     string
		rec      func(*model.DecisionRecord)
		approval *approval
		want     VerdictStanding
		why      string
	}{
		{name: "admitted under these settings", want: VerdictCurrent},
		{name: "warned under these settings", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustWarned, 0 }, want: VerdictCurrent},
		{name: "approved, approval stands", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustApproved, 0 }, approval: &approval{sha: sha}, want: VerdictCurrent},
		{name: "approved, approval gone", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustApproved, 0 }, want: VerdictStale, why: "approval it rested on"},
		{name: "approved, approval expired", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustApproved, 0 }, approval: &approval{sha: sha, expires: &past}, want: VerdictStale, why: "approval it rested on"},
		{name: "approved, approval of other bytes", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustApproved, 0 }, approval: &approval{sha: otherSHA}, want: VerdictStale, why: "approval it rested on"},
		{name: "approved over a quarantine, approval gone", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.Quarantined = model.TrustApproved, 0, true
		}, want: VerdictStale, why: "previously quarantined; the approval"},
		{name: "approved over a quarantine under other settings, approval gone", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.Quarantined, r.PolicyDigest = model.TrustApproved, 0, true, "other"
		}, want: VerdictStale, why: "previously quarantined; the approval"},
		{name: "quarantined", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustQuarantined, 0 }, want: VerdictRefused, why: "quarantined"},
		{name: "quarantined with older analyzer", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.AnalyzerVersion = model.TrustQuarantined, 0, capability.AnalyzerVersion-1
		}, want: VerdictStale, why: fmt.Sprintf("analyzer revision %d", capability.AnalyzerVersion-1)},
		{name: "quarantined under other settings", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.PolicyDigest = model.TrustQuarantined, 0, "other"
		}, want: VerdictStale, why: "quarantined under other settings"},
		{name: "quarantined without recorded settings", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.PolicyDigest = model.TrustQuarantined, 0, ""
		}, want: VerdictStale, why: "quarantined without recorded settings"},
		{name: "quarantined, approved since", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustQuarantined, 0 }, approval: &approval{sha: sha}, want: VerdictStale, why: "approved after"},
		{name: "revoked", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustRevoked, 0 }, want: VerdictRefused, why: "approval revoked"},
		{name: "revoked, approved again since", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustRevoked, 0 }, approval: &approval{sha: sha}, want: VerdictStale, why: "approved after"},
		{name: "malware advisory", rec: func(r *model.DecisionRecord) {
			r.State, r.TrustRules, r.MalwareAdvisories = model.TrustQuarantined, 0, []string{"MAL-2026-4242"}
		}, approval: &approval{sha: sha}, want: VerdictRefused, why: "MAL-2026-4242"},
		{name: "lockfile seed", rec: func(r *model.DecisionRecord) {
			r.BaselineSource, r.PolicyDigest, r.AnalyzerVersion, r.OSVStatus = "lockfile_seed", "", 0, ""
		}, want: VerdictStale, why: "seeded from a lockfile"},
		{name: "written before settings were kept", rec: func(r *model.DecisionRecord) {
			r.PolicyDigest, r.AnalyzerVersion, r.OSVStatus = "", 0, ""
		}, want: VerdictStale, why: "without the settings"},
		{name: "another policy", rec: func(r *model.DecisionRecord) { r.PolicyDigest = "other" }, want: VerdictStale, why: "another policy"},
		{name: "another analyzer", rec: func(r *model.DecisionRecord) { r.AnalyzerVersion = capability.AnalyzerVersion - 1 }, want: VerdictStale, why: fmt.Sprintf("analyzer revision %d", capability.AnalyzerVersion-1)},
		{name: "older admission rules", rec: func(r *model.DecisionRecord) { r.TrustRules = trustRules - 1 }, want: VerdictStale, why: "admission rules"},
		{name: "OSV unavailable", rec: func(r *model.DecisionRecord) { r.OSVStatus = model.OSVUnavailable }, want: VerdictStale, why: "without an answer from OSV"},
		{name: "OSV disabled", rec: func(r *model.DecisionRecord) { r.OSVStatus = model.OSVDisabled }, want: VerdictStale, why: "without an answer from OSV"},
		{name: "observed only", rec: func(r *model.DecisionRecord) { r.State, r.TrustRules = model.TrustObserved, 0 }, want: VerdictNone, why: "observed only"},
		{name: "other bytes", rec: func(r *model.DecisionRecord) { r.SHA512 = otherSHA }, want: VerdictNone, why: "other bytes"},
	}
	for i, c := range cases {
		pkg := fmt.Sprintf("record-demo-%d", i)
		rec := model.DecisionRecord{
			Package:         pkg,
			Version:         "1.0.0",
			SHA512:          sha,
			State:           model.TrustAdmitted,
			TrustRules:      trustRules,
			PolicyDigest:    srv.PolicyDigest(),
			AnalyzerVersion: capability.AnalyzerVersion,
			OSVStatus:       model.OSVAnswered,
			UpdatedAt:       now,
		}
		if c.rec != nil {
			c.rec(&rec)
		}
		if err := st.PutDecisionAfterOSVAnswer(rec); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.approval != nil {
			if err := st.PutApproval(model.ApprovalRecord{
				Package:    pkg,
				Version:    "1.0.0",
				SHA512:     c.approval.sha,
				ApprovedBy: "test",
				Reason:     "test",
				ApprovedAt: now.Add(-2 * time.Hour),
				ExpiresAt:  c.approval.expires,
			}); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		got := srv.RecordedVerdict(pkg, "1.0.0", sha)
		expectStanding(t, c.name, got, c.want, c.why)
		if got.State != rec.State || !got.DecidedAt.Equal(now) {
			t.Fatalf("%s: verdict details %+v do not match the record", c.name, got)
		}
	}

	// A revocation of a version Douse never fetched names no bytes and
	// refuses whatever bytes npm installed.
	if err := st.MarkRevoked("record-demo-unseen", "1.0.0", "test revocation"); err != nil {
		t.Fatal(err)
	}
	expectStanding(t, "revoked, never fetched", srv.RecordedVerdict("record-demo-unseen", "1.0.0", sha), VerdictRefused, "approval revoked")

	// Under audit-only, capability quarantines and revocations are stale (not
	// refused), whereas blocklist entries and OSV malware advisories remain refused.
	auditSrv := f.server(t, policy.ProfileAuditOnly, true, func(o *policy.Options) {
		o.BlockedPackages = []string{"audit-blocked@1.0.0"}
	})
	auditSt := auditSrv.cfg.Store
	if err := auditSt.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package: "audit-quar", Version: "1.0.0", SHA512: sha, State: model.TrustQuarantined,
		PolicyDigest: srv.PolicyDigest(), AnalyzerVersion: capability.AnalyzerVersion, OSVStatus: model.OSVAnswered, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := auditSt.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package: "audit-mal", Version: "1.0.0", SHA512: sha, State: model.TrustQuarantined,
		MalwareAdvisories: []string{"MAL-2026-9999"}, PolicyDigest: srv.PolicyDigest(), AnalyzerVersion: capability.AnalyzerVersion, OSVStatus: model.OSVAnswered, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := auditSt.MarkRevoked("audit-revoked", "1.0.0", "revoked"); err != nil {
		t.Fatal(err)
	}
	expectStanding(t, "audit-only quarantine is stale", auditSrv.RecordedVerdict("audit-quar", "1.0.0", sha), VerdictStale, "audit-only")
	expectStanding(t, "audit-only revoked is stale", auditSrv.RecordedVerdict("audit-revoked", "1.0.0", sha), VerdictStale, "audit-only")
	expectStanding(t, "audit-only blocklist remains refused", auditSrv.RecordedVerdict("audit-blocked", "1.0.0", sha), VerdictRefused, "blocklist")
	expectStanding(t, "audit-only malware remains refused", auditSrv.RecordedVerdict("audit-mal", "1.0.0", sha), VerdictRefused, "MAL-2026-9999")

	// A quarantine persisted solely because of a blocklist pattern becomes stale
	// (not refused) once that pattern is removed from the current policy, even
	// though PolicyDigest excludes the blocklist.
	if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package: "unblocked-demo", Version: "1.0.0", SHA512: sha, State: model.TrustQuarantined,
		Reason: policy.BlocklistReason("unblocked-demo@1.0.0"), PolicyDigest: srv.PolicyDigest(),
		AnalyzerVersion: capability.AnalyzerVersion, OSVStatus: model.OSVAnswered, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	expectStanding(t, "removed blocklist entry is stale", srv.RecordedVerdict("unblocked-demo", "1.0.0", sha), VerdictStale, "no longer blocked")
}

// A tarball request counts whatever came of it, by the version once the
// packument resolved it and by the archive file name before that.
func TestTarballRequestSeen(t *testing.T) {
	f := newVerdictFixture(t, "seen-demo")
	srv := f.server(t, policy.ProfileBalanced, true, nil)
	origin := srv.UpstreamOrigin()

	if srv.TarballRequestSeen(origin, f.pkg, f.version) {
		t.Fatal("no request has reached Douse yet")
	}
	if code := f.fetch(t, srv); code != http.StatusOK {
		t.Fatalf("fetch status %d", code)
	}
	if !srv.TarballRequestSeen(origin, f.pkg, f.version) {
		t.Fatal("a served request must count")
	}
	if srv.TarballRequestSeen("https://registry.example.invalid", f.pkg, f.version) {
		t.Fatal("a request to Douse's upstream says nothing about another registry")
	}

	// A request that fails before the packument resolves it still counts.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4873/"+f.pkg+"/-/"+f.pkg+"-9.9.9.tgz", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatal("an unpublished version was served")
	}
	if !srv.TarballRequestSeen(origin, f.pkg, "9.9.9") {
		t.Fatal("a failed request must count by its archive file name")
	}
	if srv.TarballRequestSeen(origin, f.pkg, "9.9.8") {
		t.Fatal("only the requested version counts")
	}

	// Whenever it cannot tell, it says a request was seen, so nothing is
	// credited to npm on missing evidence.
	if !srv.TarballRequestSeen(origin, f.pkg, "") || !srv.TarballRequestSeen("", f.pkg, f.version) {
		t.Fatal("an incomplete identity must count as seen")
	}
	untracked, err := NewServer(Config{UpstreamURL: f.upstream.URL, Store: srv.cfg.Store, AllowPrivateUpstream: true})
	if err != nil {
		t.Fatal(err)
	}
	if !untracked.TarballRequestSeen(origin, f.pkg, f.version) {
		t.Fatal("without run tracking every request must count as seen")
	}
	for i := 0; i < maxTrackedCoverageArtifacts; i++ {
		srv.recordTarballRequest(fmt.Sprintf("flood-%d", i), fmt.Sprintf("flood-%d-1.0.0.tgz", i), "1.0.0")
	}
	if !srv.TarballRequestSeen(origin, "never-requested", "1.0.0") {
		t.Fatal("past the tracking limit every request must count as seen")
	}
}

func TestNPMTarballFileName(t *testing.T) {
	for pkg, want := range map[string]string{
		"left-pad":       "left-pad-1.0.0.tgz",
		"@scope/pkg":     "pkg-1.0.0.tgz",
		"@types/node":    "node-1.0.0.tgz",
		"@a/with.dots_x": "with.dots_x-1.0.0.tgz",
	} {
		if got := npmTarballFileName(pkg, "1.0.0"); got != want {
			t.Errorf("npmTarballFileName(%q) = %q, want %q", pkg, got, want)
		}
	}
}

func TestRecordedVerdictHonorsProjectApprovals(t *testing.T) {
	f := newVerdictFixture(t, "proj-verdict-demo")
	sha := strings.Repeat("ab", 64)
	otherSHA := strings.Repeat("cd", 64)
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)

	proj := projectOf([]approvals.Entry{
		{Package: "proj-current", Version: "1.0.0", SHA512: sha, Reason: "approved in repo", ApprovedBy: "alice", CreatedAt: now.Add(-time.Hour), ExpiresAt: future},
		{Package: "proj-over-quar", Version: "1.0.0", SHA512: sha, Reason: "approved in repo", ApprovedBy: "alice", CreatedAt: now.Add(-time.Hour), ExpiresAt: future},
		{Package: "proj-after-quar", Version: "1.0.0", SHA512: sha, Reason: "approved after quarantine", ApprovedBy: "alice", CreatedAt: now.Add(-time.Hour), ExpiresAt: future},
		{Package: "proj-expired", Version: "1.0.0", SHA512: sha, Reason: "expired", ApprovedBy: "alice", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: past},
		{Package: "proj-wrong-sha", Version: "1.0.0", SHA512: otherSHA, Reason: "other bytes", ApprovedBy: "alice", CreatedAt: now.Add(-time.Hour), ExpiresAt: future},
	}, []approvals.Entry{
		{Package: "proj-untrusted-head", Version: "1.0.0", SHA512: sha, Reason: "head only", ApprovedBy: "alice", CreatedAt: now.Add(-time.Hour), ExpiresAt: future},
	})
	srv := f.server(t, policy.ProfileBalanced, true, nil, func(c *Config) { c.Approvals = proj })
	st := srv.cfg.Store

	seed := func(pkg string, state model.TrustState, quarantined bool) {
		if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
			Package:         pkg,
			Version:         "1.0.0",
			SHA512:          sha,
			State:           state,
			Quarantined:     quarantined,
			PolicyDigest:    srv.PolicyDigest(),
			AnalyzerVersion: capability.AnalyzerVersion,
			OSVStatus:       model.OSVAnswered,
			UpdatedAt:       now,
		}); err != nil {
			t.Fatalf("seed %s: %v", pkg, err)
		}
	}

	seed("proj-current", model.TrustApproved, false)
	seed("proj-over-quar", model.TrustApproved, true)
	seed("proj-after-quar", model.TrustQuarantined, true)
	seed("proj-expired", model.TrustApproved, true)
	seed("proj-wrong-sha", model.TrustApproved, true)
	seed("proj-untrusted-head", model.TrustApproved, true)

	expectStanding(t, "trusted project approval stands", srv.RecordedVerdict("proj-current", "1.0.0", sha), VerdictCurrent, "")
	expectStanding(t, "trusted project approval over quarantine stands", srv.RecordedVerdict("proj-over-quar", "1.0.0", sha), VerdictCurrent, "")
	expectStanding(t, "trusted project approval granted after quarantine", srv.RecordedVerdict("proj-after-quar", "1.0.0", sha), VerdictStale, "approved after")
	expectStanding(t, "expired project approval over quarantine requires re-evaluation", srv.RecordedVerdict("proj-expired", "1.0.0", sha), VerdictStale, "gone or expired")
	expectStanding(t, "wrong-sha project approval over quarantine requires re-evaluation", srv.RecordedVerdict("proj-wrong-sha", "1.0.0", sha), VerdictStale, "gone or expired")
	expectStanding(t, "untrusted head-only project approval requires re-evaluation", srv.RecordedVerdict("proj-untrusted-head", "1.0.0", sha), VerdictStale, "gone or expired")
}
