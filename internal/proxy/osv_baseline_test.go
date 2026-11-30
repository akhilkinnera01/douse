package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/osv"
	"github.com/akhilkinnera01/capgate/internal/policy"
	"github.com/akhilkinnera01/capgate/internal/store"
)

// baselineFixture is a package whose 1.0.1 release can serve as the baseline
// for the requested 1.0.2. Version 1.0.0 is plain, while 1.0.1 and 1.0.2 both
// make HTTPS requests, so 1.0.2 is zero-delta against 1.0.1 but adds network
// egress against 1.0.0. Only 1.0.2 is younger than the 72h window.
type baselineFixture struct {
	pkg      string
	versions map[string]timedVersion
}

func newBaselineFixture(t *testing.T, pkg string) baselineFixture {
	t.Helper()
	now := time.Now()
	plain := "module.exports = (x) => x + 1;\n"
	egress := `const https = require("https"); module.exports = (u) => https.get(u);` + "\n"
	fx := baselineFixture{pkg: pkg, versions: map[string]timedVersion{}}
	for v, spec := range map[string]struct {
		body string
		age  time.Duration
	}{
		"1.0.0": {plain, 60 * 24 * time.Hour},
		"1.0.1": {egress, 30 * 24 * time.Hour},
		"1.0.2": {egress, 2 * time.Hour},
	} {
		fx.versions[v] = timedVersion{
			tgz:         buildTestTarball(t, pkg, v, nil, map[string]string{"index.js": spec.body}),
			publishedAt: now.Add(-spec.age),
		}
	}
	return fx
}

// registry serves only the listed versions, the last one as latest.
func (fx baselineFixture) registry(t *testing.T, versions ...string) *httptest.Server {
	t.Helper()
	listed := map[string]timedVersion{}
	for _, v := range versions {
		listed[v] = fx.versions[v]
	}
	return newTimedRegistry(t, fx.pkg, versions[len(versions)-1], listed)
}

func (fx baselineFixture) sha(version string) string {
	return store.SHA512Hex(fx.versions[version].tgz)
}

func (fx baselineFixture) approve(t *testing.T, st *store.Store, version string) {
	t.Helper()
	if err := st.PutApproval(model.ApprovalRecord{
		Package:    fx.pkg,
		Version:    version,
		SHA512:     fx.sha(version),
		ApprovedBy: "reviewer",
		Reason:     "reviewed before the advisory was published",
	}); err != nil {
		t.Fatal(err)
	}
}

// mustInstall requests version and stops the test unless it gets want.
func (fx baselineFixture) mustInstall(t *testing.T, ts *httptest.Server, version string, want model.DecisionKind) {
	t.Helper()
	if out := getTarball(t, ts, fx.pkg, version); out.decision != string(want) {
		t.Fatalf("precondition: %s should install as %s, got %d %q", version, want, out.status, out.decision)
	}
}

// expectJudgedAgainst requests 1.0.2, checks which baseline it was compared
// with and the verdict that came out, and returns the audit event.
func (fx baselineFixture) expectJudgedAgainst(t *testing.T, st *store.Store, ts *httptest.Server, wantPrev string, want model.DecisionKind) model.AuditEvent {
	t.Helper()
	out := getTarball(t, ts, fx.pkg, "1.0.2")
	ev := lastAuditFor(t, st, fx.pkg, "1.0.2")
	got := model.DecisionKind(out.decision)
	if out.status == http.StatusForbidden {
		got = out.quarantine.Decision
	}
	if ev.PrevVersion != wantPrev || got != want {
		t.Fatalf("1.0.2 was judged against %q (baseline source %s) with %d %s (%s), want baseline %q and %s",
			ev.PrevVersion, ev.BaselineSource, out.status, ev.Decision, ev.Reason, wantPrev, want)
	}
	return ev
}

func (fx baselineFixture) expectRejectedBaseline(t *testing.T, st *store.Store, version string) {
	t.Helper()
	rec, err := st.GetDecision(fx.pkg, version)
	if err != nil || rec == nil {
		t.Fatalf("no durable decision for %s@%s: %v", fx.pkg, version, err)
	}
	if rec.State != model.TrustQuarantined || !strings.Contains(rec.Reason, "OSV malware advisory "+testMalwareID) {
		t.Fatalf("%s@%s should be recorded as a rejected baseline naming the advisory, got %s %q", fx.pkg, version, rec.State, rec.Reason)
	}
}

func TestOSVMalwareOnBaselineIsNotTrusted(t *testing.T) {
	t.Run("control: clean approved predecessor is the baseline", func(t *testing.T) {
		fx := newBaselineFixture(t, "osvbase-control")
		fake := newFakeOSV(t)
		_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
		fx.approve(t, st, "1.0.1")
		if ev := fx.expectJudgedAgainst(t, st, ts, "1.0.1", model.DecisionAllowFastLane); ev.BaselineOSVStatus != model.OSVAnswered {
			t.Fatalf("audit baseline_osv_status = %q, want %q", ev.BaselineOSVStatus, model.OSVAnswered)
		}
	})

	t.Run("approved predecessor seen for the first time", func(t *testing.T) {
		fx := newBaselineFixture(t, "osvbase-unseen")
		fake := newFakeOSV(t)
		fake.flag(fx.pkg, "1.0.1")
		_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
		fx.approve(t, st, "1.0.1")
		fx.expectJudgedAgainst(t, st, ts, "1.0.0", model.DecisionAllowWarn)
		fx.expectRejectedBaseline(t, st, "1.0.1")
	})

	t.Run("lockfile-seeded predecessor seen for the first time", func(t *testing.T) {
		fx := newBaselineFixture(t, "osvbase-seeded")
		fake := newFakeOSV(t)
		fake.flag(fx.pkg, "1.0.1")
		_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
		if err := st.PutDecision(model.DecisionRecord{
			Package:        fx.pkg,
			Version:        "1.0.1",
			SHA512:         fx.sha("1.0.1"),
			State:          model.TrustAdmitted,
			BaselineSource: "lockfile_seed",
			Reason:         "seeded from package-lock.json (TOFU)",
		}); err != nil {
			t.Fatal(err)
		}
		fx.expectJudgedAgainst(t, st, ts, "1.0.0", model.DecisionAllowWarn)
		fx.expectRejectedBaseline(t, st, "1.0.1")
	})

	t.Run("cached approved baseline flagged later", func(t *testing.T) {
		fx := newBaselineFixture(t, "osvbase-cached")
		fake := newFakeOSV(t)
		_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
		fx.approve(t, st, "1.0.1")
		fx.mustInstall(t, ts, "1.0.1", model.DecisionAllowApproved)
		fake.flag(fx.pkg, "1.0.1")
		fx.expectJudgedAgainst(t, st, ts, "1.0.0", model.DecisionAllowWarn)
		fx.expectRejectedBaseline(t, st, "1.0.1")
	})

	t.Run("cached approved baseline flagged later, older release never fetched", func(t *testing.T) {
		// 1.0.1 was installed while the registry listed nothing older, so
		// 1.0.0 is not in the store, and only the walk, going on past the
		// flagged 1.0.1, can reach it.
		fx := newBaselineFixture(t, "osvbase-walk")
		fake := newFakeOSV(t)
		_, st, before := newOSVTestProxy(t, fx.registry(t, "1.0.1").URL, policy.ProfileBalanced, fake.newClient(), nil)
		fx.approve(t, st, "1.0.1")
		fx.mustInstall(t, before, "1.0.1", model.DecisionAllowApproved)
		fake.flag(fx.pkg, "1.0.1")
		_, _, after := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), func(cfg *Config) {
			cfg.Store = st
		})
		fx.expectJudgedAgainst(t, st, after, "1.0.0", model.DecisionAllowWarn)
		fx.expectRejectedBaseline(t, st, "1.0.1")
	})

	t.Run("trusted baseline no longer listed by the registry", func(t *testing.T) {
		// The registry pulls a malicious release once it is reported, so the
		// local trusted record is reached only through the store fallback.
		fx := newBaselineFixture(t, "osvbase-pulled")
		fake := newFakeOSV(t)
		_, st, before := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1").URL, policy.ProfileBalanced, fake.newClient(), nil)
		fx.approve(t, st, "1.0.1")
		fx.mustInstall(t, before, "1.0.1", model.DecisionAllowApproved)
		fake.flag(fx.pkg, "1.0.1")
		_, _, after := newOSVTestProxy(t, fx.registry(t, "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), func(cfg *Config) {
			cfg.Store = st
		})
		fx.expectJudgedAgainst(t, st, after, "1.0.0", model.DecisionAllowWarn)
		fx.expectRejectedBaseline(t, st, "1.0.1")
	})
}

func TestOSVBaselineStatusIsRecorded(t *testing.T) {
	fx := newBaselineFixture(t, "osvbase-disabled")
	_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, nil, nil)
	fx.approve(t, st, "1.0.1")
	if ev := fx.expectJudgedAgainst(t, st, ts, "1.0.1", model.DecisionAllowFastLane); ev.BaselineOSVStatus != model.OSVDisabled {
		t.Fatalf("with OSV disabled, audit baseline_osv_status = %q, want %q", ev.BaselineOSVStatus, model.OSVDisabled)
	}
}

// baselineRoute is one way ensurePrevFingerprint reaches 1.0.1 as the
// baseline for 1.0.2. setup leaves a proxy that judges 1.0.2 against 1.0.1
// when OSV answers for it.
type baselineRoute struct {
	name       string
	wantSource string // baseline_source when 1.0.1 is trusted
	cacheHit   bool   // 1.0.2 is already in the CAS
	setup      func(t *testing.T, fx baselineFixture, client *osv.Client, tweak func(*Config)) (*Server, *store.Store, *httptest.Server)
}

func baselineRoutes() []baselineRoute {
	everything := func(t *testing.T, fx baselineFixture, client *osv.Client, tweak func(*Config)) (*Server, *store.Store, *httptest.Server) {
		return newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, client, tweak)
	}
	return []baselineRoute{
		{
			name: "cached trusted baseline", wantSource: "cached_approved",
			setup: func(t *testing.T, fx baselineFixture, client *osv.Client, tweak func(*Config)) (*Server, *store.Store, *httptest.Server) {
				srv, st, ts := everything(t, fx, client, tweak)
				fx.approve(t, st, "1.0.1")
				fx.mustInstall(t, ts, "1.0.1", model.DecisionAllowApproved)
				return srv, st, ts
			},
		},
		{
			name: "unseen predecessor", wantSource: "standalone_clean",
			setup: everything,
		},
		{
			name: "store fallback", wantSource: "cached_approved",
			setup: func(t *testing.T, fx baselineFixture, client *osv.Client, tweak func(*Config)) (*Server, *store.Store, *httptest.Server) {
				_, st, before := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1").URL, policy.ProfileBalanced, client, tweak)
				fx.approve(t, st, "1.0.1")
				fx.mustInstall(t, before, "1.0.1", model.DecisionAllowApproved)
				return newOSVTestProxy(t, fx.registry(t, "1.0.2").URL, policy.ProfileBalanced, client, func(cfg *Config) {
					if tweak != nil {
						tweak(cfg)
					}
					cfg.Store = st
				})
			},
		},
		{
			name: "cache hit", wantSource: "cached_approved", cacheHit: true,
			setup: func(t *testing.T, fx baselineFixture, client *osv.Client, tweak func(*Config)) (*Server, *store.Store, *httptest.Server) {
				srv, st, ts := everything(t, fx, client, tweak)
				fx.approve(t, st, "1.0.1")
				fx.mustInstall(t, ts, "1.0.1", model.DecisionAllowApproved)
				fx.mustInstall(t, ts, "1.0.2", model.DecisionAllowFastLane)
				return srv, st, ts
			},
		},
	}
}

func TestOSVBaselineLookupFailure(t *testing.T) {
	faults := []struct {
		name  string
		fault osvFault
	}{
		{"OSV answers 503", osvErrors},
		{"OSV hangs", osvHangs},
	}
	// A hanging query fails when the client gives up, so keep that short.
	const lookupTimeout = 200 * time.Millisecond

	for _, route := range baselineRoutes() {
		for _, fault := range faults {
			// osv-fail-mode closed refuses whatever fail-mode says.
			for _, failMode := range []FailMode{FailClosed, FailOpen} {
				t.Run(route.name+"/"+fault.name+"/osv-fail-mode closed, fail-mode "+string(failMode), func(t *testing.T) {
					fx := newBaselineFixture(t, "osvbase-closed")
					fake := newFakeOSV(t)
					srv, st, ts := route.setup(t, fx, fake.clientWithTimeout(lookupTimeout), func(cfg *Config) {
						cfg.OSVFailMode = FailClosed
						cfg.FailMode = failMode
					})
					fake.setFault(fx.pkg, "1.0.1", fault.fault)
					audits := len(auditFor(t, st, fx.pkg, "1.0.2"))
					decision, _ := st.GetDecision(fx.pkg, "1.0.2")
					lookupErrors := srv.Metrics().OSVLookupErrors

					out := getTarball(t, ts, fx.pkg, "1.0.2")
					if out.status != http.StatusServiceUnavailable {
						t.Fatalf("expected 503 when OSV gives no answer for the baseline, got %d %q", out.status, out.decision)
					}
					if !strings.Contains(out.body, fx.pkg+"@1.0.1") || !strings.Contains(out.body, "osv-fail-mode closed") {
						t.Fatalf("the 503 should name the baseline and osv-fail-mode, got %s", out.body)
					}
					if strings.Contains(out.body, fake.srv.URL) || strings.Contains(out.body, "osv:") {
						t.Fatalf("the 503 must not carry the OSV client's error, got %s", out.body)
					}
					if got := len(auditFor(t, st, fx.pkg, "1.0.2")); got != audits {
						t.Fatalf("a refused request must not record a decision (audit events for 1.0.2: %d -> %d)", audits, got)
					}
					if rec, _ := st.GetDecision(fx.pkg, "1.0.2"); !reflect.DeepEqual(rec, decision) {
						t.Fatalf("a refused request must not touch the durable decision: %+v -> %+v", decision, rec)
					}
					if got := srv.Metrics().OSVLookupErrors; got != lookupErrors+1 {
						t.Fatalf("osv_lookup_errors went from %d to %d, want one more", lookupErrors, got)
					}
					if srv.isVersionQuarantined(fx.pkg, "1.0.1", "") {
						t.Fatal("a baseline OSV did not answer for must not be quarantined")
					}

					// Nothing was decided, so once OSV answers, 1.0.2 is judged as usual.
					fake.setFault(fx.pkg, "1.0.1", osvAnswers)
					fx.expectJudgedAgainst(t, st, ts, "1.0.1", model.DecisionAllowFastLane)
				})
			}

			t.Run(route.name+"/"+fault.name+"/osv-fail-mode open", func(t *testing.T) {
				fx := newBaselineFixture(t, "osvbase-open")
				fake := newFakeOSV(t)
				srv, st, ts := route.setup(t, fx, fake.clientWithTimeout(lookupTimeout), nil)
				fake.setFault(fx.pkg, "1.0.1", fault.fault)
				lookupErrors := srv.Metrics().OSVLookupErrors

				ev := fx.expectJudgedAgainst(t, st, ts, "1.0.1", model.DecisionAllowFastLane)
				if ev.BaselineSource != route.wantSource || ev.CacheHit != route.cacheHit {
					t.Fatalf("1.0.2 took the wrong route: baseline source %s, cache hit %v; want %s, %v", ev.BaselineSource, ev.CacheHit, route.wantSource, route.cacheHit)
				}
				if ev.OSVStatus != model.OSVAnswered || ev.BaselineOSVStatus != model.OSVUnavailable {
					t.Fatalf("audit osv_status = %q, baseline_osv_status = %q; want %q, %q", ev.OSVStatus, ev.BaselineOSVStatus, model.OSVAnswered, model.OSVUnavailable)
				}
				if got := srv.Metrics().OSVLookupErrors; got != lookupErrors+1 {
					t.Fatalf("osv_lookup_errors went from %d to %d, want one more", lookupErrors, got)
				}
			})
		}
	}
}

// A client that gives up while OSV is still answering for the baseline must
// not make the flagged baseline count as clean. A cache hit is evaluated on the
// request's own context, which ends when the client hangs up.
func TestOSVBaselineCheckOutlivesClientHangUp(t *testing.T) {
	fx := newBaselineFixture(t, "osvbase-hangup")
	fake := newFakeOSV(t)
	_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
	fx.approve(t, st, "1.0.1")
	fx.mustInstall(t, ts, "1.0.1", model.DecisionAllowApproved)
	fx.mustInstall(t, ts, "1.0.2", model.DecisionAllowFastLane)

	fake.flag(fx.pkg, "1.0.1")
	fake.delay(fx.pkg, "1.0.1", 500*time.Millisecond)
	hangUp(t, ts, fx.pkg, "1.0.2", 100*time.Millisecond)

	ev := waitForAudit(t, st, fx.pkg, "1.0.2", 2)
	if !ev.CacheHit || ev.PrevVersion != "1.0.0" || ev.Decision != model.DecisionAllowWarn {
		t.Fatalf("after the hang-up 1.0.2 was judged against %q with %s (cache hit %v: %s), want 1.0.0 and %s on a cache hit",
			ev.PrevVersion, ev.Decision, ev.CacheHit, ev.Reason, model.DecisionAllowWarn)
	}
	fx.expectRejectedBaseline(t, st, "1.0.1")
}

// hangUp requests pkg@version with a client that gives up after timeout and
// leaves capgate to finish the evaluation on its own.
func hangUp(t *testing.T, ts *httptest.Server, pkg, version string, timeout time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(ts.URL + "/" + pkg + "/-/" + pkg + "-" + version + ".tgz")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected the client to give up before capgate answered, got %d", resp.StatusCode)
	}
}

// waitForAudit waits until pkg@version has n audit events and returns the
// last one.
func waitForAudit(t *testing.T, st *store.Store, pkg, version string, n int) model.AuditEvent {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if events := auditFor(t, st, pkg, version); len(events) >= n {
			return events[len(events)-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for audit event %d for %s@%s", n, pkg, version)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A flagged baseline is rejected once. An approval used to lift its
// quarantine, so every request put it back through the walk, which asked OSV
// again, rewrote its decision and flushed the packument cache.
func TestFlaggedApprovedBaselineIsRejectedOnce(t *testing.T) {
	fx := newBaselineFixture(t, "osvbase-once")
	reg := fx.registry(t, "1.0.0", "1.0.1", "1.0.2")
	fake := newFakeOSV(t)
	srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), nil)
	fx.approve(t, st, "1.0.1")
	fx.mustInstall(t, ts, "1.0.1", model.DecisionAllowApproved)
	fake.flag(fx.pkg, "1.0.1")
	fx.expectJudgedAgainst(t, st, ts, "1.0.0", model.DecisionAllowWarn)
	fx.expectRejectedBaseline(t, st, "1.0.1")

	rejected, _ := st.GetDecision(fx.pkg, "1.0.1")
	epoch := srv.decisionEpoch.Load()
	queries := fake.queriesFor(fx.pkg, "1.0.1")
	for range 3 {
		fx.expectJudgedAgainst(t, st, ts, "1.0.0", model.DecisionAllowWarn)
	}
	if got := srv.decisionEpoch.Load(); got != epoch {
		t.Fatalf("the decision epoch moved from %d to %d although no quarantine changed", epoch, got)
	}
	if got := fake.queriesFor(fx.pkg, "1.0.1"); got != queries {
		t.Fatalf("OSV was asked about the rejected baseline %d more times", got-queries)
	}

	// The same holds after a restart, when the mark comes from decisions.json.
	restartedSrv, _, restarted := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), func(cfg *Config) {
		cfg.Store = st
	})
	fx.expectJudgedAgainst(t, st, restarted, "1.0.0", model.DecisionAllowWarn)
	if got := restartedSrv.decisionEpoch.Load(); got != 0 {
		t.Fatalf("the decision epoch moved to %d after a restart although no quarantine changed", got)
	}
	if rec, _ := st.GetDecision(fx.pkg, "1.0.1"); !reflect.DeepEqual(rec, rejected) {
		t.Fatalf("the rejected baseline's decision was rewritten: %+v -> %+v", rejected, rec)
	}
}

// A young predecessor is judged by the engine against an aged anchor before it
// may serve as a baseline. Its own OSV lookup has been made by then, so the
// engine takes that answer: judging a young 1.0.1 costs no more OSV queries
// for it than admitting an aged one.
func TestYoungPredecessorCheckReusesItsOSVAnswer(t *testing.T) {
	queriesFor101 := func(t *testing.T, age time.Duration) int {
		t.Helper()
		now := time.Now()
		pkg := fmt.Sprintf("osvyoung-%dh", int(age.Hours()))
		mk := func(ver, body string) []byte {
			return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
		}
		reg := newTimedRegistry(t, pkg, "1.0.2", map[string]timedVersion{
			"1.0.0": {tgz: mk("1.0.0", "module.exports = (x) => x + 1;\n"), publishedAt: now.Add(-30 * 24 * time.Hour)},
			"1.0.1": {tgz: mk("1.0.1", "module.exports = (x) => (x | 0) + 1;\n"), publishedAt: now.Add(-age)},
			"1.0.2": {tgz: mk("1.0.2", "module.exports = (x) => Number(x) + 1;\n"), publishedAt: now.Add(-time.Hour)},
		})
		fake := newFakeOSV(t)
		_, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), nil)
		out := getTarball(t, ts, pkg, "1.0.2")
		ev := lastAuditFor(t, st, pkg, "1.0.2")
		if out.decision != string(model.DecisionAllowFastLane) || ev.PrevVersion != "1.0.1" || ev.BaselineSource != "standalone_clean" {
			t.Fatalf("precondition: 1.0.2 should fast-lane against a standalone_clean 1.0.1, got %d %q against %q (%s)",
				out.status, out.decision, ev.PrevVersion, ev.BaselineSource)
		}
		return fake.queriesFor(pkg, "1.0.1")
	}
	aged := queriesFor101(t, 10*24*time.Hour)
	young := queriesFor101(t, 3*time.Hour)
	if aged == 0 || young != aged {
		t.Fatalf("OSV was asked about 1.0.1 %d time(s) when it was young and %d when it was aged, want the same nonzero count", young, aged)
	}
}

// agedReleaseRegistry serves react-dnd, two edits from react-dom, with an aged
// 16.0.0 whose tarball is gone and a young 16.0.1 that cannot be verified
// without it. 16.0.2 is then evaluated with no baseline, and only the aged
// 16.0.0 keeps it from being judged as a brand-new package and quarantined as
// a possible slopsquat.
func agedReleaseRegistry(t *testing.T) (string, *httptest.Server) {
	t.Helper()
	now := time.Now()
	pkg := "react-dnd"
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	return pkg, newTimedRegistry(t, pkg, "16.0.2", map[string]timedVersion{
		"16.0.0": {tgz: nil, publishedAt: now.Add(-90 * 24 * time.Hour)},
		"16.0.1": {tgz: mk("16.0.1"), publishedAt: now.Add(-26 * time.Hour)},
		"16.0.2": {tgz: mk("16.0.2"), publishedAt: now.Add(-1 * time.Hour)},
	})
}

// The malware check on the aged release that keeps a package without a
// baseline from being judged brand-new ignored OSV errors, so with
// osv-fail-mode closed a release OSV could not answer for still counted and
// 16.0.2 got ALLOW_FAST_LANE without OSV. Under closed the request is refused
// with 503 and leaves nothing behind, as when OSV cannot answer for a
// baseline. Under open the release still counts.
func TestOSVErrorOnAgedReleaseFollowsOSVFailMode(t *testing.T) {
	faults := []struct {
		name  string
		fault osvFault
	}{
		{"OSV answers 503", osvErrors},
		{"OSV hangs", osvHangs},
	}
	const lookupTimeout = 200 * time.Millisecond

	for _, cacheHit := range []bool{false, true} {
		route := "cold"
		if cacheHit {
			route = "cache hit"
		}
		for _, fault := range faults {
			for _, osvFailMode := range []FailMode{FailClosed, FailOpen} {
				t.Run(route+"/"+fault.name+"/osv-fail-mode "+string(osvFailMode), func(t *testing.T) {
					pkg, reg := agedReleaseRegistry(t)
					fake := newFakeOSV(t)
					srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.clientWithTimeout(lookupTimeout), func(cfg *Config) {
						cfg.OSVFailMode = osvFailMode
					})
					expectFastLane := func(when string, wantCacheHit bool) {
						t.Helper()
						out := getTarball(t, ts, pkg, "16.0.2")
						ev := lastAuditFor(t, st, pkg, "16.0.2")
						if out.decision != string(model.DecisionAllowFastLane) || ev.PrevVersion != "" || ev.CacheHit != wantCacheHit {
							t.Fatalf("%s: 16.0.2 got %d %q against %q (cache hit %v: %s), want ALLOW_FAST_LANE with no baseline (cache hit %v)",
								when, out.status, out.decision, ev.PrevVersion, ev.CacheHit, ev.Reason, wantCacheHit)
						}
					}
					if cacheHit {
						if out := getTarball(t, ts, pkg, "16.0.2"); out.decision != string(model.DecisionAllowFastLane) {
							t.Fatalf("precondition: 16.0.2 should install as ALLOW_FAST_LANE, got %d %q", out.status, out.decision)
						}
					}
					fake.setFault(pkg, "16.0.0", fault.fault)
					audits := len(auditFor(t, st, pkg, "16.0.2"))
					decision, _ := st.GetDecision(pkg, "16.0.2")
					lookupErrors := srv.Metrics().OSVLookupErrors

					if osvFailMode == FailOpen {
						expectFastLane("osv-fail-mode open", cacheHit)
					} else {
						out := getTarball(t, ts, pkg, "16.0.2")
						if out.status != http.StatusServiceUnavailable {
							t.Fatalf("expected 503 when OSV gives no answer for the aged release, got %d %q", out.status, out.decision)
						}
						if !strings.Contains(out.body, pkg+"@16.0.0") || !strings.Contains(out.body, "osv-fail-mode closed") {
							t.Fatalf("the 503 should name the aged release and osv-fail-mode, got %s", out.body)
						}
						if strings.Contains(out.body, fake.srv.URL) || strings.Contains(out.body, "osv:") {
							t.Fatalf("the 503 must not carry the OSV client's error, got %s", out.body)
						}
						if got := len(auditFor(t, st, pkg, "16.0.2")); got != audits {
							t.Fatalf("a refused request must not record a decision (audit events for 16.0.2: %d -> %d)", audits, got)
						}
						if rec, _ := st.GetDecision(pkg, "16.0.2"); !reflect.DeepEqual(rec, decision) {
							t.Fatalf("a refused request must not touch the durable decision: %+v -> %+v", decision, rec)
						}
					}
					if got := srv.Metrics().OSVLookupErrors; got != lookupErrors+1 {
						t.Fatalf("osv_lookup_errors went from %d to %d, want one more", lookupErrors, got)
					}

					// Nothing was decided, so once OSV answers, 16.0.2 is judged as
					// usual. Under open it was installed above and is cached now.
					fake.setFault(pkg, "16.0.0", osvAnswers)
					expectFastLane("once OSV answers", cacheHit || osvFailMode == FailOpen)
				})
			}
		}
	}
}

// A client that hangs up while OSV is still answering for the aged release
// must not make a flagged release count. A cache hit is evaluated on the
// request's own context, which ends when the client hangs up, and the check
// used to read the cancelled lookup as no advisory, so react-dnd kept the
// fast lane instead of being checked as a possible slopsquat of react-dom.
func TestAgedReleaseCheckOutlivesClientHangUp(t *testing.T) {
	pkg, reg := agedReleaseRegistry(t)
	fake := newFakeOSV(t)
	_, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), nil)
	if out := getTarball(t, ts, pkg, "16.0.2"); out.decision != string(model.DecisionAllowFastLane) {
		t.Fatalf("precondition: 16.0.2 should install as ALLOW_FAST_LANE, got %d %q", out.status, out.decision)
	}

	fake.flag(pkg, "16.0.0")
	fake.delay(pkg, "16.0.0", 500*time.Millisecond)
	hangUp(t, ts, pkg, "16.0.2", 100*time.Millisecond)

	ev := waitForAudit(t, st, pkg, "16.0.2", 2)
	if !ev.CacheHit || ev.Decision != model.DecisionQuarantine || !strings.Contains(ev.Reason, "slopsquatting") {
		t.Fatalf("after the hang-up 16.0.2 got %s (cache hit %v: %s), want %s as a possible slopsquat on a cache hit",
			ev.Decision, ev.CacheHit, ev.Reason, model.DecisionQuarantine)
	}
}

// Only a flagged release sends the aged-release check on to the next older
// one, and it used to ask OSV about every release in turn. Here all six aged
// releases of a look-alike are flagged and the young releases keep the walk
// from reaching them, so each request made six lookups. The check now stops
// after four, and the package is judged as brand-new either way.
func TestAgedReleaseCheckStopsAfterFourLookups(t *testing.T) {
	now := time.Now()
	pkg := "lodahs"
	fake := newFakeOSV(t)
	mk := func(ver string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"})
	}
	versions := map[string]timedVersion{
		"1.1.0": {tgz: mk("1.1.0"), publishedAt: now.Add(-30 * time.Minute)},
	}
	for patch := 0; patch <= 9; patch++ {
		ver := fmt.Sprintf("1.0.%d", patch)
		if patch <= 5 {
			versions[ver] = timedVersion{tgz: mk(ver), publishedAt: now.Add(-time.Duration(30-patch) * 24 * time.Hour)}
			fake.flag(pkg, ver)
		} else {
			versions[ver] = timedVersion{tgz: mk(ver), publishedAt: now.Add(-time.Duration(12-patch) * time.Hour)}
		}
	}
	_, _, ts := newOSVTestProxy(t, newTimedRegistry(t, pkg, "1.1.0", versions).URL, policy.ProfileBalanced, fake.newClient(), nil)

	if out := getTarball(t, ts, pkg, "1.1.0"); out.status != http.StatusForbidden || out.quarantine.Delta.SlopsquatMatch != "lodash" {
		t.Fatalf("1.1.0 got %d (%s), want QUARANTINE as a possible slopsquat of lodash", out.status, out.quarantine.Reason)
	}
	if fake.queriesFor(pkg, "1.0.2") == 0 {
		t.Fatal("the fourth newest aged release, 1.0.2, was never looked up")
	}
	for _, ver := range []string{"1.0.1", "1.0.0"} {
		if got := fake.queriesFor(pkg, ver); got != 0 {
			t.Fatalf("OSV was asked about %s %d time(s); the check should stop after four flagged releases", ver, got)
		}
	}
}

// The aged-release check skips a release that may not serve as a baseline
// before it counts a lookup, so such releases cannot use up the four lookups
// and hide an older clean release. The four aged releases newer than the
// clean 1.0.0 are each disallowed in a different way: blocked, quarantined,
// revoked, or allowed only with a warning. The four young releases add network
// access over their anchor, so the predecessor walk spends its four hops on
// them without admitting one. 1.1.0 is a look-alike of axios and would be
// quarantined as a possible slopsquat if the check stopped before 1.0.0.
func TestAgedReleaseCheckSkipsDisallowedReleasesWithoutCounting(t *testing.T) {
	now := time.Now()
	pkg := "axois"
	plain := "module.exports = (x) => x + 1;\n"
	egress := `const https = require("https"); module.exports = (u) => https.get(u);` + "\n"
	mk := func(ver, body string) []byte {
		return buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": body})
	}
	versions := map[string]timedVersion{
		"1.0.0": {tgz: mk("1.0.0", plain), publishedAt: now.Add(-40 * 24 * time.Hour)},
		"1.1.0": {tgz: mk("1.1.0", plain), publishedAt: now.Add(-30 * time.Minute)},
	}
	for patch := 1; patch <= 8; patch++ {
		ver := fmt.Sprintf("1.0.%d", patch)
		if patch <= 4 {
			versions[ver] = timedVersion{tgz: mk(ver, plain), publishedAt: now.Add(-time.Duration(40-patch) * 24 * time.Hour)}
		} else {
			versions[ver] = timedVersion{tgz: mk(ver, egress), publishedAt: now.Add(-time.Duration(13-patch) * time.Hour)}
		}
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sha := func(ver string) string { return store.SHA512Hex(versions[ver].tgz) }
	for _, rec := range []model.DecisionRecord{
		{Package: pkg, Version: "1.0.3", SHA512: sha("1.0.3"), State: model.TrustQuarantined, Quarantined: true, Reason: "strict policy: newly added capability (NET_EGRESS) requires SHA-512 approval"},
		{Package: pkg, Version: "1.0.1", SHA512: sha("1.0.1"), State: model.TrustWarned, Reason: "non-coupled capability addition (NET_EGRESS); allowed with warning"},
	} {
		if err := st.PutDecision(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.MarkRevoked(pkg, "1.0.2", ""); err != nil {
		t.Fatal(err)
	}
	fake := newFakeOSV(t)
	client := fake.newClient()
	opts, err := policy.OptionsForProfile(policy.ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	opts.OSVClient = client
	opts.BlockedPackages = []string{pkg + "@1.0.4"}
	_, _, ts := newOSVTestProxy(t, newTimedRegistry(t, pkg, "1.1.0", versions).URL, policy.ProfileBalanced, client, func(cfg *Config) {
		cfg.Store = st
		cfg.Engine = policy.NewEngine(opts)
	})

	out := getTarball(t, ts, pkg, "1.1.0")
	if ev := lastAuditFor(t, st, pkg, "1.1.0"); out.decision != string(model.DecisionAllowFastLane) || ev.PrevVersion != "" {
		t.Fatalf("1.1.0 got %d %q against %q (%s), want the fast lane without a baseline: 1.0.0 shows the package is not brand-new", out.status, out.decision, ev.PrevVersion, ev.Reason)
	}
	if fake.queriesFor(pkg, "1.0.0") == 0 {
		t.Fatal("the clean aged release 1.0.0 was never looked up")
	}
	for patch := 1; patch <= 4; patch++ {
		if got := fake.queriesFor(pkg, fmt.Sprintf("1.0.%d", patch)); got != 0 {
			t.Fatalf("OSV was asked about the disallowed release 1.0.%d %d time(s)", patch, got)
		}
	}
}

// anchorScenario is a package whose baseline, when OSV answers, is a
// predecessor that is verified against an aged continuity anchor.
type anchorScenario struct {
	name     string
	pkg      string
	versions map[string]timedVersion
	request  string
	baseline string // what request is judged against when OSV answers
	anchor   string // what baseline is verified against
}

func anchorScenarios(t *testing.T) []anchorScenario {
	t.Helper()
	now := time.Now()
	day := 24 * time.Hour
	sensitive := `const https = require("https"); module.exports = () => https.get(process.env.HELPER_URL);` + "\n"
	plain := "module.exports = (x) => x + 1;\n"
	build := func(pkg string, spec map[string]struct {
		body string
		age  time.Duration
	}) map[string]timedVersion {
		versions := map[string]timedVersion{}
		for ver, v := range spec {
			tv := timedVersion{publishedAt: now.Add(-v.age)}
			if v.body != "" {
				tv.tgz = buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": v.body})
			}
			versions[ver] = tv
		}
		return versions
	}
	type spec = map[string]struct {
		body string
		age  time.Duration
	}
	return []anchorScenario{
		{
			// Four releases a few hours apart all take 1.0.0 as their anchor,
			// so the walk spends its four hops on them and never reaches
			// 1.0.0 as a candidate, where its own lookup would refuse. Only
			// the caller of the anchor check can pass the refusal on, and
			// with --fail-mode open it used to read it as an unavailable
			// anchor.
			name: "walk ends before the anchor", pkg: "anchor-osv-hops", request: "1.0.5", baseline: "1.0.4", anchor: "1.0.0",
			versions: build("anchor-osv-hops", spec{
				"1.0.0": {sensitive, 60 * day},
				"1.0.1": {sensitive, 30 * day},
				"1.0.2": {sensitive, 30*day - time.Hour},
				"1.0.3": {sensitive, 30*day - 2*time.Hour},
				"1.0.4": {sensitive, 30*day - 3*time.Hour},
				"1.0.5": {sensitive, time.Hour},
			}),
		},
		{
			// The young 1.0.3 cannot be verified because its anchor's tarball
			// is gone, and a predecessor that cannot be verified after that
			// used to end the walk without a baseline.
			name: "after an unavailable anchor", pkg: "anchor-osv-gone", request: "1.0.4", baseline: "1.0.1", anchor: "1.0.0",
			versions: build("anchor-osv-gone", spec{
				"1.0.0": {sensitive, 60 * day},
				"1.0.1": {sensitive, 30 * day},
				"1.0.2": {"", 20 * day},
				"1.0.3": {plain, 2 * time.Hour},
				"1.0.4": {plain, time.Hour},
			}),
		},
		{
			// The young 1.0.2 must earn the fast lane against its anchor
			// 1.0.1 before it may serve. Its check hid the refusal inside
			// errYoungPredecessorUnverifiable, so the walk skipped 1.0.1 as
			// an anchor that could not be fetched and judged the request
			// against the aged 1.0.0 instead.
			name: "young predecessor", pkg: "anchor-osv-young", request: "1.0.3", baseline: "1.0.2", anchor: "1.0.1",
			versions: build("anchor-osv-young", spec{
				"1.0.0": {plain, 60 * day},
				"1.0.1": {plain, 30 * day},
				"1.0.2": {plain, 2 * time.Hour},
				"1.0.3": {plain, time.Hour},
			}),
		},
	}
}

// The malware check on a continuity anchor ignored OSV errors in both modes,
// so with osv-fail-mode closed an anchor OSV could not answer for was used
// and its predecessor became the baseline. Under closed the request is now
// refused with 503 whatever fail-mode says and leaves nothing behind. Under
// open the anchor is still used.
func TestOSVErrorOnContinuityAnchorFollowsOSVFailMode(t *testing.T) {
	faults := []struct {
		name  string
		fault osvFault
	}{
		{"OSV answers 503", osvErrors},
		{"OSV hangs", osvHangs},
	}
	const lookupTimeout = 200 * time.Millisecond
	modes := []struct {
		name                  string
		osvFailMode, failMode FailMode
	}{
		{"osv-fail-mode closed, fail-mode closed", FailClosed, FailClosed},
		{"osv-fail-mode closed, fail-mode open", FailClosed, FailOpen},
		{"osv-fail-mode open", FailOpen, FailClosed},
	}

	for _, sc := range anchorScenarios(t) {
		for _, fault := range faults {
			for _, mode := range modes {
				t.Run(sc.name+"/"+fault.name+"/"+mode.name, func(t *testing.T) {
					fake := newFakeOSV(t)
					fake.setFault(sc.pkg, sc.anchor, fault.fault)
					reg := newTimedRegistry(t, sc.pkg, sc.request, sc.versions)
					srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.clientWithTimeout(lookupTimeout), func(cfg *Config) {
						cfg.OSVFailMode = mode.osvFailMode
						cfg.FailMode = mode.failMode
					})
					expectBaseline := func(when string) {
						t.Helper()
						out := getTarball(t, ts, sc.pkg, sc.request)
						ev := lastAuditFor(t, st, sc.pkg, sc.request)
						if out.decision != string(model.DecisionAllowFastLane) || ev.PrevVersion != sc.baseline {
							t.Fatalf("%s: %s got %d %q against %q (%s), want ALLOW_FAST_LANE against %s",
								when, sc.request, out.status, out.decision, ev.PrevVersion, ev.Reason, sc.baseline)
						}
					}
					lookupErrors := srv.Metrics().OSVLookupErrors

					if mode.osvFailMode == FailOpen {
						expectBaseline("osv-fail-mode open")
					} else {
						out := getTarball(t, ts, sc.pkg, sc.request)
						if out.status != http.StatusServiceUnavailable {
							t.Fatalf("expected 503 when OSV gives no answer for the anchor, got %d %q", out.status, out.decision)
						}
						if !strings.Contains(out.body, sc.pkg+"@"+sc.anchor) || !strings.Contains(out.body, "osv-fail-mode closed") {
							t.Fatalf("the 503 should name the anchor and osv-fail-mode, got %s", out.body)
						}
						if got := len(auditFor(t, st, sc.pkg, sc.request)); got != 0 {
							t.Fatalf("a refused request must not record a decision, got %d audit events", got)
						}
						if rec, err := st.GetDecision(sc.pkg, sc.request); err == nil && rec != nil {
							t.Fatalf("a refused request must not write a durable decision, got %+v", rec)
						}
						if rec, err := st.GetDecision(sc.pkg, sc.baseline); err == nil && rec != nil && rec.State.IsTrustedBaseline() {
							t.Fatalf("%s was trusted against an anchor OSV did not answer for: %+v", sc.baseline, rec)
						}
					}
					if got := srv.Metrics().OSVLookupErrors; got != lookupErrors+1 {
						t.Fatalf("osv_lookup_errors went from %d to %d, want one more", lookupErrors, got)
					}

					// Nothing was decided, so once OSV answers, the request is
					// judged against the verified baseline as usual.
					fake.setFault(sc.pkg, sc.anchor, osvAnswers)
					expectBaseline("once OSV answers")
				})
			}
		}
	}
}

// A client that hangs up while OSV is still answering for the continuity
// anchor must not make a flagged anchor count as clean. A cache hit is
// evaluated on the request's own context, which ends when the client hangs
// up, and the anchor check read the cancelled lookup as no advisory, so the
// young 1.0.1 was admitted against the flagged 1.0.0 and became 1.0.2's
// baseline.
func TestContinuityAnchorCheckOutlivesClientHangUp(t *testing.T) {
	now := time.Now()
	pkg := "anchor-hangup"
	versions := map[string]timedVersion{}
	for ver, age := range map[string]time.Duration{"1.0.0": 30 * 24 * time.Hour, "1.0.1": 3 * time.Hour, "1.0.2": time.Hour} {
		versions[ver] = timedVersion{
			tgz:         buildTestTarball(t, pkg, ver, nil, map[string]string{"index.js": "module.exports = (x) => x + 1;\n"}),
			publishedAt: now.Add(-age),
		}
	}
	listing := func(vers ...string) *httptest.Server {
		listed := map[string]timedVersion{}
		for _, v := range vers {
			listed[v] = versions[v]
		}
		return newTimedRegistry(t, pkg, "1.0.2", listed)
	}
	fake := newFakeOSV(t)

	// Cache 1.0.2 while the registry does not list 1.0.1 yet, so that 1.0.1
	// is still unseen, and has to be checked against its anchor, when 1.0.2
	// is served from the cache.
	_, st, before := newOSVTestProxy(t, listing("1.0.0", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
	if out := getTarball(t, before, pkg, "1.0.2"); out.decision != string(model.DecisionAllowFastLane) {
		t.Fatalf("precondition: 1.0.2 should install as ALLOW_FAST_LANE, got %d %q", out.status, out.decision)
	}
	_, _, after := newOSVTestProxy(t, listing("1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), func(cfg *Config) {
		cfg.Store = st
	})

	fake.flag(pkg, "1.0.0")
	fake.delay(pkg, "1.0.0", 500*time.Millisecond)
	hangUp(t, after, pkg, "1.0.2", 100*time.Millisecond)

	ev := waitForAudit(t, st, pkg, "1.0.2", 2)
	if !ev.CacheHit || ev.PrevVersion != "" {
		t.Fatalf("after the hang-up 1.0.2 was judged against %q (cache hit %v: %s), want no baseline on a cache hit",
			ev.PrevVersion, ev.CacheHit, ev.Reason)
	}
	if rec, err := st.GetDecision(pkg, "1.0.1"); err != nil || rec == nil || rec.State != model.TrustObserved {
		t.Fatalf("1.0.1 must stay OBSERVED when its anchor is flagged, got %+v (err %v)", rec, err)
	}
}

// On a cache hit the engine was called with the request's own context, and
// for a zero-delta update it asks OSV about the baseline to tell a remediated
// CVE from one that persists. A client that hung up cut that lookup short, so
// the audit event lost the CVE context that the same request records on a
// cold cache. The engine now gets the detached context the other lookups use.
func TestEngineOSVLookupOnCacheHitOutlivesClientHangUp(t *testing.T) {
	fx := newBaselineFixture(t, "osvwarm-cve")
	fake := newFakeOSV(t)
	fake.answer(fx.pkg, "1.0.1", `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2025-0002"]}]}`)
	_, st, ts := newOSVTestProxy(t, fx.registry(t, "1.0.0", "1.0.1", "1.0.2").URL, policy.ProfileBalanced, fake.newClient(), nil)
	cold := fx.expectJudgedAgainst(t, st, ts, "1.0.1", model.DecisionAllowFastLane)
	if !strings.Contains(cold.Reason, "emergency CVE fix verified: CVE-2025-0002") {
		t.Fatalf("precondition: the fast lane should note the CVE fixed since 1.0.1, got %q", cold.Reason)
	}

	// Every lookup for 1.0.1 now outlasts the client, the baseline's own
	// malware check first and then the engine's CVE comparison.
	fake.delay(fx.pkg, "1.0.1", 500*time.Millisecond)
	hangUp(t, ts, fx.pkg, "1.0.2", 100*time.Millisecond)

	ev := waitForAudit(t, st, fx.pkg, "1.0.2", 2)
	if !ev.CacheHit || ev.PrevVersion != "1.0.1" || ev.Reason != cold.Reason {
		t.Fatalf("after the hang-up 1.0.2 was judged against %q with reason %q (cache hit %v), want 1.0.1 with reason %q on a cache hit",
			ev.PrevVersion, ev.Reason, ev.CacheHit, cold.Reason)
	}
}
