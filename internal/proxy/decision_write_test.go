package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

// breakDecisionsFile makes writes of st's decisions.json fail, the way a
// full or failing disk would, until restore is called: the file moves aside
// and a directory takes its place. It may run on a server goroutine, so it
// reports with t.Errorf.
func breakDecisionsFile(t *testing.T, st *store.Store) (restore func()) {
	path := filepath.Join(st.BaseDir(), "decisions.json")
	aside := path + ".aside"
	if err := os.Rename(path, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Errorf("move decisions.json aside: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Errorf("put a directory where decisions.json was: %v", err)
	}
	return func() {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove the directory: %v", err)
		}
		if err := os.Rename(aside, path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("put decisions.json back: %v", err)
		}
	}
}

// breakDecisionsWriteOf makes the durable write of pkg@version's next verdict
// fail, and returns a channel that hands over the function that repairs
// decisions.json once that write was reached.
func breakDecisionsWriteOf(t *testing.T, srv *Server, st *store.Store, pkg, version string) <-chan func() {
	broken := make(chan func(), 1)
	var fired atomic.Bool
	srv.hooks.beforeDurableWrite = func(p, v string) {
		if p == pkg && v == version && fired.CompareAndSwap(false, true) {
			broken <- breakDecisionsFile(t, st)
		}
	}
	return broken
}

func waitForBrokenWrite(t *testing.T, broken <-chan func()) (restore func()) {
	t.Helper()
	select {
	case restore = <-broken:
		return restore
	case <-time.After(5 * time.Second):
		t.Fatal("the verdict never reached its write to decisions.json")
		return nil
	}
}

// A verdict that decisions.json did not take was served in fail-closed mode:
// only a malware advisory that another douse had recorded stopped it, and the
// version was served while a restart would not know the verdict. The request
// is now refused with a 500, as for a failed audit write, and the verdict is
// in the audit log. Fail-open mode serves it, as before.
func TestVerdictThatDecisionsJSONDidNotTakeIsRefusedFailClosed(t *testing.T) {
	for _, mode := range []FailMode{FailClosed, FailOpen} {
		t.Run(string(mode), func(t *testing.T) {
			pkg := "decision-write-" + string(mode)
			reg, _ := sameCodeRegistry(t, pkg)
			fake := newFakeOSV(t)
			srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), func(cfg *Config) { cfg.FailMode = mode })
			broken := breakDecisionsWriteOf(t, srv, st, pkg, "1.0.1")

			out := getTarball(t, ts, pkg, "1.0.1")
			waitForBrokenWrite(t, broken)()
			if ev := lastAuditFor(t, st, pkg, "1.0.1"); ev.Decision != model.DecisionAllowFastLane {
				t.Fatalf("audit event for 1.0.1: %s, want the fast lane verdict", ev.Decision)
			}
			if _, err := st.GetDecision(pkg, "1.0.1"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("decisions.json took the verdict after all: %v", err)
			}
			switch mode {
			case FailClosed:
				if out.status != http.StatusInternalServerError || !strings.Contains(out.body, "durable decision write failed (fail-closed)") {
					t.Fatalf("1.0.1 got %d %q (%s), want a 500 saying that the decision was not written", out.status, out.decision, out.body)
				}
			case FailOpen:
				if out.status != http.StatusOK {
					t.Fatalf("1.0.1 got %d %q (%s), want it served in fail-open mode", out.status, out.decision, out.body)
				}
			}

			if out := getTarball(t, ts, pkg, "1.0.1"); out.status != http.StatusOK || out.decision != string(model.DecisionAllowFastLane) {
				t.Fatalf("1.0.1 got %d %q once decisions.json could be written, want the fast lane", out.status, out.decision)
			}
			if rec, err := st.GetDecision(pkg, "1.0.1"); err != nil || rec.State != model.TrustAdmitted {
				t.Fatalf("decision for 1.0.1 = %+v, %v; want it admitted", rec, err)
			}
		})
	}
}

// When decisions.json does not take a malware quarantine in fail-closed
// mode, the request is refused with a 500 and the mark still holds in the
// process: while OSV gives no answer, the version is refused and kept off
// latest.
func TestMalwareQuarantineThatDecisionsJSONDidNotTakeHoldsInProcess(t *testing.T) {
	const pkg = "decision-write-mark"
	reg, _ := sameCodeRegistry(t, pkg)
	fake := newFakeOSV(t)
	fake.flag(pkg, "1.0.1")
	srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), nil)
	broken := breakDecisionsWriteOf(t, srv, st, pkg, "1.0.1")

	out := getTarball(t, ts, pkg, "1.0.1")
	waitForBrokenWrite(t, broken)()
	if out.status != http.StatusInternalServerError {
		t.Fatalf("1.0.1 got %d %q (%s), want a 500 saying that the decision was not written", out.status, out.decision, out.body)
	}
	if ev := lastAuditFor(t, st, pkg, "1.0.1"); ev.Decision != model.DecisionQuarantine || len(ev.MalwareAdvisories) != 1 {
		t.Fatalf("audit event for 1.0.1: %s with advisories %v, want the malware quarantine", ev.Decision, ev.MalwareAdvisories)
	}

	fake.setFailing(true)
	if out := getTarball(t, ts, pkg, "1.0.1"); out.status != http.StatusForbidden || out.quarantine.Decision != model.DecisionQuarantine || out.quarantine.Delta.OSVStatus != model.OSVUnavailable {
		t.Fatalf("1.0.1 got %d (%s, osv_status %q) while OSV gives no answer, want the mark held in the process to refuse it", out.status, out.quarantine.Decision, out.quarantine.Delta.OSVStatus)
	}
	if got := packumentLatest(t, ts, pkg); got == "1.0.1" {
		t.Fatal("latest = 1.0.1 while it holds a malware mark")
	}
}

// A version admitted before OSV flagged it kept its admission in
// decisions.json when that file did not take the malware quarantine, and a
// restart took the record over the audit log, so it forgot the mark: while
// OSV gave no answer, the version was served, advertised as latest and
// trusted as a baseline again. The restart now rebuilds a mark that the audit
// log recorded after the record was written, and writes it to decisions.json.
func TestRestartRebuildsMalwareMarkThatDecisionsJSONDidNotTake(t *testing.T) {
	for i, tc := range osvDownCases() {
		t.Run(tc.name, func(t *testing.T) {
			pkg := fmt.Sprintf("decision-write-restart%d", i)
			reg, _ := sameCodeRegistry(t, pkg)
			fake := newFakeOSV(t)
			srv, st, ts := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, fake.newClient(), nil)
			if out := getTarball(t, ts, pkg, "1.0.1"); out.decision != string(model.DecisionAllowFastLane) {
				t.Fatalf("precondition: 1.0.1 got %d %q, want the fast lane", out.status, out.decision)
			}

			fake.flag(pkg, "1.0.1")
			broken := breakDecisionsWriteOf(t, srv, st, pkg, "1.0.1")
			out := getTarball(t, ts, pkg, "1.0.1")
			waitForBrokenWrite(t, broken)()
			if out.status != http.StatusInternalServerError {
				t.Fatalf("1.0.1 got %d %q (%s), want a 500 saying that the decision was not written", out.status, out.decision, out.body)
			}
			if rec, err := st.GetDecision(pkg, "1.0.1"); err != nil || rec.State != model.TrustAdmitted || rec.HasMalwareAdvisory() {
				t.Fatalf("precondition: decisions.json must still hold the admission of 1.0.1, got %+v, %v", rec, err)
			}

			restarted, err := store.New(st.BaseDir())
			if err != nil {
				t.Fatal(err)
			}
			_, _, down := newOSVTestProxy(t, reg.URL, policy.ProfileBalanced, tc.down(fake), func(cfg *Config) { cfg.Store = restarted })
			expectMarkHolds(t, restarted, down, pkg, tc.status)
		})
	}
}
