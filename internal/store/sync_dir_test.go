package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

// recordDirSyncs makes s record the directories it syncs. It returns a
// function that hands back and clears those recorded so far, and one that
// sets the error that the syncs fail with.
func recordDirSyncs(s *Store) (took func() []string, failWith func(error)) {
	var mu sync.Mutex
	var synced []string
	var fail error
	s.testSyncDirHook = func(dir string) error {
		mu.Lock()
		defer mu.Unlock()
		synced = append(synced, dir)
		return fail
	}
	took = func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := synced
		synced = nil
		return got
	}
	failWith = func(err error) {
		mu.Lock()
		defer mu.Unlock()
		fail = err
	}
	return took, failWith
}

func syncTestAuditEvent(i int) model.AuditEvent {
	return model.AuditEvent{
		Timestamp:  time.Now().UTC().Add(time.Duration(i) * time.Second),
		Package:    "sync-pkg",
		NewVersion: fmt.Sprintf("1.0.%d", i),
		SHA512:     SHA512Hex([]byte("sync-pkg")),
		Decision:   model.DecisionAllowFastLane,
		Reason:     "zero-delta fast lane verification event",
	}
}

// decisions.json and approvals.json are renamed into the data directory, and
// each new audit log is created there, the next one after a rotation that
// renamed the others. Until the directory is synced, a power loss can take
// any of that back. The caches are not synced: douse can fetch and inspect
// again what they lose.
func TestDurableRecordsSyncTheirDirectory(t *testing.T) {
	s, err := NewWithOptions(t.TempDir(), Options{MaxAuditBytes: 2048, MaxAuditBackups: 2})
	if err != nil {
		t.Fatal(err)
	}
	took, _ := recordDirSyncs(s)
	base := s.BaseDir()
	expect := func(step string, want ...string) {
		t.Helper()
		if got := took(); !slices.Equal(got, want) {
			t.Fatalf("%s synced %q, want %q", step, got, want)
		}
	}
	sha := SHA512Hex([]byte("sync-pkg"))

	if err := s.PutDecision(model.DecisionRecord{Package: "sync-pkg", Version: "1.0.0", SHA512: sha, State: model.TrustAdmitted, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	expect("a decision", base)
	if err := s.PutApproval(model.ApprovalRecord{Package: "sync-pkg", Version: "1.0.0", SHA512: sha, ApprovedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	expect("an approval", base)
	if err := s.DeleteApproval("sync-pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	expect("a revocation", base)

	if err := s.AppendAudit(syncTestAuditEvent(0)); err != nil {
		t.Fatal(err)
	}
	expect("the first audit event", base)
	if err := s.AppendAudit(syncTestAuditEvent(1)); err != nil {
		t.Fatal(err)
	}
	expect("an audit event appended to the log")
	rotated := filepath.Join(base, auditFile+".1")
	for i := 2; ; i++ {
		if i > 100 {
			t.Fatal("the audit log never rotated")
		}
		if err := s.AppendAudit(syncTestAuditEvent(i)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(rotated); err == nil {
			break
		}
		expect(fmt.Sprintf("audit event %d appended to the log", i))
	}
	expect("the audit event after a rotation", base)

	if err := s.PutFingerprint(model.Fingerprint{Package: "sync-pkg", Version: "1.0.0", SHA512: sha}); err != nil {
		t.Fatal(err)
	}
	expect("a fingerprint")
}

// A write is reported as failed when its directory cannot be synced. A new
// audit log is then removed, so that the next append creates it and syncs the
// directory again.
func TestDurableWriteFailsWhenItsDirectoryCannotBeSynced(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	took, failWith := recordDirSyncs(s)
	syncErr := errors.New("disk gone")
	failWith(syncErr)
	sha := SHA512Hex([]byte("sync-pkg"))

	if err := s.PutDecision(model.DecisionRecord{Package: "sync-pkg", Version: "1.0.0", SHA512: sha, State: model.TrustAdmitted, Reason: "test"}); !errors.Is(err, syncErr) {
		t.Fatalf("PutDecision with a failing directory sync = %v, want %v", err, syncErr)
	}
	if err := s.PutApproval(model.ApprovalRecord{Package: "sync-pkg", Version: "1.0.0", SHA512: sha, ApprovedBy: "tester"}); !errors.Is(err, syncErr) {
		t.Fatalf("PutApproval with a failing directory sync = %v, want %v", err, syncErr)
	}
	if err := s.AppendAudit(syncTestAuditEvent(0)); !errors.Is(err, syncErr) {
		t.Fatalf("AppendAudit with a failing directory sync = %v, want %v", err, syncErr)
	}
	if _, err := os.Stat(filepath.Join(s.BaseDir(), auditFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("audit log after a failed directory sync: %v, want it removed", err)
	}
	took()

	failWith(nil)
	if err := s.AppendAudit(syncTestAuditEvent(1)); err != nil {
		t.Fatal(err)
	}
	if got := took(); !slices.Equal(got, []string{s.BaseDir()}) {
		t.Fatalf("the next audit event synced %q, want %q", got, []string{s.BaseDir()})
	}
	if res, err := s.VerifyAuditChain(); err != nil || !res.Valid || res.ChainedEvents != 1 {
		t.Fatalf("VerifyAuditChain = %+v, %v, want one chained event", res, err)
	}
}
