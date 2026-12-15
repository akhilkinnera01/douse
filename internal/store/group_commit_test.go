package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

type recordingAuditSink struct {
	mu     sync.Mutex
	events []model.AuditEvent
}

func (r *recordingAuditSink) Enqueue(ev model.AuditEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *recordingAuditSink) Stats() AuditSinkStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return AuditSinkStats{Sent: int64(len(r.events))}
}

func (r *recordingAuditSink) Close(context.Context) error { return nil }

func (r *recordingAuditSink) Snapshot() []model.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.AuditEvent, len(r.events))
	copy(out, r.events)
	return out
}

// TestPutDecisionBatchDirtyKeyInheritsPersistenceError verifies that when two
// concurrent callers in the same group-commit batch write identical records for
// the same key, the second caller MUST NOT treat the first caller's uncommitted
// in-memory mutation as an already-durable no-op: if persistDecisionsLocked
// fails, BOTH callers receive the persistence error and the in-memory cache is
// invalidated so subsequent reads cannot observe uncommitted state.
func TestPutDecisionBatchDirtyKeyInheritsPersistenceError(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	shaA := SHA512Hex([]byte("pkg-dirty-a"))
	shaClean := SHA512Hex([]byte("pkg-already-persisted"))

	// Seed an unrelated pre-existing durable record on disk before the batch.
	cleanRec := model.DecisionRecord{
		Package: "already-durable",
		Version: "1.0.0",
		SHA512:  shaClean,
		State:   model.TrustAdmitted,
		Reason:  "pre-seeded",
	}
	if err := s.PutDecision(cleanRec); err != nil {
		t.Fatalf("seed clean record: %v", err)
	}

	// Coordinate 3 callers into a single batch:
	//   reqA: new mutation for dirty-pkg@1.0.0
	//   reqB: identical record for dirty-pkg@1.0.0 (hits dirty key!)
	//   reqC: identical record for already-durable@1.0.0 (already on disk, untouched)
	// First leader call pauses at testBeforeDecisionBatch until all 3 callers
	// are queued in s.decisionGroup.queue.
	var batchCalls atomic.Int32
	gate := make(chan struct{})
	s.testBeforeDecisionBatch = func() {
		if batchCalls.Add(1) == 1 {
			<-gate
		}
	}
	injectedErr := errors.New("injected decisions disk failure")
	var failPersist atomic.Bool
	failPersist.Store(true)
	s.testWriteDecisionsHook = func(path string, data []byte, perm os.FileMode) error {
		if failPersist.Load() {
			return injectedErr
		}
		return writeFileAtomic(path, data, perm)
	}

	dirtyRec := model.DecisionRecord{
		Package: "dirty-pkg",
		Version: "1.0.0",
		SHA512:  shaA,
		State:   model.TrustAdmitted,
		Reason:  "clean",
	}

	errChA := make(chan error, 1)
	errChB := make(chan error, 1)
	errChC := make(chan error, 1)

	go func() { errChA <- s.PutDecision(dirtyRec) }()
	// Wait until reqA is leader (in testBeforeDecisionBatch, queue has reqA).
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.decisionGroup.mu.Lock()
		n := len(s.decisionGroup.queue)
		flushing := s.decisionGroup.flushing
		s.decisionGroup.mu.Unlock()
		if flushing && n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for leader reqA")
		}
		time.Sleep(time.Millisecond)
	}

	// Queue reqB (same key, identical record!) and reqC (already durable key).
	go func() { errChB <- s.PutDecision(dirtyRec) }()
	go func() { errChC <- s.PutDecision(cleanRec) }()
	deadline = time.Now().Add(3 * time.Second)
	for {
		s.decisionGroup.mu.Lock()
		n := len(s.decisionGroup.queue)
		s.decisionGroup.mu.Unlock()
		if n == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for reqB and reqC to join batch")
		}
		time.Sleep(time.Millisecond)
	}

	// Release the batch leader; all 3 items are processed in one putDecisionBatch call.
	close(gate)

	errA := <-errChA
	errB := <-errChB
	errC := <-errChC

	if !errors.Is(errA, injectedErr) {
		t.Fatalf("reqA err = %v, want %v", errA, injectedErr)
	}
	if !errors.Is(errB, injectedErr) {
		t.Fatalf("reqB (same dirty key) err = %v, want %v — uncommitted mutation must NOT be skipped as no-op", errB, injectedErr)
	}
	if errC != nil {
		t.Fatalf("reqC (untouched already-durable key) err = %v, want nil", errC)
	}

	// Uncommitted mutation MUST NOT remain visible in memory after persistence failure.
	failPersist.Store(false)
	if got, err := s.GetDecision("dirty-pkg", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetDecision(dirty-pkg) after failed persist = (%+v, %v), want ErrNotFound", got, err)
	}
	// Pre-existing durable record must still reload cleanly from disk.
	if got, err := s.GetDecision("already-durable", "1.0.0"); err != nil || got.SHA512 != shaClean {
		t.Fatalf("GetDecision(already-durable) = (%+v, %v), want preserved durable record", got, err)
	}
}

func TestPutDecisionBatchCoalescingAndAdvisories(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Seed a quarantined package with a malware advisory AND a non-malware
	// policy-quarantined package to verify refuseAdvisories, ErrMalwareOnRecord,
	// and Quarantined-flag preservation inside coalesced batches.
	malSHA := SHA512Hex([]byte("mal-pkg"))
	if err := s.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           "mal-pkg",
		Version:           "1.0.0",
		SHA512:            malSHA,
		State:             model.TrustQuarantined,
		Reason:            "malware",
		MalwareAdvisories: []string{"MAL-2026-0001"},
	}); err != nil {
		t.Fatalf("seed mal-pkg: %v", err)
	}
	quarSHA := SHA512Hex([]byte("quar-pkg"))
	if err := s.PutDecision(model.DecisionRecord{
		Package: "quar-pkg",
		Version: "1.0.0",
		SHA512:  quarSHA,
		State:   model.TrustQuarantined,
		Reason:  "added capability",
	}); err != nil {
		t.Fatalf("seed quar-pkg: %v", err)
	}

	var diskWrites atomic.Int64
	s.testWriteDecisionsHook = func(path string, data []byte, perm os.FileMode) error {
		diskWrites.Add(1)
		return writeFileAtomic(path, data, perm)
	}

	// Release 16 concurrent writers together into coalesced batches.
	var startGate sync.WaitGroup
	startGate.Add(1)
	var wg sync.WaitGroup
	errs := make([]error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			startGate.Wait()
			rec := model.DecisionRecord{
				Package: fmt.Sprintf("pkg-%02d", idx),
				Version: "1.0.0",
				SHA512:  SHA512Hex([]byte(fmt.Sprintf("payload-%02d", idx))),
				State:   model.TrustAdmitted,
				Reason:  "admitted",
			}
			errs[idx] = s.PutDecision(rec)
		}(i)
	}
	startGate.Done()
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("worker %d failed: %v", i, e)
		}
	}

	// Rewriting identical warm-hit decisions must NOT trigger additional disk writes.
	writesAfterCold := diskWrites.Load()
	for i := range 16 {
		rec := model.DecisionRecord{
			Package: fmt.Sprintf("pkg-%02d", i),
			Version: "1.0.0",
			SHA512:  SHA512Hex([]byte(fmt.Sprintf("payload-%02d", i))),
			State:   model.TrustAdmitted,
			Reason:  "admitted",
		}
		if err := s.PutDecision(rec); err != nil {
			t.Fatalf("warm identical PutDecision %d: %v", i, err)
		}
	}
	if got := diskWrites.Load(); got != writesAfterCold {
		t.Fatalf("identical warm-hit decisions triggered %d extra disk writes, want 0", got-writesAfterCold)
	}

	// Refuse baseline promotion AND approval when malware advisory is on record.
	if err := s.PutDecision(model.DecisionRecord{
		Package: "mal-pkg",
		Version: "1.0.0",
		SHA512:  malSHA,
		State:   model.TrustAdmitted,
	}); !errors.Is(err, ErrMalwareOnRecord) {
		t.Fatalf("expected ErrMalwareOnRecord promoting mal-pkg, got %v", err)
	}
	if err := s.PutDecision(model.DecisionRecord{
		Package: "mal-pkg",
		Version: "1.0.0",
		SHA512:  malSHA,
		State:   model.TrustApproved,
	}); !errors.Is(err, ErrMalwareOnRecord) {
		t.Fatalf("expected ErrMalwareOnRecord approving mal-pkg, got %v", err)
	}

	// Temporary approval on a policy-quarantined version must preserve Quarantined=true.
	if err := s.PutDecision(model.DecisionRecord{
		Package: "quar-pkg",
		Version: "1.0.0",
		SHA512:  quarSHA,
		State:   model.TrustApproved,
		Reason:  "temporary override",
	}); err != nil {
		t.Fatalf("approve quar-pkg: %v", err)
	}

	// Fresh Store reload from disk must see every persisted record identically.
	reloaded, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		got, err := reloaded.GetDecision(fmt.Sprintf("pkg-%02d", i), "1.0.0")
		if err != nil || got.State != model.TrustAdmitted {
			t.Fatalf("reloaded pkg-%02d = (%+v, %v), want ADMITTED", i, got, err)
		}
	}
	malGot, err := reloaded.GetDecision("mal-pkg", "1.0.0")
	if err != nil || !malGot.Quarantined || !malGot.HasMalwareAdvisory() {
		t.Fatalf("reloaded mal-pkg = (%+v, %v), want Quarantined=true and malware advisory preserved", malGot, err)
	}
	quarGot, err := reloaded.GetDecision("quar-pkg", "1.0.0")
	if err != nil || quarGot.State != model.TrustApproved || !quarGot.Quarantined {
		t.Fatalf("reloaded quar-pkg = (%+v, %v), want APPROVED with historical Quarantined=true preserved", quarGot, err)
	}
}

func TestAppendAuditBatchDurabilityRotationAndSyncFailure(t *testing.T) {
	t.Run("concurrent_group_commit_fifo_and_cross_process", func(t *testing.T) {
		dir := t.TempDir()
		sink := &recordingAuditSink{}
		s1, err := NewWithOptions(dir, Options{AuditSink: sink})
		if err != nil {
			t.Fatal(err)
		}
		var syncCalls atomic.Int64
		s1.testAuditSyncHook = func(f *os.File) error {
			syncCalls.Add(1)
			return f.Sync()
		}

		// Hold leader briefly so multiple goroutines coalesce into one batch.
		var batchCalls atomic.Int32
		gate := make(chan struct{})
		s1.testBeforeAuditBatch = func() {
			if batchCalls.Add(1) == 1 {
				<-gate
			}
		}

		const workers = 24
		errCh := make(chan error, workers)
		for i := range workers {
			go func(idx int) {
				errCh <- s1.AppendAudit(model.AuditEvent{
					Package:    fmt.Sprintf("audit-pkg-%02d", idx),
					NewVersion: "1.0.0",
					Decision:   model.DecisionAllowFastLane,
					Reason:     "group commit test",
				})
			}(i)
		}

		deadline := time.Now().Add(3 * time.Second)
		for {
			s1.auditGroup.mu.Lock()
			n := len(s1.auditGroup.queue)
			flushing := s1.auditGroup.flushing
			s1.auditGroup.mu.Unlock()
			if flushing && n == workers {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %d queued audit events (got %d)", workers, n)
			}
			time.Sleep(time.Millisecond)
		}
		close(gate)

		for i := range workers {
			if err := <-errCh; err != nil {
				t.Fatalf("AppendAudit worker %d failed: %v", i, err)
			}
		}
		if got := syncCalls.Load(); got != 1 {
			t.Fatalf("expected all %d queued audit events to coalesce into 1 fsync, got %d", workers, got)
		}

		// Verify AuditSink received all 24 events in exact hash-chain FIFO order.
		evts := sink.Snapshot()
		if len(evts) != workers {
			t.Fatalf("AuditSink received %d events, want %d", len(evts), workers)
		}
		for i := 1; i < len(evts); i++ {
			if evts[i].PrevHash != evts[i-1].EntryHash {
				t.Fatalf("AuditSink FIFO chain break at %d: prev=%s != prior entry=%s", i, evts[i].PrevHash, evts[i-1].EntryHash)
			}
		}

		// External process (second Store instance on same dir) appends an event;
		// s1 must detect the changed audit.jsonl via auditHeadStamp and chain cleanly.
		s2, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s2.AppendAudit(model.AuditEvent{
			Package:    "external-proc-pkg",
			NewVersion: "2.0.0",
			Decision:   model.DecisionAllowFastLane,
		}); err != nil {
			t.Fatalf("external s2 AppendAudit: %v", err)
		}
		if err := s1.AppendAudit(model.AuditEvent{
			Package:    "post-external-pkg",
			NewVersion: "3.0.0",
			Decision:   model.DecisionAllowFastLane,
		}); err != nil {
			t.Fatalf("s1 post-external AppendAudit: %v", err)
		}

		if res, err := s1.VerifyAuditChain(); err != nil || !res.Valid || res.TotalEvents != workers+2 {
			t.Fatalf("VerifyAuditChain() = (%+v, %v), want valid with %d events", res, err, workers+2)
		}
	})

	t.Run("mid_batch_rotation_preserves_chain_across_backup", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewWithOptions(dir, Options{
			MaxAuditBytes:   1200,
			MaxAuditBackups: 6,
		})
		if err != nil {
			t.Fatal(err)
		}
		var batchCalls atomic.Int32
		gate := make(chan struct{})
		s.testBeforeAuditBatch = func() {
			if batchCalls.Add(1) == 1 {
				<-gate
			}
		}
		const n = 10
		errCh := make(chan error, n)
		for i := range n {
			go func(idx int) {
				errCh <- s.AppendAudit(model.AuditEvent{
					Package:    fmt.Sprintf("rot-pkg-%02d", idx),
					NewVersion: "1.0.0",
					Decision:   model.DecisionAllowFastLane,
					Reason:     strings.Repeat("x", 80),
				})
			}(i)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			s.auditGroup.mu.Lock()
			q := len(s.auditGroup.queue)
			f := s.auditGroup.flushing
			s.auditGroup.mu.Unlock()
			if f && q == n {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %d queued rotation events (got %d)", n, q)
			}
			time.Sleep(time.Millisecond)
		}
		close(gate)
		for i := range n {
			if err := <-errCh; err != nil {
				t.Fatalf("rotation AppendAudit %d failed: %v", i, err)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, auditFile+".1")); err != nil {
			t.Fatalf("expected rotated audit backup .1, got %v", err)
		}
		if res, err := s.VerifyAuditChain(); err != nil || !res.Valid || res.TotalEvents != n {
			t.Fatalf("VerifyAuditChain() after mid-batch rotation = (%+v, %v), want valid with %d events", res, err, n)
		}
	})

	t.Run("sync_failure_propagates_to_all_waiters_and_skips_sink", func(t *testing.T) {
		dir := t.TempDir()
		sink := &recordingAuditSink{}
		s, err := NewWithOptions(dir, Options{AuditSink: sink})
		if err != nil {
			t.Fatal(err)
		}
		syncFailErr := errors.New("injected fsync I/O error")
		var failSync atomic.Bool
		failSync.Store(true)
		s.testAuditSyncHook = func(f *os.File) error {
			if failSync.Load() {
				return syncFailErr
			}
			return f.Sync()
		}

		var batchCalls atomic.Int32
		gate := make(chan struct{})
		s.testBeforeAuditBatch = func() {
			if batchCalls.Add(1) == 1 {
				<-gate
			}
		}

		errCh1 := make(chan error, 1)
		errCh2 := make(chan error, 1)
		go func() {
			errCh1 <- s.AppendAudit(model.AuditEvent{Package: "fail-1", NewVersion: "1.0.0", Decision: model.DecisionQuarantine})
		}()
		go func() {
			errCh2 <- s.AppendAudit(model.AuditEvent{Package: "fail-2", NewVersion: "1.0.0", Decision: model.DecisionQuarantine})
		}()
		deadline := time.Now().Add(3 * time.Second)
		for {
			s.auditGroup.mu.Lock()
			q := len(s.auditGroup.queue)
			f := s.auditGroup.flushing
			s.auditGroup.mu.Unlock()
			if f && q == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for 2 sync-fail waiters")
			}
			time.Sleep(time.Millisecond)
		}
		close(gate)

		if err := <-errCh1; !errors.Is(err, syncFailErr) {
			t.Fatalf("waiter 1 err = %v, want %v", err, syncFailErr)
		}
		if err := <-errCh2; !errors.Is(err, syncFailErr) {
			t.Fatalf("waiter 2 err = %v, want %v", err, syncFailErr)
		}
		if got := len(sink.Snapshot()); got != 0 {
			t.Fatalf("AuditSink must not receive events from failed fsync batch, got %d", got)
		}
		s.auditMu.Lock()
		known := s.auditHeadKnown
		s.auditMu.Unlock()
		if known {
			t.Fatal("auditHeadKnown must be invalidated after fsync failure")
		}

		// Subsequent append after fsync recovers re-reads disk head and succeeds.
		failSync.Store(false)
		if err := s.AppendAudit(model.AuditEvent{Package: "recovered", NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}); err != nil {
			t.Fatalf("post-recovery AppendAudit failed: %v", err)
		}
		if res, err := s.VerifyAuditChain(); err != nil || !res.Valid {
			t.Fatalf("VerifyAuditChain() after recovery = (%+v, %v), want valid", res, err)
		}
	})
}

func diskFingerprintBytes(t *testing.T, baseDir string) int64 {
	t.Helper()
	var total int64
	root := filepath.Join(baseDir, fingerprintsDirName, sha512DirName)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("walk fingerprints: %v", err)
	}
	return total
}

func TestPutFingerprintIncrementalAccountingAndEviction(t *testing.T) {
	dir := t.TempDir()
	// Budget large enough for 2 fingerprints (~650-700 B each) and exceeded on the 3rd.
	const budget int64 = 1600
	s, err := NewWithOptions(dir, Options{
		MaxFingerprintCacheBytes: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	usagePath := filepath.Join(dir, fingerprintsDirName, fpCacheUsageFile)

	makeFP := func(id string, pad int) model.Fingerprint {
		return model.Fingerprint{
			Package:              "fp-" + id,
			Version:              "1.0.0",
			SHA512:               SHA512Hex([]byte("fp-payload-" + id)),
			AnalyzerVersion:      21,
			RegistryDependencies: map[string]string{"pad": strings.Repeat("a", pad)},
		}
	}

	// First write initializes .cache_usage via 1 reconciliation walk.
	fp1 := makeFP("1", 250)
	if err := s.PutFingerprint(fp1); err != nil {
		t.Fatalf("PutFingerprint 1: %v", err)
	}
	bytes1, _, ok1 := readFingerprintUsageFile(usagePath)
	if !ok1 || bytes1 != diskFingerprintBytes(t, dir) {
		t.Fatalf("usage file after write 1 = (%d, ok=%v), disk=%d", bytes1, ok1, diskFingerprintBytes(t, dir))
	}
	if got := s.fpEvictScans.Load(); got != 1 {
		t.Fatalf("expected 1 initial reconciliation walk, got %d", got)
	}

	// Overwrite fp1 with a larger payload: must update accounting WITHOUT a full walk.
	fp1Bigger := makeFP("1", 350)
	if err := s.PutFingerprint(fp1Bigger); err != nil {
		t.Fatalf("PutFingerprint 1 overwrite: %v", err)
	}
	bytes1Bigger, _, okBigger := readFingerprintUsageFile(usagePath)
	if !okBigger || bytes1Bigger <= bytes1 || bytes1Bigger != diskFingerprintBytes(t, dir) {
		t.Fatalf("usage file after overwrite = (%d, ok=%v), prev=%d disk=%d", bytes1Bigger, okBigger, bytes1, diskFingerprintBytes(t, dir))
	}
	if got := s.fpEvictScans.Load(); got != 1 {
		t.Fatalf("expected 0 extra directory walks on under-budget overwrite, got total=%d", got)
	}

	// Write fp2 (still under budget -> 0 extra walks) and fp3 (exceeds budget -> evicts fp1).
	time.Sleep(15 * time.Millisecond)
	fp2 := makeFP("2", 350)
	if err := s.PutFingerprint(fp2); err != nil {
		t.Fatalf("PutFingerprint 2: %v", err)
	}
	if got := s.fpEvictScans.Load(); got != 1 {
		t.Fatalf("expected 0 extra directory walks on under-budget write 2, got total=%d", got)
	}
	time.Sleep(15 * time.Millisecond)
	fp3 := makeFP("3", 350)
	if err := s.PutFingerprint(fp3); err != nil {
		t.Fatalf("PutFingerprint 3: %v", err)
	}

	has3, err := s.HasFingerprint(fp3.SHA512)
	if err != nil || !has3 {
		t.Fatalf("newest fingerprint fp3 must be retained after eviction, got (%v, %v)", has3, err)
	}
	finalDisk := diskFingerprintBytes(t, dir)
	finalUsage, _, okFinal := readFingerprintUsageFile(usagePath)
	if finalDisk > budget {
		t.Fatalf("actual disk fingerprint bytes = %d exceeds budget %d", finalDisk, budget)
	}
	if !okFinal || finalUsage != finalDisk {
		t.Fatalf("usage file after eviction = (%d, ok=%v), want exact disk total %d", finalUsage, okFinal, finalDisk)
	}
}

// TestPutFingerprintCrossProcessQuotaEnforcement reproduces the two-Store
// shared-directory scenario: Process A and Process B share baseDir with the
// same MaxFingerprintCacheBytes quota. Each process individually writes less
// than the remaining quota from the initial snapshot, but combined disk usage
// exceeds the quota. Process B MUST observe Process A's writes via the shared
// usage counter, trigger eviction, and bring combined on-disk fingerprint bytes
// back within quota without performing per-write directory walks while under budget.
func TestPutFingerprintCrossProcessQuotaEnforcement(t *testing.T) {
	dir := t.TempDir()
	// Each fingerprint with pad=350 is ~600 B. Budget=1600 B fits 2 fingerprints
	// (~1200 B) and is exceeded on the 3rd (~1800 B).
	const budget int64 = 1600
	opts := Options{MaxFingerprintCacheBytes: budget}

	storeA, err := NewWithOptions(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewWithOptions(dir, opts)
	if err != nil {
		t.Fatal(err)
	}

	makeFP := func(id string) model.Fingerprint {
		return model.Fingerprint{
			Package:              "shared-fp-" + id,
			Version:              "1.0.0",
			SHA512:               SHA512Hex([]byte("shared-fp-" + id)),
			AnalyzerVersion:      21,
			RegistryDependencies: map[string]string{"pad": strings.Repeat("x", 350)},
		}
	}

	// 1. Seed initial shared baseline (~600 B, well under 1600 B budget).
	fp0 := makeFP("0")
	if err := storeA.PutFingerprint(fp0); err != nil {
		t.Fatalf("storeA seed fp0: %v", err)
	}
	initialDisk := diskFingerprintBytes(t, dir)
	if initialDisk <= 0 || initialDisk >= budget/2 {
		t.Fatalf("unexpected seed fingerprint size %d for budget %d", initialDisk, budget)
	}

	// 2. Process A writes fp1 (~600 B -> combined ~1200 B <= 1600 B).
	//    Must stay under budget with 0 extra directory walks.
	time.Sleep(15 * time.Millisecond)
	fp1 := makeFP("1")
	if err := storeA.PutFingerprint(fp1); err != nil {
		t.Fatalf("storeA PutFingerprint fp1: %v", err)
	}
	if got := storeA.fpEvictScans.Load(); got != 1 {
		t.Fatalf("storeA expected 1 total scan (initial only), got %d", got)
	}

	// 3. Process B writes fp2 (~600 B -> individually B would think ~1200 B if
	//    process-local, but combined disk usage is ~1800 B > 1600 B!).
	//    Shared cross-process accounting MUST trigger eviction in storeB.
	time.Sleep(15 * time.Millisecond)
	fp2 := makeFP("2")
	if err := storeB.PutFingerprint(fp2); err != nil {
		t.Fatalf("storeB PutFingerprint fp2: %v", err)
	}
	combinedDisk := diskFingerprintBytes(t, dir)
	if combinedDisk > budget {
		t.Fatalf("cross-process combined fingerprint usage = %d exceeds quota %d", combinedDisk, budget)
	}
	if got := storeB.fpEvictScans.Load(); got != 1 {
		t.Fatalf("expected storeB to run 1 eviction scan upon crossing shared quota, got %d", got)
	}
	if has2, err := storeB.HasFingerprint(fp2.SHA512); err != nil || !has2 {
		t.Fatalf("storeB's newly written fp2 must be retained, got (%v, %v)", has2, err)
	}

	// 4. Corrupting the shared usage hint file must fail safe into a single
	//    reconciliation scan on the next write and keep disk usage within budget.
	usagePath := filepath.Join(dir, fingerprintsDirName, fpCacheUsageFile)
	if err := os.WriteFile(usagePath, []byte("corrupt-usage-hint\n"), filePerm); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	fp3 := makeFP("3")
	if err := storeA.PutFingerprint(fp3); err != nil {
		t.Fatalf("storeA PutFingerprint fp3 after corrupt usage hint: %v", err)
	}
	if got := diskFingerprintBytes(t, dir); got > budget {
		t.Fatalf("disk fingerprint usage after corrupt-hint reconciliation = %d exceeds quota %d", got, budget)
	}
	if reconciled, _, ok := readFingerprintUsageFile(usagePath); !ok || reconciled != diskFingerprintBytes(t, dir) {
		t.Fatalf("reconciled usage file = (%d, ok=%v), want exact disk bytes %d", reconciled, ok, diskFingerprintBytes(t, dir))
	}
}

// waitForQueue waits until a writer leads g and n writes are queued in g.
func waitForQueue[R batchRequest](t *testing.T, g *groupCommit[R], n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		g.mu.Lock()
		got := len(g.queue)
		flushing := g.flushing
		g.mu.Unlock()
		if flushing && got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d queued writes (got %d)", n, got)
		}
		time.Sleep(time.Millisecond)
	}
}

// receiveWithin returns the next value from ch, failing the test if none
// arrives in time.
func receiveWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	var zero T
	return zero
}

func admittedDecision(pkg string) model.DecisionRecord {
	return model.DecisionRecord{
		Package: pkg,
		Version: "1.0.0",
		SHA512:  SHA512Hex([]byte(pkg)),
		State:   model.TrustAdmitted,
		Reason:  "admitted",
	}
}

// TestPutDecisionBatchPanicReleasesQueuedWriters replays a batch that panics
// while it writes decisions.json, as a bug in that path would. Before the fix
// the flushing flag stayed set, so the writer queued in that batch never got
// a result and every later PutDecision waited forever.
func TestPutDecisionBatchPanicReleasesQueuedWriters(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var batches atomic.Int32
	gate := make(chan struct{})
	s.testBeforeDecisionBatch = func() {
		if batches.Add(1) == 1 {
			<-gate
		}
	}
	var panicWrites atomic.Bool
	panicWrites.Store(true)
	s.testWriteDecisionsHook = func(path string, data []byte, perm os.FileMode) error {
		if panicWrites.Load() {
			panic("injected panic while writing decisions.json")
		}
		return writeFileAtomic(path, data, perm)
	}

	leaderPanic := make(chan any, 1)
	go func() {
		defer func() { leaderPanic <- recover() }()
		_ = s.PutDecision(admittedDecision("leader-pkg"))
	}()
	waitForQueue(t, &s.decisionGroup, 1)
	waiterErr := make(chan error, 1)
	go func() { waiterErr <- s.PutDecision(admittedDecision("waiter-pkg")) }()
	waitForQueue(t, &s.decisionGroup, 2)
	close(gate)

	if p := receiveWithin(t, leaderPanic, "the leader"); p == nil {
		t.Fatal("the leader returned normally, want the injected panic")
	}
	if err := receiveWithin(t, waiterErr, "the writer queued in the batch that panicked"); !errors.Is(err, errBatchPanicked) {
		t.Fatalf("queued writer err = %v, want %v", err, errBatchPanicked)
	}

	panicWrites.Store(false)
	laterErr := make(chan error, 1)
	go func() { laterErr <- s.PutDecision(admittedDecision("later-pkg")) }()
	if err := receiveWithin(t, laterErr, "a PutDecision after the panic"); err != nil {
		t.Fatalf("PutDecision after the panic: %v", err)
	}
	// decisions.json never took the batch that panicked, so the cache must
	// not keep its records either.
	for _, pkg := range []string{"leader-pkg", "waiter-pkg"} {
		if got, err := s.GetDecision(pkg, "1.0.0"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetDecision(%s) = (%+v, %v), want ErrNotFound", pkg, got, err)
		}
	}
	if _, err := s.GetDecision("later-pkg", "1.0.0"); err != nil {
		t.Fatalf("GetDecision(later-pkg): %v", err)
	}
}

// TestPutDecisionLeaderReturnsAfterItsOwnBatch checks that the writer that
// leads a batch returns once that batch is written, and that a writer queued
// meanwhile leads the next one. Before the fix the leader went on to write
// every batch queued behind its own, so its caller waited for other writes.
func TestPutDecisionLeaderReturnsAfterItsOwnBatch(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	firstWrite := make(chan struct{})
	finishFirstWrite := make(chan struct{})
	var writes atomic.Int32
	s.testWriteDecisionsHook = func(path string, data []byte, perm os.FileMode) error {
		if writes.Add(1) == 1 {
			close(firstWrite)
			<-finishFirstWrite
		}
		return writeFileAtomic(path, data, perm)
	}
	secondBatch := make(chan struct{})
	gate := make(chan struct{})
	var openGate sync.Once
	t.Cleanup(func() { openGate.Do(func() { close(gate) }) })
	var batches atomic.Int32
	s.testBeforeDecisionBatch = func() {
		if batches.Add(1) == 2 {
			close(secondBatch)
			<-gate
		}
	}

	leaderErr := make(chan error, 1)
	go func() { leaderErr <- s.PutDecision(admittedDecision("leader-pkg")) }()
	receiveWithin(t, firstWrite, "the first batch to write")
	waiterErr := make(chan error, 1)
	go func() { waiterErr <- s.PutDecision(admittedDecision("waiter-pkg")) }()
	waitForQueue(t, &s.decisionGroup, 1)
	close(finishFirstWrite)

	if err := receiveWithin(t, leaderErr, "the leader while the next batch waits"); err != nil {
		t.Fatalf("leader PutDecision: %v", err)
	}
	receiveWithin(t, secondBatch, "the queued writer to lead the next batch")
	openGate.Do(func() { close(gate) })
	if err := receiveWithin(t, waiterErr, "the queued writer"); err != nil {
		t.Fatalf("queued PutDecision: %v", err)
	}
	for _, pkg := range []string{"leader-pkg", "waiter-pkg"} {
		if _, err := s.GetDecision(pkg, "1.0.0"); err != nil {
			t.Fatalf("GetDecision(%s): %v", pkg, err)
		}
	}
}

// TestAppendAuditBatchPanicReleasesQueuedWriters replays a batch that panics
// while it syncs audit.jsonl: the writes in it fail, and later appends go on.
func TestAppendAuditBatchPanicReleasesQueuedWriters(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var batches atomic.Int32
	gate := make(chan struct{})
	s.testBeforeAuditBatch = func() {
		if batches.Add(1) == 1 {
			<-gate
		}
	}
	var panicSyncs atomic.Bool
	panicSyncs.Store(true)
	s.testAuditSyncHook = func(f *os.File) error {
		if panicSyncs.Load() {
			panic("injected panic while syncing audit.jsonl")
		}
		return f.Sync()
	}
	event := func(pkg string) model.AuditEvent {
		return model.AuditEvent{Package: pkg, NewVersion: "1.0.0", Decision: model.DecisionAllowFastLane}
	}

	leaderPanic := make(chan any, 1)
	go func() {
		defer func() { leaderPanic <- recover() }()
		_ = s.AppendAudit(event("leader-pkg"))
	}()
	waitForQueue(t, &s.auditGroup, 1)
	waiterErr := make(chan error, 1)
	go func() { waiterErr <- s.AppendAudit(event("waiter-pkg")) }()
	waitForQueue(t, &s.auditGroup, 2)
	close(gate)

	if p := receiveWithin(t, leaderPanic, "the leader"); p == nil {
		t.Fatal("the leader returned normally, want the injected panic")
	}
	if err := receiveWithin(t, waiterErr, "the writer queued in the batch that panicked"); !errors.Is(err, errBatchPanicked) {
		t.Fatalf("queued writer err = %v, want %v", err, errBatchPanicked)
	}

	panicSyncs.Store(false)
	laterErr := make(chan error, 1)
	go func() { laterErr <- s.AppendAudit(event("later-pkg")) }()
	if err := receiveWithin(t, laterErr, "an AppendAudit after the panic"); err != nil {
		t.Fatalf("AppendAudit after the panic: %v", err)
	}
	// The panic came after the batch was written, so the log holds its two
	// events, and the later event chains onto them.
	if res, err := s.VerifyAuditChain(); err != nil || !res.Valid || res.TotalEvents != 3 {
		t.Fatalf("VerifyAuditChain() = (%+v, %v), want a valid chain of 3 events", res, err)
	}
}
