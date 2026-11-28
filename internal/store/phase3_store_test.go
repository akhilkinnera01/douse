package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

func TestCG09_KernelFileLockMutualExclusion(t *testing.T) {
	target := filepath.Join(t.TempDir(), "state.json")
	var active atomic.Int32
	var overlaps atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				unlock, err := acquireFileLock(target)
				if err != nil {
					t.Errorf("acquireFileLock: %v", err)
					return
				}
				if active.Add(1) > 1 {
					overlaps.Add(1)
				}
				time.Sleep(1 * time.Millisecond)
				active.Add(-1)
				unlock()
			}
		}()
	}
	wg.Wait()
	if got := overlaps.Load(); got != 0 {
		t.Fatalf("CG-09: detected %d overlapping critical sections under OS kernel file lock", got)
	}
}

func TestCG10_AuditTailReadO1AndFailClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	const n = 250
	for i := 0; i < n; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			Package:    "pkg",
			NewVersion: fmt.Sprintf("1.0.%d", i),
			Decision:   model.DecisionAllowFastLane,
			Reason:     "fast lane",
		}); err != nil {
			t.Fatalf("AppendAudit #%d: %v", i, err)
		}
	}

	res, err := st.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.Valid || res.ChainedEvents != n {
		t.Fatalf("expected %d valid chained events, got %+v", n, res)
	}

	// Corrupt the final line and assert O(1) tail loader fails closed (CG-05 + CG-10).
	auditPath := filepath.Join(dir, auditFile)
	f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_APPEND, filePerm)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupt-tail\n")
	_ = f.Close()

	if err := st.AppendAudit(model.AuditEvent{
		Package:    "pkg",
		NewVersion: "2.0.0",
		Decision:   model.DecisionAllowFastLane,
	}); err == nil {
		t.Fatalf("expected AppendAudit to fail closed on corrupted tail line")
	}
}

func TestCG08_FingerprintDiskQuotaAndIndexCap(t *testing.T) {
	dir := t.TempDir()
	st, err := NewWithOptions(dir, Options{
		MaxFingerprintCacheBytes: 1500, // Tight quota forces LRU eviction
		MaxIndexEntries:          3,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 8; i++ {
		ver := fmt.Sprintf("1.0.%d", i)
		sha := SHA512Hex([]byte(fmt.Sprintf("fp-payload-%d", i)))
		fp := model.Fingerprint{
			Package: "quota-pkg",
			Version: ver,
			SHA512:  sha,
			Evidence: []model.Evidence{{
				Capability: model.CapNetEgress,
				CapName:    "NET_EGRESS",
				File:       "index.js",
				Line:       i + 1,
				Snippet:    "fetch('https://example.org')",
				Reason:     "quota test evidence padding",
			}},
		}
		if err := st.PutFingerprint(fp); err != nil {
			t.Fatalf("PutFingerprint %s: %v", ver, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Verify latest_index.json stayed capped at <= 3 entries.
	st.indexMu.RLock()
	idx, err := st.loadLatestIndexLocked()
	st.indexMu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) > 3 {
		t.Fatalf("CG-08: expected latest_index.json <= 3 entries, got %d", len(idx))
	}

	// Verify fingerprint directory size stayed bounded near quota.
	var totalBytes int64
	var fileCount int
	_ = filepath.Walk(filepath.Join(dir, fingerprintsDirName), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			totalBytes += info.Size()
			fileCount++
		}
		return nil
	})
	if fileCount >= 8 {
		t.Fatalf("CG-08: expected LRU eviction of old fingerprints, still have %d files (%d bytes)", fileCount, totalBytes)
	}
}
