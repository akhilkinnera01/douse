package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
	"github.com/akhilkinnera01/douse/internal/store"
)

func TestWarmCacheCLIFlagsValidationAndClearMalwareInvalidatesOSVCache(t *testing.T) {
	var out, errBuf bytes.Buffer

	if err := run([]string{"run", "--osv-cache-ttl", "-1s", "--", "echo", "hi"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--osv-cache-ttl") {
		t.Fatalf("expected --osv-cache-ttl validation error, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"run", "--osv-cache-ttl", "25h", "--", "echo", "hi"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--osv-cache-ttl") {
		t.Fatalf("expected --osv-cache-ttl upper-bound error, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"run", "--packument-disk-ttl", "-1s", "--", "echo", "hi"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--packument-disk-ttl") {
		t.Fatalf("expected --packument-disk-ttl validation error, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"start", "--osv-cache-ttl", "-5s"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--osv-cache-ttl") {
		t.Fatalf("expected start --osv-cache-ttl validation error, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"start", "--osv-cache-ttl", "25h"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--osv-cache-ttl") {
		t.Fatalf("expected start --osv-cache-ttl upper-bound error, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"start", "--packument-disk-ttl", "-5s"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--packument-disk-ttl") {
		t.Fatalf("expected start --packument-disk-ttl validation error, got %v", err)
	}

	// Clearing a malware mark via CLI must also remove any persisted OSV cache entry for pkg@ver.
	dataDir := t.TempDir()
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecisionAfterOSVAnswer(model.DecisionRecord{
		Package:           "bad-pkg",
		Version:           "1.2.3",
		SHA512:            store.SHA512Hex([]byte("bad-pkg@1.2.3")),
		State:             model.TrustQuarantined,
		Quarantined:       true,
		Reason:            "OSV malware advisory MAL-2026-0001",
		MalwareAdvisories: []string{"MAL-2026-0001"},
		OSVStatus:         model.OSVAnswered,
		UpdatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.MergeOSVCache(osv.DefaultBaseURL, map[string]osv.CachedEntry{
		"bad-pkg@1.2.3": {
			Advisories: osv.Advisories{Malware: []string{"MAL-2026-0001"}},
			FetchedAt:  now,
			ExpiresAt:  now.Add(10 * time.Minute),
		},
		"other-pkg@1.0.0": {
			Advisories: osv.Advisories{},
			FetchedAt:  now,
			ExpiresAt:  now.Add(10 * time.Minute),
		},
	}, nil, 4096, now); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"clear-malware-mark", "bad-pkg@1.2.3", "--reason", "withdrawn by upstream", "--by", "tester", "--data-dir", dataDir}, &out, &errBuf); err != nil {
		t.Fatalf("clear-malware-mark failed: %v (stderr=%s)", err, errBuf.String())
	}

	loaded, err := st.LoadOSVCache(osv.DefaultBaseURL)
	if err != nil {
		t.Fatalf("LoadOSVCache: %v", err)
	}
	if _, exists := loaded["bad-pkg@1.2.3"]; exists {
		t.Fatal("clear-malware-mark must delete bad-pkg@1.2.3 from persisted OSV cache")
	}
	if _, exists := loaded["other-pkg@1.0.0"]; !exists {
		t.Fatal("clear-malware-mark must preserve unrelated persisted OSV cache entries")
	}
}
