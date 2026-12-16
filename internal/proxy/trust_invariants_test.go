package proxy

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/akhilkinnera01/douse/internal/approvals"
	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
	"github.com/akhilkinnera01/douse/internal/store"
)

func putCleanTrustedBaseline(t *testing.T, st *store.Store, pkg, ver, sha string, state model.TrustState, analyzerVer int) {
	t.Helper()
	if err := st.PutFingerprint(model.Fingerprint{
		Package:         pkg,
		Version:         ver,
		SHA512:          sha,
		AnalyzerVersion: analyzerVer,
		HasManifest:     true,
		ManifestName:    pkg,
		ManifestVersion: ver,
		PublishedAt:     time.Now().UTC().Add(-30 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("PutFingerprint(%s@%s): %v", pkg, ver, err)
	}
	if err := st.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        ver,
		SHA512:         sha,
		State:          state,
		TrustRules:     trustRules,
		BaselineSource: "standalone_clean",
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutDecision(%s@%s): %v", pkg, ver, err)
	}
}

func newTrustInvariantServer(t *testing.T, st *store.Store, opts ...func(*Config)) *Server {
	t.Helper()
	cfg := Config{
		UpstreamURL:          "http://127.0.0.1:1",
		Store:                st,
		Engine:               policy.NewEngine(policy.DefaultOptions()),
		FailMode:             FailClosed,
		AllowPrivateUpstream: true,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func TestFallbackBaselineRejectsExpiredApprovalAndUsesOlderValid(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pkg := "inv-expired"
	sha101 := store.SHA512Hex([]byte("v1.0.1"))
	sha102 := store.SHA512Hex([]byte("v1.0.2"))
	putCleanTrustedBaseline(t, st, pkg, "1.0.1", sha101, model.TrustAdmitted, capability.AnalyzerVersion)
	putCleanTrustedBaseline(t, st, pkg, "1.0.2", sha102, model.TrustApproved, capability.AnalyzerVersion)

	expired := time.Now().UTC().Add(-time.Hour)
	if err := st.PutApproval(model.ApprovalRecord{
		Package:    pkg,
		Version:    "1.0.2",
		SHA512:     sha102,
		ApprovedBy: "tester",
		Reason:     "temporary",
		ApprovedAt: expired.Add(-time.Hour),
		ExpiresAt:  &expired,
	}); err != nil {
		t.Fatal(err)
	}

	srv := newTrustInvariantServer(t, st)
	if _, _, ok := srv.loadTrustedCachedFingerprint(pkg, "1.0.2", time.Time{}); ok {
		t.Fatal("normal path must reject expired approval")
	}

	fp, src, _, err := srv.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
	if err != nil {
		t.Fatalf("findPredecessorBaseline: %v", err)
	}
	if fp == nil || fp.Version != "1.0.1" || src != "cached_admitted" {
		t.Fatalf("fallback must skip expired 1.0.2 and select valid 1.0.1, got fp=%+v src=%q", fp, src)
	}

	// Without an older valid baseline, expired approval alone must yield no baseline.
	stOnly, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	putCleanTrustedBaseline(t, stOnly, pkg, "1.0.2", sha102, model.TrustApproved, capability.AnalyzerVersion)
	if err := stOnly.PutApproval(model.ApprovalRecord{
		Package:    pkg,
		Version:    "1.0.2",
		SHA512:     sha102,
		ApprovedBy: "tester",
		Reason:     "temporary",
		ApprovedAt: expired.Add(-time.Hour),
		ExpiresAt:  &expired,
	}); err != nil {
		t.Fatal(err)
	}
	srvOnly := newTrustInvariantServer(t, stOnly)
	fp, src, _, err = srvOnly.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
	if err != nil {
		t.Fatalf("findPredecessorBaseline (expired only): %v", err)
	}
	if fp != nil || src != "none" {
		t.Fatalf("expired approval must not retain fallback baseline trust, got fp=%+v src=%q", fp, src)
	}
}

func TestFallbackBaselineHonorsProjectApproval(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pkg := "inv-project-approved"
	sha102 := store.SHA512Hex([]byte("v1.0.2-proj"))
	putCleanTrustedBaseline(t, st, pkg, "1.0.2", sha102, model.TrustApproved, capability.AnalyzerVersion)

	proj := projectOf([]approvals.Entry{{
		Package:    pkg,
		Version:    "1.0.2",
		SHA512:     sha102,
		Reason:     "reviewed in repo",
		ApprovedBy: "alice",
		CreatedAt:  time.Now().UTC().Add(-time.Hour),
		ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
	}}, nil)
	srv := newTrustInvariantServer(t, st, func(c *Config) { c.Approvals = proj })

	if fp, src, ok := srv.loadTrustedCachedFingerprint(pkg, "1.0.2", time.Time{}); !ok || fp == nil || src != "cached_approved" {
		t.Fatalf("normal path must honor trusted project approval, got ok=%v src=%q", ok, src)
	}
	fp, src, _, err := srv.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
	if err != nil {
		t.Fatalf("findPredecessorBaseline: %v", err)
	}
	if fp == nil || fp.Version != "1.0.2" || src != "cached_approved" {
		t.Fatalf("fallback must honor trusted project approval, got fp=%+v src=%q", fp, src)
	}
}

func TestFallbackBaselineRejectsDigestMismatch(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pkg := "inv-digest"
	sha101 := store.SHA512Hex([]byte("v1.0.1"))
	sha102Approved := store.SHA512Hex([]byte("v1.0.2-approved"))
	sha102Tampered := store.SHA512Hex([]byte("v1.0.2-tampered"))

	putCleanTrustedBaseline(t, st, pkg, "1.0.1", sha101, model.TrustAdmitted, capability.AnalyzerVersion)
	// Index 1.0.2 at sha102Tampered, while the decision record and approval cover sha102Approved.
	if err := st.PutFingerprint(model.Fingerprint{
		Package:         pkg,
		Version:         "1.0.2",
		SHA512:          sha102Tampered,
		AnalyzerVersion: capability.AnalyzerVersion,
		HasManifest:     true,
		ManifestName:    pkg,
		ManifestVersion: "1.0.2",
		PublishedAt:     time.Now().UTC().Add(-30 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutDecision(model.DecisionRecord{
		Package:        pkg,
		Version:        "1.0.2",
		SHA512:         sha102Approved,
		State:          model.TrustApproved,
		TrustRules:     trustRules,
		BaselineSource: "cached_approved",
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutApproval(model.ApprovalRecord{
		Package:    pkg,
		Version:    "1.0.2",
		SHA512:     sha102Approved,
		ApprovedBy: "tester",
		Reason:     "approved original bytes",
		ApprovedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	srv := newTrustInvariantServer(t, st)
	if _, _, ok := srv.loadTrustedCachedFingerprint(pkg, "1.0.2", time.Time{}); ok {
		t.Fatal("normal path must reject digest mismatch between decision and fingerprint")
	}
	fp, src, _, err := srv.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
	if err != nil {
		t.Fatalf("findPredecessorBaseline: %v", err)
	}
	if fp == nil || fp.Version != "1.0.1" || fp.SHA512 != sha101 || src != "cached_admitted" {
		t.Fatalf("fallback must reject mismatched 1.0.2 and fall back to valid 1.0.1, got fp=%+v src=%q", fp, src)
	}
}

func TestCachedBaselineRejectsMissingFingerprintSHA512(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pkg := "inv-empty-fp-sha"
	sha101 := store.SHA512Hex([]byte("v1.0.1"))
	sha102 := store.SHA512Hex([]byte("v1.0.2"))
	putCleanTrustedBaseline(t, st, pkg, "1.0.1", sha101, model.TrustAdmitted, capability.AnalyzerVersion)
	putCleanTrustedBaseline(t, st, pkg, "1.0.2", sha102, model.TrustAdmitted, capability.AnalyzerVersion)

	// Corrupt 1.0.2's fingerprint file on disk by clearing its internal SHA512 field.
	fpPath, err := st.FingerprintPath(sha102)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fpPath)
	if err != nil {
		t.Fatal(err)
	}
	var fpObj model.Fingerprint
	if err := json.Unmarshal(raw, &fpObj); err != nil {
		t.Fatal(err)
	}
	fpObj.SHA512 = ""
	corrupt, err := json.Marshal(fpObj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fpPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTrustInvariantServer(t, st)
	if _, _, ok := srv.loadTrustedCachedFingerprint(pkg, "1.0.2", time.Time{}); ok {
		t.Fatal("primary cached baseline path must reject fingerprint with missing SHA512")
	}
	fp, src, _, err := srv.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
	if err != nil {
		t.Fatalf("ensurePrevFingerprint: %v", err)
	}
	if fp == nil || fp.Version != "1.0.1" || fp.SHA512 != sha101 || src != "cached_admitted" {
		t.Fatalf("fallback must skip corrupted 1.0.2 and select valid 1.0.1, got fp=%+v src=%q", fp, src)
	}
}

func TestFallbackBaselineContinuesPastOutdatedBlockedAndBadManifest(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, st *store.Store, pkg, sha102 string) *Server
	}{
		{
			name: "outdated analyzer version",
			setup: func(t *testing.T, st *store.Store, pkg, sha102 string) *Server {
				putCleanTrustedBaseline(t, st, pkg, "1.0.2", sha102, model.TrustAdmitted, capability.AnalyzerVersion-1)
				return newTrustInvariantServer(t, st)
			},
		},
		{
			name: "policy blocklisted",
			setup: func(t *testing.T, st *store.Store, pkg, sha102 string) *Server {
				putCleanTrustedBaseline(t, st, pkg, "1.0.2", sha102, model.TrustAdmitted, capability.AnalyzerVersion)
				opts := policy.DefaultOptions()
				opts.BlockedPackages = []string{pkg + "@1.0.2"}
				return newTrustInvariantServer(t, st, func(c *Config) { c.Engine = policy.NewEngine(opts) })
			},
		},
		{
			name: "invalid manifest identity in fail-closed",
			setup: func(t *testing.T, st *store.Store, pkg, sha102 string) *Server {
				if err := st.PutFingerprint(model.Fingerprint{
					Package:         pkg,
					Version:         "1.0.2",
					SHA512:          sha102,
					AnalyzerVersion: capability.AnalyzerVersion,
					HasManifest:     true,
					ManifestName:    "spoofed-name",
					ManifestVersion: "1.0.2",
					PublishedAt:     time.Now().UTC().Add(-30 * 24 * time.Hour),
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.PutDecision(model.DecisionRecord{
					Package:        pkg,
					Version:        "1.0.2",
					SHA512:         sha102,
					State:          model.TrustAdmitted,
					TrustRules:     trustRules,
					BaselineSource: "standalone_clean",
					UpdatedAt:      time.Now().UTC(),
				}); err != nil {
					t.Fatal(err)
				}
				return newTrustInvariantServer(t, st)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			pkg := "inv-continue"
			sha101 := store.SHA512Hex([]byte("v1.0.1"))
			sha102 := store.SHA512Hex([]byte("v1.0.2"))
			putCleanTrustedBaseline(t, st, pkg, "1.0.1", sha101, model.TrustAdmitted, capability.AnalyzerVersion)
			srv := tc.setup(t, st, pkg, sha102)

			fp, src, _, err := srv.ensurePrevFingerprint(context.Background(), pkg, "1.0.3", nil, nil, "")
			if err != nil {
				t.Fatalf("findPredecessorBaseline: %v", err)
			}
			if fp == nil || fp.Version != "1.0.1" || fp.SHA512 != sha101 || src != "cached_admitted" {
				t.Fatalf("expected fallback to continue past 1.0.2 to valid 1.0.1, got fp=%+v src=%q", fp, src)
			}
		})
	}
}
