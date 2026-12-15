package lockdiff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

func blocklistEngine(t *testing.T, profile policy.Profile, blocked ...string) *policy.Engine {
	t.Helper()
	opts, err := policy.OptionsForProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	opts.BlockedPackages = blocked
	return policy.NewEngine(opts)
}

func registryEntry(registry, pkg, ver string) Entry {
	sri := fakeSRI(pkg + "@" + ver)
	return Entry{
		Package:   pkg,
		Version:   ver,
		Resolved:  registry + "/" + pkg + "/-/" + pkg + "-" + ver + ".tgz",
		Integrity: sri,
		SHA512:    ParseIntegritySHA512(sri),
	}
}

func itemFor(t *testing.T, rep *Report, pkg string) ItemResult {
	t.Helper()
	for _, it := range rep.Items {
		if it.Change.Package == pkg {
			return it
		}
	}
	t.Fatalf("no item for %s in %+v", pkg, rep.Items)
	return ItemResult{}
}

// The blocklist names releases by name and version, so a check that inspects
// no tarball applies it too, in every profile, as the online check does.
func TestBlocklistDecidesUninspectedChanges(t *testing.T) {
	const registry = "https://registry.npmjs.org"
	head := Lockfile{Entries: []Entry{
		registryEntry(registry, "evil-pkg", "1.0.0"),
		registryEntry(registry, "fine-pkg", "2.0.0"),
		{Package: "git-pkg", Version: "1.0.0", Resolved: "git+https://example.invalid/git-pkg.git"},
	}}

	t.Run("offline audit-only", func(t *testing.T) {
		rep, err := Evaluate(context.Background(), Lockfile{}, head, Options{
			Offline: true,
			Profile: policy.ProfileAuditOnly,
			Engine:  blocklistEngine(t, policy.ProfileAuditOnly, "evil-pkg"),
		})
		if err != nil {
			t.Fatal(err)
		}
		evil := itemFor(t, rep, "evil-pkg")
		if evil.Decision != model.DecisionQuarantine || !strings.Contains(evil.Reason, `policy blocklist pattern "evil-pkg"`) {
			t.Fatalf("blocked release offline: %s (%s), want QUARANTINE by the blocklist", evil.Decision, evil.Reason)
		}
		if fine := itemFor(t, rep, "fine-pkg"); fine.Decision != model.DecisionAllowFastLane {
			t.Fatalf("unblocked release offline: %s (%s), want ALLOW_FAST_LANE", fine.Decision, fine.Reason)
		}
		if rep.Passed || !rep.HasSecurityBlockingFindings() {
			t.Fatalf("a blocked release must fail the check: passed=%v", rep.Passed)
		}
	})

	t.Run("offline comparison keeps the blocklist", func(t *testing.T) {
		rep, err := Evaluate(context.Background(), Lockfile{}, head, Options{
			Offline:        true,
			Profile:        policy.ProfileBalanced,
			Engine:         blocklistEngine(t, policy.ProfileBalanced, "evil-pkg@1.0.0"),
			CompareProfile: policy.ProfileAuditOnly,
			CompareEngine:  blocklistEngine(t, policy.ProfileAuditOnly, "evil-pkg@1.0.0"),
		})
		if err != nil {
			t.Fatal(err)
		}
		evil := itemFor(t, rep, "evil-pkg")
		if evil.CompareDecision != model.DecisionQuarantine {
			t.Fatalf("compare decision on a blocked release: %s (%s), want QUARANTINE", evil.CompareDecision, evil.CompareReason)
		}
		if rep.PolicyComparison == nil || len(rep.PolicyComparison.NewlyAllowed) != 0 {
			t.Fatalf("the blocklist must not read as newly allowed under audit-only: %+v", rep.PolicyComparison)
		}
	})

	t.Run("non-registry release online", func(t *testing.T) {
		rep, err := Evaluate(context.Background(), Lockfile{}, Lockfile{Entries: head.Entries[2:]}, Options{
			Profile: policy.ProfileBalanced,
			Engine:  blocklistEngine(t, policy.ProfileBalanced, "git-*"),
		})
		if err != nil {
			t.Fatal(err)
		}
		git := itemFor(t, rep, "git-pkg")
		if git.Decision != model.DecisionQuarantine || !strings.HasPrefix(git.Reason, `package matches policy blocklist pattern "git-*"`) {
			t.Fatalf("blocked non-registry release: %s (%s), want QUARANTINE led by the blocklist", git.Decision, git.Reason)
		}
	})
}

// A blocked release whose tarball the registry no longer serves, as happens
// once a malicious version is unpublished, is a blocked release: a security
// finding (exit 1), not an operational error (exit 2).
func TestBlockedReleaseWithUnfetchableTarballIsAFinding(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	head := Lockfile{Entries: []Entry{registryEntry(srv.URL, "evil-pkg", "1.0.0"), registryEntry(srv.URL, "gone-pkg", "1.0.0")}}

	rep, err := Evaluate(context.Background(), Lockfile{}, head, Options{
		RegistryURL:  srv.URL,
		AllowPrivate: true,
		Profile:      policy.ProfileBalanced,
		Engine:       blocklistEngine(t, policy.ProfileBalanced, "evil-pkg"),
	})
	if err != nil {
		t.Fatal(err)
	}
	evil := itemFor(t, rep, "evil-pkg")
	if evil.Decision != model.DecisionQuarantine || evil.OperationalError || !strings.Contains(evil.Reason, "policy blocklist") {
		t.Fatalf("blocked release with a 404 tarball: decision=%s operational=%v reason=%q, want a blocklist finding",
			evil.Decision, evil.OperationalError, evil.Reason)
	}
	if gone := itemFor(t, rep, "gone-pkg"); !gone.OperationalError {
		t.Fatalf("an unblocked release with a 404 tarball stays an operational error: %+v", gone)
	}
	if !rep.HasSecurityBlockingFindings() {
		t.Fatalf("expected a security-blocking finding for the blocked release")
	}
}
