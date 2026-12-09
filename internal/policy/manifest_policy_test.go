package policy_test

import (
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

func manifestFingerprint(version string) model.Fingerprint {
	return model.Fingerprint{Package: "manifest-pkg", Version: version, SHA512: "sha-" + version}
}

// TestRegistryManifestConflictQuarantines checks that a registry manifest
// that has npm install, run or link what the tarball does not declare
// quarantines a release whose tarball adds nothing, in every enforcing
// profile, unless its SHA-512 is approved.
func TestRegistryManifestConflictQuarantines(t *testing.T) {
	prev, next := manifestFingerprint("1.0.0"), manifestFingerprint("1.0.1")
	delta := model.DeltaReport{
		PrevVersion: "1.0.0",
		ManifestConflicts: []model.ManifestDiff{
			{Field: "dependencies.helper", Registry: "github:evil/x"},
			{Field: "scripts.postinstall", Registry: "node collect.js", Tarball: "node build.js"},
		},
		ManifestDrift: []model.ManifestDiff{{Field: "bin.cli", Tarball: "bin/cli.js"}},
	}
	const want = "registry manifest disagrees with the tarball's package.json on what npm installs, runs or links (dependencies.helper, scripts.postinstall)"
	for _, p := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		t.Run(string(p), func(t *testing.T) {
			dec := dlxEngine(t, p).Evaluate(delta, next, &prev, nil, nil)
			if dec.Decision != model.DecisionQuarantine || dec.Reason != want {
				t.Fatalf("got %s (%s), want QUARANTINE (%s)", dec.Decision, dec.Reason, want)
			}
			lines := dec.ForensicLines
			wantLines := []string{
				`registry manifest disagrees with the tarball on dependencies.helper [registry "github:evil/x", tarball none]`,
				`registry manifest disagrees with the tarball on scripts.postinstall [registry "node collect.js", tarball "node build.js"]`,
				`registry manifest differs from the tarball on bin.cli [registry none, tarball "bin/cli.js"]`,
				"douse approve manifest-pkg@1.0.1 --sha512 sha-1.0.1",
			}
			if len(lines) != len(wantLines) {
				t.Fatalf("forensic lines %q, want %d", lines, len(wantLines))
			}
			for i, w := range wantLines {
				if !strings.HasPrefix(lines[i], "package.json:1 ") && i < 3 || !strings.HasSuffix(lines[i], w) {
					t.Fatalf("forensic line %d = %q, want it to end with %q", i, lines[i], w)
				}
			}
		})
	}
	t.Run("audit-only", func(t *testing.T) {
		dec := dlxEngine(t, policy.ProfileAuditOnly).Evaluate(delta, next, &prev, nil, nil)
		if dec.Decision != model.DecisionAllowWarn || dec.Reason != "[audit-only] would quarantine: "+want {
			t.Fatalf("got %s (%s), want an audit-only warning", dec.Decision, dec.Reason)
		}
	})
	t.Run("approved", func(t *testing.T) {
		approval := &model.ApprovalRecord{Package: next.Package, Version: next.Version, SHA512: next.SHA512}
		dec := dlxEngine(t, policy.ProfileStrict).Evaluate(delta, next, &prev, approval, nil)
		if dec.Decision != model.DecisionAllowApproved {
			t.Fatalf("got %s (%s), want ALLOW_APPROVED", dec.Decision, dec.Reason)
		}
	})
}

func TestRegistryManifestConflictReasonCountsTheRest(t *testing.T) {
	prev, next := manifestFingerprint("1.0.0"), manifestFingerprint("1.0.1")
	var conflicts []model.ManifestDiff
	for _, f := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		conflicts = append(conflicts, model.ManifestDiff{Field: "dependencies." + f, Registry: "1.0.0"})
	}
	cases := []struct {
		name  string
		delta model.DeltaReport
		want  string
	}{
		{"listed and omitted", model.DeltaReport{ManifestConflicts: conflicts, ManifestConflictsOmitted: 3},
			"(dependencies.a, dependencies.b, dependencies.c, dependencies.d, dependencies.e and 5 more)"},
		{"only omitted", model.DeltaReport{ManifestConflictsOmitted: 2}, "(2 fields)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.delta.PrevVersion = "1.0.0"
			dec := dlxEngine(t, policy.ProfileBalanced).Evaluate(tc.delta, next, &prev, nil, nil)
			if dec.Decision != model.DecisionQuarantine || !strings.HasSuffix(dec.Reason, tc.want) {
				t.Fatalf("got %s (%s), want QUARANTINE ending %q", dec.Decision, dec.Reason, tc.want)
			}
		})
	}
}

// TestRegistryManifestDriftWarns checks that differences that change nothing
// npm would do beyond what the tarball declares keep a release out of the
// fast lane with a warning, alone or beside other warnings.
func TestRegistryManifestDriftWarns(t *testing.T) {
	prev, next := manifestFingerprint("1.0.0"), manifestFingerprint("1.0.1")
	drift := []model.ManifestDiff{{Field: "dependencies.b", Tarball: "2.0.0"}}
	const note = "registry manifest differs from the tarball's package.json (dependencies.b)"
	cases := []struct {
		name     string
		profiles []policy.Profile
		delta    model.DeltaReport
		next     model.Fingerprint
		want     string
	}{
		{
			name:     "drift alone",
			profiles: []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict},
			delta:    model.DeltaReport{PrevVersion: "1.0.0", ManifestDrift: drift},
			next:     next,
			want:     note + "; allowed with warning",
		},
		{
			name:     "drift beside an added capability",
			profiles: []policy.Profile{policy.ProfileBalanced},
			delta:    model.DeltaReport{PrevVersion: "1.0.0", Added: model.CapEnvAccess, ManifestDrift: drift},
			next:     model.Fingerprint{Package: next.Package, Version: next.Version, SHA512: next.SHA512, Capabilities: model.CapEnvAccess},
			want:     "non-coupled capability addition (ENV_ACCESS); allowed with warning; " + note,
		},
		{
			name:     "drift beside a dependency without an import",
			profiles: []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict},
			delta:    model.DeltaReport{PrevVersion: "1.0.0", UnimportedDependencies: []string{"c"}, ManifestDrift: drift},
			next:     next,
			want:     "new registry dependencies without a static import: c; " + note,
		},
	}
	for _, tc := range cases {
		for _, p := range tc.profiles {
			t.Run(tc.name+"/"+string(p), func(t *testing.T) {
				dec := dlxEngine(t, p).Evaluate(tc.delta, tc.next, &prev, nil, nil)
				if dec.Decision != model.DecisionAllowWarn || dec.Reason != tc.want {
					t.Fatalf("got %s (%s), want ALLOW_WARN (%s)", dec.Decision, dec.Reason, tc.want)
				}
				found := false
				for _, l := range dec.ForensicLines {
					found = found || strings.HasSuffix(l, `registry manifest differs from the tarball on dependencies.b [registry none, tarball "2.0.0"]`)
				}
				if !found {
					t.Fatalf("forensic lines %q do not name the drift", dec.ForensicLines)
				}
			})
		}
	}
	t.Run("no difference keeps the fast lane", func(t *testing.T) {
		dec := dlxEngine(t, policy.ProfileStrict).Evaluate(model.DeltaReport{PrevVersion: "1.0.0"}, next, &prev, nil, nil)
		if dec.Decision != model.DecisionAllowFastLane {
			t.Fatalf("got %s (%s), want ALLOW_FAST_LANE", dec.Decision, dec.Reason)
		}
	})
}

func TestRegistryManifestEvidenceClipsValues(t *testing.T) {
	prev, next := manifestFingerprint("1.0.0"), manifestFingerprint("1.0.1")
	delta := model.DeltaReport{
		PrevVersion:       "1.0.0",
		ManifestConflicts: []model.ManifestDiff{{Field: "dependencies.a", Registry: "git+https://example.com/a-very-long-repository-name.git", Tarball: "a\u2028b"}},
	}
	dec := dlxEngine(t, policy.ProfileBalanced).Evaluate(delta, next, &prev, nil, nil)
	want := `[registry "git+https://example.com/a"..., tarball "a\u2028b"]`
	if len(dec.ForensicLines) == 0 || !strings.HasSuffix(dec.ForensicLines[0], want) {
		t.Fatalf("forensic lines %q, want the first to end with %q", dec.ForensicLines, want)
	}
}
