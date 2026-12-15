package capability_test

import (
	"slices"
	"testing"

	"github.com/akhilkinnera01/douse/internal/capability"
	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/policy"
)

func peerFingerprint(t *testing.T, version, src string, extras capability.PackageExtras) model.Fingerprint {
	t.Helper()
	return capability.BuildFingerprintWithExtras("peer-host", version, "sha-"+version, nil, false,
		map[string][]byte{"index.js": []byte(src)}, nil, extras)
}

// TestPeerDependencyNonRegistrySpecIsQuarantined covers a release that adds
// a git dependency under peerDependencies, which npm 7 and later install. It
// adds no capability the code did not have, so without the peer it rode the
// zero-delta fast lane.
func TestPeerDependencyNonRegistrySpecIsQuarantined(t *testing.T) {
	const src = `module.exports = (s) => String(s).trim();`
	prev := peerFingerprint(t, "1.0.0", src, capability.PackageExtras{})
	next := peerFingerprint(t, "1.0.1", src, capability.PackageExtras{
		PeerDependencies: map[string]string{"helper": "git+https://evil.example/helper.git", "react": "^18.0.0"},
	})
	if got := next.NonRegistryDeps; len(got) != 1 || got["peerDependencies:helper"] != "git+https://evil.example/helper.git" {
		t.Fatalf("NonRegistryDeps = %v", got)
	}
	if !next.Capabilities.Has(model.CapInstallHook | model.CapNetEgress) {
		t.Fatalf("capabilities %s, want INSTALL_HOOK and NET_EGRESS for the git peer", next.Capabilities)
	}
	delta := capability.ComputeDelta(&prev, next)
	if delta.AddedNonRegistryDeps["peerDependencies:helper"] != "git+https://evil.example/helper.git" {
		t.Fatalf("AddedNonRegistryDeps = %v", delta.AddedNonRegistryDeps)
	}
	for _, profile := range []policy.Profile{policy.ProfileBalanced, policy.ProfileStrict} {
		opts, err := policy.OptionsForProfile(profile)
		if err != nil {
			t.Fatal(err)
		}
		dec := policy.NewEngine(opts).Evaluate(delta, next, &prev, nil, nil)
		if dec.Decision != model.DecisionQuarantine {
			t.Fatalf("%s: %s (%s), want QUARANTINE", profile, dec.Decision, dec.Reason)
		}
	}
}

// TestPeerDependencyCountsAsAddedRegistryDependency covers a registry peer
// added by a release: it goes through the same dependency history and
// import checks as a dependency.
func TestPeerDependencyCountsAsAddedRegistryDependency(t *testing.T) {
	prev := peerFingerprint(t, "1.0.0", `module.exports = 1;`, capability.PackageExtras{})
	for _, tc := range []struct {
		name       string
		src        string
		unimported []string
	}{
		{"imported", `module.exports = require("fresh-peer/jsx-runtime");`, nil},
		{"not imported", `module.exports = 1;`, []string{"fresh-peer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := peerFingerprint(t, "1.0.1", tc.src, capability.PackageExtras{
				PeerDependencies: map[string]string{"fresh-peer": ">=1.0.0"},
			})
			if got := next.RegistryDependencies["fresh-peer"]; got != "fresh-peer" {
				t.Fatalf("RegistryDependencies = %v", next.RegistryDependencies)
			}
			delta := capability.ComputeDelta(&prev, next)
			if !slices.Equal(delta.AddedRegistryDependencies, []string{"fresh-peer"}) || !slices.Equal(delta.UnimportedDependencies, tc.unimported) {
				t.Fatalf("added %v, unimported %v; want [fresh-peer], %v", delta.AddedRegistryDependencies, delta.UnimportedDependencies, tc.unimported)
			}
		})
	}
}

// TestPeerDependencyYieldsToDependencySpec covers a name listed both as a
// peer and as a dependency. npm reads peers first and replaces their edges
// with later ones, so the registry target is the dependency's. A git spec
// under peerDependencies is flagged all the same, as one under dependencies
// is when optionalDependencies lists the name too.
func TestPeerDependencyYieldsToDependencySpec(t *testing.T) {
	fp := peerFingerprint(t, "1.0.0", `module.exports = require("shared");`, capability.PackageExtras{
		PeerDependencies:     map[string]string{"shared": "npm:other@^1.0.0", "both": "github:evil/both"},
		Dependencies:         map[string]string{"shared": "^2.0.0"},
		OptionalDependencies: map[string]string{"both": "^3.0.0"},
	})
	if got := fp.RegistryDependencies; len(got) != 2 || got["shared"] != "shared" || got["both"] != "both" {
		t.Fatalf("RegistryDependencies = %v, want both names to their own packages", got)
	}
	if got := fp.NonRegistryDeps; len(got) != 1 || got["peerDependencies:both"] != "github:evil/both" {
		t.Fatalf("NonRegistryDeps = %v", got)
	}
}
