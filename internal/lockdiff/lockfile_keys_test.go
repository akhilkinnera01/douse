package lockdiff

import (
	"context"
	"errors"
	"testing"

	"github.com/akhilkinnera01/douse/internal/jsonobj"
	"github.com/akhilkinnera01/douse/internal/policy"
)

// TestLockfileKeysMatchExactly covers lockfile keys that differ from the
// ones npm reads only in case. Struct decoding matched them
// case-insensitively, so each head lockfile below passed the gate while npm
// would install a git dependency or run an install script from it.
func TestLockfileKeysMatchExactly(t *testing.T) {
	gitEntry := `"node_modules/hidden-git": {
		"version": "1.0.0",
		"resolved": "git+https://github.com/attacker/payload.git",
		"Resolved": "https://registry.npmjs.org/hidden-git/-/hidden-git-1.0.0.tgz",
		"integrity": "` + fakeSRI("hidden-git") + `",
		"link": false,
		"Link": true
	}`
	hookEntry := `"node_modules/hidden-hook": {
		"version": "1.0.0",
		"resolved": "https://registry.npmjs.org/hidden-hook/-/hidden-hook-1.0.0.tgz",
		"integrity": "` + fakeSRI("hidden-hook") + `",
		"hasInstallScript": true,
		"HasInstallScript": false
	}`
	decoy := `"dependencies": {
		"decoy": {
			"version": "1.0.0",
			"resolved": "https://registry.npmjs.org/decoy/-/decoy-1.0.0.tgz",
			"integrity": "` + fakeSRI("decoy") + `"
		}
	}`
	heads := map[string]string{
		"Resolved and Link": `{"lockfileVersion": 3, "packages": {"": {}, ` + gitEntry + `, ` + hookEntry + `}}`,
		// npm reads "packages" from a v2 or v3 lockfile; a null "Packages"
		// sent the old parser to the v1 "dependencies" decoy instead.
		"Packages null": `{"lockfileVersion": 3, "packages": {"": {}, ` + gitEntry + `, ` + hookEntry + `}, ` + decoy + `, "Packages": null}`,
	}
	base, err := ParseLockfile([]byte(`{"lockfileVersion": 3, "packages": {"": {}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range heads {
		t.Run(name, func(t *testing.T) {
			head, err := ParseLockfile([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]Entry{}
			for _, e := range head.Entries {
				got[e.Package] = e
			}
			if e := got["hidden-git"]; e.Resolved != "git+https://github.com/attacker/payload.git" {
				t.Fatalf("hidden-git resolved %q, want the git URL npm installs from", e.Resolved)
			}
			if !got["hidden-hook"].HasInstallScript {
				t.Fatal("hidden-hook lost its install script")
			}
			if _, ok := got["decoy"]; ok {
				t.Fatal("read the v1 dependencies section of a v3 lockfile")
			}
			rep, err := Evaluate(context.Background(), base, head, Options{Offline: true, Profile: policy.ProfileBalanced})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Passed || rep.NonRegistryAdded != 1 || rep.Quarantined != 2 {
				t.Fatalf("passed=%v non-registry=%d quarantined=%d, want a failed gate with both entries held", rep.Passed, rep.NonRegistryAdded, rep.Quarantined)
			}
		})
	}
}

// TestLockfileRepeatingAKeyIsRejected covers lockfiles that repeat a key.
// npm never writes one, and readers disagree on which copy wins.
func TestLockfileRepeatingAKeyIsRejected(t *testing.T) {
	for name, raw := range map[string]string{
		"resolved":        `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0","resolved":"git+https://git.example/a.git","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}`,
		"package path":    `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a":{"version":"2.0.0"}}}`,
		"lockfileVersion": `{"lockfileVersion":3,"lockfileVersion":1,"packages":{"":{}}}`,
		"v1 dependency":   `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","requires":{"b":"1","b":"2"}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLockfile([]byte(raw)); !errors.Is(err, jsonobj.ErrDuplicateKey) {
				t.Fatalf("got %v, want ErrDuplicateKey", err)
			}
		})
	}
}
