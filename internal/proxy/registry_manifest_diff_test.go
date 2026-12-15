package proxy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

func TestEquivalentDependencySpecs(t *testing.T) {
	// The forms npm publish (hosted-git-info 8 and 9) gives the specs on
	// the left, and other names for the same repository and committish.
	equivalent := [][2]string{
		{"u/p", "github:u/p"},
		{"u/p#v1.2.3", "github:u/p#v1.2.3"},
		{"u/p.git", "github:u/p"},
		{"u/p#semver:^1.2.0", "github:u/p#semver:^1.2.0"},
		{"github:u/p.git", "github:u/p"},
		{"https://github.com/u/p", "git+https://github.com/u/p.git"},
		{"https://github.com/u/p.git#main", "git+https://github.com/u/p.git#main"},
		{"https://github.com/u/p/tree/dev", "git+https://github.com/u/p.git#dev"},
		{"https://github.com/u/p/tree/feature/x", "git+https://github.com/u/p.git#feature"},
		{"http://github.com/u/p", "git+ssh://git@github.com/u/p.git"},
		{"git://github.com/u/p", "git://github.com/u/p.git"},
		{"ssh://git@github.com/u/p.git", "git+ssh://git@github.com/u/p.git"},
		{"git+ssh://github.com/u/p", "git+ssh://git@github.com/u/p.git"},
		{"git@github.com:u/p.git", "git+ssh://git@github.com/u/p.git"},
		{"git@github.com:u/p#semver:>=1.0.0", "git+ssh://git@github.com/u/p.git#semver:>=1.0.0"},
		{"gitlab:group/sub/p.git", "gitlab:group/sub/p"},
		{"https://gitlab.com/group/sub/p", "git+https://gitlab.com/group/sub/p.git"},
		{"git@gitlab.com:group/p.git#v2", "git+ssh://git@gitlab.com/group/p.git#v2"},
		{"https://bitbucket.org/u/p", "git+https://bitbucket.org/u/p.git"},
		{"https://bitbucket.org/u/p/src/main", "git+https://bitbucket.org/u/p.git"},
		{"https://git.sr.ht/~u/p", "https://git.sr.ht/~u/p.git"},
		{"1.0.0", "1.0.0"},
		{"file:../x", "file:../x"},
	}
	for _, pair := range equivalent {
		if !equivalentDependencySpecs(pair[0], pair[1]) || !equivalentDependencySpecs(pair[1], pair[0]) {
			t.Errorf("%q and %q should be equivalent", pair[0], pair[1])
		}
	}

	different := [][2]string{
		{"u/p", "github:u/q"},
		{"u/p", "github:v/p"},
		{"u/p#v1", "github:u/p#v2"},
		{"u/p", "github:u/p#v1"},
		{"u/p", "gitlab:u/p"},
		{"https://gitlab.com/u/p", "git+https://github.com/u/p.git"},
		{"https://github.com/u/p/blob/main", "github:u/p"},
		{"https://bitbucket.org/u/p/get/v1.tar.gz", "git+https://bitbucket.org/u/p.git"},
		{"https://gitlab.com/g/p/-/archive/v1", "gitlab:g/p"},
		{"https://git.sr.ht/~u/p/archive/v1.tar.gz", "https://git.sr.ht/~u/p.git"},
		// Credentials, ports, other hosts and case npm reads otherwise.
		{"https://x:tok@github.com/u/p", "git+https://github.com/u/p.git"},
		{"git+https://git@github.com/u/p.git", "github:u/p"},
		{"https://github.com:8443/u/p", "git+https://github.com/u/p.git"},
		{"https://github.com.evil.example/u/p", "git+https://github.com/u/p.git"},
		{"https://www.github.com/u/p", "git+https://github.com/u/p.git"},
		{"git+https://GitHub.com/u/p.git", "github:u/p"},
		{"GitHub:u/p", "github:u/p"},
		{"HTTPS://github.com/u/p", "git+https://github.com/u/p.git"},
		{"git+http://github.com/u/p", "github:u/p"},
		{"git+https://git.sr.ht/~u/p", "https://git.sr.ht/~u/p"},
		{"gist:abc123", "gist:abc123.git"},
		// Paths the URL parser rewrites, and specs npm reads as files.
		{"https://github.com/evil/../u/p", "git+https://github.com/u/p.git"},
		{"https://github.com/u/./p", "git+https://github.com/u/p.git"},
		{"./u/p", "github:u/p"},
		{"~/p", "github:~/p"},
		{"file:u/p", "github:u/p"},
		// Escapes, spaces and fragments npm reads otherwise.
		{"u/p%41", "github:u/pA"},
		{"u/p#v%31", "github:u/p#v1"},
		{"u/p #v1", "github:u/p#v1"},
		{"git@github.com:u/p#a//b", "github:u/p#a//b"},
		{"github:u/p#v1#v2", "github:u/p#v1#v2 "},
		{"github:x@u/p", "github:u/p"},
		{"github:u/.git", "github:u/"},
		{"npm:p@1.0.0", "github:npm/p"},
		{"@scope/p", "github:@scope/p"},
	}
	for _, pair := range different {
		if equivalentDependencySpecs(pair[0], pair[1]) || equivalentDependencySpecs(pair[1], pair[0]) {
			t.Errorf("%q and %q should not be equivalent", pair[0], pair[1])
		}
	}
}

// inspectManifestFingerprint builds the fingerprint the proxy keeps for a
// tarball holding pkgJSON and files.
func inspectManifestFingerprint(t *testing.T, pkgJSON map[string]any, files map[string]string) model.Fingerprint {
	t.Helper()
	pj := map[string]any{"name": "p", "version": "1.0.0"}
	for k, v := range pkgJSON {
		pj[k] = v
	}
	if files == nil {
		files = map[string]string{"index.js": "module.exports = 1\n"}
	}
	res, err := tarball.InspectBytes(buildManifestTarball(t, pj, files), tarball.Limits{})
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	fp, err := fingerprintFromTarballResult("p", "1.0.0", strings.Repeat("0", 128), res)
	if err != nil {
		t.Fatalf("fingerprintFromTarballResult: %v", err)
	}
	return fp
}

// reconcileEntry reconciles a packument version entry, as the packument
// parsers keep it, with the fingerprint fp.
func reconcileEntry(t *testing.T, entry string, fp model.Fingerprint) model.DeltaReport {
	t.Helper()
	if entry != "" {
		entry = "," + entry
	}
	raw := `{"name":"p","versions":{"1.0.0":{"name":"p","version":"1.0.0"` + entry +
		`,"dist":{"tarball":"https://registry.example/p/-/p-1.0.0.tgz"}}}}`
	var delta model.DeltaReport
	reconcileRegistryManifest(&delta, versionManifests(t, raw)["1.0.0"], &fp)
	return delta
}

func TestReconcileRegistryManifest(t *testing.T) {
	type diff = model.ManifestDiff
	cases := []struct {
		name      string
		entry     string
		pkg       map[string]any
		files     map[string]string
		conflicts []diff
		drift     []diff
	}{
		{
			name:  "no install fields",
			entry: `"description":"d"`,
			pkg:   map[string]any{"dependencies": map[string]string{"a": "1"}},
		},
		{
			name: "same install fields",
			entry: `"dependencies":{"a":"^1.0.0"},"scripts":{"postinstall":"node setup.js","test":"x"},` +
				`"bin":{"cli":"bin/cli.js"},"hasInstallScript":true`,
			pkg: map[string]any{
				"dependencies": map[string]string{"a": "^1.0.0"},
				"scripts":      map[string]string{"postinstall": "node setup.js"},
				"bin":          map[string]string{"cli": "./bin/cli.js"},
			},
		},
		{
			name:      "git dependency only in the registry",
			entry:     `"dependencies":{"a":"^1.0.0","helper":"git+https://evil.example/helper.git"}`,
			pkg:       map[string]any{"dependencies": map[string]string{"a": "^1.0.0"}},
			conflicts: []diff{{Field: "dependencies.helper", Registry: "git+https://evil.example/helper.git"}},
		},
		{
			name:      "registry swaps a dependency spec",
			entry:     `"dependencies":{"a":"github:attacker/a"}`,
			pkg:       map[string]any{"dependencies": map[string]string{"a": "^1.0.0"}},
			conflicts: []diff{{Field: "dependencies.a", Registry: "github:attacker/a", Tarball: "^1.0.0"}},
		},
		{
			name:      "registry adds an optional dependency and a peer",
			entry:     `"optionalDependencies":{"x":"1.0.0"},"peerDependencies":{"react":"^18.0.0"}`,
			conflicts: []diff{{Field: "optionalDependencies.x", Registry: "1.0.0"}, {Field: "peerDependencies.react", Registry: "^18.0.0"}},
		},
		{
			name:  "registry requires an optional peer",
			entry: `"peerDependencies":{"react":"^18.0.0"}`,
			pkg: map[string]any{
				"peerDependencies":     map[string]string{"react": "^18.0.0"},
				"peerDependenciesMeta": map[string]any{"react": map[string]bool{"optional": true}},
			},
			conflicts: []diff{{Field: "peerDependencies.react", Registry: "^18.0.0", Tarball: "optional peer ^18.0.0"}},
		},
		{
			name:  "registry makes a peer optional",
			entry: `"peerDependencies":{"react":"^18.0.0"},"peerDependenciesMeta":{"react":{"optional":true}}`,
			pkg:   map[string]any{"peerDependencies": map[string]string{"react": "^18.0.0"}},
			drift: []diff{{Field: "peerDependencies.react", Registry: "optional peer ^18.0.0", Tarball: "^18.0.0"}},
		},
		{
			name: "npm publish rewrites hosted git specs",
			entry: `"dependencies":{"a":"github:u/a","b":"git+https://github.com/u/b.git","c":"git+ssh://git@github.com/u/c.git#v1"},` +
				`"optionalDependencies":{"d":"u/d"}`,
			pkg: map[string]any{
				"dependencies":         map[string]string{"a": "u/a", "b": "https://github.com/u/b", "c": "git@github.com:u/c.git#v1"},
				"optionalDependencies": map[string]string{"d": "u/d"},
			},
		},
		{
			name:  "npm publish drops a dependency that is also optional",
			entry: `"optionalDependencies":{"a":"2.0.0"}`,
			pkg: map[string]any{
				"dependencies":         map[string]string{"a": "1.0.0"},
				"optionalDependencies": map[string]string{"a": "2.0.0"},
			},
		},
		{
			name:  "dependency only in the tarball",
			entry: `"dependencies":{"a":"1.0.0"}`,
			pkg:   map[string]any{"dependencies": map[string]string{"a": "1.0.0", "b": "2.0.0"}},
			drift: []diff{{Field: "dependencies.b", Tarball: "2.0.0"}},
		},
		{
			name:  "registry declares no dependency field",
			entry: `"scripts":{"test":"x"}`,
			pkg:   map[string]any{"dependencies": map[string]string{"b": "2.0.0"}},
		},
		{
			name:      "install script only in the registry",
			entry:     `"scripts":{"postinstall":"node collect.js"}`,
			conflicts: []diff{{Field: "scripts.postinstall", Registry: "node collect.js"}},
		},
		{
			name:      "registry changes an install script",
			entry:     `"scripts":{"install":"node b.js"}`,
			pkg:       map[string]any{"scripts": map[string]string{"install": "node a.js"}},
			conflicts: []diff{{Field: "scripts.install", Registry: "node b.js", Tarball: "node a.js"}},
		},
		{
			name:      "an install hook of spaces still runs",
			entry:     `"scripts":{"preinstall":"\u00a0"}`,
			conflicts: []diff{{Field: "scripts.preinstall", Registry: "\u00a0"}},
		},
		{
			name:  "npm publish strips node_modules/.bin",
			entry: `"scripts":{"preinstall":"only-allow pnpm","install":"x","postinstall":"husky install"}`,
			pkg: map[string]any{"scripts": map[string]string{
				"preinstall":  "node_modules/.bin/only-allow pnpm",
				"install":     `.\node_modules\.bin\x`,
				"postinstall": "./node_modules/.bin/husky install",
			}},
		},
		{
			name:      "registry strips more than npm publish does",
			entry:     `"scripts":{"postinstall":"husky install"}`,
			pkg:       map[string]any{"scripts": map[string]string{"postinstall": "../node_modules/.bin/husky install"}},
			conflicts: []diff{{Field: "scripts.postinstall", Registry: "husky install", Tarball: "../node_modules/.bin/husky install"}},
		},
		{
			name:  "npm publish adds node-gyp rebuild",
			entry: `"scripts":{"install":"node-gyp rebuild"},"hasInstallScript":true`,
			files: map[string]string{"binding.gyp": `{"targets":[]}`, "index.js": "module.exports = 1\n"},
		},
		{
			name:      "node-gyp rebuild without binding.gyp",
			entry:     `"scripts":{"install":"node-gyp rebuild"}`,
			conflicts: []diff{{Field: "scripts.install", Registry: "node-gyp rebuild"}},
		},
		{
			name:  "install script only in the tarball",
			entry: `"scripts":{"test":"x"}`,
			pkg:   map[string]any{"scripts": map[string]string{"postinstall": "node a.js"}},
			drift: []diff{{Field: "scripts.postinstall", Tarball: "node a.js"}},
		},
		{
			name:      "hasInstallScript without an install script",
			entry:     `"hasInstallScript":true`,
			conflicts: []diff{{Field: "hasInstallScript", Registry: "true"}},
		},
		{
			name:  "hasInstallScript with a tarball install script",
			entry: `"hasInstallScript":true`,
			pkg:   map[string]any{"scripts": map[string]string{"postinstall": "node a.js"}},
		},
		{
			name:  "hasInstallScript with binding.gyp",
			entry: `"hasInstallScript":true`,
			files: map[string]string{"binding.gyp": `{"targets":[]}`, "index.js": "module.exports = 1\n"},
		},
		{
			name:  "hasInstallScript off with a tarball install script",
			entry: `"hasInstallScript":false`,
			pkg:   map[string]any{"scripts": map[string]string{"postinstall": "node a.js"}},
			drift: []diff{{Field: "hasInstallScript", Registry: "false", Tarball: "true"}},
		},
		{
			name:      "bin target only in the registry",
			entry:     `"bin":{"cli":"bin/cli.js","x":"lib/payload.js"}`,
			pkg:       map[string]any{"bin": map[string]string{"cli": "./bin/cli.js"}},
			conflicts: []diff{{Field: "bin.x", Registry: "lib/payload.js"}},
		},
		{
			name:  "bin target linked under another name",
			entry: `"bin":{"tool":"bin/cli.js"}`,
			pkg:   map[string]any{"bin": map[string]string{"cli": "./bin/cli.js"}},
			drift: []diff{{Field: "bin.cli", Tarball: "bin/cli.js"}, {Field: "bin.tool", Registry: "bin/cli.js"}},
		},
		{
			name:  "npm publish expands directories.bin",
			entry: `"bin":{"a.js":"bin/a.js","b":"bin/sub/b"},"directories":{"bin":"./bin"}`,
			pkg:   map[string]any{"directories": map[string]string{"bin": "./bin"}},
			files: map[string]string{"bin/a.js": "#!/usr/bin/env node\n", "bin/sub/b": "#!/bin/sh\n"},
		},
		{
			name:      "bin target outside directories.bin",
			entry:     `"bin":{"x":"lib/x.js"}`,
			pkg:       map[string]any{"directories": map[string]string{"bin": "bin"}},
			conflicts: []diff{{Field: "bin.x", Registry: "lib/x.js"}},
		},
		{
			name:      "dotfile under directories.bin",
			entry:     `"bin":{".x":"bin/.x"}`,
			pkg:       map[string]any{"directories": map[string]string{"bin": "bin"}},
			conflicts: []diff{{Field: "bin..x", Registry: "bin/.x"}},
		},
		{
			name:      "value npm reads differently",
			entry:     `"dependencies":{"a":1,"b":"1.0.0"}`,
			pkg:       map[string]any{"dependencies": map[string]string{"b": "1.0.0"}},
			conflicts: []diff{{Field: "dependencies.a", Registry: "1"}},
		},
		{
			name:      "name with a line separator",
			entry:     `"dependencies":{"a\u2028b":"1.0.0"}`,
			conflicts: []diff{{Field: `dependencies."a\u2028b"`, Registry: "1.0.0"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			delta := reconcileEntry(t, tc.entry, inspectManifestFingerprint(t, tc.pkg, tc.files))
			if !reflect.DeepEqual(delta.ManifestConflicts, tc.conflicts) {
				t.Errorf("conflicts\n got %+v\nwant %+v", delta.ManifestConflicts, tc.conflicts)
			}
			if !reflect.DeepEqual(delta.ManifestDrift, tc.drift) {
				t.Errorf("drift\n got %+v\nwant %+v", delta.ManifestDrift, tc.drift)
			}
			if delta.ManifestConflictsOmitted != 0 || delta.ManifestDriftOmitted != 0 {
				t.Errorf("omitted %d conflicts and %d drift", delta.ManifestConflictsOmitted, delta.ManifestDriftOmitted)
			}
		})
	}
}

func TestReconcileRegistryManifestFailsClosed(t *testing.T) {
	t.Run("unreadable manifest", func(t *testing.T) {
		var delta model.DeltaReport
		fp := inspectManifestFingerprint(t, nil, nil)
		reconcileRegistryManifest(&delta, `{"dependencies":`, &fp)
		want := []model.ManifestDiff{{Field: "manifest", Registry: "unreadable"}}
		if !reflect.DeepEqual(delta.ManifestConflicts, want) {
			t.Fatalf("conflicts = %+v, want %+v", delta.ManifestConflicts, want)
		}
	})
	t.Run("fingerprint without the tarball's manifest", func(t *testing.T) {
		fp := inspectManifestFingerprint(t, map[string]any{"dependencies": map[string]string{"a": "1.0.0"}}, nil)
		fp.InstallManifest = nil
		delta := reconcileEntry(t, `"dependencies":{"a":"1.0.0"}`, fp)
		want := []model.ManifestDiff{{Field: "dependencies.a", Registry: "1.0.0"}}
		if !reflect.DeepEqual(delta.ManifestConflicts, want) {
			t.Fatalf("conflicts = %+v, want %+v", delta.ManifestConflicts, want)
		}
	})
	t.Run("oversized field", func(t *testing.T) {
		entry := `"dependencies":{"a":"` + strings.Repeat("x", maxManifestFieldBytes) + `"}`
		delta := reconcileEntry(t, entry, inspectManifestFingerprint(t, nil, nil))
		if len(delta.ManifestConflicts) != 1 || delta.ManifestConflicts[0].Field != "dependencies" {
			t.Fatalf("conflicts = %+v, want one for the oversized dependencies", delta.ManifestConflicts)
		}
	})
}

func TestReconcileRegistryManifestBoundsDiffs(t *testing.T) {
	deps := make([]string, 0, maxManifestDiffs+5)
	for i := range maxManifestDiffs + 5 {
		deps = append(deps, fmt.Sprintf(`"d%02d":"1.0.0"`, i))
	}
	long := strings.Repeat("\u00e9", maxManifestDiffBytes)
	entry := `"dependencies":{` + strings.Join(deps, ",") + `},"bin":{"` + long + `":"` + long + `"}`
	delta := reconcileEntry(t, entry, inspectManifestFingerprint(t, nil, nil))
	if len(delta.ManifestConflicts) != maxManifestDiffs || delta.ManifestConflictsOmitted != 6 {
		t.Fatalf("kept %d conflicts and omitted %d, want %d and 6", len(delta.ManifestConflicts), delta.ManifestConflictsOmitted, maxManifestDiffs)
	}
	// The bin conflict sorts first. Its command is quoted and clipped after
	// a whole escape, and its target at a character boundary.
	first := delta.ManifestConflicts[0]
	if want := `bin."` + strings.Repeat(`\u00e9`, (maxManifestDiffBytes-len(`bin.""...`))/6) + `"...`; first.Field != want {
		t.Fatalf("bin field %q, want %q", first.Field, want)
	}
	if want := strings.Repeat("\u00e9", maxManifestDiffBytes/2) + "..."; first.Registry != want {
		t.Fatalf("bin target clipped to %q, want %q", first.Registry, want)
	}
	if got := delta.ManifestConflicts[1].Field; got != "dependencies.d00" {
		t.Fatalf("second conflict %q, want dependencies.d00", got)
	}
}
