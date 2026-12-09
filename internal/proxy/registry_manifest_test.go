package proxy

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/store"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// versionManifests parses a packument with both packument parsers, checks
// that they keep the same install fields for every version, and returns
// them.
func versionManifests(t *testing.T, raw string) map[string]string {
	t.Helper()
	_, meta, err := parseAndRewritePackument("p", []byte(raw), "http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatalf("parseAndRewritePackument: %v", err)
	}
	doc, err := decodePackumentSecurityMeta(strings.NewReader(raw), 0, true)
	if err != nil {
		t.Fatalf("decodePackumentSecurityMeta: %v", err)
	}
	if len(doc.Versions) != len(meta.versions) {
		t.Fatalf("parsers kept %d and %d versions", len(meta.versions), len(doc.Versions))
	}
	out := make(map[string]string, len(meta.versions))
	for ver, vm := range meta.versions {
		if got := doc.Versions[ver].manifest; got != vm.manifest {
			t.Fatalf("version %s: rewrite parser kept %q, stream decoder kept %q", ver, vm.manifest, got)
		}
		out[ver] = vm.manifest
	}
	if doc.manifestBytes != meta.manifestBytes {
		t.Fatalf("parsers counted %d and %d manifest bytes", meta.manifestBytes, doc.manifestBytes)
	}
	return out
}

func TestRegistryManifestCaptureAndParse(t *testing.T) {
	big := `{"a":"` + strings.Repeat("x", maxManifestFieldBytes) + `"}`
	cases := []struct {
		name    string
		entry   string
		encoded string
		want    registryManifest
	}{
		{
			name:  "no install fields",
			entry: `"name":"p","version":"1.0.0","description":"d","devDependencies":{"x":"1"}`,
		},
		{
			name: "dependency fields",
			entry: `"name":"p","dependencies":{"a":"^1.0.0","b":"git+https://example.com/b.git"},` +
				`"optionalDependencies":{"c":"2"},"peerDependencies":{"react":"^18","vue":"^3"},` +
				`"peerDependenciesMeta":{"vue":{"optional":true},"react":{"optional":false},"svelte":{"optional":true}}`,
			encoded: `{"name":"p","dependencies":{"a":"^1.0.0","b":"git+https://example.com/b.git"},` +
				`"optionalDependencies":{"c":"2"},"peerDependencies":{"react":"^18","vue":"^3"},` +
				`"peerDependenciesMeta":{"vue":{"optional":true},"react":{"optional":false},"svelte":{"optional":true}}}`,
			want: registryManifest{
				Fields:               dependencyFields,
				Dependencies:         map[string]string{"a": "^1.0.0", "b": "git+https://example.com/b.git"},
				OptionalDependencies: map[string]string{"c": "2"},
				PeerDependencies:     map[string]string{"react": "^18", "vue": "^3"},
				OptionalPeers:        []string{"vue"},
			},
		},
		{
			name:    "only install hooks of scripts",
			entry:   `"scripts":{"test":"jest","postinstall":"node setup.js","build":"tsc","install":""}`,
			encoded: `{"scripts":{"install":"","postinstall":"node setup.js"}}`,
			want: registryManifest{
				Fields:         fieldScripts,
				InstallScripts: map[string]string{"postinstall": "node setup.js"},
			},
		},
		{
			name:    "install hooks of spaces still run",
			entry:   `"scripts":{"preinstall":" ","install":"\u00a0"}`,
			encoded: `{"scripts":{"preinstall":" ","install":"\u00a0"}}`,
			want: registryManifest{
				Fields:         fieldScripts,
				InstallScripts: map[string]string{"preinstall": " ", "install": "\u00a0"},
			},
		},
		{
			name:    "scripts that are not an object",
			entry:   `"scripts":"node x.js"`,
			encoded: `{"scripts":{}}`,
			want:    registryManifest{Fields: fieldScripts},
		},
		{
			name:    "install hook that is not a string",
			entry:   `"scripts":{"install":{"cmd":"x"},"preinstall":0}`,
			encoded: `{"scripts":{"preinstall":0,"install":{"cmd":"x"}}}`,
			want: registryManifest{
				Fields:  fieldScripts,
				Invalid: map[string]string{"scripts.install": `{"cmd":"x"}`},
			},
		},
		{
			name: "repeated keys keep the last value",
			entry: `"dependencies":{"a":"1"},"dependencies":{"b":"2","b":"git://example.com/b.git"},` +
				`"scripts":{"install":"a"},"scripts":{"test":"b","install":"c","install":"d"}`,
			encoded: `{"dependencies":{"b":"2","b":"git://example.com/b.git"},"scripts":{"install":"d"}}`,
			want: registryManifest{
				Fields:         fieldDependencies | fieldScripts,
				Dependencies:   map[string]string{"b": "git://example.com/b.git"},
				InstallScripts: map[string]string{"install": "d"},
			},
		},
		{
			name:    "keys match exactly once unescaped",
			entry:   `"d\u0065pendencies":{"\u0061":"1"},"Dependencies":{"x":"1"},"scripts ":{"install":"x"},"s\u0063ripts":{"po\u0073tinstall":"y"}`,
			encoded: `{"dependencies":{"\u0061":"1"},"scripts":{"postinstall":"y"}}`,
			want: registryManifest{
				Fields:         fieldDependencies | fieldScripts,
				Dependencies:   map[string]string{"a": "1"},
				InstallScripts: map[string]string{"postinstall": "y"},
			},
		},
		{
			name:    "dependency values npm cannot read",
			entry:   `"dependencies":{"a":1,"b":null,"c":"1.0.0"},"optionalDependencies":"abc","peerDependencies":"abc"`,
			encoded: `{"dependencies":{"a":1,"b":null,"c":"1.0.0"},"optionalDependencies":"abc","peerDependencies":"abc"}`,
			want: registryManifest{
				Fields:       dependencyFields,
				Dependencies: map[string]string{"c": "1.0.0"},
				Invalid: map[string]string{
					"dependencies.a":       "1",
					"dependencies.b":       "null",
					"optionalDependencies": `"abc"`,
				},
			},
		},
		{
			name:    "dependency arrays",
			entry:   `"dependencies":[],"optionalDependencies":["a"],"peerDependencies":""`,
			encoded: `{"dependencies":[],"optionalDependencies":["a"],"peerDependencies":""}`,
			want: registryManifest{
				Fields:  dependencyFields,
				Invalid: map[string]string{"optionalDependencies": `["a"]`},
			},
		},
		{
			name:    "hasInstallScript is read as JavaScript truthiness",
			entry:   `"hasInstallScript":"false"`,
			encoded: `{"hasInstallScript":"false"}`,
			want:    registryManifest{Fields: fieldHasInstallScript, HasInstallScript: true},
		},
		{
			name:    "falsy hasInstallScript",
			entry:   `"hasInstallScript":0`,
			encoded: `{"hasInstallScript":0}`,
			want:    registryManifest{Fields: fieldHasInstallScript},
		},
		{
			name:    "string bin is named after the package",
			entry:   `"name":"@scope/tool","bin":"./bin/cli.js"`,
			encoded: `{"name":"@scope/tool","bin":"./bin/cli.js"}`,
			want:    registryManifest{Fields: fieldBin, Bin: map[string]string{"tool": "bin/cli.js"}},
		},
		{
			name:    "array bin",
			entry:   `"bin":["bin/a.js","./lib/b",3]`,
			encoded: `{"bin":["bin/a.js","./lib/b",3]}`,
			want:    registryManifest{Fields: fieldBin, Bin: map[string]string{"a.js": "bin/a.js", "b": "lib/b"}},
		},
		{
			name:    "object bin is normalized",
			entry:   `"bin":{"x":"../../etc/passwd","../y":"z.js","":"e.js","n":1,"w":"c:\\tools\\w.js"}`,
			encoded: `{"bin":{"x":"../../etc/passwd","../y":"z.js","":"e.js","n":1,"w":"c:\\tools\\w.js"}}`,
			want: registryManifest{Fields: fieldBin, Bin: map[string]string{
				"x": "etc/passwd",
				"y": "z.js",
				"w": "c:/tools/w.js",
			}},
		},
		{
			name:    "oversized field",
			entry:   `"name":"p","dependencies":` + big,
			encoded: `{"name":"p","oversize":["dependencies"]}`,
			want: registryManifest{
				Fields:  fieldDependencies,
				Invalid: map[string]string{"dependencies": "(value over 1048576 bytes)"},
			},
		},
		{
			name:    "whitespace is compacted",
			entry:   "\"dependencies\" : {\n  \"a\" : \"1\" ,\t\"b\":\"2\"\n}",
			encoded: `{"dependencies":{"a":"1","b":"2"}}`,
			want: registryManifest{
				Fields:       fieldDependencies,
				Dependencies: map[string]string{"a": "1", "b": "2"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"name":"p","versions":{"1.0.0":{` + tc.entry + `,"dist":{"tarball":"https://registry.example/p/-/p-1.0.0.tgz"}}}}`
			got := versionManifests(t, raw)["1.0.0"]
			if got != tc.encoded {
				t.Fatalf("encoded manifest\n got %s\nwant %s", got, tc.encoded)
			}
			if tc.encoded == "" {
				return
			}
			m, err := parseRegistryManifest(got)
			if err != nil {
				t.Fatalf("parseRegistryManifest: %v", err)
			}
			if !reflect.DeepEqual(*m, tc.want) {
				t.Fatalf("parsed manifest\n got %+v\nwant %+v", *m, tc.want)
			}
		})
	}
}

func TestParseRegistryManifestRejectsForeignFields(t *testing.T) {
	for _, s := range []string{
		``,
		`[]`,
		`{"readme":"x"}`,
		`{"oversize":["readme"]}`,
		`{"oversize":"dependencies"}`,
	} {
		if _, err := parseRegistryManifest(s); err == nil {
			t.Errorf("parseRegistryManifest(%q) succeeded", s)
		}
	}
}

func TestPackumentVersionsShareIdenticalManifests(t *testing.T) {
	raw := `{"name":"p","versions":{
		"1.0.0":{"name":"p","version":"1.0.0","dependencies":{"a":"^1"},"dist":{}},
		"1.0.1":{"name":"p","version":"1.0.1","dependencies":{"a":"^1"},"scripts":{"test":"t"},"dist":{}},
		"1.0.2":{"name":"p","version":"1.0.2","dependencies":{"a":"^1"},"scripts":{"build":"b"},"dist":{}},
		"2.0.0":{"name":"p","version":"2.0.0","dependencies":{"a":"^2"},"dist":{}},
		"3.0.0":{"name":"p","version":"3.0.0","dist":{}}
	}}`
	got := versionManifests(t, raw)
	if got["1.0.1"] != got["1.0.2"] {
		t.Fatalf("scripts other than install hooks changed the manifest: %q, %q", got["1.0.1"], got["1.0.2"])
	}
	if got["3.0.0"] != "" {
		t.Fatalf("version without install fields kept %q", got["3.0.0"])
	}
	_, meta, err := parseAndRewritePackument("p", []byte(raw), "http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(len(got["1.0.0"]) + len(got["1.0.1"]) + len(got["2.0.0"]))
	if meta.manifestBytes != want {
		t.Fatalf("manifestBytes = %d, want %d for three distinct manifests", meta.manifestBytes, want)
	}
}

func TestSecurityPackumentDiskCacheKeepsManifests(t *testing.T) {
	const pkg = "manifest-pack"
	const etag = `W/"manifest-v1"`
	full := `{"name":"manifest-pack","dist-tags":{"latest":"1.1.0"},` +
		`"time":{"1.0.0":"2024-01-01T00:00:00.000Z","1.1.0":"2024-02-01T00:00:00.000Z","2.0.0-rc.1":"2024-03-01T00:00:00.000Z"},` +
		`"versions":{` +
		`"1.0.0":{"name":"manifest-pack","version":"1.0.0","dependencies":{"a":"^1.0.0"},"dist":{"tarball":"https://registry.npmjs.org/manifest-pack/-/manifest-pack-1.0.0.tgz"}},` +
		`"1.1.0":{"name":"manifest-pack","version":"1.1.0","dependencies":{"a":"^1.0.0"},"dist":{"tarball":"https://registry.npmjs.org/manifest-pack/-/manifest-pack-1.1.0.tgz"}},` +
		`"2.0.0-rc.1":{"name":"manifest-pack","version":"2.0.0-rc.1","dist":{"tarball":"https://registry.npmjs.org/manifest-pack/-/manifest-pack-2.0.0-rc.1.tgz"}}}}`
	const wantManifest = `{"name":"manifest-pack","dependencies":{"a":"^1.0.0"}}`

	var full200s, full304s atomic.Int64
	npmHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+pkg {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			full304s.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		full200s.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(full))
	})
	mockClient := &http.Client{Transport: mockHostRoundTripper{
		hosts: map[string]http.Handler{"registry.npmjs.org": npmHandler},
	}}
	dataDir := t.TempDir()
	fetch := func() (*packumentMeta, *store.Store) {
		t.Helper()
		st, err := store.New(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{
			UpstreamURL: "https://registry.npmjs.org",
			HTTPClient:  mockClient,
			Store:       st,
			FailMode:    FailClosed,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
		meta, err := srv.getOrFetchPackument(context.Background(), pkg, http.Header{})
		if err != nil {
			t.Fatalf("getOrFetchPackument: %v", err)
		}
		return meta, st
	}
	check := func(meta *packumentMeta) {
		t.Helper()
		for _, ver := range []string{"1.0.0", "1.1.0"} {
			if got := meta.versions[ver].manifest; got != wantManifest {
				t.Fatalf("version %s manifest = %q, want %q", ver, got, wantManifest)
			}
		}
		if got := meta.versions["2.0.0-rc.1"].manifest; got != "" {
			t.Fatalf("version without install fields kept %q", got)
		}
		if meta.manifestBytes != int64(len(wantManifest)) {
			t.Fatalf("manifestBytes = %d, want %d", meta.manifestBytes, len(wantManifest))
		}
	}

	meta, st := fetch()
	check(meta)
	entry, err := st.GetPackumentMeta("https://registry.npmjs.org", pkg, 0, 0)
	if err != nil {
		t.Fatalf("GetPackumentMeta: %v", err)
	}
	if len(entry.Manifests) != 1 || string(entry.Manifests[0]) != wantManifest {
		t.Fatalf("disk entry keeps manifests %q, want one shared manifest", entry.Manifests)
	}

	// A fresh process revalidates with a 304 and reads the manifests from disk.
	meta, _ = fetch()
	check(meta)
	if full200s.Load() != 1 || full304s.Load() != 1 {
		t.Fatalf("want one 200 and one 304, got %d and %d", full200s.Load(), full304s.Load())
	}

	// An entry that points at a manifest it does not hold is refetched rather
	// than read as a version without one.
	for i := range entry.Versions {
		if entry.Versions[i].Manifest != 0 {
			entry.Versions[i].Manifest = 7
		}
	}
	if err := st.PutPackumentMeta(*entry); err != nil {
		t.Fatalf("PutPackumentMeta: %v", err)
	}
	meta, _ = fetch()
	check(meta)
	if full200s.Load() != 2 || full304s.Load() != 2 {
		t.Fatalf("want the unreadable entry refetched after its 304, got %d 200s and %d 304s", full200s.Load(), full304s.Load())
	}
	if _, err := packumentMetaFromCached(entry); err == nil {
		t.Fatal("packumentMetaFromCached accepted a missing manifest")
	}
}

func TestDecodePackumentSecurityMetaSkipsManifestsUnlessAsked(t *testing.T) {
	raw := []byte(`{"versions":{"1.0.0":{"dependencies":{"a":"1"},"dist":{"tarball":"t"}}}}`)
	doc, err := DecodePackumentSecurityMeta(bytes.NewReader(raw), 0)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Versions["1.0.0"] != (PackumentVersionDist{Tarball: "t"}) || doc.manifestBytes != 0 {
		t.Fatalf("exported decoder kept install fields: %+v", doc.Versions["1.0.0"])
	}
	doc, err = decodePackumentSecurityMeta(bytes.NewReader(raw), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Versions["1.0.0"].manifest; got != `{"dependencies":{"a":"1"}}` {
		t.Fatalf("manifest = %q", got)
	}
}

func TestFingerprintKeepsTarballInstallManifest(t *testing.T) {
	tgz := buildManifestTarball(t, map[string]any{
		"name":                 "@scope/tool",
		"version":              "1.0.0",
		"dependencies":         map[string]string{"a": "^1.0.0"},
		"optionalDependencies": map[string]string{"b": "2"},
		"peerDependencies":     map[string]any{"react": "^18.0.0", "vue": "^3.0.0", "bad": 1},
		"peerDependenciesMeta": map[string]any{"vue": map[string]any{"optional": true}, "react": map[string]any{"optional": 0}},
		"bin":                  "./bin/cli.js",
		"directories":          map[string]string{"bin": "./bin/"},
	}, map[string]string{"bin/cli.js": "#!/usr/bin/env node\nconsole.log(1);\n"})
	res, err := tarball.InspectBytes(tgz, tarball.Limits{})
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	fp, err := fingerprintFromTarballResult("@scope/tool", "1.0.0", strings.Repeat("0", 128), res)
	if err != nil {
		t.Fatalf("fingerprintFromTarballResult: %v", err)
	}
	want := &model.InstallManifest{
		Dependencies:         map[string]string{"a": "^1.0.0"},
		OptionalDependencies: map[string]string{"b": "2"},
		PeerDependencies:     map[string]string{"react": "^18.0.0", "vue": "^3.0.0"},
		OptionalPeers:        []string{"vue"},
		Bin:                  map[string]string{"tool": "bin/cli.js"},
		BinDir:               "bin",
	}
	if !reflect.DeepEqual(fp.InstallManifest, want) {
		t.Fatalf("InstallManifest = %+v, want %+v", fp.InstallManifest, want)
	}
}

func TestBinDirectory(t *testing.T) {
	for raw, want := range map[string]string{
		``:                          "",
		`null`:                      "",
		`{"bin":["bin"]}`:           "",
		`{"bin":""}`:                "",
		`{"lib":"lib"}`:             "",
		`{"bin":"./bin"}`:           "bin",
		`{"bin":"bin/"}`:            "bin",
		`{"bin":"."}`:               ".",
		`{"bin":"/"}`:               ".",
		`{"bin":"../../tools/bin"}`: "tools/bin",
		`{"bin":"scripts\\bin"}`:    "scripts/bin",
	} {
		if got := binDirectory([]byte(raw)); got != want {
			t.Errorf("binDirectory(%s) = %q, want %q", raw, got, want)
		}
	}
}
