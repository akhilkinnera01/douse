package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rawSecurityPackument struct {
	Name     string                        `json:"name"`
	DistTags map[string]string             `json:"dist-tags"`
	Time     map[string]string             `json:"time"`
	Versions map[string]rawSecurityVersion `json:"versions"`
}

type rawSecurityVersion struct {
	Dist struct {
		Tarball   string `json:"tarball"`
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

func TestDecodePackumentSecurityMetaEquivalence(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "standard_packument",
			raw: `{
				"name": "@scope/pkg",
				"readme": "very long readme with \"quotes\" and \\backslashes\\ and \u0026 unicode",
				"dist-tags": {"latest": "2.0.0", "next": "2.1.0-rc.1"},
				"time": {
					"created": "2020-01-01T00:00:00.000Z",
					"1.0.0": "2021-01-01T00:00:00.000Z",
					"2.0.0": "2026-01-01T00:00:00.000Z"
				},
				"versions": {
					"1.0.0": {
						"name": "@scope/pkg",
						"version": "1.0.0",
						"dependencies": {"a": "^1.0.0", "b": ["nested", true, false, null, -12.34e+5]},
						"dist": {
							"tarball": "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz",
							"integrity": "sha512-aaa==",
							"shasum": "1111",
							"signatures": [{"keyid": "SHA256:abc", "sig": "xyz"}]
						}
					},
					"2.0.0": {
						"dist": {
							"tarball": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
							"integrity": "sha512-bbb==",
							"shasum": "2222"
						}
					}
				}
			}`,
		},
		{
			name: "versions_before_time_and_null_fields",
			raw: `{
				"name": "order-test",
				"versions": {
					"1.0.0": {"dist": {"tarball": "https://r.example/1.tgz", "integrity": null, "shasum": "abcd"}}
				},
				"dist-tags": null,
				"time": {"1.0.0": "2024-05-01T00:00:00Z"}
			}`,
		},
		{
			name: "duplicate_keys_last_wins",
			raw: `{
				"name": "dup-test",
				"dist-tags": {"latest": "1.0.0", "latest": "1.1.0"},
				"time": {"1.0.0": "2020-01-01T00:00:00Z", "1.0.0": "2022-01-01T00:00:00Z"},
				"versions": {
					"1.0.0": {"dist": {"tarball": "https://a/old.tgz"}},
					"1.0.0": {"dist": {"tarball": "https://a/new.tgz", "integrity": "sha512-new=="}}
				}
			}`,
		},
		{
			name: "empty_object",
			raw:  `{}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodePackumentSecurityMeta(strings.NewReader(tc.raw), 1<<20)
			if err != nil {
				t.Fatalf("DecodePackumentSecurityMeta: %v", err)
			}
			var ref rawSecurityPackument
			if err := json.Unmarshal([]byte(tc.raw), &ref); err != nil {
				t.Fatalf("json.Unmarshal reference: %v", err)
			}
			if got.Name != ref.Name {
				t.Fatalf("Name mismatch: got %q want %q", got.Name, ref.Name)
			}
			if !maps.Equal(got.DistTags, ref.DistTags) {
				t.Fatalf("DistTags mismatch: got %v want %v", got.DistTags, ref.DistTags)
			}
			if !maps.Equal(got.Time, ref.Time) {
				t.Fatalf("Time mismatch: got %v want %v", got.Time, ref.Time)
			}
			if len(got.Versions) != len(ref.Versions) {
				t.Fatalf("Versions len mismatch: got %d want %d", len(got.Versions), len(ref.Versions))
			}
			for ver, rv := range ref.Versions {
				gv, ok := got.Versions[ver]
				if !ok {
					t.Fatalf("missing version %q", ver)
				}
				if gv.Tarball != rv.Dist.Tarball || gv.Integrity != rv.Dist.Integrity || gv.Shasum != rv.Dist.Shasum {
					t.Fatalf("version %s dist mismatch: got %+v want %+v", ver, gv, rv.Dist)
				}
			}
		})
	}
}

func TestDecodePackumentSecurityMetaHandlesUnpublishedTimeObject(t *testing.T) {
	raw := `{
		"name": "unpub-pkg",
		"time": {
			"created": "2020-01-01T00:00:00Z",
			"unpublished": {"name": "author", "time": "2023-01-01T00:00:00Z", "versions": ["0.1.0"]},
			"1.0.0": "2024-01-01T00:00:00Z"
		},
		"versions": {
			"1.0.0": {"dist": {"tarball": "https://r.example/1.0.0.tgz"}}
		}
	}`
	doc, err := DecodePackumentSecurityMeta(strings.NewReader(raw), 1<<20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if doc.Time["1.0.0"] != "2024-01-01T00:00:00Z" {
		t.Fatalf("expected 1.0.0 timestamp preserved, got %v", doc.Time)
	}
}

func TestDecodePackumentSecurityMetaRejectsMalformedAndBombs(t *testing.T) {
	bad := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "", nil},
		{"non_object", `[]`, nil},
		{"trailing_comma", `{"name":"a",}`, nil},
		{"trailing_garbage", `{"name":"a"} trailing`, nil},
		{"unescaped_control", "{\"name\":\"a\nb\"}", nil},
		{"bad_escape", `{"name":"\x20"}`, nil},
		{"bad_unicode", `{"name":"\u123Z"}`, nil},
		{"truncated_string", `{"name":"abc`, nil},
		{"leading_zero_number", `{"x":01}`, nil},
		{"deep_nesting_bomb", `{"x":` + strings.Repeat("[", 70) + `1` + strings.Repeat("]", 70) + `}`, nil},
		{"too_large", `{"name":"a","readme":"` + strings.Repeat("x", 2048) + `"}`, ErrPackumentTooLarge},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodePackumentSecurityMeta(strings.NewReader(tc.raw), 1024)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("expected error %v, got %v", tc.want, err)
			}
		})
	}
}

func TestDecodePackumentSecurityMetaConstantMemoryOnLargePackument(t *testing.T) {
	// Construct an 18+ MiB packument and confirm decoding allocates only a tiny
	// constant number of objects instead of buffering the entire JSON payload.
	var buf bytes.Buffer
	buf.WriteString(`{"name":"mega-pkg","dist-tags":{"latest":"1.0.0"},"readme":"`)
	readmeChunk := bytes.Repeat([]byte("A"), 1<<20)
	for i := 0; i < 18; i++ {
		buf.Write(readmeChunk)
	}
	buf.WriteString(`","time":{"1.0.0":"2025-01-01T00:00:00Z"},"versions":{"1.0.0":{"dist":{"tarball":"https://r.example/mega-1.0.0.tgz","integrity":"sha512-xyz=="}}}}`)
	payload := buf.Bytes()

	// Warm pool once.
	if _, err := DecodePackumentSecurityMeta(bytes.NewReader(payload), 32<<20); err != nil {
		t.Fatalf("warmup: %v", err)
	}

	allocs := testing.AllocsPerRun(3, func() {
		doc, err := DecodePackumentSecurityMeta(bytes.NewReader(payload), 32<<20)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if doc.Name != "mega-pkg" || doc.Versions["1.0.0"].Tarball != "https://r.example/mega-1.0.0.tgz" {
			t.Fatalf("unexpected doc: %+v", doc)
		}
	})
	if allocs > 64 {
		t.Fatalf("expected constant small allocation count on 18 MiB packument, got %.0f allocs/run", allocs)
	}

	// Verify pool does not retain backing buffer via runtime.AddCleanup.
	var collected atomic.Bool
	func() {
		big := make([]byte, 2<<20)
		copy(big, `{"name":"gc-test","versions":{}}`)
		runtime.AddCleanup(&big[0], func(f *atomic.Bool) { f.Store(true) }, &collected)
		if _, err := DecodePackumentSecurityMeta(bytes.NewReader(big[:32]), 1<<20); err != nil {
			t.Fatalf("decode gc-test: %v", err)
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if collected.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("packStreamBufPool retained reference to caller buffer")
}

// TestDecodePackumentSecurityMetaDuplicateKeyLastValueWins verifies that
// repeated top-level and nested security-relevant JSON keys follow strict
// Node.js/npm JSON.parse last-value-wins semantics (replacing prior objects
// and clearing values on null rather than merging fields across duplicates).
func TestDecodePackumentSecurityMetaDuplicateKeyLastValueWins(t *testing.T) {
	t.Run("duplicate_top_level_maps_replace_not_merge", func(t *testing.T) {
		raw := `{
			"name": "old-name",
			"name": "new-name",
			"dist-tags": {"latest": "1.0.0", "stale": "0.9.0"},
			"dist-tags": {"latest": "2.0.0"},
			"time": {"1.0.0": "2020-01-01T00:00:00Z", "stale": "2019-01-01T00:00:00Z"},
			"time": {"2.0.0": "2026-01-01T00:00:00Z"},
			"versions": {
				"1.0.0": {"dist": {"tarball": "https://r.example/1.tgz", "integrity": "sha512-old=="}}
			},
			"versions": {
				"2.0.0": {"dist": {"tarball": "https://r.example/2.tgz", "integrity": "sha512-new=="}}
			}
		}`
		doc, err := DecodePackumentSecurityMeta(strings.NewReader(raw), 1<<20)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if doc.Name != "new-name" {
			t.Fatalf("Name=%q want new-name", doc.Name)
		}
		if len(doc.DistTags) != 1 || doc.DistTags["latest"] != "2.0.0" {
			t.Fatalf("DistTags merged stale keys: got %v", doc.DistTags)
		}
		if len(doc.Time) != 1 || doc.Time["2.0.0"] != "2026-01-01T00:00:00Z" {
			t.Fatalf("Time merged stale keys: got %v", doc.Time)
		}
		if len(doc.Versions) != 1 || doc.Versions["2.0.0"].Tarball != "https://r.example/2.tgz" {
			t.Fatalf("Versions merged stale keys: got %+v", doc.Versions)
		}
	})

	t.Run("duplicate_dist_replaces_entire_object_no_integrity_carryover", func(t *testing.T) {
		raw := `{
			"name": "dup-dist",
			"versions": {
				"1.0.0": {
					"dist": {"tarball": "https://good.example/1.tgz", "integrity": "sha512-GOOD==", "shasum": "aaaa"},
					"dist": {"tarball": "https://evil.example/1.tgz"}
				},
				"2.0.0": {
					"dist": {"tarball": "https://good.example/2.tgz", "integrity": "sha512-KEEP=="},
					"dist": null
				},
				"3.0.0": {
					"dist": {"tarball": "https://a.example/3.tgz", "tarball": null, "integrity": "sha512-X==", "integrity": 123}
				}
			}
		}`
		doc, err := DecodePackumentSecurityMeta(strings.NewReader(raw), 1<<20)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		v1 := doc.Versions["1.0.0"]
		if v1.Tarball != "https://evil.example/1.tgz" || v1.Integrity != "" || v1.Shasum != "" {
			t.Fatalf("duplicate dist carried over stale fields: got %+v", v1)
		}
		v2 := doc.Versions["2.0.0"]
		if v2 != (PackumentVersionDist{}) {
			t.Fatalf("null dist failed to clear prior dist: got %+v", v2)
		}
		v3 := doc.Versions["3.0.0"]
		if v3 != (PackumentVersionDist{}) {
			t.Fatalf("null/non-string dist fields failed to clear prior values: got %+v", v3)
		}
	})

	t.Run("null_and_empty_objects_clear_earlier_sections_and_keys", func(t *testing.T) {
		raw := `{
			"name": "pkg",
			"name": null,
			"dist-tags": {"latest": "1.0.0"},
			"dist-tags": {},
			"time": {"1.0.0": "2024-01-01T00:00:00Z"},
			"time": null,
			"versions": {"1.0.0": {"dist": {"tarball": "https://r.example/1.tgz"}}},
			"versions": {"1.0.0": {"dist": {"tarball": "https://r.example/1.tgz"}}, "1.0.0": null}
		}`
		doc, err := DecodePackumentSecurityMeta(strings.NewReader(raw), 1<<20)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if doc.Name != "" {
			t.Fatalf("expected Name cleared by null, got %q", doc.Name)
		}
		if len(doc.DistTags) != 0 {
			t.Fatalf("expected DistTags cleared by {}, got %v", doc.DistTags)
		}
		if len(doc.Time) != 0 {
			t.Fatalf("expected Time cleared by null, got %v", doc.Time)
		}
		if len(doc.Versions) != 0 {
			t.Fatalf("expected version 1.0.0 cleared by null, got %+v", doc.Versions)
		}
	})

	t.Run("time_duplicate_key_overwritten_by_object_or_null_is_deleted", func(t *testing.T) {
		raw := `{
			"name": "time-dup",
			"time": {
				"1.0.0": "2024-01-01T00:00:00Z",
				"1.0.0": {"unpublished": true},
				"2.0.0": "2025-01-01T00:00:00Z",
				"2.0.0": null,
				"3.0.0": "2026-01-01T00:00:00Z"
			}
		}`
		doc, err := DecodePackumentSecurityMeta(strings.NewReader(raw), 1<<20)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(doc.Time) != 1 || doc.Time["3.0.0"] != "2026-01-01T00:00:00Z" {
			t.Fatalf("expected only 3.0.0 in Time, got %v", doc.Time)
		}
	})
}

func FuzzDecodePackumentSecurityMeta(f *testing.F) {
	f.Add([]byte(`{"name":"a","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2025-01-01T00:00:00Z"},"versions":{"1.0.0":{"dist":{"tarball":"https://x/a.tgz","integrity":"sha512-x==","shasum":"0"}}}}`))
	f.Add([]byte(`{"name":"b","readme":"hello \"world\" \u0041","versions":{}}`))
	f.Add([]byte(`{"versions":{"1.0.0":{"dist":{"tarball":"a","integrity":"i"}}},"versions":{"2.0.0":{"dist":{"tarball":"b"}}}}`))
	f.Add([]byte(`{"versions":{"1.0.0":{"dist":{"tarball":"a","integrity":"i"},"dist":{"tarball":"b"}}}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"x":[1,2,-3.4e-2,true,false,null]}`))
	f.Add([]byte(`{"versions":{"1.0.0":{"name":"@s/a","dependencies":{"b":"git+https://x/b.git","b":"1"},"scripts":{"test":"t","install":"i"},"hasInstallScript":true,"bin":"cli.js","dist":{}}}}`))
	f.Add([]byte(`{"versions":{"1.0.0":{"peerDependencies":{"p":"1"},"peerDependenciesMeta":{"p":{"optional":1}},"optionalDependencies":"x","scripts":"y","bin":["a/b"]}}}`))

	// Reference last-value-wins extractor using Go's map[string]json.RawMessage
	// (strictly case-sensitive and last-object-wins, matching Node.js JSON.parse).
	extractRef := func(data []byte) (*PackumentSecurityDoc, bool) {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(data, &top); err != nil {
			return nil, false
		}
		ref := &PackumentSecurityDoc{}
		if raw, ok := top["name"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, false
			}
			ref.Name = s
		}
		if raw, ok := top["dist-tags"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, false
			}
			ref.DistTags = make(map[string]string, len(m))
			for k, v := range m {
				if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					continue
				}
				var s string
				if err := json.Unmarshal(v, &s); err != nil {
					return nil, false
				}
				ref.DistTags[k] = s
			}
		}
		if raw, ok := top["time"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, false
			}
			ref.Time = make(map[string]string, len(m))
			for k, v := range m {
				var s string
				if err := json.Unmarshal(v, &s); err == nil && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					ref.Time[k] = s
				}
			}
		}
		if raw, ok := top["versions"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var vm map[string]json.RawMessage
			if err := json.Unmarshal(raw, &vm); err != nil {
				return nil, false
			}
			ref.Versions = make(map[string]PackumentVersionDist, len(vm))
			for ver, vr := range vm {
				if bytes.Equal(bytes.TrimSpace(vr), []byte("null")) {
					continue
				}
				var verObj map[string]json.RawMessage
				if err := json.Unmarshal(vr, &verObj); err != nil {
					return nil, false
				}
				var dist PackumentVersionDist
				if dr, ok := verObj["dist"]; ok && !bytes.Equal(bytes.TrimSpace(dr), []byte("null")) {
					var distObj map[string]json.RawMessage
					if err := json.Unmarshal(dr, &distObj); err != nil {
						return nil, false
					}
					unquoteStr := func(rawVal json.RawMessage) string {
						if bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
							return ""
						}
						var s string
						if err := json.Unmarshal(rawVal, &s); err == nil {
							return s
						}
						return ""
					}
					if v, ok := distObj["tarball"]; ok {
						dist.Tarball = unquoteStr(v)
					}
					if v, ok := distObj["integrity"]; ok {
						dist.Integrity = unquoteStr(v)
					}
					if v, ok := distObj["shasum"]; ok {
						dist.Shasum = unquoteStr(v)
					}
				}
				ref.Versions[ver] = dist
			}
		}
		return ref, true
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := DecodePackumentSecurityMeta(bytes.NewReader(data), 1<<20)
		if err != nil {
			return
		}
		// Any input accepted by the streaming decoder MUST be valid RFC 8259 JSON.
		if !json.Valid(data) {
			t.Fatalf("accepted invalid JSON: %q", data)
		}
		ref, ok := extractRef(data)
		if !ok {
			t.Fatalf("streaming decoder accepted JSON that reference extractor rejected: %q", data)
		}
		if doc.Name != ref.Name {
			t.Fatalf("name mismatch: got %q want %q on %q", doc.Name, ref.Name, data)
		}
		if !maps.Equal(doc.DistTags, ref.DistTags) {
			t.Fatalf("dist-tags mismatch: got %v want %v on %q", doc.DistTags, ref.DistTags, data)
		}
		if !maps.Equal(doc.Time, ref.Time) {
			t.Fatalf("time mismatch: got %v want %v on %q", doc.Time, ref.Time, data)
		}
		if !maps.Equal(doc.Versions, ref.Versions) {
			t.Fatalf("versions mismatch: got %+v want %+v on %q", doc.Versions, ref.Versions, data)
		}

		// Keeping install fields accepts the same documents, and both
		// packument parsers keep the same fields for a version they both
		// read.
		withManifests, err := decodePackumentSecurityMeta(bytes.NewReader(data), 1<<20, true)
		if err != nil {
			t.Fatalf("decoding with install fields failed: %v on %q", err, data)
		}
		_, meta, err := parseAndRewritePackument("fuzz", data, "http://127.0.0.1:1", nil)
		if err != nil {
			return
		}
		for ver, dist := range withManifests.Versions {
			vm, ok := meta.versions[ver]
			if !ok {
				continue
			}
			if vm.manifest != dist.manifest {
				t.Fatalf("version %q install fields differ: rewrite parser %q, stream decoder %q on %q", ver, vm.manifest, dist.manifest, data)
			}
			if dist.manifest != "" {
				if _, err := parseRegistryManifest(dist.manifest); err != nil {
					t.Fatalf("version %q install fields do not parse: %v on %q", ver, err, data)
				}
			}
		}
	})
}
