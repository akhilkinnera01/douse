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

func FuzzDecodePackumentSecurityMeta(f *testing.F) {
	f.Add([]byte(`{"name":"a","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2025-01-01T00:00:00Z"},"versions":{"1.0.0":{"dist":{"tarball":"https://x/a.tgz","integrity":"sha512-x==","shasum":"0"}}}}`))
	f.Add([]byte(`{"name":"b","readme":"hello \"world\" \u0041","versions":{}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"x":[1,2,-3.4e-2,true,false,null]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := DecodePackumentSecurityMeta(bytes.NewReader(data), 1<<20)
		if err != nil {
			return
		}
		// Any input accepted by the streaming decoder MUST be valid RFC 8259 JSON.
		if !json.Valid(data) {
			t.Fatalf("accepted invalid JSON: %q", data)
		}
		// Decode via case-sensitive map[string]json.RawMessage (matching Node/npm
		// and parseAndRewritePackument) to verify exact field extraction parity.
		var top map[string]json.RawMessage
		if err := json.Unmarshal(data, &top); err != nil {
			t.Fatalf("valid JSON object failed map unmarshal: %v", err)
		}
		if rawName, ok := top["name"]; ok {
			var wantName string
			if err := json.Unmarshal(rawName, &wantName); err == nil && doc.Name != wantName {
				t.Fatalf("name mismatch: got %q want %q on %q", doc.Name, wantName, data)
			}
		}
		if rawTags, ok := top["dist-tags"]; ok {
			var wantTags map[string]string
			if err := json.Unmarshal(rawTags, &wantTags); err == nil && !maps.Equal(doc.DistTags, wantTags) {
				t.Fatalf("dist-tags mismatch: got %v want %v", doc.DistTags, wantTags)
			}
		}
		if rawTime, ok := top["time"]; ok {
			var wantTime map[string]string
			if err := json.Unmarshal(rawTime, &wantTime); err == nil && !maps.Equal(doc.Time, wantTime) {
				t.Fatalf("time mismatch: got %v want %v", doc.Time, wantTime)
			}
		}
	})
}
