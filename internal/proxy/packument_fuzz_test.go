package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// FuzzPackumentRewrite checks the streaming packument rewriter against a plain
// encoding/json decode of its own output. npm clients read the rewritten
// document with JSON.parse, which keeps the last of any duplicate keys and
// decodes escapes in keys, so the property is: after a successful rewrite,
// every string versions[v].dist.tarball a client would see points back at the
// proxy, whatever duplicate keys, escaped keys or odd value types upstream
// sent. A tarball URL that survives unrewritten would let the client fetch it
// straight from upstream without inspection.
func FuzzPackumentRewrite(f *testing.F) {
	const (
		pkg  = "demo"
		base = "http://127.0.0.1:4873"
	)
	seeds := []string{
		`{"name":"demo","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/demo/-/demo-1.0.0.tgz","integrity":"sha512-x"}}},"time":{"1.0.0":"2024-01-01T00:00:00Z"}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz","tarball":"https://b.example/b.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz","tarball":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarb\u0061ll":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz","\u0074\u0061\u0072\u0062\u0061\u006c\u006c":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"d\u0069st":{"tarball":"https://evil.example/x.tgz"}}}}`,
		`{"v\u0065rsions":{"1.0.0":{"dist":{"tarball":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz"}},"1\u002e0.0":{"dist":{"tarball":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"integrity":"sha512-x"}}}}`,
		`{"versions":{"1.0.0":{"dist":{}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz"},"dist":{"tarball":"https://b.example/b.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz"}},"1.0.0":{"dist":{"tarball":"https://b.example/b.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://a.example/a.tgz"}}},"versions":{"1.0.0":{"dist":{"tarball":"https://b.example/b.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":5,"tarball":"https://evil.example/x.tgz"}}}}`,
		`{"versions":{"1.0.0":{"dist":{"tarball":"https://evil.example/x.tgz","tarball":null}}}}`,
		`{"versions":[],"dist-tags":"latest"}`,
		`[]`,
		``,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	prefix := base + "/" + pkg + "/-/"
	f.Fuzz(func(t *testing.T, raw []byte) {
		out, meta, err := parseAndRewritePackument(pkg, raw, base, nil)
		if err != nil {
			return
		}
		if meta == nil {
			t.Fatal("nil meta without error")
		}
		if !json.Valid(out) {
			t.Fatalf("rewritten packument is not valid JSON:\n%s", out)
		}
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(out))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return // top level is not an object; the client gets nothing usable
		}
		versions, _ := doc["versions"].(map[string]any)
		for ver, v := range versions {
			vobj, ok := v.(map[string]any)
			if !ok {
				continue
			}
			dist, ok := vobj["dist"].(map[string]any)
			if !ok {
				continue
			}
			tb, ok := dist["tarball"].(string)
			if !ok {
				continue
			}
			if !strings.HasPrefix(tb, prefix) {
				t.Fatalf("version %q kept an unrewritten tarball URL %q\ninput:  %s\noutput: %s", ver, tb, raw, out)
			}
		}
	})
}
