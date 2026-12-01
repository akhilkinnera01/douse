package capability

import (
	"fmt"
	"strings"
	"testing"
)

func makeBenchPackage() map[string][]byte {
	files := make(map[string][]byte, 12)
	for f := 0; f < 12; f++ {
		var sb strings.Builder
		sb.WriteString("const util = require(\"./util\");\nconst path = require(\"path\");\n")
		for i := 0; i < 60; i++ {
			fmt.Fprintf(&sb,
				"function handler_%d_%d(req, res, opts) {\n"+
					"  const msg = \"Processing request item \" + req.id + \" from client\";\n"+
					"  const cfg = { timeout: 5000, mode: \"balanced\", retries: 3, tag: \"v1.2.3\", label: \"worker_%d\" };\n"+
					"  const url = opts.baseUrl || \"https://api.vendor-service.io/v2/items\";\n"+
					"  const out = util.mapValues(req.items, (x) => x.name.trim().toLowerCase());\n"+
					"  if (opts.verbose && res.statusCode !== 200) { console.log(msg, cfg.tag, url); }\n"+
					"  res.body = JSON.stringify({ ok: true, count: out.length, data: out });\n"+
					"  return res;\n"+
					"}\n", f, i, i)
		}
		files[fmt.Sprintf("package/dist/mod_%02d.js", f)] = []byte(sb.String())
	}
	return files
}

func BenchmarkFullFingerprint(b *testing.B) {
	files := makeBenchPackage()
	in := FingerprintInput{
		Package: "realistic-lib",
		Version: "2.4.0",
		SHA512:  strings.Repeat("a", 128),
		Files:   files,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := BuildFingerprintFromInput(in); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFullFingerprintSkipFlow(b *testing.B) {
	files := makeBenchPackage()
	in := FingerprintInput{
		Package:  "realistic-lib",
		Version:  "2.4.0",
		SHA512:   strings.Repeat("a", 128),
		Files:    files,
		SkipFlow: true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := BuildFingerprintFromInput(in); err != nil {
			b.Fatal(err)
		}
	}
}
