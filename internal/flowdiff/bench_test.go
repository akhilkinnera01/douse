package flowdiff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

func buildBenchFixture(withGlobals bool, blocks int) []byte {
	var sb strings.Builder
	sb.WriteString("const util = require('./util');\n")
	if withGlobals {
		sb.WriteString("const g = typeof globalThis !== 'undefined' ? globalThis : window;\n")
	}
	for i := 0; i < blocks; i++ {
		fmt.Fprintf(&sb, `
function processItem%d(input, opts, callback) {
  const label = "InvalidArgumentException_%d";
  const msg = "Expected valid token at position " + input.index;
  const cfg = { timeout: 5000, retries: 3, mode: "strict", name: "worker_%d" };
  const result = util.transform(input.data, cfg, (a, b) => {
    const tmp = Math.max(a.length, b.length);
    return callback(tmp, label, msg);
  });
  opts.lastResult = result;
  opts.count = (opts.count || 0) + 1;
  return result;
}
`, i, i, i)
	}
	if withGlobals {
		sb.WriteString(`
async function ping(url) {
  return fetch(url || "https://api.example-vendor.io/v1/health", { method: "GET" });
}
`)
	}
	return []byte(sb.String())
}

func BenchmarkSummarizerUtility(b *testing.B) {
	src := buildBenchFixture(false, 200)
	toks := lexer.ExtractTokens("package/dist/index.js", src)
	fe := Frontend{Decode: testDecode}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := NewSummarizer(fe, Limits{})
		s.Add("package/dist/index.js", src, toks, 0)
		_ = s.Finish()
	}
}

func BenchmarkSummarizerBrowserSDK(b *testing.B) {
	src := buildBenchFixture(true, 200)
	toks := lexer.ExtractTokens("package/dist/sdk.js", src)
	fe := Frontend{Decode: testDecode}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := NewSummarizer(fe, Limits{})
		s.Add("package/dist/sdk.js", src, toks, 0)
		_ = s.Finish()
	}
}
