package flowdiff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

func lex(src string) []lexer.Token { return lexer.ExtractTokens("t.js", []byte(src)) }

// renderCalls lists every call found in src as "new? module! chain/argc".
func renderCalls(src string) []string {
	toks := lex(src)
	var out []string
	for i, t := range toks {
		if !isPunct(t, "(") {
			continue
		}
		c, ok := callAt(toks, i)
		if !ok {
			continue
		}
		s := strings.Join(c.chain, ".")
		if c.module != "" {
			s = "require!" + s
		}
		if c.isNew {
			s = "new " + s
		}
		out = append(out, fmt.Sprintf("%s/%d", s, len(c.args)))
	}
	return out
}

func TestCalleeChain(t *testing.T) {
	tests := []struct {
		src  string
		want string
	}{
		{`fetch(u)`, "fetch/1"},
		{`window.fetch(u, {method: "POST"})`, "window.fetch/2"},
		{`globalThis["fetch"](u)`, "globalThis.fetch/1"},
		{`obj['fe'+'tch'](u)`, "obj.fetch/1"},
		{`client?.sendEmail?.(msg)`, "client.sendEmail/1"},
		{`this.client.send(cmd)`, "this.client.send/1"},
		{`new SendEmailCommand({})`, "new SendEmailCommand/1"},
		{`new aws.SES()`, "new aws.SES/0"},
		{`import("https://x.io/m.js")`, "import/1"},
		{`require('needle')('post', url)`, "require/1 require!needle/2"},
		{`require("axios").post(u, d)`, "require/1 require!axios.post/2"},
		{`(0, axios_1.default)(u)`, "axios_1.default/1"},
		{`(0, fetch)(u)`, "fetch/1"},
		{`foo().exec(x)`, "foo/0 .exec/1"},
		{`a.b.c.d.e.f.g.h(x)`, ".c.d.e.f.g.h/1"},
		{`f(a,)`, "f/1"},
		{`f()`, "f/0"},
		{"f(`a${b}c`, d)", "f/2"},

		// Definitions are not calls.
		{`function send(to) { return to }`, ""},
		{`class A { send(to) { return to } }`, ""},
		{`const f = function named(x) {}`, ""},
		{`(a, b) => a`, ""},
		{`if (x) y()`, "y/0"},
		{`f(`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.src, func(t *testing.T) {
			if got := strings.Join(renderCalls(tt.src), " "); got != tt.want {
				t.Fatalf("calls in %q = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func TestCallReceiver(t *testing.T) {
	toks := lex(`resend.emails.send(x)`)
	for i, tk := range toks {
		if isPunct(tk, "(") {
			c, ok := callAt(toks, i)
			if !ok || c.last() != "send" || c.receiver() != "emails" {
				t.Fatalf("got %+v", c)
			}
			return
		}
	}
	t.Fatal("no call")
}

func TestSplitArgs(t *testing.T) {
	toks := lex(`f(a, {b: [1, 2], c: g(3, 4)}, "x,y")`)
	args, closeIdx := splitArgs(toks, 1)
	if len(args) != 3 || closeIdx != len(toks)-1 {
		t.Fatalf("args=%d close=%d len=%d", len(args), closeIdx, len(toks))
	}
	if args[2].toks[0].Value != "x,y" || args[0].start != 2 {
		t.Fatalf("got %+v", args)
	}
	if _, c := splitArgs(lex(`f(a, ]`), 1); c != -1 {
		t.Fatal("mismatched bracket accepted")
	}
	if _, c := splitArgs(lex(`x`), 0); c != -1 {
		t.Fatal("non paren accepted")
	}
}

func TestMatchBrace(t *testing.T) {
	toks := lex(`{ a: [ (1) ], b: { c } }`)
	if got := matchBrace(toks, 0); got != len(toks)-1 {
		t.Fatalf("brace = %d", got)
	}
	if got := matchBrace(toks, 3); toks[got].Value != "]" {
		t.Fatalf("bracket = %d", got)
	}
	if matchBrace(lex(`{ a`), 0) != -1 || matchBrace(toks, 1) != -1 || matchBrace(toks, -1) != -1 {
		t.Fatal("expected -1")
	}
}

func TestValueEnd(t *testing.T) {
	toks := lex(`x = f(a, b) + [1, 2], y`)
	end := valueEnd(toks, 2, 100)
	if toks[end].Value != "," || toks[end+1].Value != "y" {
		t.Fatalf("end at %d", end)
	}
	if got := valueEnd(toks, 2, 3); got != 5 {
		t.Fatalf("bounded end = %d", got)
	}
}

func TestObjectEntries(t *testing.T) {
	toks := lex(`({
		From: "a@vendor.io",
		"To": to,
		Bcc,
		[ "Cc" ]: "c@vendor.io",
		[key]: v,
		...base,
		headers: { "X-A": "1", y: [1, 2] },
		send(x) { return x },
		get z() { return 1 },
		42: "n",
	})`)
	open := 1
	obj := toks[open : matchBrace(toks, open)+1]
	var got []string
	for _, e := range objectEntries(obj) {
		switch {
		case e.spread:
			got = append(got, "..."+e.val[0].Value)
		case e.computed:
			got = append(got, "[]")
		default:
			got = append(got, fmt.Sprintf("%s=%d", e.key, len(e.val)))
		}
	}
	want := "From=1 To=1 Bcc=1 Cc=1 [] ...base headers=13 42=1"
	if s := strings.Join(got, " "); s != want {
		t.Fatalf("entries = %q, want %q", s, want)
	}
	if objectEntries(lex(`[1]`)) != nil || objectEntries(nil) != nil {
		t.Fatal("non object accepted")
	}
}

func TestInScope(t *testing.T) {
	src := `function a(){ const r = {to: "x@a.io"}; if (y) { send(r) } }
	        function b(){ send(r) }`
	toks := lex(src)
	d := braceDepths(toks)
	var decl, uses []int
	for i, tk := range toks {
		if tk.Kind == lexer.TokenIdent && tk.Value == "r" {
			if isPunct(toks[i+1], "=") {
				decl = append(decl, i)
			} else {
				uses = append(uses, i)
			}
		}
	}
	if len(decl) != 1 || len(uses) != 2 {
		t.Fatalf("decl=%v uses=%v", decl, uses)
	}
	if !inScope(d, decl[0], uses[0]) {
		t.Error("nested use should be in scope")
	}
	if inScope(d, decl[0], uses[1]) {
		t.Error("use in another function must be out of scope")
	}
	if inScope(d, uses[0], decl[0]) || inScope(d, -1, 0) || inScope(d, 0, len(d)) {
		t.Error("bad indices accepted")
	}
}
