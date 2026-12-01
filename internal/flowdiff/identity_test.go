package flowdiff

import "testing"

func TestRegDomain(t *testing.T) {
	tests := map[string]string{
		"api.vendor.com":   "vendor.com",
		"vendor.com":       "vendor.com",
		"api.foo.co.uk":    "foo.co.uk",
		"foo.co.uk":        "foo.co.uk",
		"a.b.example.de":   "example.de",
		"203.0.113.7":      "203.0.113.7",
		"2001:db8::1":      "2001:db8::1",
		"evil.github.io":   "evil.github.io",
		"x.evil.github.io": "evil.github.io",
		"x.y.workers.dev":  "y.workers.dev",

		// Shared infrastructure from design_review.md 3.2, item 3: every
		// tenant must keep its own registrable domain.
		"bucket.s3.amazonaws.com":                    "bucket.s3.amazonaws.com",
		"bucket.s3.us-east-1.amazonaws.com":          "bucket.s3.us-east-1.amazonaws.com",
		"abc123.execute-api.us-east-1.amazonaws.com": "abc123.execute-api.us-east-1.amazonaws.com",
		"acct.blob.core.windows.net":                 "acct.blob.core.windows.net",
		"storage.googleapis.com":                     "storage.googleapis.com",
		"oauth2.googleapis.com":                      "oauth2.googleapis.com",
		"proj-default-rtdb.firebaseio.com":           "proj-default-rtdb.firebaseio.com",
		"svc-abc123-uc.a.run.app":                    "svc-abc123-uc.a.run.app",
		"myapp.web.app":                              "myapp.web.app",
		"myapp.vercel.app":                           "myapp.vercel.app",
		"myapp.firebaseapp.com":                      "myapp.firebaseapp.com",
		"d111111abcdef8.cloudfront.net":              "d111111abcdef8.cloudfront.net",
		"eo1234.m.pipedream.net":                     "eo1234.m.pipedream.net",
		"abc.ngrok-free.app":                         "abc.ngrok-free.app",

		// These collapse by registrable domain and need tenant paths instead.
		"script.google.com": "google.com",
		"discord.com":       "discord.com",
		"hooks.slack.com":   "slack.com",
		"api.github.com":    "github.com",

		// A public suffix has no registrable domain of its own.
		"github.io":        "github.io",
		"s3.amazonaws.com": "s3.amazonaws.com",
	}
	for host, want := range tests {
		if got := regDomain(host); got != want {
			t.Errorf("regDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestHostIdentity(t *testing.T) {
	tests := []struct {
		host, path, want string
	}{
		{"api.vendor.com", "/v1/items", "api.vendor.com"},
		{"cdn.jsdelivr.net", "/npm/2e6d5f64604be31@latest/dist/index.min.js", "cdn.jsdelivr.net/npm/2e6d5f64604be31"},
		{"cdn.jsdelivr.net", "/npm/@scope/pkg@1/x.js", "cdn.jsdelivr.net/npm/@scope/pkg"},
		{"cdn.jsdelivr.net", "/gh/Owner/repo@v1/file.js", "cdn.jsdelivr.net/gh/owner"},
		{"cdn.jsdelivr.net", "/", "cdn.jsdelivr.net"},
		{"unpkg.com", "/vendor-sdk-wasm@1.0.1/index.js", "unpkg.com/vendor-sdk-wasm"},
		{"esm.sh", "/@scope/pkg@2/es2022/pkg.mjs", "esm.sh/@scope/pkg"},
		{"cdn.skypack.dev", "/preact", "cdn.skypack.dev/preact"},
		{"cdnjs.cloudflare.com", "/ajax/libs/jquery/3.7.1/jquery.min.js", "cdnjs.cloudflare.com/ajax/libs/jquery"},
		{"registry.npmjs.org", "/@scope/pkg/-/pkg-1.0.0.tgz", "registry.npmjs.org/@scope/pkg"},
		{"discord.com", "/api/webhooks/123456/tok", "discord.com/api/webhooks/123456"},
		{"discord.com", "/api/v10/webhooks/123456/tok", "discord.com/api/webhooks/123456"},
		{"discordapp.com", "/api/webhooks/9/x", "discordapp.com/api/webhooks/9"},
		{"discord.com", "/invite/abc", "discord.com"},
		{"hooks.slack.com", "/services/T000AAA/B000/XXXX", "hooks.slack.com/services/t000aaa"},
		{"script.google.com", "/macros/s/AKfycbx123/exec", "script.google.com/macros/s/akfycbx123"},
		{"script.google.com", "/a/macros/corp.com/s/AKfy9/exec", "script.google.com/a/macros/corp.com/s/akfy9"},
		{"api.github.com", "/repos/Owner/repo/issues", "api.github.com/repos/owner"},
		{"api.github.com", "/gists", "api.github.com/gists"},
		{"github.com", "/Owner/repo", "github.com/owner"},
		{"raw.githubusercontent.com", "/owner/repo/main/x.sh", "raw.githubusercontent.com/owner"},
		{"gist.githubusercontent.com", "/someone/abc/raw", "gist.githubusercontent.com/someone"},
		{"storage.googleapis.com", "/evil-bucket/o.bin", "storage.googleapis.com/evil-bucket"},
		{"firebasestorage.googleapis.com", "/v0/b/proj.appspot.com/o/x", "firebasestorage.googleapis.com/v0/b/proj.appspot.com"},
		{"s3.amazonaws.com", "/bucket/key", "s3.amazonaws.com/bucket"},
		{"s3.us-west-2.amazonaws.com", "/bucket/key", "s3.us-west-2.amazonaws.com/bucket"},
		{"s3-eu-west-1.amazonaws.com", "/bucket/key", "s3-eu-west-1.amazonaws.com/bucket"},
		{"s3.dualstack.us-east-1.amazonaws.com", "/bucket", "s3.dualstack.us-east-1.amazonaws.com/bucket"},
		{"bucket.s3.amazonaws.com", "/key", "bucket.s3.amazonaws.com"},
		{"s3-bucket.s3.amazonaws.com", "/key", "s3-bucket.s3.amazonaws.com"},
		{"ipfs.io", "/ipfs/QmHash/file", "ipfs.io/ipfs/qmhash"},
		{"webhook.site", "/0b1c2d3e-uuid", "webhook.site/0b1c2d3e-uuid"},
		{"api.telegram.org", "/bot123456:AAHsecretpart/sendMessage", "api.telegram.org/bot123456"},
		{"pastebin.com", "/raw/abc", "pastebin.com/raw/abc"},
		{"pastebin.com", "/abc", "pastebin.com/abc"},
	}
	for _, tt := range tests {
		if got := hostIdentity(tt.host, tt.path); got != tt.want {
			t.Errorf("hostIdentity(%q, %q) = %q, want %q", tt.host, tt.path, got, tt.want)
		}
	}
}

func TestIdentityOfLiterals(t *testing.T) {
	ls := classify("https://cdn.jsdelivr.net/npm/legit/../evil@1/x.js", false)
	if len(ls) != 1 || identity(ls[0]) != "cdn.jsdelivr.net/npm/evil" {
		t.Fatalf("dot segments must not borrow a tenant: %+v", ls)
	}
	if got := identity(literal{class: classEmail, value: "a@b.io"}); got != "a@b.io" {
		t.Fatalf("email identity = %q", got)
	}
}

func TestSharedInfra(t *testing.T) {
	for host, want := range map[string]bool{
		"bucket.s3.amazonaws.com":    true,
		"myapp.vercel.app":           true,
		"proj.firebaseio.com":        true,
		"storage.googleapis.com":     true,
		"discord.com":                true,
		"hooks.slack.com":            true,
		"s3.us-west-2.amazonaws.com": true,
		"api.vendor.com":             false,
		"telemetry.vendor-sdk.com":   false,
		"o123.ingest.sentry.io":      false,
	} {
		if got := sharedInfra(host); got != want {
			t.Errorf("sharedInfra(%q) = %v, want %v", host, got, want)
		}
	}
}
