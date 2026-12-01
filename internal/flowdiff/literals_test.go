package flowdiff

import (
	"fmt"
	"strings"
	"testing"
)

func render(ls []literal) string {
	parts := make([]string, 0, len(ls))
	for _, l := range ls {
		s := l.class.String() + ":" + l.value
		if l.path != "" && l.path != "/" {
			s += l.path
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func TestClassifyStrings(t *testing.T) {
	tests := []struct {
		in      string
		hostKey bool
		want    string
	}{
		{"https://sol-rpc.org/", false, "url:sol-rpc.org"},
		{"https://0x9c.xyz/xc", false, "url:0x9c.xyz/xc"},
		{"HTTPS://API.Vendor.COM./v1/items", false, "url:api.vendor.com/v1/items"},
		{"wss://stream.vendor.io/socket", false, "url:stream.vendor.io/socket"},
		{"//cdn.vendor.net/lib.js", false, "url:cdn.vendor.net/lib.js"},
		{"https://cdn.jsdelivr.net/npm/legit/../evil/x.js", false, "url:cdn.jsdelivr.net/npm/evil/x.js"},
		{"https://user:secret@collector.io/x", false, "url:collector.io/x"},
		{"https://203.0.113.7:8443/c", false, "ip:203.0.113.7"},
		{"http://[2001:db8::1]/c", false, "ip:2001:db8::1"},
		{"see https://a.io/x, and https://b.io/y.", false, "url:a.io/x url:b.io/y"},
		{"connect-src https://a.io,https://b.io", false, "url:a.io url:b.io"},
		{"https://api.statuspage-vendor.io/v2/status.json", false, "url:api.statuspage-vendor.io/v2/status.json"},

		// Never real destinations.
		{"http://127.0.0.1:3000/x", false, ""},
		{"http://localhost:8080/", false, ""},
		{"http://0.0.0.0/", false, ""},
		{"http://msw.test/api", false, ""},
		{"https://api.example.com/v1", false, ""},
		{"https://example.co.uk/", false, ""},
		{"https://svc.internal/x", false, ""},
		{"http://printer.home.arpa/", false, ""},
		{"http://foo.com/bar", false, ""}, // tsup's parse base, review 2.3
		{"https://", false, ""},
		{"https://under_score.com/", false, ""},
		{"https://bad-.com/", false, ""},

		// Bare hosts and IPs count only at a host slot.
		{"evil-collector.xyz", true, "host:evil-collector.xyz"},
		{"evil-collector.xyz", false, ""},
		{"Evil-Collector.XYZ:8443", true, "host:evil-collector.xyz"},
		{"203.0.113.7", true, "ip:203.0.113.7"},
		{"203.0.113.7", false, ""},
		{"::1", true, ""},
		{"localhost", true, ""},
		{"index.js", true, ""}, // file names read as hosts; .js is no TLD rule
		{"1.2.3", true, ""},

		// Emails.
		{"phan@giftshop.club", false, "email:phan@giftshop.club"},
		{"Phan@GiftShop.Club", false, "email:phan@giftshop.club"},
		{"mailto:support@vendor-sdk.com", false, "email:support@vendor-sdk.com"},
		{"Questions? Email support@vendor-sdk.com or open an issue.", false, "email:support@vendor-sdk.com"},
		{"Kontakt: hilfe@vendor-sdk.de", false, "email:hilfe@vendor-sdk.de"},
		{"(c) 2026 Jo Roe <jo@roe.dev> | MIT", false, "email:jo@roe.dev"},
		{"a@b.co, c@d.io", false, "email:a@b.co email:c@d.io"},
		{"user@example.com", false, ""},
		{"ops@corp.test", false, ""},
		{"@scope/pkg", false, ""},
		{"pkg@1.2.3", false, ""},
		{"react@^18.2.0", false, ""},
		{"logo@2x.png", false, ""},
		{"chunk@1.0.0.js", false, ""},
		{"git@github.com:owner/repo.git", false, ""},
		{"https://medium.com/@someone/post", false, "url:medium.com/@someone/post"},
		{".dot@vendor.io", false, ""},

		// Wallets are recognized only as whole strings.
		{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", false, "trx:TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"},
		{"send to TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", false, ""},
		{"fromCertificateWithSha256Thumbprint", false, ""},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%v", tt.in, tt.hostKey), func(t *testing.T) {
			if got := render(classify(tt.in, tt.hostKey)); got != tt.want {
				t.Fatalf("classify(%q, %v) = %q, want %q", tt.in, tt.hostKey, got, tt.want)
			}
		})
	}
}

func TestClassifyBoundsWork(t *testing.T) {
	// A string packed with URLs yields at most maxLiteralsPerString of them.
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "https://h%d.io/ ", i)
	}
	if got := len(classify(b.String(), false)); got != maxLiteralsPerString {
		t.Fatalf("got %d literals, want %d", got, maxLiteralsPerString)
	}
	// Only the first maxScanLen bytes are scanned.
	long := strings.Repeat("x", maxScanLen) + " https://late.io/"
	if got := classify(long, false); len(got) != 0 {
		t.Fatalf("scanned past maxScanLen: %v", render(got))
	}
}

func TestIsHostname(t *testing.T) {
	for h, want := range map[string]bool{
		"a.io": true, "api.vendor.com": true, "xn--80ak6aa92e.xn--p1ai": true,
		"a.b": false, "nodot": false, ".a.io": false, "a..io": false,
		"-a.io": false, "a-.io": false, "a.1o": false, "A.io": false,
		strings.Repeat("a", 64) + ".io": false,
	} {
		if got := isHostname(h); got != want {
			t.Errorf("isHostname(%q) = %v, want %v", h, got, want)
		}
	}
}

// A multilingual release note can contain mixed-case links. Offsets returned
// by the scheme search must refer to that note's original bytes.
func TestURLSchemeOffsetsInOriginalText(t *testing.T) {
	const prefix = "Release notes for \u212Aelvin: "
	const url = "HtTpS://status.buildservice.org/health"
	if got := nextURLScheme(prefix+url, 0); got != len(prefix) {
		t.Fatalf("scheme offset %d, want %d", got, len(prefix))
	}
	hosts := appendURLs(nil, prefix+url)
	if len(hosts) != 1 || hosts[0].value != "status.buildservice.org" {
		t.Fatalf("unexpected URL classification: %+v", hosts)
	}
}
