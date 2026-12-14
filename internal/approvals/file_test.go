package approvals

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"
)

func digestOf(seed string) string {
	sum := sha512.Sum512([]byte(seed))
	return hex.EncodeToString(sum[:])
}

var (
	created = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	expires = created.Add(90 * 24 * time.Hour)
)

func testEntry(pkg, version string) Entry {
	return Entry{
		Package:    pkg,
		Version:    version,
		SHA512:     digestOf(pkg + "@" + version),
		Reason:     "Reviewed the new install script",
		ApprovedBy: "alice",
		CreatedAt:  created,
		ExpiresAt:  expires,
		Reference:  "https://example.test/review/1",
	}
}

func TestParseAndMarshalRoundTrip(t *testing.T) {
	f := &File{SchemaVersion: SchemaVersion, Approvals: []Entry{
		testEntry("zod", "3.24.2"),
		testEntry("@scope/tool", "1.10.0"),
		testEntry("@scope/tool", "1.9.0"),
		testEntry("@scope/tool", "1.10.0-rc.1"),
	}}
	f.Approvals[0].Reference = ""
	out, err := f.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{
  "schema_version": 1,
  "approvals": [
    {
      "package": "@scope/tool",
      "version": "1.9.0",
      "sha512": "` + digestOf("@scope/tool@1.9.0") + `",
      "reason": "Reviewed the new install script",
      "approved_by": "alice",
      "created_at": "2026-12-14T10:00:00Z",
      "expires_at": "2027-03-14T10:00:00Z",
      "reference": "https://example.test/review/1"
    },
    {
      "package": "@scope/tool",
      "version": "1.10.0-rc.1",
      "sha512": "` + digestOf("@scope/tool@1.10.0-rc.1") + `",
      "reason": "Reviewed the new install script",
      "approved_by": "alice",
      "created_at": "2026-12-14T10:00:00Z",
      "expires_at": "2027-03-14T10:00:00Z",
      "reference": "https://example.test/review/1"
    },
    {
      "package": "@scope/tool",
      "version": "1.10.0",
      "sha512": "` + digestOf("@scope/tool@1.10.0") + `",
      "reason": "Reviewed the new install script",
      "approved_by": "alice",
      "created_at": "2026-12-14T10:00:00Z",
      "expires_at": "2027-03-14T10:00:00Z",
      "reference": "https://example.test/review/1"
    },
    {
      "package": "zod",
      "version": "3.24.2",
      "sha512": "` + digestOf("zod@3.24.2") + `",
      "reason": "Reviewed the new install script",
      "approved_by": "alice",
      "created_at": "2026-12-14T10:00:00Z",
      "expires_at": "2027-03-14T10:00:00Z"
    }
  ]
}
`
	if string(out) != want {
		t.Fatalf("Marshal output:\n%s\nwant:\n%s", out, want)
	}

	parsed, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse(Marshal()): %v", err)
	}
	again, err := parsed.Marshal()
	if err != nil {
		t.Fatalf("Marshal(Parse()): %v", err)
	}
	if !bytes.Equal(out, again) {
		t.Fatalf("round trip changed the file:\n%s\nthen:\n%s", out, again)
	}

	// The order entries are given in does not change the bytes written.
	reversed := &File{SchemaVersion: SchemaVersion, Approvals: slices.Clone(f.Approvals)}
	slices.Reverse(reversed.Approvals)
	if other, err := reversed.Marshal(); err != nil || !bytes.Equal(other, out) {
		t.Fatalf("Marshal depends on entry order (err %v):\n%s", err, other)
	}
	// Marshal sorts a copy and leaves the caller's order alone.
	if f.Approvals[0].Package != "zod" {
		t.Fatalf("Marshal reordered the caller's entries: %+v", f.Approvals)
	}
}

func TestMarshalEmptyAndOffsets(t *testing.T) {
	empty, err := (&File{SchemaVersion: SchemaVersion}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\n  \"schema_version\": 1,\n  \"approvals\": []\n}\n"; string(empty) != want {
		t.Fatalf("empty file = %q, want %q", empty, want)
	}
	if f, err := Parse([]byte(`{"schema_version": 1}`)); err != nil || len(f.Approvals) != 0 {
		t.Fatalf("file without approvals = %+v, %v", f, err)
	}

	// A time written with an offset keeps it, so rewriting the file for
	// another entry does not change this one.
	e := testEntry("pkg", "1.0.0")
	in := `{"schema_version":1,"approvals":[{"package":"pkg","version":"1.0.0","sha512":"` + e.SHA512 +
		`","reason":"r","approved_by":"a","created_at":"2026-12-14T15:30:00+05:30","expires_at":"2027-01-01T00:00:00.5Z"}]}`
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"created_at": "2026-12-14T15:30:00+05:30"`) || !strings.Contains(string(out), `"expires_at": "2027-01-01T00:00:00.5Z"`) {
		t.Fatalf("times not kept as written:\n%s", out)
	}
	// Reasons and references are written as they are, without HTML escapes.
	f.Approvals[0].Reason = `Checked <script> & "quotes"`
	out, err = f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"reason": "Checked <script> & \"quotes\""`) {
		t.Fatalf("reason not written as is:\n%s", out)
	}
	if _, err := Parse(out); err != nil {
		t.Fatalf("Parse of written file: %v", err)
	}
}

func TestParseRefusesWhatAReviewerCouldMisread(t *testing.T) {
	sha := digestOf("x")
	entry := `"package":"pkg","version":"1.0.0","sha512":"` + sha + `","reason":"r","approved_by":"a","created_at":"2026-12-14T10:00:00Z","expires_at":"2027-01-01T00:00:00Z"`
	wrap := func(e string) string { return `{"schema_version":1,"approvals":[{` + e + `}]}` }
	cases := []struct {
		name, in, want string
	}{
		{"not an object", `[]`, "must hold a JSON object"},
		{"unknown top-level key", `{"schema_version":1,"approvals":[],"extra":true}`, `unknown key "extra"`},
		{"top-level key in another case", `{"Schema_Version":1,"approvals":[]}`, `unknown key "Schema_Version"`},
		{"top-level key twice", `{"schema_version":1,"approvals":[],"approvals":[]}`, `key "approvals" is given twice`},
		{"approvals not an array", `{"schema_version":1,"approvals":{}}`, "approvals must be a JSON array"},
		{"approvals null", `{"schema_version":1,"approvals":null}`, "approvals must be a JSON array"},
		{"entry not an object", `{"schema_version":1,"approvals":["pkg@1.0.0"]}`, "approval 1 must be a JSON object"},
		{"unknown entry key", wrap(entry + `,"note":"x"`), `approval 1: unknown key "note"`},
		{"entry key in another case", wrap(strings.Replace(entry, `"sha512"`, `"SHA512"`, 1)), `approval 1: unknown key "SHA512"`},
		{"entry key twice", wrap(entry + `,"sha512":"` + digestOf("y") + `"`), `approval 1: key "sha512" is given twice`},
		{"trailing content", wrap(entry) + `{}`, "content follows the JSON object"},
		{"unicode escape", wrap(strings.Replace(entry, `"package":"pkg"`, `"package":"\u0070kg"`, 1)), `\u escape is not allowed`},
		{"invalid UTF-8", wrap(strings.Replace(entry, `"reason":"r"`, "\"reason\":\"r\xff\"", 1)), "not valid UTF-8"},
		{"wrong type", wrap(strings.Replace(entry, `"version":"1.0.0"`, `"version":1`, 1)), "cannot unmarshal"},
		{"bad time", wrap(strings.Replace(entry, `"2027-01-01T00:00:00Z"`, `"2027-01-01"`, 1)), "approvals file"},
		{"no schema version", `{"approvals":[]}`, "has no schema_version"},
		{"future schema version", `{"schema_version":2,"approvals":[]}`, "schema_version 2"},
		{"too large", `{"schema_version":1,"approvals":[]}` + strings.Repeat(" ", MaxFileBytes), "more than the"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse([]byte(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %+v, %v; want an error containing %q", f, err, tc.want)
			}
		})
	}
	// An escaped backslash before a u is not an escape of the u.
	if _, err := Parse([]byte(wrap(strings.Replace(entry, `"reason":"r"`, `"reason":"C:\\users"`, 1)))); err != nil {
		t.Fatalf("escaped backslash refused: %v", err)
	}
}

func TestEntryValidation(t *testing.T) {
	mutate := func(f func(*Entry)) Entry {
		e := testEntry("pkg", "1.0.0")
		f(&e)
		return e
	}
	bad := []struct {
		name  string
		entry Entry
		want  string
	}{
		{"no package", mutate(func(e *Entry) { e.Package = "" }), "package is required"},
		{"package with a space", mutate(func(e *Entry) { e.Package = "bad pkg" }), "not a valid npm package name"},
		{"package with a slash", mutate(func(e *Entry) { e.Package = "a/b" }), "not a valid npm package name"},
		{"scope without a name", mutate(func(e *Entry) { e.Package = "@scope" }), "must have the form @scope/name"},
		{"empty scope", mutate(func(e *Entry) { e.Package = "@/name" }), "not a valid npm package name"},
		{"leading dot", mutate(func(e *Entry) { e.Package = ".hidden" }), "not a valid npm package name"},
		{"package too long", mutate(func(e *Entry) { e.Package = strings.Repeat("a", 215) }), "more than the 214"},
		{"range", mutate(func(e *Entry) { e.Version = "^1.0.0" }), "not an exact semver version"},
		{"partial version", mutate(func(e *Entry) { e.Version = "1.0" }), "not an exact semver version"},
		{"v prefix", mutate(func(e *Entry) { e.Version = "v1.0.0" }), "not an exact semver version"},
		{"leading zero", mutate(func(e *Entry) { e.Version = "01.0.0" }), "not an exact semver version"},
		{"numeric prerelease with a leading zero", mutate(func(e *Entry) { e.Version = "1.0.0-01" }), "not an exact semver version"},
		{"empty prerelease identifier", mutate(func(e *Entry) { e.Version = "1.0.0-rc..1" }), "not an exact semver version"},
		{"version with a space", mutate(func(e *Entry) { e.Version = "1.0.0 " }), "not an exact semver version"},
		{"uppercase digest", mutate(func(e *Entry) { e.SHA512 = strings.ToUpper(e.SHA512) }), "128 lowercase hex"},
		{"integrity value", mutate(func(e *Entry) { e.SHA512 = "sha512-abc" }), "128 lowercase hex"},
		{"no reason", mutate(func(e *Entry) { e.Reason = "" }), "reason is required"},
		{"reason with a newline", mutate(func(e *Entry) { e.Reason = "line one\nline two" }), "U+000A"},
		{"reason with a bidi override", mutate(func(e *Entry) { e.Reason = "ok \u202e evil" }), "U+202E"},
		{"reason with a zero-width space", mutate(func(e *Entry) { e.Reason = "ok\u200bok" }), "U+200B"},
		{"reason with a line separator", mutate(func(e *Entry) { e.Reason = "ok\u2028ok" }), "U+2028"},
		{"reason with trailing space", mutate(func(e *Entry) { e.Reason = "ok " }), "white space"},
		{"reason too long", mutate(func(e *Entry) { e.Reason = strings.Repeat("r", maxReasonLen+1) }), "more than the"},
		{"no approver", mutate(func(e *Entry) { e.ApprovedBy = "" }), "approved_by is required"},
		{"approver with an escape", mutate(func(e *Entry) { e.ApprovedBy = "alice\x1b[31m" }), "U+001B"},
		{"reference with a control character", mutate(func(e *Entry) { e.Reference = "x\ty" }), "U+0009"},
		{"no created_at", mutate(func(e *Entry) { e.CreatedAt = time.Time{} }), "created_at is required"},
		{"no expires_at", mutate(func(e *Entry) { e.ExpiresAt = time.Time{} }), "expires_at is required"},
		{"expires before created", mutate(func(e *Entry) { e.ExpiresAt = e.CreatedAt }), "expires_at must be after created_at"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f := &File{SchemaVersion: SchemaVersion, Approvals: []Entry{tc.entry}}
			if err := f.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.want)
			}
			if _, err := f.Marshal(); err == nil {
				t.Fatal("Marshal wrote an invalid entry")
			}
		})
	}

	good := []Entry{
		mutate(func(e *Entry) { e.Package = "@my-org/my.pkg_2" }),
		mutate(func(e *Entry) { e.Package = "JSONStream" }),
		mutate(func(e *Entry) { e.Version = "1.0.0-rc.1+build.5" }),
		mutate(func(e *Entry) { e.Version = "0.0.0-0" }),
		mutate(func(e *Entry) { e.Reference = "" }),
		mutate(func(e *Entry) { e.Reason = "Revisado por José: añade binario nativo" }),
	}
	for _, e := range good {
		if err := (&File{SchemaVersion: SchemaVersion, Approvals: []Entry{e}}).Validate(); err != nil {
			t.Fatalf("Validate(%s@%s) = %v", e.Package, e.Version, err)
		}
	}

	dup := &File{SchemaVersion: SchemaVersion, Approvals: []Entry{testEntry("pkg", "1.0.0"), testEntry("other", "1.0.0"), testEntry("pkg", "1.0.0")}}
	dup.Approvals[2].SHA512 = digestOf("another tarball")
	if err := dup.Validate(); err == nil || !strings.Contains(err.Error(), "approvals 1 and 3 both approve pkg@1.0.0") {
		t.Fatalf("duplicate release: %v", err)
	}
}

func TestPutFindRemove(t *testing.T) {
	f := &File{SchemaVersion: SchemaVersion}
	a := testEntry("pkg", "1.0.0")
	if _, replaced := f.Put(a); replaced {
		t.Fatal("Put reported a replacement in an empty file")
	}
	renewed := a
	renewed.ExpiresAt = a.ExpiresAt.Add(time.Hour)
	if old, replaced := f.Put(renewed); !replaced || !old.ExpiresAt.Equal(a.ExpiresAt) {
		t.Fatalf("Put(renewed) = %+v, %v", old, replaced)
	}
	if got, ok := f.Find("pkg", "1.0.0"); !ok || !got.ExpiresAt.Equal(renewed.ExpiresAt) || len(f.Approvals) != 1 {
		t.Fatalf("Find = %+v, %v (%d entries)", got, ok, len(f.Approvals))
	}
	if _, ok := f.Find("pkg", "1.0.1"); ok {
		t.Fatal("Find matched another version")
	}
	if _, ok := f.Remove("pkg", "1.0.1"); ok {
		t.Fatal("Remove removed another version")
	}
	if got, ok := f.Remove("pkg", "1.0.0"); !ok || got.Package != "pkg" || len(f.Approvals) != 0 {
		t.Fatalf("Remove = %+v, %v (%d left)", got, ok, len(f.Approvals))
	}
}

func TestNormalizeSHA512(t *testing.T) {
	hexDigest := digestOf("tarball")
	raw, _ := hex.DecodeString(hexDigest)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(raw)
	for _, in := range []string{hexDigest, strings.ToUpper(hexDigest), " " + hexDigest + " ", sri} {
		got, err := NormalizeSHA512(in)
		if err != nil || got != hexDigest {
			t.Fatalf("NormalizeSHA512(%q) = %q, %v", in, got, err)
		}
	}
	short := "sha512-" + base64.StdEncoding.EncodeToString(raw[:32])
	for _, in := range []string{"", "abc", hexDigest[:127], "sha512-!!!", short, "sha1-" + base64.StdEncoding.EncodeToString(raw[:20])} {
		if got, err := NormalizeSHA512(in); err == nil {
			t.Fatalf("NormalizeSHA512(%q) = %q, want an error", in, got)
		}
	}
}

func TestCompareVersionsFollowsSemverPrecedence(t *testing.T) {
	ordered := []string{
		"0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.2.0", "1.10.0", "2.0.0",
	}
	for i := range ordered {
		for j := range ordered {
			got := compareVersions(ordered[i], ordered[j])
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if got != want {
				t.Fatalf("compareVersions(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if compareVersions("1.0.0+a", "1.0.0+b") != 0 {
		t.Fatal("build metadata changed precedence")
	}
}
