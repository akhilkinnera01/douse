package jsonobj

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type member struct{ key, value string }

func members(t *testing.T, data string) []member {
	t.Helper()
	var got []member
	if err := Members([]byte(data), func(key string, value []byte) error {
		got = append(got, member{key, string(value)})
		return nil
	}); err != nil {
		t.Fatalf("Members(%s): %v", data, err)
	}
	return got
}

func TestMembersKeepsKeysExactAndInOrder(t *testing.T) {
	got := members(t, ` { "scripts" : {"postinstall":"sh x"} , "Scripts":null,"main":"a.dat","Main" : "index.js", "n":-1.5e3,"b":[1,{"x":"]}"}],"s":"a\"}b" } `)
	want := []member{
		{"scripts", `{"postinstall":"sh x"}`},
		{"Scripts", "null"},
		{"main", `"a.dat"`},
		{"Main", `"index.js"`},
		{"n", "-1.5e3"},
		{"b", `[1,{"x":"]}"}]`},
		{"s", `"a\"}b"`},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestMembersUnescapesKeys(t *testing.T) {
	got := members(t, `{"m\u0061in":1,"\u00e9":2,"bad\ud800":3,"tab\t":4}`)
	want := []member{{"main", "1"}, {"é", "2"}, {"bad�", "3"}, {"tab\t", "4"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMembersOfNullAndEmptyObjects(t *testing.T) {
	for _, data := range []string{"null", " null\n", "{}", " { } "} {
		if got := members(t, data); len(got) != 0 {
			t.Fatalf("Members(%q) = %q, want none", data, got)
		}
	}
}

func TestMembersRejectsOtherValues(t *testing.T) {
	for _, data := range []string{"", "   ", "[]", `"x"`, "1", "true", "false", `{"a":1,}`, `{"a":1} {}`, `{"a"}`, "\xef\xbb\xbf{}", `{'a':1}`} {
		if err := Members([]byte(data), func(string, []byte) error { return nil }); err == nil {
			t.Fatalf("Members(%q) succeeded, want an error", data)
		}
	}
}

func TestMembersStopsAtVisitError(t *testing.T) {
	stop := errors.New("stop")
	calls := 0
	err := Members([]byte(`{"a":1,"b":2}`), func(string, []byte) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err %v after %d calls, want stop after 1", err, calls)
	}
}

// objectKeys reads the top-level object in data with a Decoder, skipping
// every value, and returns its keys.
func objectKeys(data []byte) ([]string, error) {
	d := NewDecoder(data)
	var keys []string
	if _, err := d.Object(func(key string) error {
		keys = append(keys, key)
		return d.Skip()
	}); err != nil {
		return nil, err
	}
	return keys, d.End()
}

func TestDecoderRejectsRepeatedKeys(t *testing.T) {
	for _, data := range []string{
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`,
		`{"a":{"a":1},"b":2,"a":null}`,
		`{"x":{"b":1,"c":{"d":[1,2]},"b":2}}`,
	} {
		d := NewDecoder([]byte(data))
		var visit func(string) error
		visit = func(key string) error {
			if key == "x" {
				_, err := d.Object(visit)
				return err
			}
			return d.Skip()
		}
		if _, err := d.Object(visit); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("Decoder on %s: got %v, want ErrDuplicateKey", data, err)
		}
	}
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, `"k%d":%d,`, i, i)
	}
	b.WriteString(`"k17":0}`)
	if _, err := objectKeys([]byte(b.String())); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("repeat of key 17 of 40: got %v, want ErrDuplicateKey", err)
	}
	// Case variants are distinct keys, and so are the same keys in
	// different objects.
	keys, err := objectKeys([]byte(`{"a":{"x":1},"A":{"x":2},"m\u0061in":{"x":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "A", "main"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys %q, want %q", keys, want)
	}
}

func TestDecoderReadsValues(t *testing.T) {
	d := NewDecoder([]byte(` {"s":"a\u0062","n":null,"t":true,"i":3,"o":{"s":"x"},"z":null,"skip":[{"a":1,"a":2}]} `))
	var s, n, inner string
	var b bool
	var i int
	n = "kept"
	var objectNull, zNull bool
	null, err := d.Object(func(key string) error {
		var err error
		switch key {
		case "s":
			return d.String(&s)
		case "n":
			return d.String(&n)
		case "t":
			return d.Bool(&b)
		case "i":
			return d.Int(&i)
		case "o":
			objectNull, err = d.Object(func(string) error { return d.String(&inner) })
		case "z":
			zNull, err = d.Object(func(string) error { return errors.New("null has no members") })
		default:
			return d.Skip()
		}
		return err
	})
	if err == nil {
		err = d.End()
	}
	if err != nil {
		t.Fatal(err)
	}
	if null || objectNull || !zNull || s != "ab" || n != "kept" || !b || i != 3 || inner != "x" {
		t.Fatalf("null=%v objectNull=%v zNull=%v s=%q n=%q b=%v i=%d inner=%q", null, objectNull, zNull, s, n, b, i, inner)
	}
}

func TestDecoderRejectsMismatchedValues(t *testing.T) {
	read := map[string]func(d *Decoder) error{
		"string": func(d *Decoder) error { var v string; return d.String(&v) },
		"bool":   func(d *Decoder) error { var v bool; return d.Bool(&v) },
		"int":    func(d *Decoder) error { var v int; return d.Int(&v) },
		"object": func(d *Decoder) error { _, err := d.Object(func(string) error { return d.Skip() }); return err },
	}
	for _, tc := range []struct{ read, data string }{
		{"string", `1`}, {"string", `{}`}, {"string", `true`},
		{"bool", `"true"`}, {"bool", `0`},
		{"int", `2.5`}, {"int", `1e2`}, {"int", `"3"`}, {"int", `99999999999999999999`},
		{"object", `[]`}, {"object", `"x"`}, {"object", `{"a":1,}`}, {"object", `{"a"}`},
	} {
		if err := read[tc.read](NewDecoder([]byte(tc.data))); err == nil {
			t.Fatalf("reading %s from %s succeeded, want an error", tc.read, tc.data)
		}
	}
	for _, data := range []string{`{} {}`, `{}x`, `{"a":1}]`} {
		if _, err := objectKeys([]byte(data)); err == nil {
			t.Fatalf("Decoder on %q succeeded, want an error for the data after the object", data)
		}
	}
}

// FuzzMembers checks Members, and the keys a Decoder reads, against
// encoding/json's token reader, which also keeps keys exact.
func FuzzMembers(f *testing.F) {
	for _, seed := range []string{
		`{"scripts":{"postinstall":"x"},"Scripts":null}`,
		`{"a":[1,2,{"b":"c\"}"}],"d":true,"e":-0.5E+2}`,
		`{"a\n":"😀","x":[[],{}]}`,
		`null`, `[]`, `{"a":1,}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var got []member
		err := Members(data, func(key string, value []byte) error {
			got = append(got, member{key, string(value)})
			return nil
		})
		decoderKeys, decoderErr := objectKeys(data)
		want, wantErr := tokenMembers(data)
		if (err != nil) != (wantErr != nil) {
			t.Fatalf("Members error %v, token reader error %v, for %q", err, wantErr, data)
		}
		if err != nil {
			if decoderErr == nil {
				t.Fatalf("Decoder read %q, which Members rejects: %v", data, err)
			}
			return
		}
		if len(got) != len(want) {
			t.Fatalf("got %d members, want %d, for %q", len(got), len(want), data)
		}
		keys := map[string]bool{}
		repeated := false
		for _, m := range want {
			repeated = repeated || keys[m.key]
			keys[m.key] = true
		}
		if repeated != errors.Is(decoderErr, ErrDuplicateKey) || !repeated && decoderErr != nil {
			t.Fatalf("Decoder error %v, repeated keys %v, for %q", decoderErr, repeated, data)
		}
		if !repeated && len(decoderKeys) != len(want) {
			t.Fatalf("Decoder read %d keys, want %d, for %q", len(decoderKeys), len(want), data)
		}
		for i := range got {
			if got[i].key != want[i].key || !repeated && decoderKeys[i] != want[i].key {
				t.Fatalf("member %d key %q (Decoder %q), want %q", i, got[i].key, decoderKeys, want[i].key)
			}
			var a, b bytes.Buffer
			if err := json.Compact(&a, []byte(got[i].value)); err != nil {
				t.Fatalf("member %d value %q is not JSON: %v", i, got[i].value, err)
			}
			_ = json.Compact(&b, []byte(want[i].value))
			if a.String() != b.String() {
				t.Fatalf("member %d value %q, want %q", i, got[i].value, want[i].value)
			}
		}
	})
}

func tokenMembers(data []byte) ([]member, error) {
	if !json.Valid(data) {
		return nil, errors.New("invalid")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	var out []member
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, member{k.(string), string(v)})
	}
	return out, nil
}
