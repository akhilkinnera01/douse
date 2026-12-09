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
	got := members(t, `{"main":1,"é":2,"bad\ud800":3,"tab\t":4}`)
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

func TestUniqueMembersRejectsRepeatedKeys(t *testing.T) {
	for _, data := range []string{`{"a":1,"a":2}`, `{"a":1,"a":2}`, `{"a":{"a":1},"b":2,"a":null}`} {
		err := UniqueMembers([]byte(data), func(string, []byte) error { return nil })
		if !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("UniqueMembers(%s) = %v, want ErrDuplicateKey", data, err)
		}
	}
	// Objects past the size where keys move from a slice to a map.
	for _, dup := range []int{0, 15, 16, 17, 39} {
		var b strings.Builder
		b.WriteString("{")
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `"k%d":%d,`, i, i)
		}
		fmt.Fprintf(&b, `"k%d":0}`, dup)
		err := UniqueMembers([]byte(b.String()), func(string, []byte) error { return nil })
		if !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("repeat of key %d: got %v, want ErrDuplicateKey", dup, err)
		}
	}
	// Case variants and nested repeats are distinct keys of this object.
	if err := UniqueMembers([]byte(`{"a":{"x":1},"A":{"x":2},"b":{"x":3}}`), func(string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// FuzzMembers checks Members against encoding/json's token reader, which
// also keeps keys exact.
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
		uniqueErr := UniqueMembers(data, func(string, []byte) error { return nil })
		want, wantErr := tokenMembers(data)
		if (err != nil) != (wantErr != nil) {
			t.Fatalf("Members error %v, token reader error %v, for %q", err, wantErr, data)
		}
		if err != nil {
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
		if repeated != errors.Is(uniqueErr, ErrDuplicateKey) {
			t.Fatalf("UniqueMembers error %v, repeated keys %v, for %q", uniqueErr, repeated, data)
		}
		for i := range got {
			if got[i].key != want[i].key {
				t.Fatalf("member %d key %q, want %q", i, got[i].key, want[i].key)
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
