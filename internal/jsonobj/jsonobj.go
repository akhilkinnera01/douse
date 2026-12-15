// Package jsonobj reads JSON objects with the key rules of JavaScript's
// JSON.parse, which npm and Node.js use.
//
// encoding/json matches struct field names case-insensitively, and a later
// member overwrites an earlier one even when its case differs, so decoding
// a manifest into a struct lets a "Scripts" or "SCRIPTS" member stand in for
// the "scripts" member that npm reads. Code that decodes npm metadata from
// untrusted packages reads object members through this package instead and
// compares keys exactly.
package jsonobj

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// ErrDuplicateKey reports an object that holds the same key twice.
// JSON.parse keeps the last copy while other readers keep the first or the
// last of the type they expect, so a repeated key can mean different things
// to different tools.
var ErrDuplicateKey = errors.New("duplicate JSON object key")

// Members calls visit for each member of the JSON object in data, in
// document order, with the member's unescaped key and its raw value. Keys
// are compared by the caller, byte for byte, as JSON.parse compares them.
// The value aliases data. A JSON null has no members, as when encoding/json
// decodes null into a struct; any other value that is not an object is an
// error, as is invalid JSON. Members stops at the first error visit returns.
func Members(data []byte, visit func(key string, value []byte) error) error {
	if !json.Valid(data) {
		var v struct{}
		if err := json.Unmarshal(data, &v); err != nil {
			return err
		}
		return errors.New("invalid JSON")
	}
	// data is valid JSON from here on, so the scan below needs no checks for
	// malformed input and cannot run past the end of data.
	i := skipSpace(data, 0)
	switch data[i] {
	case '{':
	case 'n':
		return nil
	default:
		return fmt.Errorf("expected a JSON object, found %s", kind(data[i]))
	}
	i = skipSpace(data, i+1)
	if data[i] == '}' {
		return nil
	}
	for {
		end := stringEnd(data, i)
		key, err := unquote(data[i:end])
		if err != nil {
			return err
		}
		i = skipSpace(data, end) // ':'
		i = skipSpace(data, i+1) // the value
		end = valueEnd(data, i)
		if err := visit(key, data[i:end]); err != nil {
			return err
		}
		i = skipSpace(data, end)
		if data[i] == '}' {
			return nil
		}
		i = skipSpace(data, i+1) // past ','
	}
}

// Decoder reads a JSON document in one pass, with the exact keys of
// JSON.parse, and fails on an object that holds the same key twice, after
// unescaping. It suits documents whose objects nest deeply, such as a v1
// package-lock.json. Members finds the end of each value before its caller
// reads it, so reading nested objects with Members scans each object's
// bytes again for every level it is nested in.
//
// Each read takes the next value, so a caller reads every member of an
// object it visits, with Skip where it wants none.
type Decoder struct {
	dec *json.Decoder
}

// NewDecoder returns a Decoder that reads data.
func NewDecoder(data []byte) *Decoder {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &Decoder{dec: dec}
}

// Object reads an object and calls member with each key, in document
// order; member reads the key's value. A null reads as an object with no
// members, and Object reports it so that the caller can tell it from {}.
// Any other value is an error, as is the second copy of a key.
func (d *Decoder) Object(member func(key string) error) (null bool, err error) {
	tok, err := d.dec.Token()
	if err != nil {
		return false, err
	}
	switch tok {
	case nil:
		return true, nil
	case json.Delim('{'):
	default:
		return false, fmt.Errorf("expected a JSON object, found %s", tokenKind(tok))
	}
	var seen map[string]struct{}
	for d.dec.More() {
		tok, err := d.dec.Token()
		if err != nil {
			return false, err
		}
		key, ok := tok.(string)
		if !ok {
			return false, fmt.Errorf("expected an object key, found %s", tokenKind(tok))
		}
		if _, dup := seen[key]; dup {
			return false, fmt.Errorf("%w %q", ErrDuplicateKey, key)
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		seen[key] = struct{}{}
		if err := member(key); err != nil {
			return false, err
		}
	}
	_, err = d.dec.Token() // the closing brace
	return false, err
}

// String reads a string into dst. A null leaves dst as it is, as
// encoding/json leaves a string field; any other value is an error.
func (d *Decoder) String(dst *string) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
	case string:
		*dst = v
	default:
		return fmt.Errorf("expected a JSON string, found %s", tokenKind(tok))
	}
	return nil
}

// Bool reads true or false into dst. A null leaves dst as it is; any other
// value is an error.
func (d *Decoder) Bool(dst *bool) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
	case bool:
		*dst = v
	default:
		return fmt.Errorf("expected a JSON boolean, found %s", tokenKind(tok))
	}
	return nil
}

// Int reads an integer into dst, written as encoding/json reads one into an
// int field: with no fraction or exponent. A null leaves dst as it is; any
// other value is an error.
func (d *Decoder) Int(dst *int) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
	case json.Number:
		n, err := strconv.Atoi(string(v))
		if err != nil {
			return fmt.Errorf("expected an integer, found %s", v)
		}
		*dst = n
	default:
		return fmt.Errorf("expected a JSON number, found %s", tokenKind(tok))
	}
	return nil
}

// BoolPtr reads true or false into a new bool assigned to *dst. A null sets
// *dst to nil; any other value is an error.
func (d *Decoder) BoolPtr(dst **bool) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
		*dst = nil
	case bool:
		b := v
		*dst = &b
	default:
		return fmt.Errorf("expected a JSON boolean, found %s", tokenKind(tok))
	}
	return nil
}

// IntPtr reads an integer into a new int assigned to *dst, with no fraction or
// exponent. A null sets *dst to nil; any other value is an error.
func (d *Decoder) IntPtr(dst **int) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
		*dst = nil
	case json.Number:
		n, err := strconv.Atoi(string(v))
		if err != nil {
			return fmt.Errorf("expected an integer, found %s", v)
		}
		*dst = &n
	default:
		return fmt.Errorf("expected a JSON number, found %s", tokenKind(tok))
	}
	return nil
}

// StringSlice reads a JSON array of strings into *dst. A null sets *dst to nil;
// any non-array value or non-string element is an error.
func (d *Decoder) StringSlice(dst *[]string) error {
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case nil:
		*dst = nil
		return nil
	case json.Delim('['):
	default:
		return fmt.Errorf("expected a JSON array, found %s", tokenKind(tok))
	}
	out := make([]string, 0)
	for d.dec.More() {
		var s string
		if err := d.String(&s); err != nil {
			return err
		}
		out = append(out, s)
	}
	if _, err := d.dec.Token(); err != nil {
		return err
	}
	*dst = out
	return nil
}

// Skip reads past the next value.
func (d *Decoder) Skip() error {
	var v json.RawMessage
	return d.dec.Decode(&v)
}

// End reports an error unless the document holds nothing more.
func (d *Decoder) End() error {
	if _, err := d.dec.Token(); err != io.EOF {
		if err == nil {
			err = errors.New("invalid JSON: data after the top-level value")
		}
		return err
	}
	return nil
}

func tokenKind(tok json.Token) string {
	switch v := tok.(type) {
	case json.Delim:
		if v == '[' {
			return "an array"
		}
		return "an object"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case nil:
		return "null"
	}
	return "a number"
}

func skipSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// stringEnd returns the index just past the string that starts at data[i].
func stringEnd(data []byte, i int) int {
	for j := i + 1; ; j++ {
		switch data[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
}

// valueEnd returns the index just past the value that starts at data[i].
func valueEnd(data []byte, i int) int {
	switch data[i] {
	case '"':
		return stringEnd(data, i)
	case '{', '[':
		depth := 0
		for j := i; ; j++ {
			switch data[j] {
			case '"':
				j = stringEnd(data, j) - 1
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
	}
	// A number, true, false or null runs to the next delimiter.
	j := i
	for j < len(data) {
		switch data[j] {
		case ',', '}', ']', ' ', '\t', '\n', '\r':
			return j
		}
		j++
	}
	return j
}

// unquote decodes a JSON string the way encoding/json does: invalid UTF-8
// and unpaired surrogates become U+FFFD, as when Node.js reads a file as
// UTF-8.
func unquote(raw []byte) (string, error) {
	plain := true
	for _, c := range raw[1 : len(raw)-1] {
		if c == '\\' || c >= 0x80 {
			plain = false
			break
		}
	}
	if plain {
		return string(raw[1 : len(raw)-1]), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func kind(c byte) string {
	switch c {
	case '[':
		return "an array"
	case '"':
		return "a string"
	case 't', 'f':
		return "a boolean"
	default:
		return "a number"
	}
}
