// Package jsonobj reads the members of a JSON object with the key rules of
// JavaScript's JSON.parse, which npm and Node.js use.
//
// encoding/json matches struct field names case-insensitively, and a later
// member overwrites an earlier one even when its case differs, so decoding
// a manifest into a struct lets a "Scripts" or "SCRIPTS" member stand in for
// the "scripts" member that npm reads. Code that decodes npm metadata from
// untrusted packages reads object members through this package instead and
// compares keys exactly.
package jsonobj

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// UniqueMembers is Members for an object that may not repeat a key. It
// fails with ErrDuplicateKey on the second copy of a key, after unescaping,
// so "a" and "a" are the same key.
func UniqueMembers(data []byte, visit func(key string, value []byte) error) error {
	// Most objects are small, so keys are compared in a slice until there
	// are enough of them to need a map.
	var small [16]string
	keys := small[:0]
	var seen map[string]struct{}
	return Members(data, func(key string, value []byte) error {
		dup := false
		switch {
		case seen != nil:
			_, dup = seen[key]
			seen[key] = struct{}{}
		case len(keys) < len(small):
			dup = slices.Contains(keys, key)
			keys = append(keys, key)
		default:
			seen = make(map[string]struct{}, 2*len(keys))
			for _, k := range keys {
				seen[k] = struct{}{}
			}
			_, dup = seen[key]
			seen[key] = struct{}{}
		}
		if dup {
			return fmt.Errorf("%w %q", ErrDuplicateKey, key)
		}
		return visit(key, value)
	})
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
