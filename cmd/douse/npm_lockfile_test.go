package main

import (
	"bytes"
	"testing"
)

func TestNormalizeLockOnlyIssuedRegistryFields(t *testing.T) {
	const base = "http://127.0.0.1:40500"
	const issued = base + "/test/-/test-1.0.0.tgz"
	check := func(name, version, integrity, url string) bool {
		return name == "test" && version == "1.0.0" && integrity == "expected" && url == issued
	}
	const field = `"resolved":"` + issued + `"`
	for _, entry := range []string{
		`{` + field + `,"integrity":"expected","version":"1.0.0"}`,
		`{"integrity":"expected",` + field + `,"version":"1.0.0"}`,
		`{"integrity":"expected","version":"1.0.0",` + field + `}`,
	} {
		raw := []byte(`{"packages":{"node_modules/test":` + entry + `,"node_modules/@scope/private":{"version":"1.0.0","resolved":"http://127.0.0.1:40001/private.tgz","integrity":"private"}},"dependencies":{"parent":{"version":"2","dependencies":{"test":` + entry + `}}},"custom":{"resolved":"` + issued + `"}}` + "\r\n")
		want := bytes.ReplaceAll(raw, []byte(field+","), nil)
		want = bytes.ReplaceAll(want, []byte(","+field), nil)
		got, err := normalizeLock(raw, base, check)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected edit: %v\n%s\nwant: %s", err, got, want)
		}
	}
	for _, entry := range []string{
		`{"version":"1.0.1","integrity":"expected",` + field + `}`,
		`{"version":"1.0.0","integrity":"different",` + field + `}`,
		`{"version":"1.0.0","integrity":"expected","resolved":"` + base + `/different"}`,
		`{"name":"alias","version":"1.0.0","integrity":"expected",` + field + `}`,
	} {
		input := []byte(`{"packages":{"node_modules/test":` + entry + `}}`)
		if _, err := normalizeLock(input, base, check); err == nil {
			t.Fatal("accepted unverified binding")
		}
	}
}
