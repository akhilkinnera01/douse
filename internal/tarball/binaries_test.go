package tarball

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestBinaryFingerprintsIgnoreNamesAndSize(t *testing.T) {
	fat := make([]byte, 28)
	copy(fat, []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1})
	entries := []tarEntry{
		{name: "package/bin/tool", body: append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0}, 600<<10)...)},
		{name: "package/lib/library.dll", body: []byte("MZfixture")},
		{name: "package/tool", body: []byte{0xcf, 0xfa, 0xed, 0xfe}},
		{name: "package/fat", body: fat},
		{name: "package/module.asset", body: []byte{0, 0x61, 0x73, 0x6d}},
	}
	res, err := InspectBytes(buildTarball(t, entries), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NativeBinaries) != 4 || len(res.WasmModules) != 1 {
		t.Fatalf("native=%v wasm=%v", res.NativeBinaries, res.WasmModules)
	}
	for _, e := range entries {
		if got, want := res.BinaryDigests[e.name], fmt.Sprintf("%x", sha256.Sum256(e.body)); got != want {
			t.Errorf("%s digest %s want %s", e.name, got, want)
		}
		if _, ok := res.SourceFiles[e.name]; ok {
			t.Errorf("binary %s treated as JS", e.name)
		}
	}
}
