package capability

import (
	"github.com/akhilkinnera01/capgate/internal/model"
	"slices"
	"testing"
)

func TestBinaryUpdateComparesPathsAndDigests(t *testing.T) {
	prev := model.Fingerprint{Capabilities: model.CapNativeBinary, BinaryDigests: map[string]string{"package/bin/tool": "old"}}
	next := prev
	if d := ComputeDelta(&prev, next); len(d.ChangedBinaries) != 0 {
		t.Fatalf("inherited binary produced a delta: %v", d.ChangedBinaries)
	}
	next.BinaryDigests = map[string]string{"package/bin/tool": "new", "package/addon.node": "other"}
	if d := ComputeDelta(&prev, next); !slices.Equal(d.ChangedBinaries, []string{"package/addon.node", "package/bin/tool"}) {
		t.Fatalf("changed binaries: %v", d.ChangedBinaries)
	}
}
