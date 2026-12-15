package eval

import (
	"slices"
	"testing"
)

func TestSelectRecentStableVersionsUsesSemverPrecedence(t *testing.T) {
	versions := map[string]registryVersion{}
	for _, v := range []string{"0.9.0", "1.9.0", "1.10.0", "2.0.0-rc.1", "1.10.1+build-5", "latest"} {
		versions[v] = registryVersion{Version: v}
	}
	got := selectRecentStableVersions(versions, 3)
	if want := []string{"1.9.0", "1.10.0", "1.10.1+build-5"}; !slices.Equal(got, want) {
		t.Fatalf("selectRecentStableVersions = %v, want %v", got, want)
	}
}
