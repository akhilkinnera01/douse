package policy

import (
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
)

func TestParsePolicyFileNamesTheFileInErrors(t *testing.T) {
	const name = "central/douse-policy.json"
	for _, tc := range []struct {
		body, want string
	}{
		{`{"blocked_packages":["left-pad"],"allow_everything":true}`, "policy: decode " + name + ": "},
		{`{"blocked_packages":["left-pad"]} {}`, "policy: unexpected trailing content in " + name},
	} {
		if _, err := ParsePolicyFile([]byte(tc.body), name, DefaultOptions()); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Fatalf("ParsePolicyFile(%s) = %v, want an error starting %q", tc.body, err, tc.want)
		}
	}
	opts, err := ParsePolicyFile([]byte(`{"profile":"strict","blocked_packages":[" Left-Pad "]}`), name, DefaultOptions())
	if err != nil || opts.Profile != ProfileStrict || len(opts.BlockedPackages) != 1 || opts.BlockedPackages[0] != "left-pad" {
		t.Fatalf("ParsePolicyFile = %+v, %v", opts, err)
	}
}

func TestEngineSourceNamesThePolicyFile(t *testing.T) {
	if NewEngine(DefaultOptions()).Source() != nil || (*Engine)(nil).Source() != nil {
		t.Fatal("an engine without a policy file must name none")
	}
	want := Source{Path: "douse-policy.json", SHA256: strings.Repeat("ab", 32)}
	opts := DefaultOptions()
	opts.Source = &want
	engine := NewEngine(opts)
	got := engine.Source()
	if got == nil || *got != want {
		t.Fatalf("Source() = %+v, want %+v", got, want)
	}
	got.Path = "changed.json"
	if engine.Source().Path != want.Path {
		t.Fatal("Source() must return a copy")
	}
	if src := engine.WithFlowDiff(flowdiff.ModeEnforce).Source(); src == nil || *src != want {
		t.Fatalf("WithFlowDiff dropped the source: %+v", src)
	}
	if got := want.String(); got != "douse-policy.json" {
		t.Fatalf("String() = %q", got)
	}
}
