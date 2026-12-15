package policy

import (
	"reflect"
	"testing"

	"github.com/akhilkinnera01/douse/internal/flowdiff"
	"github.com/akhilkinnera01/douse/internal/model"
)

func TestDigestTracksVerdictShapingOptionsOnly(t *testing.T) {
	base := func() Options {
		opts, err := OptionsForProfile(ProfileBalanced)
		if err != nil {
			t.Fatal(err)
		}
		return opts
	}
	want := NewEngine(base()).Digest()
	if len(want) != 64 {
		t.Fatalf("digest %q is not a hex SHA-256", want)
	}
	if got := NewEngine(base()).Digest(); got != want {
		t.Fatalf("digest is not stable: %s then %s", want, got)
	}

	same := map[string]func(*Options){
		"blocklist entry": func(o *Options) { o.BlockedPackages = []string{"evil-pkg"} },
		"flow diff left unset is shadow": func(o *Options) {
			o.FlowDiff = ""
		},
		"slopsquat distance left unset is the default": func(o *Options) {
			o.MaxSlopsquatDistance = 0
		},
		"OSV client and clock": func(o *Options) {
			o.Now = nil
			o.OSVClient = nil
		},
		"policy file source": func(o *Options) {
			o.Source = &Source{Path: "policy.json", Revision: "origin/main", Commit: "abc123", SHA256: "0000"}
		},
	}
	for name, mut := range same {
		opts := base()
		mut(&opts)
		if got := NewEngine(opts).Digest(); got != want {
			t.Errorf("%s changed the digest; it does not change a verdict reader's view of the policy", name)
		}
	}

	hostsA, hostsB := base(), base()
	hostsA.AllowedEgressHosts = []string{"api.example.com", "cdn.example.com"}
	hostsB.AllowedEgressHosts = []string{" CDN.example.com", "api.example.com", "api.example.com"}
	if NewEngine(hostsA).Digest() != NewEngine(hostsB).Digest() {
		t.Error("the order, case and repeats of allowed egress hosts must not change the digest")
	}

	differ := map[string]func(*Options){
		"strict profile": func(o *Options) {
			strict, err := OptionsForProfile(ProfileStrict)
			if err != nil {
				t.Fatal(err)
			}
			*o = strict
		},
		"audit-only":                             func(o *Options) { o.AuditOnly = true },
		"quarantine brand new with install hook": func(o *Options) { o.QuarantineBrandNewWithInstallHook = !o.QuarantineBrandNewWithInstallHook },
		"quarantine on any added capability":     func(o *Options) { o.QuarantineOnAnyAddedCapability = true },
		"quarantine brand new with any cap":      func(o *Options) { o.QuarantineBrandNewWithAnyCap = true },
		"quarantine new egress hosts":            func(o *Options) { o.QuarantineNewEgressHosts = true },
		"quarantine platform binary recompile":   func(o *Options) { o.QuarantinePlatformBinaryRecompile = true },
		"allow young platform binary recompile":  func(o *Options) { o.AllowYoungPlatformBinaryRecompile = true },
		"allowed egress host":                    func(o *Options) { o.AllowedEgressHosts = []string{"api.example.com"} },
		"denied capability":                      func(o *Options) { o.DenyCapabilities = model.CapNetEgress },
		"slopsquat distance":                     func(o *Options) { o.MaxSlopsquatDistance = 1 },
		"slopsquat check off":                    func(o *Options) { o.MaxSlopsquatDistance = -1 },
		"flow diff enforce":                      func(o *Options) { o.FlowDiff = flowdiff.ModeEnforce },
	}
	seen := map[string]string{want: "balanced"}
	for name, mut := range differ {
		opts := base()
		mut(&opts)
		got := NewEngine(opts).Digest()
		if prev, dup := seen[got]; dup {
			t.Errorf("%s gives the same digest as %s", name, prev)
		}
		seen[got] = name
	}

	if got := NewEngine(base()).WithFlowDiff(flowdiff.ModeWarn).Digest(); got == want {
		t.Error("a --flow-diff override must change the digest")
	}
	var nilEngine *Engine
	if nilEngine.Digest() == "" {
		t.Error("a nil engine must still give a digest")
	}
}

// Every option is either in the digest or left out on purpose, so a new
// option cannot change verdicts without changing the digest unnoticed.
func TestDigestCoversEveryOption(t *testing.T) {
	leftOut := map[string]bool{"BlockedPackages": true, "OSVClient": true, "Now": true, "Source": true}
	digested := map[string]bool{}
	in := reflect.TypeOf(digestInput{})
	for i := 0; i < in.NumField(); i++ {
		digested[in.Field(i).Name] = true
	}
	opts := reflect.TypeOf(Options{})
	for i := 0; i < opts.NumField(); i++ {
		name := opts.Field(i).Name
		if digested[name] == leftOut[name] {
			t.Errorf("policy option %s must be either in digestInput or left out on purpose, not both or neither", name)
		}
	}
}
