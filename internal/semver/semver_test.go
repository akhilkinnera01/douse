package semver

import (
	"slices"
	"strings"
	"testing"
)

// ordered lists valid versions in strictly ascending precedence. It includes
// the example chain from the SemVer 2.0.0 specification (item 11) and the
// prerelease trains that a whole-string comparison gets wrong.
var ordered = []string{
	"0.0.0-0",
	"0.0.0",
	"0.0.1",
	"0.1.0",
	"0.9.0",
	"0.10.0",
	"1.0.0-0",
	"1.0.0-1",
	"1.0.0-2",
	"1.0.0-10",
	"1.0.0--",
	"1.0.0-0a",
	"1.0.0-Beta",
	"1.0.0-alpha",
	"1.0.0-alpha.1",
	"1.0.0-alpha.beta",
	"1.0.0-beta",
	"1.0.0-beta.2",
	"1.0.0-beta.11",
	"1.0.0-beta.11.0",
	"1.0.0-beta-2",
	"1.0.0-rc.1",
	"1.0.0",
	"1.0.9",
	"1.0.10",
	"1.9.0",
	"1.10.0",
	"2.0.0-rc.1",
	"2.0.0-rc.2",
	"2.0.0-rc.9",
	"2.0.0-rc.10",
	"2.0.0-rc.11",
	"2.0.0-rc.100",
	"2.0.0",
	"9.0.0",
	"10.0.0",
	"18446744073709551615.0.0",
	"18446744073709551616.0.0",
}

func TestCompareOrderedList(t *testing.T) {
	t.Parallel()
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if got := Compare(a, b); got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b string
		want int
	}{
		// Numeric prerelease identifiers compare as numbers.
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-beta.2", 1},
		{"2.0.0-rc.9", "2.0.0-rc.10", -1},
		{"2.0.0-rc.10", "2.0.0-rc.9", 1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"3.0.0-canary.11", "3.0.0-canary.110", -1},
		// The example chain from the specification.
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-beta.2", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		// A numeric identifier is lower than an alphanumeric one, even one
		// that starts with a hyphen, which sorts below digits in ASCII.
		{"1.0.0-1", "1.0.0-a", -1},
		{"1.0.0-999", "1.0.0--", -1},
		{"1.0.0-beta.999", "1.0.0-beta.-a", -1},
		{"1.0.0-0", "1.0.0-0a", -1},
		// Alphanumeric identifiers compare in ASCII order.
		{"1.0.0-Beta", "1.0.0-alpha", -1},
		{"1.0.0-alpha-2", "1.0.0-alpha-10", 1},
		// Core numbers compare as numbers, with no size limit.
		{"1.10.0", "1.9.0", 1},
		{"0.0.10", "0.0.9", 1},
		{"18446744073709551616.0.0", "18446744073709551615.0.0", 1},
		{"1.2.3", "1.2.3", 0},
		{"1.2.3-rc.1", "1.2.3-rc.1", 0},
		// Build metadata is ignored for precedence, including hyphens in it.
		{"1.0.0+build-1", "1.0.0", 0},
		{"1.0.0+a", "1.0.0+b", 0},
		{"1.0.0-rc.1+build.5", "1.0.0-rc.1", 0},
		{"1.0.0+build.1", "1.0.0-rc.1", 1},
		{"1.0.0-rc.1+build.9", "1.0.0-rc.2+build.1", -1},
		// One leading "v" and surrounding whitespace are accepted.
		{"v1.2.3", "1.2.3", 0},
		{" 1.2.3\n", "1.2.3", 0},
		{"v2.0.0-rc.10", "2.0.0-rc.9", 1},
		// Invalid versions sort below valid ones and equal to each other.
		{"1.2", "0.0.0-0", -1},
		{"0.0.0-0", "latest", 1},
		{"1.2.3.4", "1.2.3", -1},
		{"vv1.2.3", "1.2.3", -1},
		{"1.2", "2.0", 0},
		{"latest", "", 0},
	}
	for _, tt := range tests {
		if got := Compare(tt.a, tt.b); got != tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := Compare(tt.b, tt.a); got != -tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func TestValidity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		v                         string
		valid, prerelease, stable bool
	}{
		{"1.2.3", true, false, true},
		{"0.0.0", true, false, true},
		{"v1.2.3", true, false, true},
		{"  1.2.3  ", true, false, true},
		{"1.2.3+build.5", true, false, true},
		{"1.2.3+build-1", true, false, true},
		{"1.2.3+001", true, false, true},
		{"1.2.3-0", true, true, false},
		{"1.2.3-rc.1", true, true, false},
		{"1.2.3-rc.1+build.5", true, true, false},
		{"1.2.3--", true, true, false},
		{"1.2.3-0a.00a.-1", true, true, false},
		{"1.2.3-x-y-z.--", true, true, false},
		{"", false, false, false},
		{"v", false, false, false},
		{"latest", false, false, false},
		{"1", false, false, false},
		{"1.2", false, false, false},
		{"1.2.3.4", false, false, false},
		{"01.2.3", false, false, false},
		{"1.02.3", false, false, false},
		{"1.2.03", false, false, false},
		{"-1.2.3", false, false, false},
		{"1.2.3-", false, false, false},
		{"1.2.3+", false, false, false},
		{"1.2.3-+build", false, false, false},
		{"1.2.3-01", false, false, false},
		{"1.2.3-rc.01", false, false, false},
		{"1.2.3-rc..1", false, false, false},
		{"1.2.3-rc.1.", false, false, false},
		{"1.2.3-rc_1", false, false, false},
		{"1.2.3-rc.1+a+b", false, false, false},
		{"1.2.3+a..b", false, false, false},
		{"1.2.3-ß", false, false, false},
		{"vv1.2.3", false, false, false},
		{"V1.2.3", false, false, false},
		{"=1.2.3", false, false, false},
		{"1.2.3 - 2.0.0", false, false, false},
		{"^1.2.3", false, false, false},
		{"1.x.0", false, false, false},
	}
	for _, tt := range tests {
		if got := IsValid(tt.v); got != tt.valid {
			t.Errorf("IsValid(%q) = %v, want %v", tt.v, got, tt.valid)
		}
		if got := IsPrerelease(tt.v); got != tt.prerelease {
			t.Errorf("IsPrerelease(%q) = %v, want %v", tt.v, got, tt.prerelease)
		}
		if got := IsStable(tt.v); got != tt.stable {
			t.Errorf("IsStable(%q) = %v, want %v", tt.v, got, tt.stable)
		}
	}
}

func TestPredecessors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		target   string
		versions []string
		want     []string
	}{
		{
			// A whole-string comparison put rc.10 between rc.1 and rc.2, so
			// it used rc.1 as the baseline and skipped rc.2 to rc.9.
			name:   "prerelease train uses the previous prerelease",
			target: "2.0.0-rc.10",
			versions: []string{
				"1.0.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0-rc.9",
				"2.0.0-rc.10", "2.0.0-rc.11", "2.0.0", "1.5.0", "2.0.0-beta.3",
			},
			want: []string{"2.0.0-rc.9", "2.0.0-rc.2", "2.0.0-rc.1", "2.0.0-beta.3", "1.5.0", "1.0.0"},
		},
		{
			name:   "stable target prefers stable versions",
			target: "0.35.6",
			versions: []string{
				"0.35.6-rc.0", "0.35.5", "0.35.6", "0.35.7", "0.35.5-beta.11",
				"0.35.5-beta.2", "0.9.0", "0.10.0", "1.0.0-rc.1",
			},
			want: []string{"0.35.5", "0.10.0", "0.9.0", "0.35.6-rc.0", "0.35.5-beta.11", "0.35.5-beta.2"},
		},
		{
			name:     "build metadata ties are ordered by bytes",
			target:   "2.0.0",
			versions: []string{"1.0.0+b", "1.0.0+a", "1.0.0", "1.1.0"},
			want:     []string{"1.1.0", "1.0.0", "1.0.0+a", "1.0.0+b"},
		},
		{
			name:     "invalid versions come last",
			target:   "1.0.0",
			versions: []string{"zzz", "0.1.0", "latest", "0.1.0-rc.1"},
			want:     []string{"0.1.0", "0.1.0-rc.1", "latest", "zzz"},
		},
		{
			name:     "invalid target has no predecessors",
			target:   "latest",
			versions: []string{"1.0.0", "0.1.0", "next"},
			want:     nil,
		},
		{
			name:     "first release has no predecessors",
			target:   "1.0.0-alpha",
			versions: []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0"},
			want:     []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input := slices.Clone(tt.versions)
			got := Predecessors(tt.target, input)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("Predecessors(%q) = %q, want %q", tt.target, got, tt.want)
			}
			if !slices.Equal(input, tt.versions) {
				t.Fatalf("Predecessors modified its input: %q", input)
			}
		})
	}
}

func TestCompareDoesNotAllocate(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		Compare("v2.0.0-rc.10+build.1", "2.0.0-rc.9")
	})
	if allocs != 0 {
		t.Fatalf("Compare allocated %v times per call, want 0", allocs)
	}
}

// FuzzCompare checks that Compare is an ordering whatever the input: it is
// antisymmetric and transitive, ignores build metadata and puts invalid
// versions below valid ones.
func FuzzCompare(f *testing.F) {
	for i := 0; i+2 < len(ordered); i += 3 {
		f.Add(ordered[i], ordered[i+1], ordered[i+2])
	}
	f.Add("1.0.0+build-1", "1.0.0", "1.0.0-rc.1")
	f.Add("latest", "1.2", "v1.0.0")
	f.Add("1.0.0-beta.-a", "1.0.0-beta.999", "1.0.0-beta.a")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, ba := Compare(a, b), Compare(b, a)
		if ab != -ba || ab < -1 || ab > 1 {
			t.Fatalf("Compare(%q, %q) = %d but Compare(%q, %q) = %d", a, b, ab, b, a, ba)
		}
		if Compare(a, a) != 0 {
			t.Fatalf("Compare(%q, %q) != 0", a, a)
		}
		bc, ac := Compare(b, c), Compare(a, c)
		if ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("not transitive: %q <= %q <= %q but Compare(%q, %q) = %d", a, b, c, a, c, ac)
		}
		if ab == 0 && bc == 0 && ac != 0 {
			t.Fatalf("equality not transitive: %q, %q, %q", a, b, c)
		}
		if IsValid(a) != IsValid(b) && (ab > 0) != IsValid(a) {
			t.Fatalf("Compare(%q, %q) = %d does not put the invalid version first", a, b, ab)
		}
		if IsValid(a) && !strings.Contains(a, "+") {
			if got := Compare(strings.TrimSpace(a)+"+build.1", a); got != 0 {
				t.Fatalf("build metadata changed precedence of %q: %d", a, got)
			}
		}
		if IsValid(a) && IsPrerelease(a) == IsStable(a) {
			t.Fatalf("%q is valid but IsPrerelease and IsStable agree", a)
		}
	})
}
