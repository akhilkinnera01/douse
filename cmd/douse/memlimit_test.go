package main

import (
	"bytes"
	"flag"
	"math"
	"os"
	"runtime/debug"
	"testing"
)

func TestResolveMemoryLimit(t *testing.T) {
	cases := []struct {
		name      string
		flagSet   bool
		mb        int64
		envSet    bool
		wantLimit int64
		wantApply bool
	}{
		{"default applies", false, defaultRunMemoryMB, false, defaultRunMemoryMB << 20, true},
		{"GOMEMLIMIT wins over default", false, defaultRunMemoryMB, true, 0, false},
		{"explicit flag wins over GOMEMLIMIT", true, 1024, true, 1024 << 20, true},
		{"zero disables", true, 0, false, math.MaxInt64, true},
		{"negative disables", true, -5, false, math.MaxInt64, true},
		{"largest value that fits", true, maxMemoryLimitMB, false, maxMemoryLimitMB << 20, true},
		{"value too large to fit disables", true, maxMemoryLimitMB + 1, false, math.MaxInt64, true},
		{"largest int64 disables", true, math.MaxInt64, false, math.MaxInt64, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limit, apply := resolveMemoryLimit(tc.flagSet, tc.mb, tc.envSet)
			if limit != tc.wantLimit || apply != tc.wantApply {
				t.Fatalf("resolveMemoryLimit(%v, %d, %v) = (%d, %v), want (%d, %v)",
					tc.flagSet, tc.mb, tc.envSet, limit, apply, tc.wantLimit, tc.wantApply)
			}
		})
	}
}

// TestApplyMemoryLimit checks the soft limit the process is left with after
// applyMemoryLimit. The runtime reads GOMEMLIMIT once, at startup, so each
// case first sets the limit the runtime would have taken from it.
func TestApplyMemoryLimit(t *testing.T) {
	orig := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(orig) })
	if env, ok := os.LookupEnv("GOMEMLIMIT"); ok {
		t.Cleanup(func() { os.Setenv("GOMEMLIMIT", env) })
	} else {
		t.Cleanup(func() { os.Unsetenv("GOMEMLIMIT") })
	}

	env := func(s string) *string { return &s }
	const gib = 1 << 30
	cases := []struct {
		name    string
		args    []string
		env     *string // nil leaves GOMEMLIMIT out of the environment
		startup int64   // the limit the runtime took from GOMEMLIMIT
		want    int64
		warns   bool
	}{
		{"no flag and no GOMEMLIMIT", nil, nil, math.MaxInt64, defaultRunMemoryMB << 20, false},
		{"flag 100", []string{"--max-memory-mb=100"}, nil, math.MaxInt64, 100 << 20, false},
		{"flag 0 disables", []string{"--max-memory-mb=0"}, nil, math.MaxInt64, math.MaxInt64, false},
		{"flag -5 disables", []string{"--max-memory-mb=-5"}, nil, math.MaxInt64, math.MaxInt64, false},
		{"largest flag that fits", []string{"--max-memory-mb=8796093022207"}, nil, math.MaxInt64, maxMemoryLimitMB << 20, false},
		// 2^44 MiB used to wrap around to a limit of 0 bytes and 2^44+1 MiB
		// to 1 MiB; 9000000000000 MiB wrapped to a negative limit, which
		// the runtime ignores.
		{"flag 2^44 disables", []string{"--max-memory-mb=17592186044416"}, nil, math.MaxInt64, math.MaxInt64, true},
		{"flag 2^44+1 disables", []string{"--max-memory-mb=17592186044417"}, nil, math.MaxInt64, math.MaxInt64, true},
		{"flag 9000000000000 disables over GOMEMLIMIT", []string{"--max-memory-mb=9000000000000"}, env("1GiB"), gib, math.MaxInt64, true},
		{"empty GOMEMLIMIT counts as unset", nil, env(""), math.MaxInt64, defaultRunMemoryMB << 20, false},
		{"GOMEMLIMIT wins over the default", nil, env("1GiB"), gib, gib, false},
		{"flag 100 wins over GOMEMLIMIT", []string{"--max-memory-mb=100"}, env("1GiB"), gib, 100 << 20, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env == nil {
				os.Unsetenv("GOMEMLIMIT")
			} else {
				os.Setenv("GOMEMLIMIT", *tc.env)
			}
			debug.SetMemoryLimit(tc.startup)
			fs := flag.NewFlagSet("run", flag.ContinueOnError)
			mb := fs.Int64("max-memory-mb", defaultRunMemoryMB, "")
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			applyMemoryLimit(fs, *mb, &stderr)
			if got := debug.SetMemoryLimit(-1); got != tc.want {
				t.Fatalf("limit = %d, want %d", got, tc.want)
			}
			if warned := stderr.Len() > 0; warned != tc.warns {
				t.Fatalf("warned = %v (%q), want %v", warned, stderr.String(), tc.warns)
			}
		})
	}
}
