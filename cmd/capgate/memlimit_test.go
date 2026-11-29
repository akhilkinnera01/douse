package main

import (
	"math"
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
