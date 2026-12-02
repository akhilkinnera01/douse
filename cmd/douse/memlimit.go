package main

import (
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"runtime/debug"
)

// Default soft heap limits. A cold `capgate run` of a typical app tree peaked
// near 1 GiB RSS with no limit set, because the Go collector lets the heap
// grow to twice its live size. The proxy server gets more headroom for
// concurrent clients; the Docker image sets GOMEMLIMIT=384MiB on its own.
const (
	defaultRunMemoryMB   = 384
	defaultStartMemoryMB = 512
)

// maxMemoryLimitMB is the largest --max-memory-mb whose size in bytes fits in
// an int64.
const maxMemoryLimitMB = math.MaxInt64 >> 20

// resolveMemoryLimit decides which soft memory limit to apply, in bytes. An
// explicit --max-memory-mb wins; otherwise a GOMEMLIMIT already set in the
// environment is left to the runtime; otherwise the flag's default applies.
// A value of zero or less disables the limit, and so does a value above
// maxMemoryLimitMB: its size in bytes would wrap around to a negative limit,
// which the runtime ignores, or to a tiny one that keeps the collector
// running nonstop.
func resolveMemoryLimit(flagSet bool, mb int64, envSet bool) (limit int64, apply bool) {
	if !flagSet && envSet {
		return 0, false
	}
	if mb <= 0 || mb > maxMemoryLimitMB {
		return math.MaxInt64, true
	}
	return mb << 20, true
}

// applyMemoryLimit sets the soft memory limit for start and run, and warns on
// stderr when --max-memory-mb is too large to be a limit. GOMEMLIMIT counts as
// set only when it is not empty, because the runtime treats an empty value as
// no limit at all; the default then applies as if it were unset.
func applyMemoryLimit(fs *flag.FlagSet, mb int64, stderr io.Writer) {
	flagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-memory-mb" {
			flagSet = true
		}
	})
	if mb > maxMemoryLimitMB {
		fmt.Fprintf(stderr, "capgate: --max-memory-mb %d is above the largest possible limit (%d); running without a soft memory limit\n", mb, int64(maxMemoryLimitMB))
	}
	envSet := os.Getenv("GOMEMLIMIT") != ""
	if limit, apply := resolveMemoryLimit(flagSet, mb, envSet); apply {
		debug.SetMemoryLimit(limit)
	}
}
