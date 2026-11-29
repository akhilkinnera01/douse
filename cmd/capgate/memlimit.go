package main

import (
	"flag"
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

// resolveMemoryLimit decides which soft memory limit to apply, in bytes. An
// explicit --max-memory-mb wins; otherwise a GOMEMLIMIT already set in the
// environment is left to the runtime; otherwise the flag's default applies.
// A value of zero or less disables the limit.
func resolveMemoryLimit(flagSet bool, mb int64, envSet bool) (limit int64, apply bool) {
	if !flagSet && envSet {
		return 0, false
	}
	if mb <= 0 {
		return math.MaxInt64, true
	}
	return mb << 20, true
}

func applyMemoryLimit(fs *flag.FlagSet, mb int64) {
	flagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-memory-mb" {
			flagSet = true
		}
	})
	_, envSet := os.LookupEnv("GOMEMLIMIT")
	if limit, apply := resolveMemoryLimit(flagSet, mb, envSet); apply {
		debug.SetMemoryLimit(limit)
	}
}
