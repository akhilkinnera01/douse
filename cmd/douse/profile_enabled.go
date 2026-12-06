//go:build profile

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
)

func startOptionalProfile() func() {
	dir := os.Getenv("DOUSE_PROFILE_DIR")
	if dir == "" {
		return func() {}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	runtime.SetBlockProfileRate(1)
	runtime.SetMutexProfileFraction(1)

	var cpuFile *os.File
	if f, err := os.Create(filepath.Join(dir, "cpu.pprof")); err == nil {
		if err := pprof.StartCPUProfile(f); err == nil {
			cpuFile = f
		} else {
			_ = f.Close()
		}
	}

	return func() {
		if cpuFile != nil {
			pprof.StopCPUProfile()
			_ = cpuFile.Close()
		}
		runtime.GC()
		for _, spec := range []struct {
			file string
			name string
		}{
			{"heap.pprof", "heap"},
			{"allocs.pprof", "allocs"},
			{"block.pprof", "block"},
			{"mutex.pprof", "mutex"},
		} {
			if f, err := os.Create(filepath.Join(dir, spec.file)); err == nil {
				if p := pprof.Lookup(spec.name); p != nil {
					_ = p.WriteTo(f, 0)
				}
				_ = f.Close()
			}
		}
	}
}
