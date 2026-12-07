//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func timevalToMs(tv syscall.Timeval) float64 {
	return roundDurationMs(time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond)
}

func populateOSRunResources(res *RunResources) {
	if res == nil {
		return
	}
	var selfRU syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &selfRU); err == nil {
		res.DouseUserCPUMs = timevalToMs(selfRU.Utime)
		res.DouseSystemCPUMs = timevalToMs(selfRU.Stime)
		res.DouseMaxRSSBytes = selfRU.Maxrss * 1024
	}
	var childRU syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &childRU); err == nil {
		res.ChildrenUserCPUMs = timevalToMs(childRU.Utime)
		res.ChildrenSystemCPUMs = timevalToMs(childRU.Stime)
		res.ChildrenMaxRSSBytes = childRU.Maxrss * 1024
	}
	// Prefer exact kernel VmHWM from /proc/self/status when available.
	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil && kb > 0 {
						res.DouseMaxRSSBytes = kb * 1024
					}
				}
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/self/io"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				continue
			}
			switch strings.TrimSpace(k) {
			case "rchar":
				res.DouseIORCharBytes = val
			case "wchar":
				res.DouseIOWCharBytes = val
			case "syscr":
				res.DouseIOSysCR = val
			case "syscw":
				res.DouseIOSysCW = val
			case "read_bytes":
				res.DouseIOReadBytes = val
			case "write_bytes":
				res.DouseIOWriteBytes = val
			}
		}
	}
}
