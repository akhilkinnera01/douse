//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type measuredUsage struct {
	WallMs        float64 `json:"wall_ms"`
	ExitCode      int     `json:"exit_code"`
	UserCPUMs     float64 `json:"user_cpu_ms"`
	SystemCPUMs   float64 `json:"system_cpu_ms"`
	MaxRSSBytes   int64   `json:"max_rss_bytes"`
	InBlocks      int64   `json:"in_blocks"`
	OutBlocks     int64   `json:"out_blocks"`
	MinorFaults   int64   `json:"minor_faults"`
	MajorFaults   int64   `json:"major_faults"`
	VoluntaryCS   int64   `json:"voluntary_ctx_switches"`
	InvoluntaryCS int64   `json:"involuntary_ctx_switches"`
}

func roundMs(d time.Duration) float64 {
	return math.Round(float64(d.Nanoseconds())/1e3) / 1e3
}

func tvMs(tv syscall.Timeval) float64 {
	return roundMs(time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond)
}

func main() {
	outPath := flag.String("out", "", "path to write JSON resource usage summary")
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: measure_cmd -out <file> -- <cmd> [args...]")
		os.Exit(2)
	}
	if args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: measure_cmd -out <file> -- <cmd> [args...]")
		os.Exit(2)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			fmt.Fprintf(os.Stderr, "measure_cmd: %v\n", err)
			os.Exit(2)
		}
	}

	res := measuredUsage{
		WallMs:   roundMs(elapsed),
		ExitCode: exitCode,
	}
	if cmd.ProcessState != nil {
		res.UserCPUMs = roundMs(cmd.ProcessState.UserTime())
		res.SystemCPUMs = roundMs(cmd.ProcessState.SystemTime())
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			res.UserCPUMs = tvMs(ru.Utime)
			res.SystemCPUMs = tvMs(ru.Stime)
			res.MaxRSSBytes = ru.Maxrss * 1024
			res.InBlocks = ru.Inblock
			res.OutBlocks = ru.Oublock
			res.MinorFaults = ru.Minflt
			res.MajorFaults = ru.Majflt
			res.VoluntaryCS = ru.Nvcsw
			res.InvoluntaryCS = ru.Nivcsw
		}
	}
	if *outPath != "" {
		raw, _ := json.Marshal(res)
		if wErr := os.WriteFile(*outPath, raw, 0o600); wErr != nil {
			fmt.Fprintf(os.Stderr, "measure_cmd: write %s: %v\n", *outPath, wErr)
			os.Exit(2)
		}
	}
	os.Exit(exitCode)
}
