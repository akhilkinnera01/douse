// Command fakecosign stands in for cosign in the installer tests. Its version
// command reports the version in FAKE_COSIGN_VERSION (v3.1.5 when unset) the
// way cosign does. Any other command appends one JSON line to the file named
// by FAKE_COSIGN_LOG, with its arguments and the contents of the files given
// to --bundle and as the blob, and then exits with the status in
// FAKE_COSIGN_EXIT.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
)

type call struct {
	Args   []string `json:"args"`
	Bundle string   `json:"bundle"`
	Blob   string   `json:"blob"`
}

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "version" {
		printVersion()
		return
	}
	c := call{Args: args}
	for i, arg := range args {
		if arg == "--bundle" && i+1 < len(args) {
			c.Bundle = readFile(args[i+1])
		}
	}
	if len(args) > 0 {
		c.Blob = readFile(args[len(args)-1])
	}
	if path := os.Getenv("FAKE_COSIGN_LOG"); path != "" {
		line, err := json.Marshal(c)
		if err != nil {
			fail(err)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fail(err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			fail(err)
		}
		if err := f.Close(); err != nil {
			fail(err)
		}
	}
	code, _ := strconv.Atoi(os.Getenv("FAKE_COSIGN_EXIT"))
	if code != 0 {
		fmt.Fprintln(os.Stderr, "Error: none of the expected identities matched what was in the certificate")
	}
	os.Exit(code)
}

// printVersion prints what "cosign version" prints after its banner.
func printVersion() {
	version := os.Getenv("FAKE_COSIGN_VERSION")
	if version == "" {
		version = "v3.1.5"
	}
	fmt.Print("cosign: A tool for Container Signing, Verification and Storage in an OCI registry.\n\n")
	fmt.Printf("GitVersion:    %s\n", version)
	fmt.Print("GitCommit:     unknown\nGitTreeState:  clean\nBuildDate:     unknown\n")
	fmt.Printf("GoVersion:     %s\nCompiler:      %s\nPlatform:      %s/%s\n", runtime.Version(), runtime.Compiler, runtime.GOOS, runtime.GOARCH)
}

func readFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	return string(data)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fakecosign:", err)
	os.Exit(3)
}
