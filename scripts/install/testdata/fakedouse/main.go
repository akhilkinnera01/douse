// Command fakedouse stands in for douse in the installer tests. Like douse, it
// answers "version" with "douse <version>"; linker flags (-X) choose the name,
// the version and the exit status it reports. "wait" keeps it running until
// its standard input closes, so a test can replace it while it runs.
package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
)

var (
	name     = "douse"
	version  = "v0.0.0"
	exitCode = "0"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "fakedouse: expected one argument")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("%s %s\n", name, version)
		code, err := strconv.Atoi(exitCode)
		if err != nil {
			code = 2
		}
		os.Exit(code)
	case "wait":
		fmt.Println("waiting")
		_, _ = io.Copy(io.Discard, os.Stdin)
	default:
		fmt.Fprintf(os.Stderr, "fakedouse: unknown argument %q\n", os.Args[1])
		os.Exit(2)
	}
}
