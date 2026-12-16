// Package hints formats copyable commands for the CLI and local proxy.
package hints

import (
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

var simpleArg = regexp.MustCompile("^[-a-zA-Z0-9_./@+]+$")

// Approve pins the reviewed digest when known. Quote scoped package
// names on PowerShell, where a leading @ can introduce splatting.
func Approve(pkgVer, digest, dataDir string) string {
	if !printable(pkgVer) || strings.HasPrefix(pkgVer, "-") {
		return ""
	}
	if !simpleArg.MatchString(pkgVer) || runtime.GOOS == "windows" && strings.HasPrefix(pkgVer, "@") {
		pkgVer = literal(pkgVer)
	}
	cmd := "douse approve " + pkgVer
	if digest != "" {
		if !simpleArg.MatchString(digest) {
			return ""
		}
		cmd += " --sha512 " + digest
	}
	return InStore(cmd, dataDir)
}

// InStore points a command at the resolved store, even when the user
// runs it from another directory. Never render a partial or multiline
// command for a path that cannot safely be displayed.
func InStore(command, dataDir string) string {
	if !printable(dataDir) {
		return ""
	}
	return command + " --data-dir " + literal(dataDir)
}

func printable(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r) && !unicode.Is(unicode.Zs, r)
	}) < 0
}

// literal quotes a single argument for POSIX shells or, on Windows,
// PowerShell. Single quotes keep spaces, backslashes and $ literal.
func literal(s string) string {
	if runtime.GOOS == "windows" {
		// PowerShell also treats typographic single quotes as delimiters.
		return "'" + strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛").Replace(s) + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
