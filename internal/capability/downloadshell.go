package capability

import (
	"fmt"
	"path"
	"strings"
)

// Shell side of download-and-execute detection (see downloadexec.go). These
// checks read the command lines of install hooks and of child_process calls
// whose command is static text in the source.
//
// The parser is deliberately rough: quotes are dropped rather than honored,
// so `sh -c "curl x | sh"` reads as the pipeline it runs, and `$(...)`,
// `<(...)` and backtick substitutions stay whole as single words. A command
// matches only in one of these shapes:
//
//   - a downloader piped into an interpreter that reads its program from
//     stdin (curl ... | sh, wget -qO- ... | sudo bash -);
//   - a substitution holding a downloader in the place where a program goes:
//     the command word itself, the argument of eval, source or ".", the inline
//     code of sh -c or node -e, the script of an interpreter, or its stdin
//     (bash <(curl ...), sh -c "$(curl ...)", bash < <(curl ...));
//   - a file a downloader wrote that a later command runs as a script, either
//     through an interpreter or source, or directly when its name has a script
//     extension (curl -o i.sh ... && sh i.sh). A downloaded binary that is run
//     directly is not matched: that is how many packages install a prebuilt
//     tool, and the shell line cannot tell such a tool from a payload;
//   - PowerShell's Invoke-Expression together with a web download;
//   - a reverse shell (bash -i >& /dev/tcp/..., nc -e /bin/sh, socat exec:).
//
// Text that only mentions such a command, such as an echo of install
// instructions, is not a match, because the downloader is not what runs.

const maxShellScanBytes = 64 << 10

// downloaderMarkers are substrings without which no command line is worth
// parsing. They are checked first, so most commands cost one scan.
var downloaderMarkers = []string{
	"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
	"downloadstring", "downloadfile", "net.webclient", "start-bitstransfer",
	"certutil", "/dev/tcp/", "/dev/udp/", "nc ", "ncat", "netcat", "socat",
}

func mentionsDownloader(lower string) bool {
	for _, m := range downloaderMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// shellDownloaders are commands whose output is something fetched over the
// network.
var shellDownloaders = map[string]bool{
	"curl": true, "wget": true, "iwr": true, "irm": true,
	"invoke-webrequest": true, "invoke-restmethod": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true,
	"certutil": true,
}

var posixShells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"ash": true, "mksh": true, "fish": true,
}

// isInterpreter reports whether a command runs a program it is given as
// inline text, a script file or stdin.
func isInterpreter(name string) bool {
	switch name {
	case "node", "nodejs", "bun", "deno", "perl", "ruby", "php", "pwsh", "powershell", "cmd":
		return true
	}
	return posixShells[name] || strings.HasPrefix(name, "python")
}

// shellCommandName reduces a command word to the program it names: the base
// name, without a Windows .exe suffix.
func shellCommandName(word string) string {
	w := strings.ReplaceAll(word, `\`, "/")
	w = path.Base(w)
	return strings.TrimSuffix(w, ".exe")
}

// parseShell splits a lowercased command line into pipelines, each a list of
// simple commands, each a list of words.
func parseShell(s string) [][][]string {
	var (
		out  [][][]string
		pipe [][]string
		cmd  []string
		word strings.Builder
	)
	endWord := func() {
		if word.Len() > 0 {
			cmd = append(cmd, word.String())
			word.Reset()
		}
	}
	endCmd := func() {
		endWord()
		pipe = append(pipe, cmd)
		cmd = nil
	}
	endPipe := func() {
		endCmd()
		out = append(out, pipe)
		pipe = nil
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '$', '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				end := shellParenEnd(s, i+1)
				word.WriteString(s[i:end])
				i = end - 1
				continue
			}
			word.WriteByte(c)
		case '`':
			end := len(s)
			if k := strings.IndexByte(s[i+1:], '`'); k >= 0 {
				end = i + 1 + k + 1
			}
			word.WriteString(s[i:end])
			i = end - 1
		case '"', '\'':
			// Quotes are dropped, not honored; see the comment at the top.
		case '\\':
			if i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '"' && s[i+1] != '\'' {
				word.WriteByte(s[i+1])
			}
			i++
		case ' ', '\t', '\r', '(', ')', '{', '}':
			endWord()
		case '\n', ';':
			endPipe()
		case '&':
			switch {
			case i+1 < len(s) && s[i+1] == '&':
				endPipe()
				i++
			case i+1 < len(s) && s[i+1] == '>', i > 0 && (s[i-1] == '>' || s[i-1] == '<'):
				word.WriteByte(c)
			default:
				endPipe()
			}
		case '|':
			switch {
			case i+1 < len(s) && s[i+1] == '|':
				endPipe()
				i++
			case i+1 < len(s) && s[i+1] == '&':
				endCmd()
				i++
			default:
				endCmd()
			}
		default:
			word.WriteByte(c)
		}
	}
	endPipe()
	return out
}

// shellParenEnd returns the index just past the ")" matching the "(" at open,
// or len(s) when it is not closed.
func shellParenEnd(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// shellCommandsQuoted splits a command line into simple commands of words,
// honoring quotes and keeping case. parseShell flattens the inline code of
// node -e; this recovers it so it can be analyzed as JavaScript.
func shellCommandsQuoted(s string) [][]string {
	if len(s) > maxShellScanBytes {
		s = s[:maxShellScanBytes]
	}
	var (
		out    [][]string
		cmd    []string
		word   strings.Builder
		inWord bool
	)
	endWord := func() {
		if inWord {
			cmd = append(cmd, word.String())
			word.Reset()
			inWord = false
		}
	}
	endCmd := func() {
		endWord()
		if len(cmd) > 0 {
			out = append(out, cmd)
		}
		cmd = nil
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'':
			inWord = true
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				end = len(s) - i - 1
			}
			word.WriteString(s[i+1 : i+1+end])
			i += end + 1
		case '"':
			inWord = true
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' && j+1 < len(s) && strings.IndexByte("\"\\$`\n", s[j+1]) >= 0 {
					j++
					if s[j] != '\n' {
						word.WriteByte(s[j])
					}
					continue
				}
				word.WriteByte(s[j])
			}
			i = j
		case '\\':
			inWord = true
			if i+1 < len(s) {
				i++
				if s[i] != '\n' {
					word.WriteByte(s[i])
				}
			}
		case ' ', '\t', '\r', '(', ')':
			endWord()
		case '\n', ';', '&', '|':
			endCmd()
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	endCmd()
	return out
}

// inlineNodeCode returns the code a command line runs with node -e (or
// nodejs or bun), with the shell's quoting undone. At most eight are
// returned.
func inlineNodeCode(cmd string) []string {
	lower := strings.ToLower(cmd)
	if !strings.Contains(lower, "node") && !strings.Contains(lower, "bun") {
		return nil
	}
	var out []string
	for _, words := range shellCommandsQuoted(cmd) {
		v, ok := shellViewOf(words)
		if !ok {
			continue
		}
		name := strings.ToLower(v.name)
		if name != "node" && name != "nodejs" && name != "bun" {
			continue
		}
		if p := interpreterProgram(name, v.args); p.kind == progInline {
			out = append(out, v.args[p.idx])
			if len(out) == 8 {
				break
			}
		}
	}
	return out
}

// shellView is one way to read a simple command: the program it starts and
// that program's arguments, with redirections taken out.
type shellView struct {
	name string   // program name (see shellCommandName)
	word string   // the command word as written
	args []string // arguments without redirections
	outs []string // files the command's stdout is redirected to
	ins  []string // what the command's stdin is redirected from
	dups []string // descriptor duplications such as 0>&1 or <&3
}

// shellViews reads a simple command, then the command inside it when it is
// a shell or cmd running inline code (sh -c "curl ...").
func shellViews(words []string) []shellView {
	var views []shellView
	for depth := 0; depth < 3 && len(words) > 0; depth++ {
		v, ok := shellViewOf(words)
		if !ok {
			break
		}
		views = append(views, v)
		if !posixShells[v.name] && v.name != "cmd" {
			break
		}
		p := interpreterProgram(v.name, v.args)
		if p.kind != progInline {
			break
		}
		words = v.args[p.idx:]
	}
	return views
}

func shellViewOf(words []string) (shellView, bool) {
	i := 0
	for i < len(words) {
		w := words[i]
		if isShellAssignment(w) {
			i++
			continue
		}
		if isRedirectWord(w) {
			if _, target := splitRedirect(w); target == "" {
				i++
			}
			i++
			continue
		}
		switch name := shellCommandName(w); name {
		case "sudo", "doas", "env", "nohup", "exec", "time", "setsid", "builtin", "busybox",
			"stdbuf", "nice", "ionice", "chronic", "timeout":
			i++
			for i < len(words) && (strings.HasPrefix(words[i], "-") || (name == "env" && isShellAssignment(words[i]))) {
				if prefixFlagTakesValue(name, words[i]) {
					i++
				}
				i++
			}
			if name == "timeout" {
				i++ // the duration
			}
			continue
		case "command":
			i++
			if i < len(words) && words[i] == "-v" {
				return shellView{}, false // looks a command up, runs nothing
			}
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				i++
			}
			continue
		default:
			v := shellView{name: name, word: w}
			rest := words[i+1:]
			for k := 0; k < len(rest); k++ {
				a := rest[k]
				if !isRedirectWord(a) {
					v.args = append(v.args, a)
					continue
				}
				op, target := splitRedirect(a)
				if target == "" && k+1 < len(rest) {
					k++
					target = rest[k]
				}
				switch {
				case strings.HasSuffix(op, "&") && isAllDigits(target):
					v.dups = append(v.dups, a)
				case strings.HasPrefix(op, "<"):
					v.ins = append(v.ins, target)
				default:
					v.outs = append(v.outs, target)
				}
			}
			return v, true
		}
	}
	return shellView{}, false
}

func prefixFlagTakesValue(cmd, flag string) bool {
	switch cmd {
	case "sudo", "doas":
		switch flag {
		case "-u", "-g", "-p", "-c", "-d", "-r", "-t", "-h":
			return true
		}
	case "env":
		return flag == "-u" || flag == "--unset" || flag == "-c" || flag == "--chdir"
	case "nice", "ionice":
		return flag == "-n" || flag == "-c"
	case "exec":
		return flag == "-a"
	case "timeout":
		return flag == "-s" || flag == "-k" || flag == "--signal" || flag == "--kill-after"
	}
	return false
}

func isShellAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := w[i]
		if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// redirectOps lists redirection operators, longest first.
var redirectOps = []string{"&>>", ">>", ">&", ">|", "<<<", "<<", "<&", "<>", "&>", ">", "<"}

// isRedirectWord reports whether w is a redirection such as >, 2>&1, <in or
// &>/dev/null. A process substitution (<(...), >(...)) is not.
func isRedirectWord(w string) bool {
	op, _ := splitRedirect(w)
	return op != ""
}

// splitRedirect splits a redirection word into its operator (with any
// leading descriptor number dropped) and the target written after it.
func splitRedirect(w string) (string, string) {
	i := 0
	for i < len(w) && w[i] >= '0' && w[i] <= '9' {
		i++
	}
	rest := w[i:]
	if strings.HasPrefix(rest, "<(") || strings.HasPrefix(rest, ">(") {
		return "", ""
	}
	for _, op := range redirectOps {
		if strings.HasPrefix(rest, op) {
			return op, rest[len(op):]
		}
	}
	return "", ""
}

// Where an interpreter takes its program from.
const (
	progNone = iota
	progStdin
	progInline
	progFile
)

type programSource struct {
	kind int
	idx  int // index into the arguments of the inline code or script, or -1
}

// interpreterProgram works out where an interpreter invocation takes its
// program from.
func interpreterProgram(name string, args []string) programSource {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-":
			return programSource{progStdin, i}
		case a == "--":
			if i+1 < len(args) && !posixShells[name] {
				return programSource{progFile, i + 1}
			}
			return programSource{progStdin, -1}
		case isInlineCodeFlag(name, a):
			if i+1 < len(args) {
				return programSource{progInline, i + 1}
			}
			return programSource{progNone, -1}
		case posixShells[name] && a == "-s":
			return programSource{progStdin, -1}
		case isScriptFlag(name, a):
			if i+1 < len(args) {
				if args[i+1] == "-" {
					return programSource{progStdin, i + 1}
				}
				return programSource{progFile, i + 1}
			}
			return programSource{progNone, -1}
		case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") || (name == "cmd" && strings.HasPrefix(a, "/")):
			if interpreterFlagTakesValue(name, a) {
				i++
			}
		case (name == "deno" || name == "bun") && a == "eval":
			if i+1 < len(args) {
				return programSource{progInline, i + 1}
			}
			return programSource{progNone, -1}
		case (name == "deno" || name == "bun") && (a == "run" || a == "x"):
		default:
			return programSource{progFile, i}
		}
	}
	if name == "deno" {
		return programSource{progNone, -1}
	}
	return programSource{progStdin, -1}
}

// isInlineCodeFlag reports whether flag makes the interpreter run the next
// argument as code.
func isInlineCodeFlag(name, flag string) bool {
	if posixShells[name] {
		return isShortCluster(flag) && strings.ContainsRune(flag, 'c')
	}
	switch {
	case name == "node" || name == "nodejs" || name == "bun" || name == "deno":
		return flag == "--eval" || flag == "--print" || (isShortCluster(flag) && strings.ContainsAny(flag, "ep"))
	case strings.HasPrefix(name, "python"):
		return flag == "-c"
	case name == "perl":
		return isShortCluster(flag) && strings.ContainsRune(flag, 'e')
	case name == "ruby":
		return isShortCluster(flag) && strings.ContainsRune(flag, 'e')
	case name == "php":
		return flag == "-r"
	case name == "pwsh" || name == "powershell":
		return flag == "-c" || flag == "-e" || flag == "-ec" || strings.HasPrefix(flag, "-command") || strings.HasPrefix(flag, "-encodedcommand")
	case name == "cmd":
		return flag == "/c" || flag == "/k" || flag == "/r"
	}
	return false
}

// isScriptFlag reports whether flag names the script (or module) to run in
// the next argument.
func isScriptFlag(name, flag string) bool {
	switch {
	case name == "pwsh" || name == "powershell":
		return flag == "-f" || strings.HasPrefix(flag, "-file")
	case strings.HasPrefix(name, "python"):
		return flag == "-m"
	}
	return false
}

func interpreterFlagTakesValue(name, flag string) bool {
	switch {
	case posixShells[name]:
		return flag == "-o" || flag == "+o"
	case name == "node" || name == "nodejs" || name == "bun":
		switch flag {
		case "-r", "--require", "--import", "--loader", "--experimental-loader", "--conditions", "--env-file", "--title":
			return true
		}
	case strings.HasPrefix(name, "python"):
		return flag == "-w" || flag == "-x"
	case name == "pwsh" || name == "powershell":
		for _, p := range []string{"-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-workingdirectory", "-wd", "-outputformat", "-inputformat", "-configurationname", "-version"} {
			if flag == p {
				return true
			}
		}
	}
	return false
}

func isShortCluster(flag string) bool {
	if len(flag) < 2 || flag[0] != '-' || flag[1] == '-' {
		return false
	}
	for i := 1; i < len(flag); i++ {
		c := flag[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

// readsProgramFromStdin reports whether the view runs code it reads on stdin.
func (v shellView) readsProgramFromStdin() bool {
	switch v.name {
	case "source", ".":
		return len(v.args) > 0 && (v.args[0] == "/dev/stdin" || v.args[0] == "-")
	case "iex", "invoke-expression":
		return true
	}
	if !isInterpreter(v.name) {
		return false
	}
	return interpreterProgram(v.name, v.args).kind == progStdin
}

// downloaderIn returns the downloader a command (or the command inside it)
// starts, if any.
func downloaderIn(views []shellView) string {
	for _, v := range views {
		if shellDownloaders[v.name] {
			return v.name
		}
	}
	return ""
}

// substDownloader returns the downloader a substitution word runs, if the
// word is a whole $(...), <(...) or backtick substitution.
func substDownloader(word string, depth int) string {
	var inner string
	switch {
	case (strings.HasPrefix(word, "$(") || strings.HasPrefix(word, "<(")) && strings.HasSuffix(word, ")"):
		inner = word[2 : len(word)-1]
	case len(word) >= 2 && word[0] == '`' && word[len(word)-1] == '`':
		inner = word[1 : len(word)-1]
	default:
		return ""
	}
	if depth > 3 {
		return ""
	}
	for _, pipe := range parseShell(inner) {
		for _, cmd := range pipe {
			views := shellViews(cmd)
			if dl := downloaderIn(views); dl != "" {
				return dl
			}
			for _, v := range views {
				if dl := substDownloader(v.word, depth+1); dl != "" {
					return dl
				}
			}
		}
	}
	return ""
}

// downloadOutputs returns the base names of the files a downloader command
// writes. The command is lowercased, so curl's -o FILE and -O (name the file
// after the URL) read the same, as do wget's -O FILE and -o LOGFILE; each is
// read as the more common use in install scripts.
func downloadOutputs(v shellView) []string {
	var files []string
	add := func(f string) {
		if i := strings.Index(f, "://"); i >= 0 {
			f = f[i+3:]
			if q := strings.IndexAny(f, "?#"); q >= 0 {
				f = f[:q]
			}
			if j := strings.IndexByte(f, '/'); j < 0 || j == len(f)-1 {
				return
			}
		}
		if f != "" && f != "-" && !strings.HasPrefix(f, "/dev/") {
			files = append(files, path.Base(strings.ReplaceAll(f, `\`, "/")))
		}
	}
	urlArg := func() string {
		for _, a := range v.args {
			if strings.Contains(a, "://") {
				return a
			}
		}
		return ""
	}
	switch v.name {
	case "curl":
		for i := 0; i < len(v.args); i++ {
			a := v.args[i]
			switch {
			case a == "-o" || a == "--output" || (isShortCluster(a) && strings.HasSuffix(a, "o")):
				// -o FILE, or -O followed by the URL, whose base name is the
				// file -O writes.
				if i+1 < len(v.args) && !strings.HasPrefix(v.args[i+1], "-") {
					add(v.args[i+1])
					i++
				} else {
					add(urlArg())
				}
			case strings.HasPrefix(a, "--output="):
				add(strings.TrimPrefix(a, "--output="))
			case a == "--remote-name" || a == "--remote-name-all" || (isShortCluster(a) && strings.ContainsRune(a, 'o')):
				add(urlArg())
			}
		}
	case "wget":
		named := false
		for i := 0; i < len(v.args); i++ {
			a := v.args[i]
			switch {
			case a == "--output-document" || (isShortCluster(a) && strings.HasSuffix(a, "o")):
				named = true
				if i+1 < len(v.args) {
					add(v.args[i+1])
					i++
				}
			case strings.HasPrefix(a, "--output-document="):
				named = true
				add(strings.TrimPrefix(a, "--output-document="))
			case len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'o'):
				named = true // -qO- or -Ofile
				add(a[strings.IndexByte(a, 'o')+1:])
			}
		}
		if !named {
			add(urlArg())
		}
	case "iwr", "irm", "invoke-webrequest", "invoke-restmethod":
		for i := 0; i+1 < len(v.args); i++ {
			if strings.HasPrefix(v.args[i], "-outf") {
				add(v.args[i+1])
			}
		}
	case "certutil":
		cache := false
		last := ""
		for _, a := range v.args {
			if a == "-urlcache" {
				cache = true
			} else if !strings.HasPrefix(a, "-") && !strings.Contains(a, "://") {
				last = a
			}
		}
		if cache {
			add(last)
		}
	}
	for _, o := range v.outs {
		add(o)
	}
	return files
}

var scriptExtensions = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".js": true, ".mjs": true, ".cjs": true,
	".py": true, ".pl": true, ".rb": true, ".php": true, ".ps1": true, ".bat": true,
	".cmd": true, ".vbs": true,
}

// matchShellDownloadExec reports whether a shell command line runs code it
// downloads, and how.
func matchShellDownloadExec(cmd string) (string, bool) {
	if len(cmd) > maxShellScanBytes {
		cmd = cmd[:maxShellScanBytes]
	}
	s := strings.ToLower(cmd)
	if !mentionsDownloader(s) {
		return "", false
	}
	if reason, ok := matchPowerShellDownloadExec(s); ok {
		return reason, true
	}
	devSocket := strings.Contains(s, "/dev/tcp/") || strings.Contains(s, "/dev/udp/")
	if devSocket && (strings.Contains(s, "0>&1") || strings.Contains(s, "0<&")) {
		return "opens a reverse shell over /dev/tcp", true
	}

	downloaded := map[string]string{} // file base name -> downloader that wrote it
	for _, pipe := range parseShell(s) {
		views := make([][]shellView, len(pipe))
		for i, words := range pipe {
			views[i] = shellViews(words)
		}
		interactive, netcat := false, ""
		for i, vs := range views {
			for _, v := range vs {
				if reason, ok := matchShellViewDownloadExec(v, devSocket, downloaded); ok {
					return reason, true
				}
				if posixShells[v.name] && containsWord(v.args, "-i") {
					interactive = true
				}
				if v.name == "nc" || v.name == "ncat" || v.name == "netcat" || v.name == "socat" {
					netcat = v.name
				}
			}
			// A downloader whose output feeds a later command that runs
			// what it reads.
			if dl := downloaderIn(vs); dl != "" {
				for _, later := range views[i+1:] {
					for _, v := range later {
						if v.readsProgramFromStdin() {
							return fmt.Sprintf("pipes %s output into %s", dl, v.name), true
						}
					}
				}
			}
			for _, v := range vs {
				if shellDownloaders[v.name] {
					for _, f := range downloadOutputs(v) {
						downloaded[f] = v.name
					}
				}
			}
		}
		if interactive && netcat != "" {
			return fmt.Sprintf("opens a reverse shell through %s", netcat), true
		}
	}
	return "", false
}

// matchShellViewDownloadExec checks one command: substitutions in program
// positions, a run of a downloaded script, and reverse shells.
func matchShellViewDownloadExec(v shellView, devSocket bool, downloaded map[string]string) (string, bool) {
	if dl := substDownloader(v.word, 0); dl != "" {
		return fmt.Sprintf("runs the output of %s as a command", dl), true
	}
	switch v.name {
	case "eval", "source", ".":
		if len(v.args) > 0 {
			if dl := substDownloader(v.args[0], 0); dl != "" {
				return fmt.Sprintf("passes %s output to %s", dl, v.name), true
			}
			if dl, ok := downloaded[path.Base(v.args[0])]; ok && v.name != "eval" {
				return fmt.Sprintf("downloads %s with %s and runs it with %s", path.Base(v.args[0]), dl, v.name), true
			}
		}
		return "", false
	case "nc", "ncat", "netcat":
		hasExec, hasShell := false, false
		for _, a := range v.args {
			switch a {
			case "-e", "-c", "--exec", "--sh-exec", "--lua-exec":
				hasExec = true
			}
			if n := shellCommandName(a); posixShells[n] || n == "cmd" || n == "powershell" || n == "pwsh" {
				hasShell = true
			}
		}
		if hasExec && hasShell {
			return fmt.Sprintf("opens a reverse shell through %s", v.name), true
		}
		return "", false
	case "socat":
		for _, a := range v.args {
			if strings.HasPrefix(a, "exec:") || strings.HasPrefix(a, "system:") || strings.Contains(a, ",exec:") {
				return "opens a reverse shell through socat", true
			}
		}
		return "", false
	}
	if base := shellCommandName(v.word); scriptExtensions[path.Ext(base)] {
		if dl, ok := downloaded[base]; ok {
			return fmt.Sprintf("downloads %s with %s and runs it", base, dl), true
		}
	}
	if !isInterpreter(v.name) {
		return "", false
	}
	p := interpreterProgram(v.name, v.args)
	if p.kind == progInline || p.kind == progFile {
		if dl := substDownloader(v.args[p.idx], 0); dl != "" {
			return fmt.Sprintf("runs %s output with %s", dl, v.name), true
		}
	}
	if p.kind == progFile {
		if dl, ok := downloaded[path.Base(v.args[p.idx])]; ok {
			return fmt.Sprintf("downloads %s with %s and runs it with %s", path.Base(v.args[p.idx]), dl, v.name), true
		}
	}
	if p.kind == progStdin {
		for _, in := range v.ins {
			if dl := substDownloader(in, 0); dl != "" {
				return fmt.Sprintf("feeds %s output to %s", dl, v.name), true
			}
			if devSocket && (strings.HasPrefix(in, "/dev/tcp/") || strings.HasPrefix(in, "/dev/udp/")) {
				return fmt.Sprintf("runs %s on a network socket", v.name), true
			}
		}
		if devSocket {
			for _, d := range v.dups {
				if op, _ := splitRedirect(d); op == "<&" {
					return fmt.Sprintf("runs %s on a network socket", v.name), true
				}
			}
		}
	}
	return "", false
}

func containsWord(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

// matchPowerShellDownloadExec matches PowerShell's Invoke-Expression (or a
// script block built from text) in the same command as a web download.
func matchPowerShellDownloadExec(s string) (string, bool) {
	runs := hasShellWord(s, "iex") || strings.Contains(s, "invoke-expression") || strings.Contains(s, "scriptblock]::create")
	if !runs {
		return "", false
	}
	if strings.Contains(s, "downloadstring") || strings.Contains(s, "net.webclient") ||
		strings.Contains(s, "invoke-webrequest") || strings.Contains(s, "invoke-restmethod") ||
		hasShellWord(s, "iwr") || hasShellWord(s, "irm") || hasShellWord(s, "curl") || hasShellWord(s, "wget") {
		return "runs a downloaded PowerShell script with Invoke-Expression", true
	}
	return "", false
}

// hasShellWord reports whether w occurs in s as a whole word.
func hasShellWord(s, w string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], w)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(w)
		if (start == 0 || !isShellWordByte(s[start-1])) && (end == len(s) || !isShellWordByte(s[end])) {
			return true
		}
		i = start + 1
	}
}

func isShellWordByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
