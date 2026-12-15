package proxy

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/model"
)

const (
	// maxManifestDiffs bounds the differences a delta lists of each kind;
	// it counts the rest.
	maxManifestDiffs = 20
	// maxManifestDiffBytes bounds a difference's field name and each value
	// it quotes.
	maxManifestDiffBytes = 200
)

// reconcileRegistryManifest compares what the registry's manifest for a
// version (versionMeta.manifest) tells npm to install with the package.json
// in the version's tarball, which is what douse analyzed, and records the
// differences in delta.
//
// npm resolves dependencies, runs install scripts and links executables
// from the registry's manifest. It reads the tarball's package.json only for
// the install scripts that the manifest's hasInstallScript flag sends it to.
// A publisher can send the registry a manifest that differs from the one it
// packs, so a tarball douse clears could still have npm fetch or run what
// the tarball never declares.
//
// Conflicts are what the registry adds: a dependency the tarball does not
// declare, or declares with another spec or as an optional peer npm does not
// install on its own; an install script the tarball does not have; a
// hasInstallScript flag that no install script or binding.gyp explains; a
// bin target the tarball does not declare, which npm makes executable
// although douse never followed it; and values npm reads differently than
// douse can compare. Drift is the rest: what the tarball declares and the
// registry leaves out, which npm then skips, and a declared target linked
// under another name. The rewrites npm publish makes on the way to the
// registry are neither.
//
// A manifest that declares no install field has nothing to compare, and the
// tarball side of a fingerprint built without one is read as declaring
// nothing, so every dependency the registry names conflicts.
func reconcileRegistryManifest(delta *model.DeltaReport, registry string, next *model.Fingerprint) {
	if registry == "" {
		return
	}
	var d manifestDiffer
	d.compare(registry, next)
	delta.ManifestConflicts, delta.ManifestConflictsOmitted = capManifestDiffs(d.conflicts, d.conflictsOmitted)
	delta.ManifestDrift, delta.ManifestDriftOmitted = capManifestDiffs(d.drift, 0)
}

type manifestDiffer struct {
	conflicts, drift []model.ManifestDiff
	conflictsOmitted int
}

func (d *manifestDiffer) conflict(field, registry, tarball string) {
	d.conflicts = append(d.conflicts, model.ManifestDiff{Field: field, Registry: registry, Tarball: tarball})
}

func (d *manifestDiffer) differ(field, registry, tarball string) {
	d.drift = append(d.drift, model.ManifestDiff{Field: field, Registry: registry, Tarball: tarball})
}

func (d *manifestDiffer) compare(registry string, next *model.Fingerprint) {
	r, err := parseRegistryManifest(registry)
	if err != nil {
		d.conflict("manifest", "unreadable", "")
		return
	}
	t := next.InstallManifest
	if t == nil {
		t = &model.InstallManifest{}
	}
	for field, value := range r.Invalid {
		d.conflict(field, value, "")
	}
	d.conflictsOmitted += r.InvalidOmitted
	d.compareDependencies(r, t)
	d.compareScripts(r, next)
	d.compareBin(r, t)
}

// manifestEdge is a dependency npm resolves from a manifest.
type manifestEdge struct {
	field string
	spec  string
	// optionalPeer marks a peer that peerDependenciesMeta makes optional,
	// which npm installs only when something else needs it.
	optionalPeer bool
}

// manifestEdges returns the dependencies npm resolves from a manifest. It
// loads them as arborist does, peers first, then dependencies, then
// optionalDependencies, and a later field replaces an earlier one's edge.
func manifestEdges(deps, optional, peers map[string]string, optionalPeers []string) map[string]manifestEdge {
	edges := make(map[string]manifestEdge, len(deps)+len(optional)+len(peers))
	for name, spec := range peers {
		edges[name] = manifestEdge{field: "peerDependencies", spec: spec, optionalPeer: slices.Contains(optionalPeers, name)}
	}
	for name, spec := range deps {
		edges[name] = manifestEdge{field: "dependencies", spec: spec}
	}
	for name, spec := range optional {
		edges[name] = manifestEdge{field: "optionalDependencies", spec: spec}
	}
	return edges
}

func (d *manifestDiffer) compareDependencies(r *registryManifest, t *model.InstallManifest) {
	re := manifestEdges(r.Dependencies, r.OptionalDependencies, r.PeerDependencies, r.OptionalPeers)
	te := manifestEdges(t.Dependencies, t.OptionalDependencies, t.PeerDependencies, t.OptionalPeers)
	for _, name := range sortedKeys(re) {
		reg := re[name]
		field := manifestField(reg.field, name)
		tar, ok := te[name]
		switch {
		case !ok:
			d.conflict(field, reg.spec, "")
		case !equivalentDependencySpecs(reg.spec, tar.spec):
			d.conflict(field, reg.spec, tar.spec)
		case tar.optionalPeer && !reg.optionalPeer:
			d.conflict(field, reg.spec, "optional peer "+tar.spec)
		case reg.optionalPeer && !tar.optionalPeer:
			d.differ(field, "optional peer "+reg.spec, tar.spec)
		}
	}
	if r.Fields&dependencyFields == 0 {
		return
	}
	for _, name := range sortedKeys(te) {
		if _, ok := re[name]; !ok {
			d.differ(manifestField(te[name].field, name), "", te[name].spec)
		}
	}
}

func (d *manifestDiffer) compareScripts(r *registryManifest, next *model.Fingerprint) {
	if r.Fields&fieldScripts != 0 {
		for _, hook := range installHooks {
			field := "scripts." + hook
			if _, invalid := r.Invalid[field]; invalid {
				continue
			}
			reg, tar := r.InstallScripts[hook], next.Scripts[hook]
			switch {
			case reg != "":
				if !sameInstallScript(reg, tar) && !(hook == "install" && publishedGypInstall(reg, next)) {
					d.conflict(field, reg, tar)
				}
			case strings.TrimSpace(tar) != "":
				d.differ(field, "", tar)
			}
		}
	}
	if r.Fields&fieldHasInstallScript != 0 {
		hooks := false
		for _, hook := range installHooks {
			if strings.TrimSpace(next.Scripts[hook]) != "" {
				hooks = true
			}
		}
		switch {
		case r.HasInstallScript && !hooks && !next.HasBindingGyp:
			d.conflict("hasInstallScript", "true", "")
		case !r.HasInstallScript && hooks:
			d.differ("hasInstallScript", "false", "true")
		}
	}
}

// npmScriptBinPrefix is the prefix npm publish strips from each script, as
// @npmcli/package-json's scriptpath step does with
// /^(\.[/\\])?node_modules[/\\].bin[\\/]/. Its "." matches one UTF-16 code
// unit other than a line terminator.
var npmScriptBinPrefix = regexp.MustCompile(`^(\.[/\\])?node_modules[/\\][^\n\r\x{2028}\x{2029}\x{10000}-\x{10FFFF}]bin[\\/]`)

// sameInstallScript reports whether npm publish turns the tarball's script
// into the registry's: it keeps it as written or strips the
// node_modules/.bin prefix.
func sameInstallScript(registry, tarball string) bool {
	return registry == tarball || registry == npmScriptBinPrefix.ReplaceAllString(tarball, "")
}

// publishedGypInstall reports whether npm publish added a registry install
// script itself: it adds "node-gyp rebuild" to a package whose root holds a
// .gyp file and that declares no install or preinstall script.
func publishedGypInstall(registry string, next *model.Fingerprint) bool {
	return registry == "node-gyp rebuild" && next.HasBindingGyp &&
		next.Scripts["install"] == "" && next.Scripts["preinstall"] == ""
}

func (d *manifestDiffer) compareBin(r *registryManifest, t *model.InstallManifest) {
	if r.Fields&fieldBin == 0 {
		return
	}
	targets := make(map[string]bool, len(t.Bin))
	for _, target := range t.Bin {
		targets[target] = true
	}
	for _, cmd := range sortedKeys(r.Bin) {
		target := r.Bin[cmd]
		field := manifestField("bin", cmd)
		switch {
		case t.Bin[cmd] == target:
		case len(t.Bin) == 0 && publishedBinDirEntry(t.BinDir, cmd, target):
		case targets[target]:
			d.differ(field, target, t.Bin[cmd])
		default:
			d.conflict(field, target, t.Bin[cmd])
		}
	}
	for _, cmd := range sortedKeys(t.Bin) {
		if _, ok := r.Bin[cmd]; !ok {
			d.differ(manifestField("bin", cmd), "", t.Bin[cmd])
		}
	}
}

// publishedBinDirEntry reports whether npm publish links target as cmd when
// it expands a directories.bin of dir for a package that declares no bin:
// it links each file under dir whose path there does not start with a dot,
// named after the file.
func publishedBinDirEntry(dir, cmd, target string) bool {
	rel := target
	switch dir {
	case "":
		return false
	case ".":
	default:
		var ok bool
		if rel, ok = strings.CutPrefix(target, dir+"/"); !ok {
			return false
		}
	}
	return rel != "" && !strings.HasPrefix(rel, ".") && cmd == binCommandName(jsBasename(rel))
}

// manifestField names a manifest entry the way package.json nests it, and
// quotes a name that holds anything but printable ASCII, clipped to fit
// maxManifestDiffBytes.
func manifestField(field, name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] <= ' ' || name[i] > '~' {
			return field + "." + quoteClipped(name, maxManifestDiffBytes-len(field)-1)
		}
	}
	return field + "." + name
}

// quoteClipped quotes s as strconv.QuoteToASCII does, keeping as much of it
// as fits in max bytes along with a "..." after the closing quote.
func quoteClipped(s string, max int) string {
	if q := strconv.QuoteToASCII(s); len(q) <= max {
		return q
	}
	b := []byte{'"'}
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		q := strconv.QuoteToASCII(s[i : i+size])
		if len(b)+len(q)-2+len(`"...`) > max {
			break
		}
		b = append(b, q[1:len(q)-1]...)
		i += size
	}
	return string(append(b, `"...`...))
}

// capManifestDiffs sorts differences by field, keeps the first
// maxManifestDiffs with names and values clipped to maxManifestDiffBytes,
// and counts the rest along with omitted.
func capManifestDiffs(diffs []model.ManifestDiff, omitted int) ([]model.ManifestDiff, int) {
	sort.SliceStable(diffs, func(i, j int) bool { return diffs[i].Field < diffs[j].Field })
	if len(diffs) > maxManifestDiffs {
		omitted += len(diffs) - maxManifestDiffs
		diffs = diffs[:maxManifestDiffs:maxManifestDiffs]
	}
	for i := range diffs {
		diffs[i].Field = clipManifestValue(diffs[i].Field)
		diffs[i].Registry = clipManifestValue(diffs[i].Registry)
		diffs[i].Tarball = clipManifestValue(diffs[i].Tarball)
	}
	return diffs, omitted
}

func clipManifestValue(s string) string {
	if len(s) <= maxManifestDiffBytes {
		return s
	}
	cut := maxManifestDiffBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// equivalentDependencySpecs reports whether two dependency specs make npm
// install the same thing: they are equal, or both name the same repository
// and committish on a host hosted-git-info knows, which npm fetches the same
// way whatever form names it. npm publish rewrites a hosted git spec in
// dependencies to hosted-git-info's preferred form, so user/repo reaches the
// registry as github:user/repo and https://github.com/user/repo as
// git+https://github.com/user/repo.git.
func equivalentDependencySpecs(a, b string) bool {
	if a == b {
		return true
	}
	ka, okA := hostedGitKey(a)
	kb, okB := hostedGitKey(b)
	return okA && okB && ka == kb
}

// gitHost is a git host that hosted-git-info recognizes.
type gitHost struct {
	domain  string
	schemes []string
	// repo reads the repository a URL on the host names from its path's
	// segments, and its committish from the path or else the fragment, as
	// the host's extract function in hosted-git-info does.
	repo func(segs []string, fragment string) (user, project, committish string, ok bool)
}

// gitHosts holds the hosts hosted-git-info recognizes, apart from gist,
// whose specs are compared as written.
var gitHosts = map[string]gitHost{
	"github": {
		domain:  "github.com",
		schemes: []string{"git", "http", "git+ssh", "git+https", "ssh", "https"},
		repo: func(segs []string, fragment string) (string, string, string, bool) {
			switch {
			case len(segs) == 2:
				return segs[0], segs[1], fragment, true
			case len(segs) >= 4 && segs[2] == "tree":
				// /user/project/tree/committish, the rest ignored.
				return segs[0], segs[1], segs[3], true
			}
			return "", "", "", false
		},
	},
	"gitlab": {
		domain:  "gitlab.com",
		schemes: []string{"git+ssh", "git+https", "ssh", "https"},
		repo: func(segs []string, fragment string) (string, string, string, bool) {
			// The project is the last segment and the user, a group with
			// any subgroups, the rest, unless the path names an archive or
			// a page under /-/.
			path := strings.Join(segs, "/")
			if len(segs) < 2 || strings.Contains(path, "/-/") || strings.Contains(path, "/archive.tar.gz") {
				return "", "", "", false
			}
			return strings.Join(segs[:len(segs)-1], "/"), segs[len(segs)-1], fragment, true
		},
	},
	"bitbucket": {
		domain:  "bitbucket.org",
		schemes: []string{"git+ssh", "git+https", "ssh", "https"},
		repo:    twoSegmentRepo("get"),
	},
	"sourcehut": {
		domain:  "git.sr.ht",
		schemes: []string{"git+ssh", "https"},
		repo:    twoSegmentRepo("archive"),
	},
}

// twoSegmentRepo reads a /user/project path, whatever follows it, unless
// the segment after the project is aux, which names an archive.
func twoSegmentRepo(aux string) func(segs []string, fragment string) (string, string, string, bool) {
	return func(segs []string, fragment string) (string, string, string, bool) {
		if len(segs) < 2 || len(segs) > 2 && segs[2] == aux {
			return "", "", "", false
		}
		return segs[0], segs[1], fragment, true
	}
}

// hostedGitKey identifies a git dependency on a host hosted-git-info knows
// by what npm fetches for it: the host, the repository and the committish.
// It reads the spec as hosted-git-info does, but only in the forms whose
// reading leaves nothing to chance: the GitHub shorthand (user/repo), a
// host shortcut (github:user/repo), a URL with no credentials or port, and
// the scp-style git@host:user/repo, made of letters, digits and the few
// punctuation marks that neither npm nor the URL parser it uses rewrites.
// Every other spec fails, and is compared as written.
func hostedGitKey(spec string) (string, bool) {
	for i := 0; i < len(spec); i++ {
		if !plainGitSpecByte(spec[i]) {
			return "", false
		}
	}
	head, fragment, _ := strings.Cut(spec, "#")
	// hosted-git-info reads a scp-style spec whose fragment holds // as a
	// path, and a fragment of its own is no committish of the repository.
	if strings.Contains(fragment, "#") || strings.Contains(fragment, "//") {
		return "", false
	}
	if scheme, rest, ok := strings.Cut(head, "://"); ok {
		authority, path, ok := strings.Cut(rest, "/")
		if !ok {
			return "", false
		}
		if user, host, ok := strings.Cut(authority, "@"); ok {
			// hosted-git-info ignores the user of an ssh URL, and sends any
			// other as credentials.
			if user != "git" || scheme != "ssh" && scheme != "git+ssh" {
				return "", false
			}
			authority = host
		}
		return hostedURLKey(scheme, authority, path, fragment)
	}
	if rest, ok := strings.CutPrefix(head, "git@"); ok {
		host, path, ok := strings.Cut(rest, ":")
		if !ok {
			return "", false
		}
		return hostedURLKey("git+ssh", host, path, fragment)
	}
	if host, path, ok := strings.Cut(head, ":"); ok {
		if _, known := gitHosts[host]; !known {
			return "", false
		}
		return hostedShortcutKey(host, path, fragment)
	}
	// The GitHub shorthand: one slash, and no leading dot.
	if strings.HasPrefix(head, ".") || strings.Count(head, "/") != 1 {
		return "", false
	}
	return hostedShortcutKey("github", head, fragment)
}

// plainGitSpecByte reports whether c is one of the characters hostedGitKey
// reads.
func plainGitSpecByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		strings.IndexByte("-._~/:@#^=<>+*", c) >= 0
}

// hostedURLKey reads a URL's path on a known host.
func hostedURLKey(scheme, domain, path, fragment string) (string, bool) {
	for name, host := range gitHosts {
		if host.domain != domain {
			continue
		}
		if !slices.Contains(host.schemes, scheme) {
			return "", false
		}
		segs := strings.Split(path, "/")
		if slices.IndexFunc(segs, invalidGitName) >= 0 {
			return "", false
		}
		user, project, committish, ok := host.repo(segs, fragment)
		if !ok {
			return "", false
		}
		return hostedKey(name, user, project, committish)
	}
	return "", false
}

// hostedShortcutKey reads the user/project that follows a host shortcut,
// where the user ends at the last slash.
func hostedShortcutKey(host, path, fragment string) (string, bool) {
	segs := strings.Split(path, "/")
	if len(segs) < 2 || slices.IndexFunc(segs, invalidGitName) >= 0 {
		return "", false
	}
	return hostedKey(host, strings.Join(segs[:len(segs)-1], "/"), segs[len(segs)-1], fragment)
}

// hostedKey builds the key of a repository, dropping the .git that ends a
// project name, as hosted-git-info does.
func hostedKey(host, user, project, committish string) (string, bool) {
	project = strings.TrimSuffix(project, ".git")
	if invalidGitName(project) {
		return "", false
	}
	return strings.Join([]string{host, user, project, committish}, "\x00"), true
}

// invalidGitName reports whether a user or project name is one hostedGitKey
// refuses: empty, a dot segment, which the URL parser resolves, or ~, which
// npm reads at the start of a spec as the home directory.
func invalidGitName(name string) bool {
	return name == "" || name == "." || name == ".." || name == "~" ||
		strings.ContainsAny(name, ":@#^=<>+*")
}
