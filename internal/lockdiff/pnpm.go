package lockdiff

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// LockfileFormat names the package manager whose lockfile was parsed.
type LockfileFormat string

const (
	// FormatNPM is an npm package-lock.json, npm-shrinkwrap.json or
	// node_modules/.package-lock.json.
	FormatNPM LockfileFormat = "npm"
	// FormatPNPM is a pnpm pnpm-lock.yaml.
	FormatPNPM LockfileFormat = "pnpm"
)

// SupportedPnpmLockfileVersion is the only pnpm lockfileVersion this reader
// accepts. pnpm 9, 10, 11 and 12 all write it.
const SupportedPnpmLockfileVersion = "9.0"

// pnpmLockfileNames are the file names pnpm reads and writes.
func isPnpmLockfileName(base string) bool {
	b := strings.ToLower(base)
	if b == "pnpm-lock.yaml" || b == "lock.yaml" {
		return true
	}
	// Git-branch lockfiles: pnpm-lock.<branch>.yaml.
	return strings.HasPrefix(b, "pnpm-lock.") && strings.HasSuffix(b, ".yaml")
}

// ParseNamedLockfile parses a lockfile and picks the format from its file
// name: pnpm-lock.yaml (and pnpm's branch and hidden lockfiles) are read as
// pnpm lockfiles; package-lock.json, npm-shrinkwrap.json and
// .package-lock.json as npm lockfiles. Yarn and Bun lockfiles are refused with
// an explicit error. Any other name is recognised from its content.
func ParseNamedLockfile(name string, data []byte) (Lockfile, error) {
	base := strings.ToLower(filepath.Base(filepath.FromSlash(name)))
	switch {
	case isPnpmLockfileName(base):
		return ParsePnpmLockfile(data)
	case base == "package-lock.json" || base == "npm-shrinkwrap.json" || base == ".package-lock.json":
		return parseNPMLockfile(data)
	case base == "yarn.lock":
		return Lockfile{}, errors.New("yarn.lock is not supported: Douse reviews npm (package-lock.json) and pnpm (pnpm-lock.yaml) lockfiles")
	case base == "bun.lock" || base == "bun.lockb":
		return Lockfile{}, fmt.Errorf("%s is not supported: Douse reviews npm (package-lock.json) and pnpm (pnpm-lock.yaml) lockfiles", base)
	}
	return ParseAnyLockfile(data)
}

// ParseAnyLockfile recognises the lockfile format from its content.
func ParseAnyLockfile(data []byte) (Lockfile, error) {
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF")), " \t\r\n")
	switch {
	case len(trimmed) == 0:
		return Lockfile{}, errors.New("parse lockfile: empty input")
	case bytes.HasPrefix(trimmed, []byte("# yarn lockfile v1")):
		return Lockfile{}, errors.New("yarn.lock (Yarn classic) is not supported: Douse reviews npm (package-lock.json) and pnpm (pnpm-lock.yaml) lockfiles")
	case bytes.HasPrefix(trimmed, []byte("__metadata:")) || bytes.Contains(data, []byte("\n__metadata:\n")):
		return Lockfile{}, errors.New("yarn.lock (Yarn Berry) is not supported: Douse reviews npm (package-lock.json) and pnpm (pnpm-lock.yaml) lockfiles")
	case trimmed[0] == '{':
		if bytes.Contains(data, []byte(`"lockfileVersion"`)) && !bytes.Contains(data, []byte(`"packages"`)) && !bytes.Contains(data, []byte(`"dependencies"`)) {
			return ParsePnpmLockfile(data)
		}
		return parseNPMLockfile(data)
	}
	return ParsePnpmLockfile(data)
}

func parseNPMLockfile(data []byte) (Lockfile, error) {
	lf, err := ParseLockfile(data)
	if err != nil {
		return Lockfile{}, err
	}
	lf.Format = FormatNPM
	return lf, nil
}

// ParsePnpmLockfile parses a pnpm-lock.yaml written by pnpm 9 or later
// (lockfileVersion '9.0'), including the configuration-dependency document
// that pnpm 11 and later put in front of the main document. Older and newer
// formats, and any YAML outside the subset pnpm writes, fail closed.
func ParsePnpmLockfile(data []byte) (Lockfile, error) {
	lf, err := parsePnpmLockfile(data)
	if err != nil {
		return Lockfile{}, fmt.Errorf("parse pnpm-lock.yaml: %w", err)
	}
	return lf, nil
}

func parsePnpmLockfile(data []byte) (Lockfile, error) {
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF")), " \t\r\n")
	if len(trimmed) == 0 {
		return Lockfile{}, errors.New("empty input")
	}
	if trimmed[0] == '{' {
		return Lockfile{}, errors.New("the JSON-style pnpm lockfile format (lockfile.format v13, the pnpm 13 default) is not supported yet; supported: lockfileVersion '9.0' as written by pnpm 9 to 12")
	}
	envLines, envFirst, mainLines, mainFirst, err := splitPnpmYAMLDocuments(data)
	if err != nil {
		return Lockfile{}, err
	}
	b := newPnpmBuilder()
	found := false
	if envLines != nil {
		root, err := parseYAMLDocument(envLines, envFirst)
		if err != nil {
			return Lockfile{}, fmt.Errorf("configuration document: %w", err)
		}
		if root == nil {
			return Lockfile{}, errors.New("configuration document is empty")
		}
		if err := b.addDocument(root, "env:", true); err != nil {
			return Lockfile{}, fmt.Errorf("configuration document: %w", err)
		}
		found = true
	}
	if mainLines != nil {
		root, err := parseYAMLDocument(mainLines, mainFirst)
		if err != nil {
			return Lockfile{}, err
		}
		if root != nil {
			if err := b.addDocument(root, "", false); err != nil {
				return Lockfile{}, err
			}
			found = true
		}
	}
	if !found {
		return Lockfile{}, errors.New("no lockfile content")
	}
	return b.finish(), nil
}

type pnpmBuilder struct {
	lf      Lockfile
	g       *Graph
	snapPkg map[string]string // graph node path of a snapshot -> entry index key
	entries map[string]int    // entry key (prefix + packages key) -> index in lf.Entries
	// reachability inputs, keyed by graph node path
	importerRoots []pnpmRootEdge
}

type pnpmRootEdge struct {
	target string
	kind   string
}

func newPnpmBuilder() *pnpmBuilder {
	return &pnpmBuilder{
		lf:      Lockfile{Format: FormatPNPM, LockfileVersion: 9},
		g:       &Graph{nodes: make(map[string]*graphNode)},
		snapPkg: make(map[string]string),
		entries: make(map[string]int),
	}
}

var (
	semverPattern     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)
	namedRegistryRef  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*):(.+)$`)
	pnpmImporterGroup = []struct{ key, kind string }{
		{"dependencies", ""},
		{"optionalDependencies", "optional"},
		{"devDependencies", "dev"},
	}
	pnpmEnvImporterGroup = []struct{ key, kind string }{
		{"configDependencies", ""},
		{"packageManagerDependencies", ""},
	}
	// Fields pnpm writes only in the packages section and only in the
	// snapshots section. pnpm merges the two with Object.assign, so a field
	// on the wrong side would be read differently by pnpm and by Douse.
	pnpmPackageOnlyFields  = []string{"resolution", "version", "name", "bundledDependencies", "cpu", "deprecated", "engines", "hasBin", "libc", "os", "peerDependencies", "peerDependenciesMeta"}
	pnpmSnapshotOnlyFields = []string{"dependencies", "optionalDependencies", "transitivePeerDependencies", "optional", "id"}
)

func isSemver(v string) bool { return len(v) <= 256 && semverPattern.MatchString(v) }

// validPnpmPackageName applies npm's package-name rules, which are stricter
// than what a YAML key can hold.
func validPnpmPackageName(name string) bool {
	if name == "" || len(name) > 214 {
		return false
	}
	parts := []string{name}
	if strings.HasPrefix(name, "@") {
		scope, rest, ok := strings.Cut(name[1:], "/")
		if !ok || scope == "" || rest == "" {
			return false
		}
		parts = []string{scope, rest}
	} else if name[0] == '.' || name[0] == '_' {
		return false
	}
	for _, p := range parts {
		if p == "." || p == ".." {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("-._~!*'", c) >= 0 {
				continue
			}
			return false
		}
	}
	return true
}

// splitPnpmKey splits a packages or snapshots key ("name@ref") at the '@'
// that ends the package name.
func splitPnpmKey(key string) (name, ref string, err error) {
	if len(key) < 3 {
		return "", "", fmt.Errorf("invalid package key %q", key)
	}
	i := strings.IndexByte(key[1:], '@')
	if i < 0 {
		return "", "", fmt.Errorf("invalid package key %q", key)
	}
	name, ref = key[:i+1], key[i+2:]
	if !validPnpmPackageName(name) || ref == "" {
		return "", "", fmt.Errorf("invalid package key %q", key)
	}
	return name, ref, nil
}

// pnpmRemoveSuffix ports pnpm's dependency-path removeSuffix: it strips the
// trailing peer-dependency and patch-hash groups, such as
// "(react@18.3.1)" or "(patch_hash=...)", from a snapshot key.
func pnpmRemoveSuffix(depPath string) (string, error) {
	base := depPath
	if strings.HasSuffix(depPath, ")") {
		open := 1
		cut := -1
		for i := len(depPath) - 2; i >= 0; i-- {
			switch depPath[i] {
			case '(':
				open--
			case ')':
				open++
			default:
				if open == 0 {
					// The suffix is every balanced group after this
					// character: peers and an optional (patch_hash=...).
					cut = i + 1
					base = depPath[:cut]
				}
			}
			if cut >= 0 {
				break
			}
		}
		if cut < 0 || open != 0 {
			return "", fmt.Errorf("unbalanced parentheses in key %q", depPath)
		}
	}
	if strings.ContainsAny(base, "()") {
		return "", fmt.Errorf("unexpected parentheses in key %q", depPath)
	}
	return base, nil
}

// pnpmRefToKey ports pnpm's refToRelative: it turns a dependency reference
// from importers or snapshots into a snapshots key. It returns "" for link:
// references, which point at a directory instead of a package.
func pnpmRefToKey(ref, name string) string {
	if strings.HasPrefix(ref, "link:") {
		return ""
	}
	if strings.HasPrefix(ref, "@") {
		return ref
	}
	at := strings.IndexByte(ref, '@')
	if at < 0 {
		return name + "@" + ref
	}
	colon := strings.IndexByte(ref, ':')
	paren := strings.IndexByte(ref, '(')
	if (colon < 0 || at < colon) && (paren < 0 || at < paren) {
		return ref
	}
	return name + "@" + ref
}

func checkPnpmVersion(root *yamlNode) error {
	v := root.get("lockfileVersion")
	if v == nil {
		return errors.New("missing lockfileVersion")
	}
	if v.kind != yamlScalar || v.style == styleLiteral {
		return fmt.Errorf("line %d: lockfileVersion must be a string", v.line)
	}
	if v.style == stylePlain {
		return fmt.Errorf("line %d: lockfileVersion must be the quoted string '%s' as pnpm writes it, found %s", v.line, SupportedPnpmLockfileVersion, v.value)
	}
	switch ver := v.value; {
	case ver == SupportedPnpmLockfileVersion:
		return nil
	case ver == "6.0" || ver == "6.1":
		return fmt.Errorf("lockfileVersion '%s' (pnpm 8) is not supported; regenerate the lockfile with pnpm 9 or later (supported: '%s')", ver, SupportedPnpmLockfileVersion)
	case strings.HasPrefix(ver, "5.") || ver == "5":
		return fmt.Errorf("lockfileVersion '%s' (pnpm 7 or older) is not supported; regenerate the lockfile with pnpm 9 or later (supported: '%s')", ver, SupportedPnpmLockfileVersion)
	default:
		return fmt.Errorf("unsupported lockfileVersion %q (supported: '%s')", ver, SupportedPnpmLockfileVersion)
	}
}

func (b *pnpmBuilder) addDocument(root *yamlNode, prefix string, env bool) error {
	if err := checkPnpmVersion(root); err != nil {
		return err
	}
	if settings := root.get("settings"); settings != nil && settings.kind == yamlMapping {
		if t := settings.get("integrityTarget"); t != nil {
			target, err := t.str("settings.integrityTarget")
			if err != nil {
				return err
			}
			if target != "tgz" {
				return fmt.Errorf("settings.integrityTarget %q is not supported: Douse verifies integrity against the published .tgz", target)
			}
		}
	}
	importers, err := root.get("importers").mapping("importers")
	if err != nil {
		return err
	}
	packages, err := root.get("packages").mapping("packages")
	if err != nil {
		return err
	}
	snapshots, err := root.get("snapshots").mapping("snapshots")
	if err != nil {
		return err
	}
	if env && (root.get("importers") == nil || root.get("packages") == nil || root.get("snapshots") == nil) {
		return errors.New("configuration document must have importers, packages and snapshots")
	}
	for name, n := range map[string]int{"importers": len(importers), "packages": len(packages), "snapshots": len(snapshots)} {
		if n > maxLockfileEntries {
			return fmt.Errorf("%s exceeds max %d entries", name, maxLockfileEntries)
		}
	}

	// packages: one reviewed entry per package key.
	pkgByKey := make(map[string]*yamlNode, len(packages))
	pkgVersion := make(map[string]string, len(packages))
	pkgPeers := make(map[string]map[string]bool)
	for _, pr := range packages {
		if err := b.addPackage(pr, prefix, pkgByKey, pkgVersion, pkgPeers); err != nil {
			return err
		}
	}

	// snapshots: graph nodes and dependency edges.
	snapNodes := make(map[string]*yamlNode, len(snapshots))
	for _, pr := range snapshots {
		base, err := pnpmRemoveSuffix(pr.key)
		if err != nil {
			return fmt.Errorf("line %d: snapshots: %w", pr.line, err)
		}
		if _, ok := pkgByKey[base]; !ok {
			return fmt.Errorf("line %d: snapshot %q has no packages entry %q", pr.line, pr.key, base)
		}
		if pr.val.kind != yamlMapping && !pr.val.isNull() {
			return fmt.Errorf("line %d: snapshot %q must be a mapping", pr.line, pr.key)
		}
		for _, f := range pnpmPackageOnlyFields {
			if pr.val.get(f) != nil {
				return fmt.Errorf("line %d: snapshot %q has field %q, which pnpm only writes in the packages section", pr.line, pr.key, f)
			}
		}
		if o := pr.val.get("optional"); o != nil {
			if _, err := o.boolean("optional"); err != nil {
				return fmt.Errorf("snapshot %q: %w", pr.key, err)
			}
		}
		name, _, _ := splitPnpmKey(base)
		nodePath := prefix + pr.key
		if b.g.nodes[nodePath] != nil {
			return fmt.Errorf("line %d: duplicate graph node %q", pr.line, nodePath)
		}
		b.g.nodes[nodePath] = &graphNode{path: nodePath, name: name, version: pkgVersion[base]}
		b.snapPkg[nodePath] = prefix + base
		snapNodes[pr.key] = pr.val
	}
	for _, pr := range snapshots {
		node := b.g.nodes[prefix+pr.key]
		base, _ := pnpmRemoveSuffix(pr.key)
		for _, grp := range []struct{ key, kind string }{{"dependencies", ""}, {"optionalDependencies", "optional"}} {
			deps, err := pr.val.get(grp.key).mapping("snapshot " + grp.key)
			if err != nil {
				return err
			}
			for _, d := range deps {
				ref, err := d.val.str(fmt.Sprintf("snapshot %q dependency %q", pr.key, d.key))
				if err != nil {
					return err
				}
				target, err := b.resolveRef(ref, d.key, ".", prefix, snapNodes)
				if err != nil {
					return fmt.Errorf("line %d: snapshot %q: %w", d.line, pr.key, err)
				}
				if target == "" {
					continue
				}
				kind := grp.kind
				if kind == "" && pkgPeers[prefix+base][d.key] {
					kind = "peer"
				}
				node.edges = append(node.edges, depEdge{name: d.key, kind: kind, target: target})
			}
		}
	}

	// importers: graph roots.
	for _, pr := range importers {
		if err := b.addImporter(pr, prefix, env, snapNodes); err != nil {
			return err
		}
	}
	return nil
}

func (b *pnpmBuilder) addPackage(pr yamlPair, prefix string, pkgByKey map[string]*yamlNode, pkgVersion map[string]string, pkgPeers map[string]map[string]bool) error {
	where := func(err error) error { return fmt.Errorf("line %d: package %q: %w", pr.line, pr.key, err) }
	name, ref, err := splitPnpmKey(pr.key)
	if err != nil {
		return fmt.Errorf("line %d: %w", pr.line, err)
	}
	if base, err := pnpmRemoveSuffix(pr.key); err != nil || base != pr.key {
		return fmt.Errorf("line %d: packages key %q must not carry a peer or patch suffix", pr.line, pr.key)
	}
	if pr.val.kind != yamlMapping {
		return where(errors.New("must be a mapping"))
	}
	for _, f := range pnpmSnapshotOnlyFields {
		if pr.val.get(f) != nil {
			return where(fmt.Errorf("field %q is only valid in the snapshots section", f))
		}
	}
	if n := pr.val.get("name"); n != nil {
		v, err := n.str("name")
		if err != nil {
			return where(err)
		}
		if v != name {
			return where(fmt.Errorf("name %q does not match the key", v))
		}
	}
	version := ref
	if n := pr.val.get("version"); n != nil {
		v, err := n.str("version")
		if err != nil {
			return where(err)
		}
		if isSemver(ref) && v != ref {
			return where(fmt.Errorf("version %q does not match the key", v))
		}
		version = v
	}
	if peers, err := pr.val.get("peerDependencies").mapping("peerDependencies"); err != nil {
		return where(err)
	} else if len(peers) > 0 {
		set := make(map[string]bool, len(peers))
		for _, p := range peers {
			set[p.key] = true
		}
		pkgPeers[prefix+pr.key] = set
	}
	pkgByKey[pr.key] = pr.val
	pkgVersion[pr.key] = version

	res := pr.val.get("resolution")
	if res == nil || res.kind != yamlMapping {
		return where(errors.New("resolution must be a mapping"))
	}
	if res.get("revision") != nil {
		return where(errors.New("registry revisions (pnpm 12) are not supported"))
	}
	entry := Entry{Path: prefix + pr.key, Package: name, Version: version}
	allow := func(keys ...string) error {
		for _, kv := range res.pairs {
			if !slices.Contains(keys, kv.key) {
				return fmt.Errorf("unexpected resolution field %q", kv.key)
			}
		}
		return nil
	}
	integrity := func() error {
		n := res.get("integrity")
		if n == nil {
			return nil
		}
		v, err := n.str("resolution.integrity")
		if err != nil {
			return err
		}
		entry.Integrity = v
		entry.SHA512 = ParseIntegritySHA512(v)
		return nil
	}
	typ := ""
	if t := res.get("type"); t != nil {
		if typ, err = t.str("resolution.type"); err != nil {
			return where(err)
		}
	}
	switch {
	case typ == "" && res.get("tarball") != nil:
		if err := allow("tarball", "integrity", "gitHosted", "path"); err != nil {
			return where(err)
		}
		tarball, err := res.get("tarball").str("resolution.tarball")
		if err != nil {
			return where(err)
		}
		if tarball == "" {
			return where(errors.New("empty resolution.tarball"))
		}
		entry.Resolved = tarball
		if err := integrity(); err != nil {
			return where(err)
		}
	case typ == "":
		if err := allow("integrity"); err != nil {
			return where(err)
		}
		if res.get("integrity") == nil {
			return where(errors.New("resolution has neither integrity nor tarball"))
		}
		if err := integrity(); err != nil {
			return where(err)
		}
		switch m := namedRegistryRef.FindStringSubmatch(ref); {
		case isSemver(ref):
			// A registry package: pnpm records only the integrity and fetches
			// the tarball from the registry configured at install time.
			if strings.HasPrefix(name, "@jsr/") {
				entry.Resolved = standardTarballURL("https://npm.jsr.io", name, ref)
			}
		case m != nil && isSemver(m[2]):
			// pnpm named registries: "<name>@<registry>:<version>".
			entry.Version = m[2]
			pkgVersion[pr.key] = m[2]
			if m[1] == "npmjs" {
				entry.Resolved = standardTarballURL(defaultRegistryURL, name, m[2])
			} else {
				entry.Resolved = "pnpm-named-registry:" + m[1] + "/" + name + "@" + m[2]
			}
		default:
			return where(fmt.Errorf("registry resolution for a non-semver version %q", ref))
		}
	case typ == "directory":
		if err := allow("type", "directory"); err != nil {
			return where(err)
		}
		// Local directories are linked or copied from the workspace, not
		// downloaded, so there is nothing to review (npm skips them too).
		return nil
	case typ == "git":
		if err := allow("type", "repo", "commit", "path"); err != nil {
			return where(err)
		}
		repo, err := res.get("repo").str("resolution.repo")
		if err != nil {
			return where(err)
		}
		commit, err := res.get("commit").str("resolution.commit")
		if err != nil {
			return where(err)
		}
		if strings.HasPrefix(repo, "git+") || strings.HasPrefix(repo, "git:") || strings.HasPrefix(repo, "ssh:") {
			entry.Resolved = repo + "#" + commit
		} else {
			entry.Resolved = "git+" + repo + "#" + commit
		}
	case typ == "binary":
		u, err := res.get("url").str("resolution.url")
		if err != nil {
			return where(err)
		}
		entry.Resolved = u
		if err := integrity(); err != nil {
			return where(err)
		}
	default:
		// variations, crate, custom resolvers: not a registry tarball.
		entry.Resolved = "pnpm-resolution:" + typ
		if err := integrity(); err != nil {
			return where(err)
		}
	}
	b.entries[entry.Path] = len(b.lf.Entries)
	b.lf.Entries = append(b.lf.Entries, entry)
	return nil
}

func standardTarballURL(registry, name, version string) string {
	short := name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		short = name[i+1:]
	}
	return strings.TrimRight(registry, "/") + "/" + name + "/-/" + short + "-" + version + ".tgz"
}

// resolveRef returns the graph node a dependency reference points at, or ""
// for a link: to a directory that is not a lockfile importer. from is the
// importer directory that link: references are relative to.
func (b *pnpmBuilder) resolveRef(ref, name, from, prefix string, snaps map[string]*yamlNode) (string, error) {
	if ref == "" {
		return "", fmt.Errorf("empty reference for %q", name)
	}
	if strings.HasPrefix(ref, "link:") {
		target := path.Join(from, strings.TrimPrefix(ref, "link:"))
		node := prefix + importerNodePath(target)
		if n := b.g.nodes[node]; n != nil && (n.isRoot || n.isWorkspace) {
			return node, nil
		}
		// Importers are added after snapshots; remember the link and let
		// finish() connect it once every importer exists.
		return "importer-link:" + node, nil
	}
	key := pnpmRefToKey(ref, name)
	if _, ok := snaps[key]; !ok {
		return "", fmt.Errorf("dependency %q references %q, which has no snapshot", name, key)
	}
	return prefix + key, nil
}

func importerNodePath(id string) string {
	if id == "." {
		return ""
	}
	return id
}

func (b *pnpmBuilder) addImporter(pr yamlPair, prefix string, env bool, snaps map[string]*yamlNode) error {
	id := pr.key
	if id == "" || strings.Contains(id, "\\") || strings.HasPrefix(id, "/") || path.Clean(id) != id || id == ".." || strings.HasPrefix(id, "../") {
		return fmt.Errorf("line %d: invalid importer id %q", pr.line, id)
	}
	if pr.val.kind != yamlMapping && !pr.val.isNull() {
		return fmt.Errorf("line %d: importer %q must be a mapping", pr.line, id)
	}
	nodePath := prefix + importerNodePath(id)
	if b.g.nodes[nodePath] != nil {
		return fmt.Errorf("line %d: importer %q collides with another lockfile entry", pr.line, id)
	}
	node := &graphNode{path: nodePath, name: id}
	switch {
	case env && id == ".":
		node.isRoot, node.name = true, "pnpm configuration dependencies"
	case env:
		node.isWorkspace, node.name = true, "pnpm configuration ("+id+")"
	case id == ".":
		node.isRoot, node.name = true, "root"
	default:
		node.isWorkspace = true
	}
	b.g.nodes[nodePath] = node
	b.g.roots = append(b.g.roots, nodePath)

	groups := pnpmImporterGroup
	if env {
		groups = pnpmEnvImporterGroup
	}
	specifiers := make(map[string]string)
	for _, grp := range groups {
		deps, err := pr.val.get(grp.key).mapping("importer " + grp.key)
		if err != nil {
			return err
		}
		for _, d := range deps {
			what := fmt.Sprintf("importer %q %s %q", id, grp.key, d.key)
			if d.val.kind != yamlMapping {
				return fmt.Errorf("line %d: %s must be a mapping with specifier and version", d.line, what)
			}
			for _, kv := range d.val.pairs {
				if kv.key != "specifier" && kv.key != "version" {
					return fmt.Errorf("line %d: %s has unexpected field %q", kv.line, what, kv.key)
				}
			}
			spec, err := d.val.get("specifier").str(what + " specifier")
			if err != nil {
				return err
			}
			ver, err := d.val.get("version").str(what + " version")
			if err != nil {
				return err
			}
			if prev, ok := specifiers[d.key]; ok && prev != spec {
				return fmt.Errorf("line %d: %s is listed again with a different specifier", d.line, what)
			}
			specifiers[d.key] = spec
			target, err := b.resolveRef(ver, d.key, id, prefix, snaps)
			if err != nil {
				return fmt.Errorf("line %d: %s: %w", d.line, what, err)
			}
			if target == "" {
				continue
			}
			node.edges = append(node.edges, depEdge{name: d.key, kind: grp.kind, target: target})
		}
	}
	return nil
}

// finish connects workspace links, orders roots like the npm graph, and
// derives each entry's dev and optional flags from reachability, using npm's
// meaning of the flags: dev when only devDependencies reach the package,
// optional when only optional edges reach it.
func (b *pnpmBuilder) finish() Lockfile {
	g := b.g
	for _, n := range g.nodes {
		kept := n.edges[:0]
		for _, e := range n.edges {
			if strings.HasPrefix(e.target, "importer-link:") {
				t := strings.TrimPrefix(e.target, "importer-link:")
				if tn := g.nodes[t]; tn == nil || !(tn.isRoot || tn.isWorkspace) {
					continue
				}
				e.target = t
			}
			kept = append(kept, e)
		}
		n.edges = kept
	}
	slices.SortFunc(g.roots, func(a, c string) int {
		if a == "" && c != "" {
			return 1
		}
		if a != "" && c == "" {
			return -1
		}
		return strings.Compare(a, c)
	})

	walk := func(starts []string, follow func(depEdge) bool) map[string]bool {
		seen := make(map[string]bool)
		queue := append([]string(nil), starts...)
		for _, s := range starts {
			seen[s] = true
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			n := g.nodes[cur]
			if n == nil {
				continue
			}
			for _, e := range n.edges {
				if !follow(e) || seen[e.target] {
					continue
				}
				if tn := g.nodes[e.target]; tn != nil && (tn.isRoot || tn.isWorkspace) {
					continue // workspaces are roots of their own
				}
				seen[e.target] = true
				queue = append(queue, e.target)
			}
		}
		return seen
	}
	rootTargets := func(include func(depEdge) bool) []string {
		var out []string
		for _, r := range g.roots {
			for _, e := range g.nodes[r].edges {
				if include(e) {
					if tn := g.nodes[e.target]; tn != nil && !(tn.isRoot || tn.isWorkspace) {
						out = append(out, e.target)
					}
				}
			}
		}
		return out
	}
	all := walk(rootTargets(func(depEdge) bool { return true }), func(depEdge) bool { return true })
	prod := walk(rootTargets(func(e depEdge) bool { return e.kind != "dev" }), func(depEdge) bool { return true })
	required := walk(rootTargets(func(e depEdge) bool { return e.kind != "optional" }), func(e depEdge) bool { return e.kind != "optional" })

	type flags struct{ reached, prod, required bool }
	perEntry := make(map[string]*flags)
	for nodePath, key := range b.snapPkg {
		f := perEntry[key]
		if f == nil {
			f = &flags{}
			perEntry[key] = f
		}
		f.reached = f.reached || all[nodePath]
		f.prod = f.prod || prod[nodePath]
		f.required = f.required || required[nodePath]
	}
	for key, idx := range b.entries {
		f := perEntry[key]
		if f == nil || !f.reached {
			continue // not reachable from any importer: review as prod
		}
		e := &b.lf.Entries[idx]
		e.Dev = !f.prod
		e.Optional = !f.required
	}
	for nodePath, key := range b.snapPkg {
		if idx, ok := b.entries[key]; ok {
			if n := g.nodes[nodePath]; n != nil {
				n.dev, n.optional = b.lf.Entries[idx].Dev, b.lf.Entries[idx].Optional
			}
		}
	}
	slices.SortFunc(b.lf.Entries, func(a, c Entry) int { return strings.Compare(a.Path, c.Path) })
	b.lf.Graph = g
	return b.lf
}
