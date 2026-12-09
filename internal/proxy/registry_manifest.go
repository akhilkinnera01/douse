package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/tarball"
)

// registryManifest is what a packument's entry for one version tells npm to
// install: the dependencies arborist resolves from it, the install lifecycle
// scripts it runs, the hasInstallScript flag that sends npm to the tarball's
// package.json for scripts, and the executables it links. npm reads these
// fields from the registry, not from the tarball douse analyzes, so a
// publisher can send the registry one manifest and pack another.
//
// Parsing a packument only copies each version's install fields as they
// appear (versionMeta.manifest); parseRegistryManifest reads them the way npm
// does once the proxy decides on that version.
type registryManifest struct {
	// Fields records which install fields the entry declares at all, so a
	// registry that leaves a field out is not read as declaring it empty.
	Fields               manifestFields
	Dependencies         map[string]string
	OptionalDependencies map[string]string
	PeerDependencies     map[string]string
	// OptionalPeers lists the peers that peerDependenciesMeta marks
	// optional, which npm does not install on their own.
	OptionalPeers []string
	// InstallScripts holds the preinstall, install and postinstall scripts
	// npm would run.
	InstallScripts   map[string]string
	HasInstallScript bool
	// Bin maps each command npm links to its target, normalized as npm
	// normalizes it.
	Bin map[string]string
	// Invalid maps a field ("dependencies"), or one of its entries
	// ("dependencies.left-pad"), to an excerpt of a value npm reads as
	// something other than a plain declaration, such as a dependency spec
	// that is not a string. At most maxInvalidManifestValues are kept;
	// InvalidOmitted counts the rest.
	Invalid        map[string]string
	InvalidOmitted int
}

// manifestFields is a set of the install fields a version entry declares.
type manifestFields uint8

const (
	fieldDependencies manifestFields = 1 << iota
	fieldOptionalDependencies
	fieldPeerDependencies
	fieldScripts
	fieldHasInstallScript
	fieldBin

	dependencyFields = fieldDependencies | fieldOptionalDependencies | fieldPeerDependencies
)

const (
	// maxManifestFieldBytes bounds one install field of a version entry. No
	// real release declares that much, and comparing part of a field could
	// miss what it adds, so a larger one is recorded as invalid instead.
	maxManifestFieldBytes = 1 << 20
	// maxInvalidManifestValues bounds the invalid values one manifest keeps.
	maxInvalidManifestValues = 16
	// maxInvalidValueBytes bounds the excerpt kept of each invalid value.
	maxInvalidValueBytes = 96
)

// installHooks are the lifecycle scripts npm runs when it installs a
// release from a registry. It never runs prepare for one.
var installHooks = [...]string{"preinstall", "install", "postinstall"}

// manifestKey indexes the version entry fields that make up a
// registryManifest.
type manifestKey uint8

const (
	keyName manifestKey = iota
	keyDependencies
	keyOptionalDependencies
	keyPeerDependencies
	keyPeerDependenciesMeta
	keyScripts
	keyHasInstallScript
	keyBin
	numManifestKeys
)

var manifestKeyNames = [numManifestKeys]string{
	keyName:                 "name",
	keyDependencies:         "dependencies",
	keyOptionalDependencies: "optionalDependencies",
	keyPeerDependencies:     "peerDependencies",
	keyPeerDependenciesMeta: "peerDependenciesMeta",
	keyScripts:              "scripts",
	keyHasInstallScript:     "hasInstallScript",
	keyBin:                  "bin",
}

// manifestKeyFields maps the keys that declare an install field to it. The
// name only names a string bin, and peerDependenciesMeta only qualifies the
// peers.
var manifestKeyFields = [numManifestKeys]manifestFields{
	keyDependencies:         fieldDependencies,
	keyOptionalDependencies: fieldOptionalDependencies,
	keyPeerDependencies:     fieldPeerDependencies,
	keyScripts:              fieldScripts,
	keyHasInstallScript:     fieldHasInstallScript,
	keyBin:                  fieldBin,
}

// oversizeManifestKey lists, in an encoded manifest, the fields that were
// longer than maxManifestFieldBytes and so were not kept.
const oversizeManifestKey = "oversize"

// manifestKeyIndex reports which install field a version entry key names.
// Keys match exactly, as npm reads them after JSON.parse.
func manifestKeyIndex[K string | []byte](key K) (manifestKey, bool) {
	for i, name := range manifestKeyNames {
		if string(key) == name {
			return manifestKey(i), true
		}
	}
	return 0, false
}

// manifestCapture collects the install fields of one version entry as raw
// JSON, which the packument parser has already validated. A repeated key
// replaces the earlier value, as in JSON.parse.
type manifestCapture struct {
	raw      [numManifestKeys][]byte
	present  [numManifestKeys]bool
	oversize [numManifestKeys]bool
	out      bytes.Buffer
}

func (c *manifestCapture) reset() {
	for k := range c.raw {
		c.raw[k] = c.raw[k][:0]
		c.present[k] = false
		c.oversize[k] = false
	}
}

// set records the value of field k, or only that it was longer than
// maxManifestFieldBytes.
func (c *manifestCapture) set(k manifestKey, raw []byte, oversize bool) {
	c.present[k] = true
	c.oversize[k] = oversize
	c.raw[k] = c.raw[k][:0]
	if !oversize {
		c.raw[k] = append(c.raw[k], raw...)
	}
}

// encode returns the captured fields as one compact JSON object, keys in a
// fixed order, or nil when the entry declares no install field. Of scripts
// it keeps only the install hooks. Fields longer than maxManifestFieldBytes
// are listed under oversizeManifestKey instead. The result stays valid until
// the next call.
func (c *manifestCapture) encode() ([]byte, error) {
	declares := false
	for k, f := range manifestKeyFields {
		if f != 0 && c.present[k] {
			declares = true
			break
		}
	}
	if !declares {
		return nil, nil
	}
	c.out.Reset()
	c.out.WriteByte('{')
	var oversize []string
	for k := range c.raw {
		if !c.present[k] {
			continue
		}
		if c.oversize[k] {
			oversize = append(oversize, manifestKeyNames[k])
			continue
		}
		if c.out.Len() > 1 {
			c.out.WriteByte(',')
		}
		c.out.WriteByte('"')
		c.out.WriteString(manifestKeyNames[k])
		c.out.WriteString(`":`)
		var err error
		if manifestKey(k) == keyScripts {
			err = appendInstallHooks(&c.out, c.raw[k])
		} else {
			err = json.Compact(&c.out, c.raw[k])
		}
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", manifestKeyNames[k], err)
		}
	}
	if len(oversize) > 0 {
		if c.out.Len() > 1 {
			c.out.WriteByte(',')
		}
		names, err := json.Marshal(oversize)
		if err != nil {
			return nil, err
		}
		c.out.WriteString(`"` + oversizeManifestKey + `":`)
		c.out.Write(names)
	}
	c.out.WriteByte('}')
	return c.out.Bytes(), nil
}

// appendInstallHooks writes the install hooks of a scripts value as a
// compact object, each with its last value, or {} when the value is not an
// object.
func appendInstallHooks(dst *bytes.Buffer, raw []byte) error {
	var hooks [len(installHooks)][]byte
	sc := jsonByteScanner{data: raw}
	sc.skipWS()
	if sc.consumeByte('{') {
		for {
			sc.skipWS()
			if sc.consumeByte('}') {
				break
			}
			ks, ke, ok := sc.skipString()
			if !ok {
				return fmt.Errorf("expected key in scripts")
			}
			key := raw[ks+1 : ke-1]
			if bytes.IndexByte(key, '\\') >= 0 {
				var decoded string
				if err := json.Unmarshal(raw[ks:ke], &decoded); err != nil {
					return err
				}
				key = []byte(decoded)
			}
			sc.skipWS()
			if !sc.consumeByte(':') {
				return fmt.Errorf("expected ':' in scripts")
			}
			vs, ve, ok := sc.skipValue()
			if !ok {
				return fmt.Errorf("invalid value in scripts")
			}
			for i, hook := range installHooks {
				if string(key) == hook {
					hooks[i] = raw[vs:ve]
				}
			}
			sc.skipWS()
			sc.consumeByte(',')
		}
	}
	dst.WriteByte('{')
	wrote := false
	for i, hook := range installHooks {
		if hooks[i] == nil {
			continue
		}
		if wrote {
			dst.WriteByte(',')
		}
		wrote = true
		dst.WriteString(`"` + hook + `":`)
		if err := json.Compact(dst, hooks[i]); err != nil {
			return err
		}
	}
	dst.WriteByte('}')
	return nil
}

// parseRegistryManifest reads a manifest that manifestCapture encoded the
// way npm reads those fields. It fails on anything encode does not produce.
func parseRegistryManifest(s string) (*registryManifest, error) {
	members, err := jsonObjectMembers([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("registry manifest: %w", err)
	}
	var raw [numManifestKeys]json.RawMessage
	var present [numManifestKeys]bool
	var oversize [numManifestKeys]bool
	for key, value := range members {
		if key == oversizeManifestKey {
			var names []string
			if err := json.Unmarshal(value, &names); err != nil {
				return nil, fmt.Errorf("registry manifest: %s: %w", oversizeManifestKey, err)
			}
			for _, name := range names {
				k, ok := manifestKeyIndex(name)
				if !ok {
					return nil, fmt.Errorf("registry manifest: unknown field %q", name)
				}
				present[k], oversize[k] = true, true
			}
			continue
		}
		k, ok := manifestKeyIndex(key)
		if !ok {
			return nil, fmt.Errorf("registry manifest: unknown field %q", key)
		}
		raw[k], present[k] = value, true
	}

	var m registryManifest
	inv := invalidValues{m: &m}
	for k := range raw {
		if !present[k] {
			continue
		}
		m.Fields |= manifestKeyFields[k]
		if oversize[k] {
			inv.oversize(manifestKeyNames[k])
		}
	}
	name := ""
	if present[keyName] && !oversize[keyName] {
		_ = json.Unmarshal(raw[keyName], &name)
	}
	deps := [...]struct {
		key manifestKey
		dst *map[string]string
	}{
		{keyDependencies, &m.Dependencies},
		{keyOptionalDependencies, &m.OptionalDependencies},
		{keyPeerDependencies, &m.PeerDependencies},
	}
	for _, d := range deps {
		if present[d.key] && !oversize[d.key] {
			*d.dst = readDependencyField(manifestKeyNames[d.key], raw[d.key], d.key == keyPeerDependencies, &inv)
		}
	}
	if present[keyPeerDependenciesMeta] && !oversize[keyPeerDependenciesMeta] {
		m.OptionalPeers = readOptionalPeers(raw[keyPeerDependenciesMeta], m.PeerDependencies)
	}
	if present[keyScripts] && !oversize[keyScripts] {
		m.InstallScripts = readInstallScripts(raw[keyScripts], &inv)
	}
	if present[keyHasInstallScript] && !oversize[keyHasInstallScript] {
		m.HasInstallScript = jsTruthy(raw[keyHasInstallScript])
	}
	if present[keyBin] && !oversize[keyBin] {
		m.Bin = normalizeBin(name, raw[keyBin])
	}
	return &m, nil
}

// invalidValues records the values of a manifest npm would read as
// something other than a plain declaration.
type invalidValues struct {
	m *registryManifest
}

func (v invalidValues) add(field string, raw []byte) {
	excerpt := bytes.TrimSpace(raw)
	if len(excerpt) > maxInvalidValueBytes {
		excerpt = excerpt[:maxInvalidValueBytes]
	}
	v.put(field, string(excerpt))
}

func (v invalidValues) oversize(field string) {
	v.put(field, fmt.Sprintf("(value over %d bytes)", maxManifestFieldBytes))
}

func (v invalidValues) put(field, value string) {
	if _, dup := v.m.Invalid[field]; !dup && len(v.m.Invalid) >= maxInvalidManifestValues {
		v.m.InvalidOmitted++
		return
	}
	if v.m.Invalid == nil {
		v.m.Invalid = make(map[string]string)
	}
	v.m.Invalid[field] = value
}

// readDependencyField reads a dependencies, optionalDependencies or
// peerDependencies value as arborist does: it installs one dependency per
// entry of Object.entries(value || {}), and reads peerDependencies only when
// it is an object. Entries whose spec is not a string, and strings or arrays
// that would turn into dependencies named "0", "1" and so on, are invalid.
func readDependencyField(field string, raw []byte, peers bool, inv *invalidValues) map[string]string {
	v := bytes.TrimSpace(raw)
	if len(v) == 0 {
		return nil
	}
	switch v[0] {
	case '{':
		members, err := jsonObjectMembers(v)
		if err != nil {
			inv.add(field, v)
			return nil
		}
		out := make(map[string]string, len(members))
		for _, name := range sortedKeys(members) {
			var spec string
			if sv := members[name]; len(sv) > 0 && sv[0] == '"' && json.Unmarshal(sv, &spec) == nil {
				out[name] = spec
				continue
			}
			inv.add(field+"."+name, members[name])
		}
		return out
	case '"':
		if !peers && len(v) > 2 {
			inv.add(field, v)
		}
	case '[':
		if !isEmptyJSONArray(v) {
			inv.add(field, v)
		}
	}
	return nil
}

// readOptionalPeers lists the peers whose peerDependenciesMeta entry has a
// truthy "optional", as arborist reads pm[name]?.optional.
func readOptionalPeers(raw []byte, peers map[string]string) []string {
	if len(peers) == 0 {
		return nil
	}
	members, err := jsonObjectMembers(raw)
	if err != nil {
		return nil
	}
	var out []string
	for _, name := range sortedKeys(peers) {
		entry, err := jsonObjectMembers(members[name])
		if err != nil {
			continue
		}
		if opt, ok := entry["optional"]; ok && jsTruthy(opt) {
			out = append(out, name)
		}
	}
	return out
}

// readInstallScripts returns the install hooks npm runs from a scripts
// value. npm runs a hook whose value is truthy, so a hook of spaces counts
// too: the shell does not treat every Unicode space as one. A hook that is
// truthy but not a string is invalid. Anything but an object declares no
// hooks.
func readInstallScripts(raw []byte, inv *invalidValues) map[string]string {
	members, err := jsonObjectMembers(raw)
	if err != nil {
		return nil
	}
	var out map[string]string
	for _, hook := range installHooks {
		sv, ok := members[hook]
		if !ok {
			continue
		}
		var script string
		if len(sv) > 0 && sv[0] == '"' && json.Unmarshal(sv, &script) == nil {
			if script != "" {
				if out == nil {
					out = make(map[string]string, len(installHooks))
				}
				out[hook] = script
			}
			continue
		}
		if jsTruthy(sv) {
			inv.add("scripts."+hook, sv)
		}
	}
	return out
}

// normalizeBin reads a bin value as npm-normalize-package-bin does: a string
// names the command after the package, an array after each target's base
// name, and an object maps commands to targets; each command is reduced to
// its base name, each target to a clean package-relative path, and entries
// left empty or with a target that is not a string are dropped. Where two
// commands normalize to the same name, the one sorting last wins.
func normalizeBin(pkgName string, raw []byte) map[string]string {
	v := bytes.TrimSpace(raw)
	if !jsTruthy(v) {
		return nil
	}
	type entry struct {
		cmd    string
		target []byte
	}
	var entries []entry
	switch v[0] {
	case '"':
		if pkgName == "" {
			return nil
		}
		entries = append(entries, entry{pkgName, v})
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(v, &items) != nil {
			return nil
		}
		for _, item := range items {
			var target string
			if json.Unmarshal(item, &target) == nil {
				entries = append(entries, entry{jsBasename(target), item})
			}
		}
	case '{':
		members, err := jsonObjectMembers(v)
		if err != nil {
			return nil
		}
		for _, cmd := range sortedKeys(members) {
			entries = append(entries, entry{cmd, members[cmd]})
		}
	default:
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		cmd := binCommandName(e.cmd)
		var target string
		if len(e.target) == 0 || e.target[0] != '"' || json.Unmarshal(e.target, &target) != nil || cmd == "" {
			continue
		}
		target = path.Join("/", strings.ReplaceAll(target, `\`, "/"))[1:]
		if target == "" {
			continue
		}
		out[cmd] = target
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// binCommandName reduces a bin command as npm-normalize-package-bin does:
// backslashes and colons become slashes, and the base name is kept.
func binCommandName(cmd string) string {
	cmd = strings.NewReplacer(`\`, "/", ":", "/").Replace(cmd)
	return path.Join("/", jsBasename(cmd))[1:]
}

// jsBasename is Node.js path.posix.basename.
func jsBasename(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	return p
}

// jsTruthy reports whether a JSON value is truthy in JavaScript: everything
// but false, null, 0 and the empty string.
func jsTruthy(raw []byte) bool {
	v := bytes.TrimSpace(raw)
	if len(v) == 0 {
		return false
	}
	switch v[0] {
	case 'n', 'f':
		return false
	case '"':
		return len(v) > 2
	case 't', '{', '[':
		return true
	}
	f, _ := strconv.ParseFloat(string(v), 64)
	return f != 0
}

// jsonObjectMembers decodes a JSON object's members as JSON.parse does: keys
// exactly as written once unescaped, and the last of repeated keys wins. It
// fails for anything but an object.
func jsonObjectMembers(raw []byte) (map[string]json.RawMessage, error) {
	v := bytes.TrimSpace(raw)
	if len(v) == 0 || v[0] != '{' {
		return nil, fmt.Errorf("not a JSON object")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(v, &members); err != nil {
		return nil, err
	}
	return members, nil
}

func isEmptyJSONArray(v []byte) bool {
	return len(v) >= 2 && v[0] == '[' && len(bytes.TrimSpace(v[1:len(v)-1])) == 0
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// installManifestFromPackageJSON keeps what a tarball's package.json
// declares for install, with bin normalized as npm links it, so that a
// decision can compare it with the registry's manifest for the version.
func installManifestFromPackageJSON(pj tarball.PackageJSON) *model.InstallManifest {
	return &model.InstallManifest{
		Dependencies:         pj.Dependencies,
		OptionalDependencies: pj.OptionalDependencies,
		PeerDependencies:     pj.PeerDependencies,
		OptionalPeers:        readOptionalPeers(pj.PeerDependenciesMeta, pj.PeerDependencies),
		Bin:                  normalizeBin(pj.Name, pj.Bin),
		BinDir:               binDirectory(pj.Directories),
	}
}

// binDirectory returns a directories value's bin as a clean package-relative
// path, "." for the package root, or "" when it names none.
func binDirectory(directories json.RawMessage) string {
	members, err := jsonObjectMembers(directories)
	if err != nil {
		return ""
	}
	var dir string
	if raw := members["bin"]; len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &dir) != nil || dir == "" {
		return ""
	}
	cleaned := path.Join("/", strings.ReplaceAll(dir, `\`, "/"))
	if cleaned == "/" {
		return "."
	}
	return cleaned[1:]
}

// manifestInterner shares one string among the versions of a packument whose
// manifests encode identically, as long runs of releases often do, and
// counts the bytes of the distinct ones.
type manifestInterner struct {
	seen  map[string]string
	bytes int64
}

func (in *manifestInterner) intern(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if s, ok := in.seen[string(b)]; ok {
		return s
	}
	if in.seen == nil {
		in.seen = make(map[string]string)
	}
	s := string(b)
	in.seen[s] = s
	in.bytes += int64(len(s))
	return s
}
