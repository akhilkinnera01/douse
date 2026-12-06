package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type lockBinding func(pkg, version, integrity, resolved string) bool

type lockMember struct {
	name       string
	start, end int
	raw        json.RawMessage
}

// Use JSON offsets rather than reserializing the lock. npm versions differ
// in field ordering, indentation and newline convention.
func lockMembers(raw []byte) ([]lockMember, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("expected lockfile object")
	}
	var members []lockMember
	seen := make(map[string]bool)
	for d.More() {
		start := int(d.InputOffset())
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return nil, errors.New("ambiguous lockfile object")
		}
		seen[name] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		end := int(d.InputOffset())
		members = append(members, lockMember{name, start, end, raw[end-len(value) : end]})
	}
	return members, nil
}

type deletion struct{ start, end int }

func containsListenerURL(raw []byte, listener string) bool {
	return bytes.Contains(raw, []byte(listener+"/")) || bytes.Contains(raw, []byte(listener+`\/`))
}

func normalizeLock(raw []byte, listener string, verified lockBinding) ([]byte, error) {
	if !containsListenerURL(raw, listener) {
		return raw, nil
	}
	if !json.Valid(raw) {
		return nil, errors.New("invalid npm lockfile")
	}
	root, err := lockMembers(raw)
	if err != nil {
		return nil, err
	}
	var edits []deletion
	var visit func([]byte, int, bool, int) error
	visit = func(records []byte, offset int, legacy bool, depth int) error {
		if depth > 128 {
			return errors.New("npm dependency nesting limit exceeded")
		}
		nodes, err := lockMembers(records)
		if err != nil {
			return err
		}
		for _, node := range nodes {
			if !containsListenerURL(node.raw, listener) {
				continue
			}
			pkg := node.name
			if !legacy {
				i := strings.LastIndex("/"+pkg, "/node_modules/")
				if i < 0 {
					continue
				}
				pkg = ("/" + pkg)[i+len("/node_modules/"):]
			}
			fields, err := lockMembers(node.raw)
			if err != nil {
				return err
			}
			var ver, sri, url string
			resolved := -1
			entryBase := offset + node.end - len(node.raw)
			for i, field := range fields {
				switch field.name {
				case "name":
					if err := json.Unmarshal(field.raw, &pkg); err != nil {
						return err
					}
				case "version":
					if err := json.Unmarshal(field.raw, &ver); err != nil {
						return err
					}
				case "integrity":
					if err := json.Unmarshal(field.raw, &sri); err != nil {
						return err
					}
				case "resolved":
					if err := json.Unmarshal(field.raw, &url); err != nil {
						return err
					}
					resolved = i
				case "dependencies":
					if legacy && containsListenerURL(field.raw, listener) {
						if err := visit(field.raw, entryBase+field.end-len(field.raw), true, depth+1); err != nil {
							return err
						}
					}
				}
			}
			if !strings.HasPrefix(url, listener+"/") {
				continue
			}
			if !verified(pkg, ver, sri, url) {
				return errors.New("cannot establish a portable registry binding for a current-listener tarball; lockfile retained")
			}
			field := fields[resolved]
			start, end := field.start, field.end
			// InputOffset after More points at the comma (or first key).
			if resolved > 0 {
				start = fields[resolved-1].end
			} else if len(fields) > 1 {
				comma := bytes.IndexByte(node.raw[end:fields[1].end], ',')
				if comma < 0 {
					return errors.New("missing lockfile separator")
				}
				end += comma + 1
			}
			edits = append(edits, deletion{entryBase + start, entryBase + end})
		}
		return nil
	}
	for _, field := range root {
		if field.name == "packages" || field.name == "dependencies" {
			if err := visit(field.raw, field.end-len(field.raw), field.name == "dependencies", 0); err != nil {
				return nil, err
			}
		}
	}
	if len(edits) == 0 {
		return raw, nil
	}
	slices.SortFunc(edits, func(a, b deletion) int { return a.start - b.start })
	out := make([]byte, 0, len(raw))
	pos := 0
	for _, edit := range edits {
		out = append(out, raw[pos:edit.start]...)
		pos = edit.end
	}
	out = append(out, raw[pos:]...)
	if !json.Valid(out) {
		return nil, errors.New("refusing invalid lockfile edit")
	}
	return out, nil
}

var npmLockPaths = []string{"npm-shrinkwrap.json", "package-lock.json", filepath.Join("node_modules", ".package-lock.json")}

const maxLockSize = 64 << 20

func snapshotRunLockfiles(dir, listener string) map[string]bool {
	before := make(map[string]bool)
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			for _, name := range npmLockPaths {
				before[name] = true
			}
		}
		return before
	}
	defer root.Close()
	for _, name := range npmLockPaths {
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			before[name] = true
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxLockSize {
			continue
		}
		f, err := root.Open(name)
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxLockSize+1))
		f.Close()
		if err == nil && len(raw) <= maxLockSize {
			before[name] = !containsListenerURL(raw, listener)
		}
	}
	return before
}

func normalizeRunLockfiles(dir string, before map[string]bool, listener string, verified lockBinding) error {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	for _, name := range npmLockPaths {
		safeBefore := before[name]
		if err := normalizeLockFile(root, name, listener, verified, safeBefore); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func normalizeLockFile(root *os.Root, name, listener string, verified lockBinding, safeBefore bool) error {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing non-regular lockfile")
	}

	f, err := root.Open(name)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLockSize+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(raw) > maxLockSize {
		return errors.New("lockfile exceeds size limit")
	}
	if containsListenerURL(raw, listener) && !safeBefore {
		return errors.New("cannot prove lockfile binding was introduced by this run")
	}
	out, err := normalizeLock(raw, listener, verified)
	if err != nil || bytes.Equal(out, raw) {
		return err
	}
	tmp := filepath.Join(filepath.Dir(name), ".douse-lock-"+rand.Text())
	staged, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = staged.Write(out)
	if err == nil {
		err = staged.Chmod(info.Mode().Perm())
	}
	if err == nil {
		err = staged.Sync()
	}
	closeErr := staged.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	now, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(info, now) || info.ModTime() != now.ModTime() || info.Size() != now.Size() {
		return errors.New("lockfile changed during normalization")
	}
	return root.Rename(tmp, name)
}
