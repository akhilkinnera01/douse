package lockdiff

import (
	"path"
	"slices"
	"strings"
)

type depEdge struct {
	name string
	kind string // "", "optional", "dev", "peer"
	// target is the graph node the edge points at when the lockfile records
	// it directly (pnpm). npm edges leave it empty and are resolved through
	// node_modules lookup.
	target string
}

type graphNode struct {
	path        string
	name        string
	version     string
	isRoot      bool
	isWorkspace bool
	linkTarget  string
	optional    bool
	dev         bool
	edges       []depEdge
}

// Graph models the resolved dependency topology of a parsed package-lock.json
// so findings can be traced back to the owning root project or monorepo workspace.
type Graph struct {
	nodes map[string]*graphNode
	roots []string
}

func buildGraphV2(rawPkgs map[string]rawLockPkg, rootName string) *Graph {
	if len(rawPkgs) == 0 {
		return nil
	}
	g := &Graph{
		nodes: make(map[string]*graphNode, len(rawPkgs)),
	}
	paths := make([]string, 0, len(rawPkgs))
	for p := range rawPkgs {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	for _, p := range paths {
		raw := rawPkgs[p]
		isRoot := p == ""
		isWorkspace := !isRoot && !raw.Link && !isNodeModulesPath(p)
		name := strings.TrimSpace(raw.Name)
		if name == "" {
			if isRoot {
				name = strings.TrimSpace(rootName)
				if name == "" {
					name = "root"
				}
			} else if isWorkspace {
				name = p
			} else {
				name = packageNameFromLockPath(p)
			}
		}

		node := &graphNode{
			path:        p,
			name:        name,
			version:     strings.TrimSpace(raw.Version),
			isRoot:      isRoot,
			isWorkspace: isWorkspace,
			optional:    raw.Optional,
			dev:         raw.Dev,
		}
		if raw.Link {
			node.linkTarget = strings.TrimPrefix(path.Clean(strings.TrimSpace(raw.Resolved)), "./")
		}
		node.edges = collectRawEdges(raw)
		g.nodes[p] = node
		if isRoot || isWorkspace {
			g.roots = append(g.roots, p)
		}
	}
	// Prefer specific workspaces before root so monorepo paths lead with `apps/web`
	// instead of traversing root -> workspace link -> dep when a workspace owns it.
	slices.SortFunc(g.roots, func(a, b string) int {
		if a == "" && b != "" {
			return 1
		}
		if a != "" && b == "" {
			return -1
		}
		return strings.Compare(a, b)
	})
	return g
}

func buildGraphV1(rawDeps map[string]rawLockV1Dep, rootName string) *Graph {
	if len(rawDeps) == 0 {
		return nil
	}
	if strings.TrimSpace(rootName) == "" {
		rootName = "root"
	}
	g := &Graph{
		nodes: map[string]*graphNode{
			"": {path: "", name: rootName, isRoot: true},
		},
		roots: []string{""},
	}

	var walk func(parentPath string, deps map[string]rawLockV1Dep)
	walk = func(parentPath string, deps map[string]rawLockV1Dep) {
		names := make([]string, 0, len(deps))
		for n := range deps {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, name := range names {
			dep := deps[name]
			p := "node_modules/" + name
			if parentPath != "" {
				p = parentPath + "/node_modules/" + name
			}
			kind := ""
			if dep.Optional {
				kind = "optional"
			} else if dep.Dev {
				kind = "dev"
			}
			if parent := g.nodes[parentPath]; parent != nil {
				parent.edges = append(parent.edges, depEdge{name: name, kind: kind})
			}
			node := &graphNode{
				path:     p,
				name:     name,
				version:  strings.TrimSpace(dep.Version),
				optional: dep.Optional,
				dev:      dep.Dev,
			}
			reqNames := make([]string, 0, len(dep.Requires))
			for rn := range dep.Requires {
				reqNames = append(reqNames, rn)
			}
			slices.Sort(reqNames)
			for _, rn := range reqNames {
				node.edges = append(node.edges, depEdge{name: rn})
			}
			g.nodes[p] = node
			if len(dep.Dependencies) > 0 {
				walk(p, dep.Dependencies)
			}
		}
	}
	walk("", rawDeps)
	return g
}

func isNodeModulesPath(p string) bool {
	return strings.HasPrefix(p, "node_modules/") || strings.Contains(p, "/node_modules/")
}

func collectRawEdges(raw rawLockPkg) []depEdge {
	type pair struct {
		m    map[string]string
		kind string
	}
	var edges []depEdge
	seen := make(map[string]bool)
	for _, group := range []pair{
		{raw.Dependencies, ""},
		{raw.OptionalDependencies, "optional"},
		{raw.DevDependencies, "dev"},
		{raw.PeerDependencies, "peer"},
	} {
		if len(group.m) == 0 {
			continue
		}
		names := make([]string, 0, len(group.m))
		for n := range group.m {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			edges = append(edges, depEdge{name: n, kind: group.kind})
		}
	}
	return edges
}

// resolveEdge resolves `depName` imported from lockfile node `fromPath`
// following Node/npm upward `node_modules` directory lookup.
func (g *Graph) resolveEdge(fromPath, depName string) string {
	dir := fromPath
	for {
		cand := "node_modules/" + depName
		if dir != "" {
			cand = dir + "/node_modules/" + depName
		}
		if node, ok := g.nodes[cand]; ok {
			if node.linkTarget != "" {
				if _, ok := g.nodes[node.linkTarget]; ok {
					return node.linkTarget
				}
			}
			return cand
		}
		if dir == "" {
			break
		}
		if idx := strings.LastIndexByte(dir, '/'); idx >= 0 {
			dir = dir[:idx]
		} else {
			dir = ""
		}
	}
	return ""
}

// TracePaths returns up to maxPaths shortest human-readable dependency chains
// from the root project or monorepo workspaces to pkg@ver (or any version of
// pkg when ver is empty), along with the complete deduplicated list of owning
// workspaces that reach pkg@ver (not truncated by maxPaths).
func (g *Graph) TracePaths(pkg, ver string, maxPaths int) (paths []string, workspaces []string) {
	if g == nil || pkg == "" {
		return nil, nil
	}
	if maxPaths <= 0 {
		maxPaths = 3
	}

	seenPaths := make(map[string]bool)
	seenWS := make(map[string]bool)

	for _, start := range g.roots {
		foundPath := g.bfsFromRoot(start, pkg, ver)
		if foundPath == "" {
			continue
		}
		if len(paths) < maxPaths && !seenPaths[foundPath] {
			seenPaths[foundPath] = true
			paths = append(paths, foundPath)
		}

		wsLabel := g.workspaceLabel(start)
		if wsLabel != "" && !seenWS[wsLabel] {
			seenWS[wsLabel] = true
			workspaces = append(workspaces, wsLabel)
		}
	}

	// Fallback if a lockfile omitted edges (minimal/handcrafted lockfile): report
	// the lockfile node path directly so the developer still sees where it lives.
	if len(paths) == 0 {
		var matched []string
		for p, n := range g.nodes {
			if n.isRoot || n.isWorkspace || n.linkTarget != "" {
				continue
			}
			if n.name == pkg && (ver == "" || n.version == ver) {
				matched = append(matched, p)
			}
		}
		slices.Sort(matched)
		for _, p := range matched {
			if len(paths) < maxPaths {
				n := g.nodes[p]
				label := formatNodeStep(n, "")
				if p != n.name+"@"+n.version {
					label += " (" + p + ")"
				}
				paths = append(paths, label)
			}
			if ws := workspaceFromNodePath(p); ws != "" && !seenWS[ws] {
				seenWS[ws] = true
				workspaces = append(workspaces, ws)
			}
		}
	}
	return paths, workspaces
}

func (g *Graph) workspaceLabel(rootPath string) string {
	n := g.nodes[rootPath]
	if n == nil {
		return ""
	}
	if n.isWorkspace {
		return n.path
	}
	if n.name != "" {
		return n.name
	}
	return "root"
}

func workspaceFromNodePath(p string) string {
	idx := strings.Index(p, "/node_modules/")
	if idx > 0 {
		return p[:idx]
	}
	return ""
}

func (g *Graph) bfsFromRoot(start, targetPkg, targetVer string) string {
	type step struct {
		nodePath string
		edgeKind string
		parent   int
	}
	const maxDepth = 12
	queue := []step{{nodePath: start, parent: -1}}
	depths := []int{0}
	visited := map[string]bool{start: true}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		depth := depths[head]
		node := g.nodes[cur.nodePath]
		if node == nil {
			continue
		}
		if head > 0 && node.name == targetPkg && (targetVer == "" || node.version == targetVer) {
			var chain []string
			for idx := head; idx >= 0; idx = queue[idx].parent {
				s := queue[idx]
				n := g.nodes[s.nodePath]
				if idx == 0 {
					chain = append(chain, formatRootLabel(n))
				} else {
					chain = append(chain, formatNodeStep(n, s.edgeKind))
				}
			}
			slices.Reverse(chain)
			return strings.Join(chain, " -> ")
		}
		if depth >= maxDepth {
			continue
		}
		for _, e := range node.edges {
			nextPath := e.target
			if nextPath == "" {
				nextPath = g.resolveEdge(cur.nodePath, e.name)
			}
			if nextPath == "" || visited[nextPath] {
				continue
			}
			// Avoid traversing from root into a workspace that will be searched
			// directly as its own root with a cleaner workspace prefix.
			if nextNode := g.nodes[nextPath]; nextNode != nil && nextNode.isWorkspace && cur.nodePath == "" {
				continue
			}
			visited[nextPath] = true
			queue = append(queue, step{nodePath: nextPath, edgeKind: e.kind, parent: head})
			depths = append(depths, depth+1)
		}
	}
	return ""
}

func formatRootLabel(n *graphNode) string {
	if n == nil {
		return "root"
	}
	if n.isWorkspace {
		if n.name != "" && n.name != n.path {
			return n.path + " (" + n.name + ")"
		}
		return n.path
	}
	if n.name != "" {
		return n.name
	}
	return "root"
}

func formatNodeStep(n *graphNode, edgeKind string) string {
	if n == nil {
		return ""
	}
	s := n.name
	if n.version != "" {
		s += "@" + n.version
	}
	kind := edgeKind
	if kind == "" && n.optional {
		kind = "optional"
	}
	if kind != "" {
		s += " (" + kind + ")"
	}
	return s
}

// TracePackagePaths finds dependency paths for pkg@ver in the parsed Lockfile.
func (l Lockfile) TracePackagePaths(pkg, ver string, maxPaths int) (paths []string, workspaces []string) {
	return l.Graph.TracePaths(pkg, ver, maxPaths)
}
