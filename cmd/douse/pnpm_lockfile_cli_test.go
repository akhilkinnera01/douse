package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/douse/internal/lockdiff"
)

const pnpmFixtureDir = "../../internal/lockdiff/testdata/pnpm"

func readPnpmFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pnpmFixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDefaultProjectLockfile(t *testing.T) {
	dir := t.TempDir()
	if got, want := defaultProjectLockfile(dir), filepath.Join(dir, "package-lock.json"); got != want {
		t.Fatalf("empty project: got %q, want %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := defaultProjectLockfile(dir), filepath.Join(dir, "pnpm-lock.yaml"); got != want {
		t.Fatalf("pnpm project: got %q, want %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := defaultProjectLockfile(dir), filepath.Join(dir, "package-lock.json"); got != want {
		t.Fatalf("project with both lockfiles: got %q, want %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(dir, "npm-shrinkwrap.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := defaultProjectLockfile(dir), filepath.Join(dir, "npm-shrinkwrap.json"); got != want {
		t.Fatalf("project with shrinkwrap + package-lock: got %q, want %q", got, want)
	}
}

// The same workspace change, written by pnpm and by npm, must produce the
// same lockdiff summary through the CLI.
func TestCLILockdiffPnpmMatchesNpm(t *testing.T) {
	summary := func(base, head string) lockdiff.Report {
		t.Helper()
		var out, errBuf bytes.Buffer
		args := []string{"lockdiff", filepath.Join(pnpmFixtureDir, base), filepath.Join(pnpmFixtureDir, head), "--offline", "--json"}
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("%v: %v (stderr=%s)", args, err, errBuf.String())
		}
		var rep lockdiff.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		return rep
	}
	pnpmRep := summary("workspace-rev1.pnpm-lock.yaml", "workspace-rev2.pnpm-lock.yaml")
	npmRep := summary("workspace-rev1.package-lock.json", "workspace-rev2.package-lock.json")
	if pnpmRep.TotalChanged != 3 || pnpmRep.Added != 1 || pnpmRep.Upgraded != 2 || !pnpmRep.Passed {
		t.Fatalf("unexpected pnpm report: %+v", pnpmRep)
	}
	if pnpmRep.TotalChanged != npmRep.TotalChanged || pnpmRep.Added != npmRep.Added ||
		pnpmRep.Upgraded != npmRep.Upgraded || pnpmRep.Quarantined != npmRep.Quarantined ||
		pnpmRep.Allowed != npmRep.Allowed || pnpmRep.Passed != npmRep.Passed {
		t.Fatalf("pnpm and npm summaries differ:\npnpm=%+v\nnpm=%+v", pnpmRep, npmRep)
	}
}

func TestCLILockdiffPnpmTamperedIntegrityExitsOne(t *testing.T) {
	dir := t.TempDir()
	base := readPnpmFixture(t, "workspace-rev1.pnpm-lock.yaml")
	// Rewrite the recorded integrity of one package without changing its version.
	const ms = "ms@2.1.3:\n    resolution: {integrity: sha512-"
	idx := bytes.Index(base, []byte(ms))
	if idx < 0 {
		t.Fatal("fixture no longer records ms@2.1.3")
	}
	head := append([]byte(nil), base...)
	pos := idx + len(ms)
	if head[pos] == 'A' {
		head[pos] = 'B'
	} else {
		head[pos] = 'A'
	}
	basePath := filepath.Join(dir, "base", "pnpm-lock.yaml")
	headPath := filepath.Join(dir, "head", "pnpm-lock.yaml")
	for p, raw := range map[string][]byte{basePath: base, headPath: head} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errBuf bytes.Buffer
	err := run([]string{"lockdiff", basePath, headPath, "--offline", "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1, got %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.IntegrityMutations != 1 || rep.Quarantined != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestCLILockdiffRejectsUnsupportedLockfilesAsOperationalErrors(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(pnpmFixtureDir, "workspace-rev1.pnpm-lock.yaml")
	cases := map[string]string{
		"pnpm-lock.yaml": "lockfileVersion: '6.0'\n",
		"yarn.lock":      "# yarn lockfile v1\n",
		"bun.lock":       "{}\n",
	}
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		err := run([]string{"lockdiff", good, path, "--offline", "--json"}, &out, &errBuf)
		var ec exitCodeError
		if !errors.As(err, &ec) || ec.code != 2 {
			t.Fatalf("%s: expected exit code 2, got %v", name, err)
		}
		if out.Len() != 0 {
			t.Fatalf("%s: expected empty stdout, got %s", name, out.String())
		}
	}
}

func TestCLILockdiffGitModeDefaultsToPnpmLockfile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	repo := t.TempDir()
	runGitOrFail(t, repo, "init")
	runGitOrFail(t, repo, "config", "user.email", "dev@example.com")
	runGitOrFail(t, repo, "config", "user.name", "Douse Test")
	lockPath := filepath.Join(repo, "pnpm-lock.yaml")
	if err := os.WriteFile(lockPath, readPnpmFixture(t, "workspace-rev1.pnpm-lock.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repo, "add", "pnpm-lock.yaml")
	runGitOrFail(t, repo, "commit", "-m", "initial lockfile")
	runGitOrFail(t, repo, "branch", "-M", "main")
	if err := os.WriteFile(lockPath, readPnpmFixture(t, "workspace-rev2.pnpm-lock.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(repo)
	var out, errBuf bytes.Buffer
	if err := run([]string{"lockdiff", "--base", "main", "--offline", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdiff --base main failed: %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.BaseLockfile != "main:pnpm-lock.yaml" || rep.TotalChanged != 3 || !rep.Passed {
		t.Fatalf("unexpected git lockdiff report: %+v", rep)
	}
}

func TestCLIScanPnpmLockfileWithOSVMalware(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				results[i] = map[string]any{}
				if q.Package.Name == "ms" && q.Version == "2.1.3" {
					results[i]["vulns"] = []map[string]string{{"id": "MAL-2026-0094"}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/query":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-0094"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "pnpm-lock.yaml"), readPnpmFixture(t, "workspace-rev2.pnpm-lock.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	t.Chdir(project)

	var out, errBuf bytes.Buffer
	err := run([]string{"scan", "--osv-url", srv.URL, "--data-dir", dataDir, "--json"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 for malware, got %v (stderr=%s)", err, errBuf.String())
	}
	var rep struct {
		Lockfile      string `json:"lockfile"`
		TotalPackages int    `json:"total_packages"`
		MalwareCount  int    `json:"malware_count"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode scan report: %v", err)
	}
	if rep.Lockfile != "pnpm-lock.yaml" || rep.TotalPackages != 23 || rep.MalwareCount != 1 {
		t.Fatalf("unexpected scan report: %+v\n%s", rep, out.String())
	}
	if !strings.Contains(out.String(), "packages/core") {
		t.Fatalf("expected the importer path of ms@2.1.3 in the scan report:\n%s", out.String())
	}
}

func TestLoadOptionalLockfileGraphReadsPnpmLockfile(t *testing.T) {
	g := loadOptionalLockfileGraph(filepath.Join(pnpmFixtureDir, "workspace-rev2.pnpm-lock.yaml"))
	if g == nil {
		t.Fatal("expected a dependency graph from pnpm-lock.yaml")
	}
	paths, workspaces := g.TracePaths("supports-color", "7.2.0", 5)
	if len(paths) == 0 || len(workspaces) == 0 {
		t.Fatalf("expected paths and workspaces for supports-color@7.2.0, got %v %v", paths, workspaces)
	}
	if !strings.Contains(strings.Join(paths, "\n"), "packages/cli -> chalk@4.1.2 -> supports-color@7.2.0") {
		t.Fatalf("unexpected paths: %v", paths)
	}
}
