package orgrollout_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests run org-ci.sh and check-policy.sh against local git repositories,
// a local release mirror and a stand-in douse that records how it is called,
// so they need no network and no douse build. rehearse.sh runs the same
// scripts with real douse builds and packages from the npm registry.

const version = "1.2.3"

// fakeDouse records each call in $FAKE_DOUSE/calls and answers from the files
// there: <kind>.out on stdout, <kind>.err on stderr and <kind>.rc as the exit
// status. A policy load (an offline lockdiff of two empty lockfiles, as
// check-policy.sh runs it) fails as douse does when the policy file at
// --policy-ref has a field douse does not know.
const fakeDouse = `#!/usr/bin/env bash
set -eu
dir=${FAKE_DOUSE:?}
printf '%s\n' "$*" >>"$dir/calls"
reply() {
	if [ -f "$dir/$1.out" ]; then cat "$dir/$1.out"; fi
	if [ -f "$dir/$1.err" ]; then cat "$dir/$1.err" >&2; fi
	exit "$(cat "$dir/$1.rc" 2>/dev/null || echo 0)"
}
flag() {
	local name=$1 prev=
	shift
	for a in "$@"; do
		if [ "$prev" = "$name" ]; then
			printf '%s\n' "$a"
			return
		fi
		prev=$a
	done
}
case $1 in
run)
	printf '%s\n' "${npm_config_cache:-}" >"$dir/run.npm-cache"
	data=$(flag --data-dir "$@")
	if [ -n "$data" ] && [ -f "$dir/run.audit" ]; then
		mkdir -p "$data"
		cp "$dir/run.audit" "$data/audit.jsonl"
	fi
	reply run
	;;
approvals) reply approvals ;;
lockdiff)
	if [ "$2" = --base ]; then reply lockdiff; fi
	case $4 in
	*/empty-lock.json)
		policy=$(flag --policy "$@")
		ref=$(flag --policy-ref "$@")
		content=$(git show "$ref:$(realpath --relative-to=. "$policy")")
		case $content in
		*bad_field*)
			echo 'douse: policy: unknown field "bad_field"' >&2
			exit 2
			;;
		esac
		echo '{"items": []}'
		;;
	*) reply fullcheck ;;
	esac
	;;
*)
	echo "fake douse: unexpected call: $*" >&2
	exit 3
	;;
esac
`

// fakeCosign records its arguments in $FAKE_COSIGN_LOG and accepts a bundle
// whose content is "good".
const fakeCosign = `#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"${FAKE_COSIGN_LOG:?}"
prev=
for a in "$@"; do
	if [ "$prev" = --bundle ]; then bundle=$a; fi
	prev=$a
done
[ "$(cat "$bundle")" = good ]
`

const (
	policyV1    = `{"profile": "balanced", "blocked_packages": ["event-stream@3.3.6"]}` + "\n"
	policyV2    = `{"profile": "balanced", "blocked_packages": ["event-stream@3.3.6", "left-pad@1.3.0"]}` + "\n"
	policyLoose = `{"profile": "audit-only"}` + "\n"
)

func requireTools(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the organization job runs on Linux runners")
	}
	for _, tool := range []string{"bash", "git", "jq", "tar", "sha256sum", "awk", "realpath"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found on PATH", tool)
		}
	}
}

// baseEnv is the caller's environment without settings that would change
// what the scripts or git do.
func baseEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "GIT_") || strings.HasPrefix(key, "DOUSE_") ||
			strings.HasPrefix(key, "FAKE_") || key == "RUNNER_TEMP" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=Policy Owner", "-c", "user.email=owner@example.invalid"}, args...)...)
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

type result struct {
	out  string // stdout and stderr
	code int
}

func run(t *testing.T, dir string, env []string, name string, args ...string) result {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		return result{out.String(), exitErr.ExitCode()}
	case err != nil:
		t.Fatalf("run %s: %v", name, err)
	}
	return result{out.String(), 0}
}

func (r result) wants(t *testing.T, code int, want []string, dontWant ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit status %d, want %d", r.code, code)
	}
	for _, s := range want {
		if !strings.Contains(r.out, s) {
			t.Errorf("output lacks %q", s)
		}
	}
	for _, s := range dontWant {
		if strings.Contains(r.out, s) {
			t.Errorf("output has %q", s)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", r.out)
	}
}

// makeRelease writes a douse release to mirror/<version> as the release
// workflow publishes it for linux_amd64, with the stand-in douse in the
// archive, and returns the SHA-256 of its checksums.txt.
func makeRelease(t *testing.T, mirror, version string) string {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: "douse", Mode: 0o755, Size: int64(len(fakeDouse)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(fakeDouse)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	asset := "douse_" + version + "_linux_amd64.tar.gz"
	dir := filepath.Join(mirror, version)
	writeFile(t, filepath.Join(dir, asset), archive.String(), 0o644)
	checksums := sha256Hex(archive.Bytes()) + "  " + asset + "\n"
	writeFile(t, filepath.Join(dir, "checksums.txt"), checksums, 0o644)
	return sha256Hex([]byte(checksums))
}

// policyRepo is a checkout of a central policy repository with the scripts
// in ci/, policy v1 (tagged policy-v1) and v2 on main, and a looser policy on
// the unmerged branch loosen.
type policyRepo struct {
	dir                     string
	v1, v2, loose           string
	sha1, sha2, shaLoose    string
	mirror, checksumsSHA256 string
}

type pin struct {
	Ref    string `json:"ref"`
	SHA256 string `json:"sha256"`
}

type release struct {
	Version         string `json:"version"`
	ChecksumsSHA256 string `json:"checksums_sha256"`
}

type enrollment struct {
	Stage  string  `json:"stage"`
	Policy pin     `json:"policy"`
	Douse  release `json:"douse"`
}

func newPolicyRepo(t *testing.T) *policyRepo {
	t.Helper()
	requireTools(t)
	p := &policyRepo{dir: t.TempDir(), mirror: t.TempDir()}
	git(t, p.dir, "init", "-q", "-b", "main")
	for _, name := range []string{"org-ci.sh", "check-policy.sh"} {
		// Read through os so that go test's cache keys on the scripts.
		script, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(p.dir, "ci", name), string(script), 0o755)
	}
	git(t, p.dir, "add", "ci")
	p.v1, p.sha1 = p.commitPolicy(t, policyV1, "Add the npm policy")
	git(t, p.dir, "tag", "policy-v1")
	p.v2, p.sha2 = p.commitPolicy(t, policyV2, "Block left-pad@1.3.0")
	git(t, p.dir, "checkout", "-q", "-b", "loosen")
	p.loose, p.shaLoose = p.commitPolicy(t, policyLoose, "Stop blocking anything")
	git(t, p.dir, "checkout", "-q", "main")
	p.checksumsSHA256 = makeRelease(t, p.mirror, version)
	return p
}

func (p *policyRepo) commitPolicy(t *testing.T, policy, message string) (commit, sha string) {
	t.Helper()
	writeFile(t, filepath.Join(p.dir, "npm", "douse-policy.json"), policy, 0o644)
	git(t, p.dir, "add", "npm")
	git(t, p.dir, "commit", "-q", "-m", message)
	return git(t, p.dir, "rev-parse", "HEAD"), sha256Hex([]byte(policy))
}

// enroll writes rollout.json in the checkout.
func (p *policyRepo) enroll(t *testing.T, repos map[string]enrollment) {
	t.Helper()
	data, err := json.MarshalIndent(map[string]any{
		"schema":      1,
		"policy_path": "npm/douse-policy.json",
		"repos":       repos,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(p.dir, "rollout.json"), string(data)+"\n", 0o644)
}

// enrollment pins the policy revision and the mirror's release.
func (p *policyRepo) enrollment(stage, ref, sha string) enrollment {
	return enrollment{Stage: stage, Policy: pin{ref, sha}, Douse: release{version, p.checksumsSHA256}}
}

type reply struct {
	rc       int
	out, err string
}

func report(quarantined int, items ...map[string]any) string {
	if items == nil {
		items = []map[string]any{}
	}
	data, _ := json.Marshal(map[string]any{
		"total_changed": len(items),
		"quarantined":   quarantined,
		"warned":        0,
		"allowed":       len(items) - quarantined,
		"errors":        0,
		"profile":       "balanced",
		"policy":        map[string]any{"path": "npm/douse-policy.json", "commit": strings.Repeat("a", 40), "sha256": strings.Repeat("b", 64)},
		"items":         items,
	})
	return string(data) + "\n"
}

func item(decision, pkg, version, reason string) map[string]any {
	return map[string]any{
		"decision": decision,
		"reason":   reason,
		"change":   map[string]any{"kind": "ADDED", "package": pkg, "next_version": version},
	}
}

var blocked = item("QUARANTINE", "left-pad", "1.3.0", `package matches policy blocklist pattern "left-pad@1.3.0"`)

func runSummary(exit, child, quarantines int) string {
	data, _ := json.Marshal(map[string]any{
		"event":                  "run_summary",
		"exit_code":              exit,
		"child_exit_code":        child,
		"unresolved_quarantines": quarantines,
		"unresolved_refusals":    0,
		"profile":                "balanced",
		"policy":                 map[string]any{"sha256": strings.Repeat("b", 64)},
	})
	return string(data) + "\n"
}

// job is a run of org-ci.sh: its output and exit status, the stand-in
// douse's calls, the job's scratch directory and the npm cache the install
// ran with.
type job struct {
	result
	calls         []string
	runner        string
	npmCacheOfRun string
}

// runJob runs org-ci.sh for example/app, enrolled as rollout.json says, in a
// checkout with a package-lock.json, with the stand-in douse answering as
// replies says (by default, a clean lockdiff and install) and writing audit
// as the install's audit.jsonl.
func runJob(t *testing.T, p *policyRepo, event string, replies map[string]reply, audit string, env ...string) job {
	t.Helper()
	app, fake, runner := t.TempDir(), t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(app, "package-lock.json"), `{"lockfileVersion": 3, "packages": {"": {}}}`+"\n", 0o644)
	answers := map[string]reply{
		"lockdiff":  {out: report(0)},
		"fullcheck": {out: report(0)},
		"approvals": {out: `{"approvals": []}` + "\n"},
		"run":       {err: runSummary(0, 0, 0)},
	}
	for kind, r := range replies {
		answers[kind] = r
	}
	for kind, r := range answers {
		writeFile(t, filepath.Join(fake, kind+".out"), r.out, 0o644)
		writeFile(t, filepath.Join(fake, kind+".err"), r.err, 0o644)
		writeFile(t, filepath.Join(fake, kind+".rc"), strconv.Itoa(r.rc)+"\n", 0o644)
	}
	if audit != "" {
		writeFile(t, filepath.Join(fake, "run.audit"), audit, 0o644)
	}
	vars := append(baseEnv(),
		"DOUSE_ORG_POLICY_REPO="+p.dir,
		"DOUSE_ORG_REPO=example/app",
		"DOUSE_ORG_EVENT="+event,
		"DOUSE_ORG_RELEASES="+p.mirror,
		"DOUSE_ORG_VERIFY_SIGNATURE=false",
		"RUNNER_TEMP="+runner,
		"FAKE_DOUSE="+fake,
	)
	r := run(t, app, append(vars, env...), "bash", filepath.Join(p.dir, "ci", "org-ci.sh"))
	j := job{result: r, runner: runner}
	if data, err := os.ReadFile(filepath.Join(fake, "calls")); err == nil {
		j.calls = strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	}
	if data, err := os.ReadFile(filepath.Join(fake, "run.npm-cache")); err == nil {
		j.npmCacheOfRun = strings.TrimSpace(string(data))
	}
	return j
}

func TestOrgJobRefusesWhatItCannotTrust(t *testing.T) {
	cases := []struct {
		name  string
		event string
		setup func(t *testing.T, p *policyRepo) []string
		want  func(p *policyRepo) string
	}{
		{"unknown event", "release", nil, func(*policyRepo) string { return `::error::unknown event "release"` }},
		{"repository not enrolled", "push", func(t *testing.T, p *policyRepo) []string {
			return []string{"DOUSE_ORG_REPO=example/other"}
		}, func(*policyRepo) string { return "::error::example/other is not enrolled in rollout.json" }},
		{"unknown stage", "push", func(t *testing.T, p *policyRepo) []string {
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment("shadow", p.v2, p.sha2)})
			return nil
		}, func(*policyRepo) string { return `::error::unknown stage "shadow" for example/app in rollout.json` }},
		{"policy ref not in the policy repository", "push", func(t *testing.T, p *policyRepo) []string {
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", strings.Repeat("0", 40), p.sha2)})
			return nil
		}, func(*policyRepo) string {
			return "::error::policy ref " + strings.Repeat("0", 40) + " is not in the policy repository"
		}},
		{"policy ref on an unmerged branch", "pull_request", func(t *testing.T, p *policyRepo) []string {
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.loose, p.shaLoose)})
			return nil
		}, func(p *policyRepo) string {
			return "::error::policy ref " + p.loose[:12] + " is not on the policy repository's main branch"
		}},
		{"checksums.txt is not the pinned one", "push", func(t *testing.T, p *policyRepo) []string {
			e := p.enrollment("enforce", p.v2, p.sha2)
			e.Douse.ChecksumsSHA256 = strings.Repeat("0", 64)
			p.enroll(t, map[string]enrollment{"example/app": e})
			return nil
		}, func(p *policyRepo) string {
			return "::error::checksums.txt of douse " + version + " has SHA-256 " + p.checksumsSHA256 + ", not the pinned " + strings.Repeat("0", 64)
		}},
		{"release missing from the mirror", "push", func(t *testing.T, p *policyRepo) []string {
			e := p.enrollment("enforce", p.v2, p.sha2)
			e.Douse.Version = "9.9.9"
			p.enroll(t, map[string]enrollment{"example/app": e})
			return nil
		}, func(*policyRepo) string { return "::error::douse 9.9.9 is not in the release mirror" }},
		{"archive does not match checksums.txt", "push", func(t *testing.T, p *policyRepo) []string {
			asset := filepath.Join(p.mirror, version, "douse_"+version+"_linux_amd64.tar.gz")
			f, err := os.OpenFile(asset, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("tampered"); err != nil {
				t.Fatal(err)
			}
			return nil
		}, func(*policyRepo) string {
			return "::error::douse_" + version + "_linux_amd64.tar.gz has SHA-256 "
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyRepo(t)
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.v2, p.sha2)})
			var env []string
			if tc.setup != nil {
				env = tc.setup(t, p)
			}
			j := runJob(t, p, tc.event, nil, "", env...)
			j.wants(t, 2, []string{tc.want(p)})
			if len(j.calls) != 0 {
				t.Errorf("douse ran: %q", j.calls)
			}
		})
	}
}

func TestOrgJobAppliesTheStage(t *testing.T) {
	wouldQuarantine := `{"decision":"ALLOW_WARN","package":"left-pad","new_version":"1.3.0","reason":"[audit-only] would quarantine: ENV_ACCESS added"}` + "\n"
	blockedInstall := `{"decision":"QUARANTINE","package":"left-pad","new_version":"1.3.0","reason":"package matches policy blocklist pattern \"left-pad@1.3.0\""}` + "\n"
	findings := reply{rc: 1, out: report(1, blocked)}
	cases := []struct {
		name     string
		stage    string
		event    string
		replies  map[string]reply
		audit    string
		code     int
		want     []string
		dontWant []string
	}{
		{"audit stage records lockdiff findings", "audit", "pull_request",
			map[string]reply{"lockdiff": findings}, "", 0,
			[]string{
				"lockdiff: 1 changed, quarantined=1 warned=0 allowed=0 errors=0, profile balanced",
				`  QUARANTINE ADDED left-pad@1.3.0: package matches policy blocklist pattern "left-pad@1.3.0"`,
				"ci: douse lockdiff found findings; recorded only, in the audit stage",
				"ci: install passed",
			}, []string{"::error::", "::warning::"}},
		{"warn stage shows findings as warnings", "warn", "pull_request",
			map[string]reply{"lockdiff": findings}, wouldQuarantine, 0,
			[]string{
				"::warning::douse lockdiff found findings; not enforced in the warn stage",
				"  ALLOW_WARN left-pad@1.3.0: [audit-only] would quarantine: ENV_ACCESS added",
				"::warning::left-pad@1.3.0 would be quarantined in the enforce stage",
			}, []string{"::error::"}},
		{"enforce stage fails on findings", "enforce", "pull_request",
			map[string]reply{"lockdiff": findings}, "", 1,
			[]string{"::error::douse lockdiff found blocking findings", "ci: install passed"}, nil},
		{"enforce stage fails when lockdiff cannot check", "enforce", "pull_request",
			map[string]reply{"lockdiff": {rc: 2, err: "douse: lockdiff: base revision not found\n"}}, "", 2,
			[]string{
				"lockdiff: douse: lockdiff: base revision not found",
				"::error::douse lockdiff could not check this revision (exit 2)",
			}, nil},
		{"warn stage warns when lockdiff cannot check", "warn", "pull_request",
			map[string]reply{"lockdiff": {rc: 2, err: "douse: lockdiff: base revision not found\n"}}, "", 0,
			[]string{"::warning::douse lockdiff could not check this revision (exit 2); not enforced in the warn stage"},
			[]string{"::error::"}},
		{"a blocked release fails the install in the audit stage", "audit", "push",
			map[string]reply{"run": {rc: 1, err: runSummary(1, 1, 1)}}, blockedInstall, 1,
			[]string{
				"install: douse run exit 1, npm exit 1, quarantined=1 refused=0, profile balanced, policy sha256 bbbbbbbbbbbb",
				`  QUARANTINE left-pad@1.3.0: package matches policy blocklist pattern "left-pad@1.3.0"`,
				"::error::the install failed: a package stayed quarantined, or npm failed",
			}, nil},
		{"an install douse refused fails with 2", "warn", "push",
			map[string]reply{"run": {rc: 2, err: runSummary(2, 0, 0)}}, "", 2,
			[]string{"::error::douse refused part of the install (exit 2)"}, nil},
		{"the worst outcome decides", "enforce", "pull_request",
			map[string]reply{"lockdiff": findings, "run": {rc: 2, err: runSummary(2, 0, 0)}}, "", 2,
			[]string{"::error::douse lockdiff found blocking findings", "::error::douse refused part of the install (exit 2)"}, nil},
		{"douse refusing its settings stops the job", "audit", "push",
			map[string]reply{"run": {rc: 2, err: `{"event":"run_config_rejected","error":"policy file: SHA-256 does not match --policy-sha256"}` + "\n"}}, "", 2,
			[]string{"::error::douse run stopped before the install (exit 2): policy file: SHA-256 does not match --policy-sha256"},
			[]string{"install:"}},
		{"an older douse that rejects a flag stops the job", "enforce", "push",
			map[string]reply{"run": {rc: 1, err: "douse: flag provided but not defined: -policy-ref\n"}}, "", 2,
			[]string{"::error::douse run stopped before the install (exit 1): douse: flag provided but not defined: -policy-ref"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyRepo(t)
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment(tc.stage, p.v2, p.sha2)})
			j := runJob(t, p, tc.event, tc.replies, tc.audit)
			j.wants(t, tc.code, append([]string{"ci: repository example/app, event " + tc.event + ", stage " + tc.stage}, tc.want...), tc.dontWant...)
			lockdiffs := 0
			for _, c := range j.calls {
				if strings.HasPrefix(c, "lockdiff ") {
					lockdiffs++
				}
			}
			if want := map[string]int{"pull_request": 1, "push": 0}[tc.event]; lockdiffs != want {
				t.Errorf("douse lockdiff ran %d times, want %d: %q", lockdiffs, want, j.calls)
			}
		})
	}
}

func TestOrgJobPassesThePinnedPolicyAndTheTrustedApprovals(t *testing.T) {
	p := newPolicyRepo(t)
	policyArgs := "--policy " + p.dir + "/npm/douse-policy.json --policy-ref " + p.v1 + " --policy-sha256 " + p.sha1
	for _, stage := range []string{"audit", "warn", "enforce"} {
		t.Run(stage, func(t *testing.T) {
			// Pinned by tag: douse gets the commit the tag resolves to.
			p.enroll(t, map[string]enrollment{"example/app": p.enrollment(stage, "policy-v1", p.sha1)})
			j := runJob(t, p, "pull_request", nil, "", "DOUSE_ORG_BASE=origin/release")
			j.wants(t, 0, []string{"policy npm/douse-policy.json at policy-v1 (" + p.v1[:12] + "), pinned sha256 " + p.sha1[:12]})
			profile := " --profile audit-only"
			if stage == "enforce" {
				profile = ""
			}
			want := []string{
				"lockdiff --base origin/release " + policyArgs + " --osv=true --json",
				"run --approvals-ref origin/release " + policyArgs + profile + " --osv=true --data-dir " + j.runner +
					"/douse --log-format json -- npm ci --ignore-scripts --no-audit --no-fund",
			}
			if strings.Join(j.calls, "\n") != strings.Join(want, "\n") {
				t.Errorf("douse calls:\n%s\nwant:\n%s", strings.Join(j.calls, "\n"), strings.Join(want, "\n"))
			}
			if want := j.runner + "/npm-cache"; j.npmCacheOfRun != want {
				t.Errorf("npm cache of the install %q, want %q", j.npmCacheOfRun, want)
			}
		})
	}
}

func TestOrgJobScheduledRun(t *testing.T) {
	stamp := func(d time.Duration) string { return time.Now().UTC().Add(d).Format("2006-01-02T15:04:05Z") }
	expired, soon, later := stamp(-time.Hour), stamp(time.Hour), stamp(60*24*time.Hour)
	approvals := `{"approvals": [` +
		`{"package": "a", "version": "1.0.0", "approved_by": "Approver A", "expires_at": "` + expired + `"},` +
		`{"package": "b", "version": "2.0.0", "approved_by": "Approver B", "expires_at": "` + soon + `"},` +
		`{"package": "c", "version": "3.0.0", "approved_by": "Approver C", "expires_at": "` + later + `"}]}` + "\n"

	t.Run("checks every locked package and warns about expiring approvals", func(t *testing.T) {
		p := newPolicyRepo(t)
		p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.v2, p.sha2)})
		j := runJob(t, p, "schedule", map[string]reply{"approvals": {out: approvals}}, "")
		j.wants(t, 0, []string{
			"ci: offline check of every locked package: douse lockdiff exit 0",
			"::warning::approval of a@1.0.0 by Approver A expired at " + expired,
			"::warning::approval of b@2.0.0 by Approver B expires at " + soon + ", in ",
			"ci: install passed",
		}, "c@3.0.0")
		policyArgs := "--policy " + p.dir + "/npm/douse-policy.json --policy-ref " + p.v2 + " --policy-sha256 " + p.sha2
		want := []string{
			"lockdiff --offline " + j.runner + "/empty-lock.json package-lock.json --approvals-ref origin/main " + policyArgs + " --json",
			"approvals list --ref origin/main --json",
		}
		if len(j.calls) != 3 || j.calls[0] != want[0] || j.calls[1] != want[1] || !strings.HasPrefix(j.calls[2], "run ") {
			t.Errorf("douse calls:\n%s\nwant:\n%s\nrun ...", strings.Join(j.calls, "\n"), strings.Join(want, "\n"))
		}
	})

	t.Run("fails in the enforce stage on a blocked locked package", func(t *testing.T) {
		p := newPolicyRepo(t)
		p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.v2, p.sha2)})
		j := runJob(t, p, "schedule", map[string]reply{"fullcheck": {rc: 1, out: report(1, blocked)}}, "")
		j.wants(t, 1, []string{
			"full-check: 1 changed, quarantined=1 warned=0 allowed=0 errors=0, profile balanced",
			`  QUARANTINE ADDED left-pad@1.3.0: package matches policy blocklist pattern "left-pad@1.3.0"`,
			"::error::the offline check found blocking findings",
		})
	})

	t.Run("fails in the enforce stage when the approvals cannot be listed", func(t *testing.T) {
		p := newPolicyRepo(t)
		p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.v2, p.sha2)})
		j := runJob(t, p, "schedule", map[string]reply{"approvals": {rc: 2, err: "douse: approvals: revision not found\n"}}, "")
		j.wants(t, 2, []string{"::error::douse approvals list could not check this revision (exit 2)"})
	})
}

func TestOrgJobVerifiesTheReleaseSignature(t *testing.T) {
	bundle := func(p *policyRepo) string { return filepath.Join(p.mirror, version, "checksums.txt.sigstore.json") }
	withCosign := func(t *testing.T) (env []string, log string) {
		bin := t.TempDir()
		writeFile(t, filepath.Join(bin, "cosign"), fakeCosign, 0o755)
		log = filepath.Join(t.TempDir(), "cosign.log")
		return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_COSIGN_LOG=" + log, "DOUSE_ORG_VERIFY_SIGNATURE=true"}, log
	}
	setup := func(t *testing.T) *policyRepo {
		p := newPolicyRepo(t)
		p.enroll(t, map[string]enrollment{"example/app": p.enrollment("enforce", p.v2, p.sha2)})
		return p
	}

	t.Run("missing signature", func(t *testing.T) {
		p := setup(t)
		env, _ := withCosign(t)
		j := runJob(t, p, "push", nil, "", env...)
		j.wants(t, 2, []string{"::error::douse " + version + " has no checksums.txt.sigstore.json"})
	})

	t.Run("signature that does not verify", func(t *testing.T) {
		p := setup(t)
		writeFile(t, bundle(p), "bad", 0o644)
		env, _ := withCosign(t)
		j := runJob(t, p, "push", nil, "", env...)
		j.wants(t, 2, []string{"::error::the signature on checksums.txt of douse " + version + " does not verify"})
		if len(j.calls) != 0 {
			t.Errorf("douse ran: %q", j.calls)
		}
	})

	t.Run("signature from the release workflow", func(t *testing.T) {
		p := setup(t)
		writeFile(t, bundle(p), "good", 0o644)
		env, log := withCosign(t)
		j := runJob(t, p, "push", nil, "", env...)
		j.wants(t, 0, []string{"signature verified"})
		data, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		want := "verify-blob --bundle " + bundle(p) +
			" --certificate-identity https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v" + version +
			" --certificate-oidc-issuer https://token.actions.githubusercontent.com " + filepath.Join(p.mirror, version, "checksums.txt")
		if got := strings.TrimSpace(string(data)); got != want {
			t.Errorf("cosign %s\nwant cosign %s", got, want)
		}
	})

	t.Run("no cosign", func(t *testing.T) {
		if _, err := exec.LookPath("cosign"); err == nil {
			t.Skip("cosign is on PATH")
		}
		p := setup(t)
		j := runJob(t, p, "push", nil, "", "DOUSE_ORG_VERIFY_SIGNATURE=true")
		j.wants(t, 2, []string{"::error::cosign v3 is needed to verify the signature on checksums.txt"})
	})
}

// checkPolicy runs check-policy.sh in the policy repository's checkout,
// with app-a's main branch as the fleet for the preview.
func checkPolicy(t *testing.T, p *policyRepo, fullcheck reply, env ...string) result {
	t.Helper()
	app, fake := t.TempDir(), t.TempDir()
	git(t, app, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(app, "package-lock.json"), `{"lockfileVersion": 3, "packages": {"": {}}}`+"\n", 0o644)
	git(t, app, "add", "-A")
	git(t, app, "commit", "-q", "-m", "Start app-a")
	writeFile(t, filepath.Join(fake, "fullcheck.out"), fullcheck.out, 0o644)
	writeFile(t, filepath.Join(fake, "fullcheck.rc"), strconv.Itoa(fullcheck.rc)+"\n", 0o644)
	vars := append(baseEnv(),
		"DOUSE_ORG_RELEASES="+p.mirror,
		"DOUSE_ORG_VERIFY_SIGNATURE=false",
		"DOUSE_ORG_MAIN=main",
		"DOUSE_ORG_FLEET=example/app-a="+app,
		"FAKE_DOUSE="+fake,
	)
	return run(t, p.dir, append(vars, env...), "bash", "ci/check-policy.sh")
}

func TestCheckPolicy(t *testing.T) {
	// app-a pins policy v2 by commit in the enforce stage, app-b policy v1 by
	// tag in the audit stage.
	fleet := func(p *policyRepo) map[string]enrollment {
		return map[string]enrollment{
			"example/app-a": p.enrollment("enforce", p.v2, p.sha2),
			"example/app-b": p.enrollment("audit", "policy-v1", p.sha1),
		}
	}
	quarantine := reply{rc: 1, out: report(1, blocked)}

	t.Run("valid pins pass", func(t *testing.T) {
		p := newPolicyRepo(t)
		p.enroll(t, fleet(p))
		checkPolicy(t, p, quarantine).wants(t, 0, []string{
			"check-policy: ok   douse " + version + " loads the policy at " + p.v2[:12],
			"check-policy: ok   example/app-a: enforce stage, policy " + p.v2[:12] + ", douse " + version,
			"check-policy: ok   example/app-b: audit stage, policy policy-v1 (" + p.v1[:12] + "), douse " + version,
			"check-policy: passed",
		}, "FAIL", "preview:")
	})

	failures := []struct {
		name string
		// setup changes the checkout or the fleet and returns the line the
		// check should fail with.
		setup func(t *testing.T, p *policyRepo, e map[string]enrollment) string
	}{
		{"pin on an unmerged branch", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			e["example/app-a"] = p.enrollment("enforce", p.loose, p.shaLoose)
			return "check-policy: FAIL example/app-a pins " + p.loose[:12] + ", which is not on main"
		}},
		{"pin whose SHA-256 is not its policy file's", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			e["example/app-a"] = p.enrollment("enforce", p.v2, p.sha1)
			return "check-policy: FAIL example/app-a pins sha256 " + p.sha1[:12] + " for " + p.v2[:12] +
				", which is not the SHA-256 of its policy file"
		}},
		{"pinned tag moved to another policy", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			git(t, p.dir, "tag", "-f", "policy-v1", p.v2)
			return "check-policy: FAIL example/app-b pins sha256 " + p.sha1[:12] + " for policy-v1 (" + p.v2[:12] +
				"), which is not the SHA-256 of its policy file"
		}},
		{"pin to an unknown ref", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			e["example/app-b"] = p.enrollment("audit", "policy-v9", p.sha1)
			return "check-policy: FAIL example/app-b pins policy-v9, which is not in this repository"
		}},
		{"release that does not match its pin", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			a := e["example/app-a"]
			a.Douse.ChecksumsSHA256 = strings.Repeat("0", 64)
			e["example/app-a"] = a
			return "check-policy: FAIL example/app-a: checksums.txt of douse " + version + " has SHA-256 " +
				p.checksumsSHA256[:12] + ", not the pinned 000000000000"
		}},
		{"policy the pinned release cannot load", func(t *testing.T, p *policyRepo, e map[string]enrollment) string {
			git(t, p.dir, "checkout", "-q", "-b", "change")
			head, _ := p.commitPolicy(t, `{"profile": "balanced", "bad_field": true}`+"\n", "Use a field douse does not know")
			return "check-policy: FAIL douse " + version + " cannot load the policy at " + head[:12] +
				`: douse: policy: unknown field "bad_field"`
		}},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyRepo(t)
			e := fleet(p)
			want := tc.setup(t, p, e)
			p.enroll(t, e)
			checkPolicy(t, p, quarantine).wants(t, 1, []string{want, "check-policy: failed"})
		})
	}

	t.Run("a policy change previews its reach", func(t *testing.T) {
		p := newPolicyRepo(t)
		p.enroll(t, fleet(p))
		git(t, p.dir, "checkout", "-q", "-b", "change")
		p.commitPolicy(t, `{"profile": "balanced", "blocked_packages": ["left-pad@1.3.0", "is-*"]}`+"\n", "Block is-*")
		checkPolicy(t, p, quarantine).wants(t, 0, []string{
			"preview: example/app-a: 1 locked packages, quarantined=1 warned=0",
			`preview:   QUARANTINE left-pad@1.3.0: package matches policy blocklist pattern "left-pad@1.3.0"`,
			"check-policy: passed",
		})
	})

	t.Run("no cosign", func(t *testing.T) {
		if _, err := exec.LookPath("cosign"); err == nil {
			t.Skip("cosign is on PATH")
		}
		p := newPolicyRepo(t)
		p.enroll(t, fleet(p))
		checkPolicy(t, p, quarantine, "DOUSE_ORG_VERIFY_SIGNATURE=true").wants(t, 2,
			[]string{"check-policy: cosign v3 is needed to verify the signatures on checksums.txt"})
	})
}
