package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// douse run exits 2 when it cannot start, before the wrapped command runs,
// so that CI tells a broken setting (such as a policy file that fails to
// load) from a quarantine, which exits 1.
func TestCLIRunExitsTwoOnConfigurationErrors(t *testing.T) {
	dir := t.TempDir()
	badPolicy := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPolicy, []byte(`{"profile":"balanced","max_approval_days":90}`), 0o600); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := []string{"--", os.Args[0], "-test.run=^TestHelperUXChildProcess$"}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"policy file with an unknown field", []string{"--policy", badPolicy}, `unknown field "max_approval_days"`},
		{"missing policy file", []string{"--policy", filepath.Join(dir, "missing.json")}, "missing.json"},
		{"invalid profile", []string{"--profile", "lenient"}, "invalid profile"},
		{"invalid log format", []string{"--log-format", "xml"}, "xml"},
		{"quota out of range", []string{"--max-inflight-mb", "9223372036854775807"}, "max-inflight-mb"},
		{"flag that does not parse", []string{"--max-cache-mb", "lots"}, "max-cache-mb"},
		{"unusable data directory", []string{"--data-dir", notADir}, notADir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
			args := append([]string{"run", "--osv=false", "--data-dir", t.TempDir()}, tc.args...)
			var out, errBuf bytes.Buffer
			err := run(append(args, child...), &out, &errBuf)
			var ec exitCodeError
			if !asExitCode(err, &ec) || ec.code != 2 {
				t.Fatalf("got err=%v, want exit 2\nstderr:\n%s", err, errBuf.String())
			}
			if !strings.Contains(ec.msg+errBuf.String(), tc.want) {
				t.Fatalf("error %q (stderr %q) does not mention %q", ec.msg, errBuf.String(), tc.want)
			}
		})
	}

	t.Run("missing command", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run([]string{"run", "--osv=false", "--data-dir", t.TempDir()}, &out, &errBuf)
		var ec exitCodeError
		if !asExitCode(err, &ec) || ec.code != 2 || !strings.Contains(ec.msg, "usage") {
			t.Fatalf("got err=%v, want exit 2 with usage", err)
		}
	})

	// With --log-format json the reason is a JSON event, and stderr holds
	// nothing but JSON.
	t.Run("json log format", func(t *testing.T) {
		t.Setenv("GO_WANT_DOUSE_UX_CHILD", "noop")
		var out, errBuf bytes.Buffer
		err := run(append([]string{"run", "--osv=false", "--data-dir", t.TempDir(), "--policy", badPolicy, "--log-format", "json"}, child...), &out, &errBuf)
		var ec exitCodeError
		if !asExitCode(err, &ec) || ec.code != 2 || ec.msg != "" {
			t.Fatalf("got err=%v, want a silent exit 2", err)
		}
		var found bool
		for _, line := range strings.Split(strings.TrimSpace(errBuf.String()), "\n") {
			var rec struct {
				Event    string `json:"event"`
				ExitCode int    `json:"exit_code"`
				Error    string `json:"error"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("stderr line is not JSON: %q", line)
			}
			if rec.Event == "run_config_rejected" && rec.ExitCode == 2 && strings.Contains(rec.Error, "max_approval_days") {
				found = true
			}
		}
		if !found {
			t.Fatalf("no run_config_rejected event in stderr:\n%s", errBuf.String())
		}
	})

	t.Run("typo_command_exits_two_immediately_without_hanging", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			var out, errBuf bytes.Buffer
			err := run([]string{"run", "--osv=false", "--data-dir", t.TempDir(), "--", "douse-definitely-missing-cmd-xyz", "ci"}, &out, &errBuf)
			var ec exitCodeError
			if !asExitCode(err, &ec) || ec.code != 2 {
				t.Fatalf("iter %d: got err=%v, want exit 2\nstderr:\n%s", i, err, errBuf.String())
			}
			if !strings.Contains(ec.msg+errBuf.String(), "douse-definitely-missing-cmd-xyz") {
				t.Fatalf("iter %d: error %q does not mention missing command", i, ec.msg)
			}
		}
	})
}
