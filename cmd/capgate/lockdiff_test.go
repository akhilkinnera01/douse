package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/lockdiff"
	"github.com/akhilkinnera01/capgate/internal/sarif"
)

func testSRI(seed string) string {
	sum := sha512.Sum512([]byte(seed))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestCLILockdiffOfflineAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.lock.json")
	headCleanPath := filepath.Join(dir, "head-clean.lock.json")
	headBadPath := filepath.Join(dir, "head-bad.lock.json")

	base := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.0.tgz",
				"integrity": "` + testSRI("pkg-a-1.0.0") + `"
			}
		}
	}`
	headClean := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.1",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.1.tgz",
				"integrity": "` + testSRI("pkg-a-1.0.1") + `"
			}
		}
	}`
	headBad := `{
		"lockfileVersion": 3,
		"packages": {
			"": {},
			"node_modules/pkg-a": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/pkg-a/-/pkg-a-1.0.0.tgz",
				"integrity": "` + testSRI("pkg-a-TAMPERED") + `"
			}
		}
	}`
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headCleanPath, []byte(headClean), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headBadPath, []byte(headBad), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean offline upgrade exits 0 with JSON output.
	var out, errBuf bytes.Buffer
	if err := run([]string{"lockdiff", basePath, headCleanPath, "--offline", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("clean lockdiff failed: %v (stderr=%s)", err, errBuf.String())
	}
	var rep lockdiff.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode report JSON: %v", err)
	}
	if !rep.Passed || rep.Upgraded != 1 || rep.Quarantined != 0 {
		t.Fatalf("unexpected clean report: %+v", rep)
	}

	// Tampered integrity offline exits with code 1 and valid SARIF.
	out.Reset()
	errBuf.Reset()
	err := run([]string{"lockdiff", basePath, headBadPath, "--offline", "--sarif"}, &out, &errBuf)
	var ec exitCodeError
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 for tampered lockfile, got %v", err)
	}
	var log sarif.Log
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "CAPGATE017" {
		t.Fatalf("unexpected SARIF results: %+v", log)
	}

	// Human-readable output smoke check.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headBadPath, "--offline"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1, got %v", err)
	}
	if !strings.Contains(out.String(), "INTEGRITY_MUTATION") || !strings.Contains(out.String(), "QUARANTINE") {
		t.Fatalf("unexpected human output:\n%s", out.String())
	}

	// Operational errors must exit 2 (never 1) with empty stdout so CI workflows
	// never confuse missing files, bad git refs, or bad flags with blocking findings.
	assertOpExit2 := func(args ...string) {
		t.Helper()
		out.Reset()
		errBuf.Reset()
		err := run(args, &out, &errBuf)
		var ec exitCodeError
		if !errors.As(err, &ec) || ec.code != 2 {
			t.Fatalf("args=%v: expected exit code 2, got %T (%v)", args, err, err)
		}
		if out.Len() != 0 {
			t.Fatalf("args=%v: expected empty stdout on exit 2, got:\n%s", args, out.String())
		}
	}
	assertOpExit2("lockdiff", filepath.Join(dir, "missing.json"), headCleanPath, "--offline", "--markdown")
	assertOpExit2("lockdiff", basePath, headCleanPath, "--offline", "--json", "--markdown")
	assertOpExit2("lockdiff", "--base=--all", "--lockfile", headCleanPath, "--offline")
	assertOpExit2("lockdiff", "--not-a-real-flag")

	// Confirmed quarantined finding with --markdown must still exit 1 and emit comment marker.
	out.Reset()
	errBuf.Reset()
	err = run([]string{"lockdiff", basePath, headBadPath, "--offline", "--markdown"}, &out, &errBuf)
	if !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exit code 1 for quarantined markdown diff, got %v", err)
	}
	if !strings.HasPrefix(out.String(), lockdiff.MarkdownCommentMarker) {
		t.Fatalf("expected markdown comment marker on exit 1, got:\n%s", out.String())
	}
}
