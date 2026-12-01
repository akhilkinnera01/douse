package eval

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/policy"
)

func buildCalTestTgz(t *testing.T, pkg, ver, code string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	pj, _ := json.Marshal(map[string]string{"name": pkg, "version": ver})
	write := func(name string, b []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))})
		_, _ = tw.Write(b)
	}
	write("package/package.json", pj)
	write("package/index.js", []byte(code))
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestRunCalibrationOfflineMockRegistry(t *testing.T) {
	v1 := buildCalTestTgz(t, "mock-lib", "1.0.0", `const https = require("https"); exports.get = (u) => https.get(u);`)
	v2 := buildCalTestTgz(t, "mock-lib", "1.0.1", `const https = require("https"); exports.get = (u) => https.get(u, { timeout: 500 });`)
	sri := func(b []byte) string {
		sum := sha512.Sum512(b)
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mock-lib":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "mock-lib",
				"versions": map[string]any{
					"1.0.0": map[string]any{"version": "1.0.0", "dist": map[string]string{"tarball": srv.URL + "/mock-lib-1.0.0.tgz", "integrity": sri(v1)}},
					"1.0.1": map[string]any{"version": "1.0.1", "dist": map[string]string{"tarball": srv.URL + "/mock-lib-1.0.1.tgz", "integrity": sri(v2)}},
				},
			})
		case "/mock-lib-1.0.0.tgz":
			_, _ = w.Write(v1)
		case "/mock-lib-1.0.1.tgz":
			_, _ = w.Write(v2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rep, err := RunCalibration(context.Background(), CalibrateOptions{
		RegistryURL: srv.URL,
		Packages:    []string{"mock-lib"},
		PairsPerPkg: 1,
		Profile:     policy.ProfileStrict,
	})
	if err != nil {
		t.Fatalf("RunCalibration: %v", err)
	}
	if rep.TotalPairs != 1 || rep.FastLaneCount != 1 || rep.QuarantineCount != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.FlowDiff != "shadow" || rep.Pairs[0].FlowBaseline != "ok" {
		t.Fatalf("flow mode %q, baseline %q", rep.FlowDiff, rep.Pairs[0].FlowBaseline)
	}
	if rep.Pairs[0].Decision != model.DecisionAllowFastLane {
		t.Fatalf("decision = %s, want ALLOW_FAST_LANE", rep.Pairs[0].Decision)
	}
	md := FormatCalibrationMarkdown(rep)
	if !strings.Contains(md, "mock-lib") || !strings.Contains(md, "0.00% FPR") || !strings.Contains(md, "Clopper-Pearson") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
}

func TestClopperPearsonAndWilsonCI95(t *testing.T) {
	cases := []struct {
		k, n        int
		wantCPLow   float64
		wantCPHigh  float64
		wantWLow    float64
		wantWHigh   float64
	}{
		{0, 60, 0.0, 0.0596, 0.0, 0.0602},
		{0, 750, 0.0, 0.0049, 0.0, 0.0051},
		{5, 20, 0.0866, 0.4910, 0.1119, 0.4687},
		{93, 100, 0.8611, 0.9714, 0.8625, 0.9657},
	}
	for _, tc := range cases {
		cpLo, cpHi := ClopperPearsonCI95(tc.k, tc.n)
		if math.Abs(cpLo-tc.wantCPLow) > 0.001 || math.Abs(cpHi-tc.wantCPHigh) > 0.001 {
			t.Errorf("ClopperPearsonCI95(%d,%d) = [%.4f, %.4f], want [%.4f, %.4f]",
				tc.k, tc.n, cpLo, cpHi, tc.wantCPLow, tc.wantCPHigh)
		}
		wLo, wHi := WilsonCI95(tc.k, tc.n)
		if math.Abs(wLo-tc.wantWLow) > 0.001 || math.Abs(wHi-tc.wantWHigh) > 0.001 {
			t.Errorf("WilsonCI95(%d,%d) = [%.4f, %.4f], want [%.4f, %.4f]",
				tc.k, tc.n, wLo, wHi, tc.wantWLow, tc.wantWHigh)
		}
	}
}
