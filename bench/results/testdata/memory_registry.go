package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type pkgSpec struct {
	Name    string
	BaseVer string
	HeadVer string
	Kind    string // "upgrade" or "added"
}

type fixtureInfo struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	BaseVer     string `json:"base_ver"`
	HeadVer     string `json:"head_ver"`
	BaseSRI     string `json:"base_sri"`
	HeadSRI     string `json:"head_sri"`
	BaseTarURL  string `json:"base_tar_url"`
	HeadTarURL  string `json:"head_tar_url"`
	TarballSize int    `json:"tarball_size"`
}

// buildLargeTarball builds a realistic ~16 MiB compressed .tgz containing an
// incompressible pseudo-random ELF native binary + valid JS source + manifest.
// Seed makes each package's bytes distinct (unique SHA-512).
func buildLargeTarball(pkg, ver string, binSize int, seed uint64) ([]byte, string) {
	var raw bytes.Buffer
	gz, err := gzip.NewWriterLevel(&raw, gzip.BestSpeed)
	if err != nil {
		panic(err)
	}
	tw := tar.NewWriter(gz)

	addFile := func(name string, data []byte) {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err)
		}
		if _, err := tw.Write(data); err != nil {
			panic(err)
		}
	}

	pkgJSON := fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js","os":["linux"],"cpu":["x64"]}`, pkg, ver)
	addFile("package/package.json", []byte(pkgJSON))

	// Realistic JS code so capability + flowdiff analyzers do real work too.
	var jsBuf bytes.Buffer
	jsBuf.WriteString("'use strict';\nconst path = require('path');\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&jsBuf, "function helper_%d(x) { return path.join(String(x), 'bin_%d'); }\n", i, i)
	}
	jsBuf.WriteString("module.exports = { helper_0 };\n")
	addFile("package/index.js", jsBuf.Bytes())

	// Incompressible ELF binary so compressed size stays ~binSize.
	elf := make([]byte, binSize)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	// xorshift64* deterministic pseudo-random fill
	x := seed ^ 0x9e3779b97f4a7c15
	if x == 0 {
		x = 1
	}
	for i := 16; i+8 <= len(elf); i += 8 {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		binary.LittleEndian.PutUint64(elf[i:i+8], x*2685821657736338717)
	}
	addFile("package/bin/native.node", elf)

	if err := tw.Close(); err != nil {
		panic(err)
	}
	if err := gz.Close(); err != nil {
		panic(err)
	}

	data := raw.Bytes()
	sum := sha512.Sum512(data)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	return data, sri
}

// buildHugePackument constructs a realistic ~18-20 MiB npm full packument with
// 200 versions, big READMEs/descriptions/dependencies, plus accurate dist & time.
func buildHugePackument(baseURL, pkg, agedVer, agedSRI, headVer, headSRI string, targetBytes int) []byte {
	var b bytes.Buffer
	b.Grow(targetBytes + 64*1024)
	fmt.Fprintf(&b, `{"name":%q,"dist-tags":{"latest":%q},"readme":`, pkg, headVer)
	// 4 MiB readme string (typical mega-package readme/changelog bloat)
	readmeChunk := strings.Repeat("Documentation section with API reference and changelog notes. ", 1024)
	readmeBody := strings.Repeat(readmeChunk, 64)
	rmJSON, _ := json.Marshal(readmeBody)
	b.Write(rmJSON)

	b.WriteString(`,"time":{"created":"2020-01-01T00:00:00.000Z","modified":"2026-12-01T00:00:00.000Z",`)
	fmt.Fprintf(&b, `%q:"2025-06-01T00:00:00.000Z",%q:"2026-11-20T00:00:00.000Z"`, agedVer, headVer)
	for i := 0; i < 180; i++ {
		v := fmt.Sprintf("0.%d.0", i+1)
		fmt.Fprintf(&b, `,%q:"2023-01-01T00:00:00.000Z"`, v)
	}
	b.WriteString(`},"versions":{`)

	perVerPad := strings.Repeat("description metadata dependency graph payload ", 1800) // ~82 KiB/version -> ~15 MiB across 180 versions
	padJSON, _ := json.Marshal(perVerPad)

	writeVer := func(ver, sri string, first bool) {
		if !first {
			b.WriteByte(',')
		}
		tarURL := fmt.Sprintf("%s/%s/-/%s-%s.tgz", baseURL, pkg, pkg, ver)
		fmt.Fprintf(&b, `%q:{"name":%q,"version":%q,"description":`, ver, pkg, ver)
		b.Write(padJSON)
		fmt.Fprintf(&b, `,"dependencies":{"dep-a":"^1.0.0","dep-b":"^2.0.0"},"dist":{"tarball":%q,"integrity":%q,"shasum":"0000000000000000000000000000000000000000"}}`, tarURL, sri)
	}
	writeVer(agedVer, agedSRI, true)
	writeVer(headVer, headSRI, false)
	for i := 0; i < 180; i++ {
		v := fmt.Sprintf("0.%d.0", i+1)
		writeVer(v, agedSRI, false)
	}
	b.WriteString(`}}`)
	return b.Bytes()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	manifestOut := flag.String("manifest", "", "write fixture manifest JSON path")
	upgrades := flag.Int("upgrades", 10, "number of upgrade packages")
	added := flag.Int("added", 6, "number of added packages")
	binMB := flag.Int("bin-mb", 16, "compressed tarball payload size in MiB")
	flag.Parse()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()

	tarballs := make(map[string][]byte)
	packuments := make(map[string][]byte)
	var fixtures []fixtureInfo

	binBytes := *binMB << 20
	seed := uint64(1)

	for i := 0; i < *upgrades; i++ {
		pkg := fmt.Sprintf("upg-big-%02d", i)
		baseVer, headVer := "1.0.0", "1.1.0"
		baseData, baseSRI := buildLargeTarball(pkg, baseVer, binBytes, seed)
		seed++
		headData, headSRI := buildLargeTarball(pkg, headVer, binBytes, seed)
		seed++
		basePath := fmt.Sprintf("/%s/-/%s-%s.tgz", pkg, pkg, baseVer)
		headPath := fmt.Sprintf("/%s/-/%s-%s.tgz", pkg, pkg, headVer)
		tarballs[basePath] = baseData
		tarballs[headPath] = headData
		packuments["/"+pkg] = buildHugePackument(baseURL, pkg, baseVer, baseSRI, headVer, headSRI, 18<<20)
		fixtures = append(fixtures, fixtureInfo{
			Name: pkg, Kind: "upgrade",
			BaseVer: baseVer, HeadVer: headVer,
			BaseSRI: baseSRI, HeadSRI: headSRI,
			BaseTarURL: baseURL + basePath, HeadTarURL: baseURL + headPath,
			TarballSize: len(headData),
		})
	}
	for i := 0; i < *added; i++ {
		pkg := fmt.Sprintf("add-big-%02d", i)
		baseVer, headVer := "2.0.0", "2.1.0"
		baseData, baseSRI := buildLargeTarball(pkg, baseVer, binBytes, seed)
		seed++
		headData, headSRI := buildLargeTarball(pkg, headVer, binBytes, seed)
		seed++
		basePath := fmt.Sprintf("/%s/-/%s-%s.tgz", pkg, pkg, baseVer)
		headPath := fmt.Sprintf("/%s/-/%s-%s.tgz", pkg, pkg, headVer)
		tarballs[basePath] = baseData
		tarballs[headPath] = headData
		packuments["/"+pkg] = buildHugePackument(baseURL, pkg, baseVer, baseSRI, headVer, headSRI, 18<<20)
		fixtures = append(fixtures, fixtureInfo{
			Name: pkg, Kind: "added",
			BaseVer: baseVer, HeadVer: headVer,
			BaseSRI: baseSRI, HeadSRI: headSRI,
			BaseTarURL: baseURL + basePath, HeadTarURL: baseURL + headPath,
			TarballSize: len(headData),
		})
	}

	out := struct {
		BaseURL       string        `json:"base_url"`
		PackumentSize int           `json:"packument_size"`
		Fixtures      []fixtureInfo `json:"fixtures"`
	}{
		BaseURL:       baseURL,
		PackumentSize: len(packuments["/upg-big-00"]),
		Fixtures:      fixtures,
	}
	if *manifestOut != "" {
		raw, _ := json.MarshalIndent(out, "", "  ")
		if err := os.WriteFile(*manifestOut+".tmp", raw, 0o644); err != nil {
			log.Fatalf("write manifest: %v", err)
		}
        if err := os.Rename(*manifestOut+".tmp", *manifestOut); err != nil { log.Fatal(err) }
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/query", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		type res struct{}
		out := struct {
			Results []res `json:"results"`
		}{Results: make([]res, len(body.Queries))}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if data, ok := tarballs[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			_, _ = w.Write(data)
			return
		}
		if data, ok := packuments[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	})

	fmt.Fprintf(os.Stderr, "mock-registry ready at %s (%d upgrades, %d added, tgz=%d MiB, packument=%.1f MiB)\n",
		baseURL, *upgrades, *added, *binMB, float64(out.PackumentSize)/(1<<20))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}
