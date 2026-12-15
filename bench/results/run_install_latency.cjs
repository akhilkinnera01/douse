const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const DOUSE_BIN = path.resolve(process.env.DOUSE_BIN || "./bin/douse");
const OUT_JSON = process.env.OUT_JSON || "bench/results/analyzer22_install_latency.json";
const ITERS = Number(process.env.ITERS || 7);
if (!Number.isInteger(ITERS) || ITERS < 1) throw new Error("ITERS must be a positive integer");

const workloads = [
  { name: "small_zod", label: "Small (zod@3.24.2)", pkgs: ["zod@3.24.2"] },
  { name: "medium_toolchain", label: "Toolchain (esbuild + typescript)", pkgs: ["esbuild@0.28.2", "typescript@5.8.3"] },
  { name: "web_vite_react", label: "Web App (vite + react)", pkgs: ["vite@6.3.5", "react@19.1.0"], overrides: { rollup: "4.40.0" } },
];

function runInstall(mode, pkgs, warmNpmCache, warmDouseDir, overrides) {
  const work = fs.mkdtempSync("/tmp/douse-lat-");
  const npmCache = mode === "npm_warm_cache" ? warmNpmCache : path.join(work, "npm-cache");
  fs.mkdirSync(npmCache, { recursive: true });
  const pkgJson = { name: "bench", version: "1.0.0", private: true };
  if (overrides && Object.keys(overrides).length > 0) pkgJson.overrides = overrides;
  fs.writeFileSync(path.join(work, "package.json"), JSON.stringify(pkgJson));
  const dataDir = mode === "douse_warm_cas" ? warmDouseDir : path.join(work, "douse-data");
  fs.mkdirSync(dataDir, { recursive: true });

  const baseNpm = ["install", "--no-audit", "--no-fund", "--ignore-scripts", ...pkgs];

  // Plain npm gets the cache directory for its mode. douse run refuses a
  // --cache flag and gives npm an empty cache of its own, so the Douse modes
  // pass none.
  let cmd, args;
  if (mode === "npm_cold_cache" || mode === "npm_warm_cache") {
    cmd = "npm";
    args = [...baseNpm, "--cache", npmCache];
  } else {
    cmd = DOUSE_BIN;
    args = ["run", "--data-dir", dataDir, "--profile", "balanced", "--", "npm", ...baseNpm];
  }

  const t0 = process.hrtime.bigint();
  const r = spawnSync(cmd, args, { cwd: work, encoding: "utf8", maxBuffer: 20 * 1024 * 1024 });
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;

  let pkgCount;
  try {
    if (r.error) throw r.error;
    if (r.status !== 0) throw new Error(`${mode} failed (exit ${r.status}): ${(r.stderr || "").slice(-1000)}`);
    const lock = JSON.parse(fs.readFileSync(path.join(work, "package-lock.json"), "utf8"));
    for (const spec of pkgs) {
      const split = spec.lastIndexOf("@");
      const entry = lock.packages["node_modules/" + spec.slice(0, split)];
      if (entry?.version !== spec.slice(split + 1)) throw new Error("Missing pinned install: " + spec);
    }
    pkgCount = Object.keys(lock.packages).length - 1;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
  return { ms: Math.round(elapsedMs * 10) / 10, packages: pkgCount };
}

function median(sorted) {
  const n = sorted.length;
  if (!n) return 0;
  const mid = Math.floor(n / 2);
  return n % 2 ? sorted[mid] : Math.round(((sorted[mid - 1] + sorted[mid]) / 2) * 10) / 10;
}

function summarize(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  return {
    n: s.length,
    samples_ms: samples,
    min_ms: s[0],
    median_ms: median(s),
    max_ms: s[s.length - 1],
    mean_ms: Math.round(mean * 10) / 10,
  };
}

const out = {
  methodology: `${ITERS} interleaved runs per mode with a fresh install directory and identical npm flags. Each workload has separate primed npm and Douse stores. Douse runs use the empty npm cache that douse run creates for each run. Times include process startup and registry access.`,
  environment: {
    node: process.version,
    npm: spawnSync("npm", ["-v"], { encoding: "utf8" }).stdout.trim(),
    douse: spawnSync(DOUSE_BIN, ["version"], { encoding: "utf8" }).stdout.trim(),
    os: `${process.platform}/${process.arch}`,
    timestamp_utc: new Date().toISOString(),
  },
  workloads: [],
};

for (const w of workloads) {
  console.error(`[latency] Running ${w.name} (${ITERS} interleaved iterations x 4 modes)...`);
  const warmNpm = fs.mkdtempSync("/tmp/douse-warm-npm-");
  const warmCas = fs.mkdtempSync("/tmp/douse-warm-cas-");
  const seedNpm = runInstall("npm_warm_cache", w.pkgs, warmNpm, warmCas, w.overrides);
  const seedCas = runInstall("douse_warm_cas", w.pkgs, warmNpm, warmCas, w.overrides);
  console.error(`  seeds: npm_warm=${seedNpm.ms}ms (${seedNpm.packages} pkgs) douse_warm=${seedCas.ms}ms`);

  const npmCold = [], npmWarm = [], douseCold = [], douseWarm = [];
  let pkgCount = seedNpm.packages;
  for (let i = 0; i < ITERS; i++) {
    const rNC = runInstall("npm_cold_cache", w.pkgs, warmNpm, warmCas, w.overrides);
    const rNW = runInstall("npm_warm_cache", w.pkgs, warmNpm, warmCas, w.overrides);
    const rDC = runInstall("douse_cold_cas", w.pkgs, warmNpm, warmCas, w.overrides);
    const rDW = runInstall("douse_warm_cas", w.pkgs, warmNpm, warmCas, w.overrides);
    npmCold.push(rNC.ms);
    npmWarm.push(rNW.ms);
    douseCold.push(rDC.ms);
    douseWarm.push(rDW.ms);
    if ([rNC, rNW, rDC, rDW].some(run => run.packages !== pkgCount)) throw new Error("Resolved package counts changed in " + w.name);
    console.error(`  iter ${i+1}/${ITERS}: npm_cold=${rNC.ms}ms npm_warm=${rNW.ms}ms douse_cold=${rDC.ms}ms douse_warm=${rDW.ms}ms`);
  }
  fs.rmSync(warmNpm, { recursive: true, force: true });
  fs.rmSync(warmCas, { recursive: true, force: true });

  const sNC = summarize(npmCold);
  const sNW = summarize(npmWarm);
  const sDC = summarize(douseCold);
  const sDW = summarize(douseWarm);
  out.workloads.push({
    name: w.name,
    label: w.label,
    packages_requested: w.pkgs,
    resolved_package_count: pkgCount,
    iterations: ITERS,
    npm_cold_cache: sNC,
    npm_warm_cache: sNW,
    douse_cold_cas: sDC,
    douse_warm_cas: sDW,
    cold_vs_npm_cold_median_pct: Math.round(((sDC.median_ms - sNC.median_ms) / sNC.median_ms) * 1000) / 10,
    warm_cas_vs_npm_cold_median_pct: Math.round(((sDW.median_ms - sNC.median_ms) / sNC.median_ms) * 1000) / 10,
    warm_cas_vs_npm_warm_median_pct: Math.round(((sDW.median_ms - sNW.median_ms) / sNW.median_ms) * 1000) / 10,
  });
}

fs.writeFileSync(OUT_JSON, JSON.stringify(out, null, 2) + "\n");
console.error("Wrote", OUT_JSON);
