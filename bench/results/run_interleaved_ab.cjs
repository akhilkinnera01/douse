#!/usr/bin/env node
"use strict";

// Reproducible AB/BA interleaved warm-CAS benchmark harness comparing two
// douse binaries (BIN_A vs BIN_B) on identical pinned package-lock.json graphs
// and clean per-iteration copies of each binary's warm CAS directory.
//
// Usage:
//   BIN_A=/path/to/douse-base LABEL_A=main_1f6ab40 \
//   BIN_B=/path/to/douse-cand LABEL_B=pr1_anon_auth \
//   ITERS=5 OUT_JSON=bench/results/phase2_pr1_anon_auth_ab.json \
//   node bench/results/run_interleaved_ab.cjs

const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { spawnSync } = require("child_process");

const BIN_A = process.env.BIN_A;
const BIN_B = process.env.BIN_B;
const LABEL_A = process.env.LABEL_A || "baseline";
const LABEL_B = process.env.LABEL_B || "candidate";
const ITERS = Number(process.env.ITERS || 5);
const OUT_JSON = process.env.OUT_JSON || "";
const SELECTED = (process.env.WORKLOADS || "app_express,web_vite_react")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

if (!BIN_A || !BIN_B) {
  console.error("BIN_A and BIN_B environment variables are required");
  process.exit(2);
}

const ALL_WORKLOADS = [
  {
    name: "small_zod",
    deps: { zod: "3.24.2" },
  },
  {
    name: "medium_toolchain",
    deps: { esbuild: "0.28.2", typescript: "5.8.3" },
  },
  {
    name: "web_vite_react",
    deps: { vite: "6.3.5", react: "19.1.0" },
    overrides: { rollup: "4.40.0" },
  },
  {
    name: "app_express",
    deps: { express: "5.1.0" },
    overrides: { "content-disposition": "1.0.1" },
  },
];

const workloads = ALL_WORKLOADS.filter((w) => SELECTED.includes(w.name));
if (workloads.length === 0) {
  console.error(`no matching workloads in WORKLOADS=${process.env.WORKLOADS}`);
  process.exit(2);
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^npm_config_/i.test(k)) delete env[k];
  }
  return {
    ...env,
    NPM_CONFIG_AUDIT: "false",
    NPM_CONFIG_FUND: "false",
    NPM_CONFIG_UPDATE_NOTIFIER: "false",
    NPM_CONFIG_IGNORE_SCRIPTS: "true",
    ...extra,
  };
}

function round(v, d = 1) {
  const f = 10 ** d;
  return Math.round(v * f) / f;
}

function median(vals) {
  const s = [...vals].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// Compute a canonical SHA-256 digest of the lockfile-derived recorded package
// entries in node_modules/.package-lock.json (recorded package identity
// verification, not cryptographic hashing of extracted filesystem contents).
function recordedGraphDigest(workDir) {
  const lockPath = path.join(workDir, "node_modules", ".package-lock.json");
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  const pkgs = lock.packages || {};
  const recs = [];
  for (const [p, e] of Object.entries(pkgs)) {
    if (!p || !p.startsWith("node_modules/") || e.link) continue;
    const idx = p.lastIndexOf("node_modules/");
    const name = e.name || p.slice(idx + "node_modules/".length);
    recs.push(`${p}\t${name}\t${e.version || ""}\t${e.integrity || ""}`);
  }
  recs.sort();
  return {
    installed_instances: recs.length,
    sha256: crypto.createHash("sha256").update(recs.join("\n")).digest("hex"),
  };
}

function parseRunSummary(stderr) {
  const lines = (stderr || "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i].trim();
    if (!l.startsWith("{")) continue;
    try {
      const obj = JSON.parse(l);
      if (obj.event === "run_summary") return obj;
    } catch {
      // ignore non-JSON line
    }
  }
  return null;
}

function runDouseCI(bin, workDir, casDir, npmCache) {
  const t0 = process.hrtime.bigint();
  const r = spawnSync(
    bin,
    [
      "run",
      "--data-dir",
      casDir,
      "--profile",
      "balanced",
      "--log-format",
      "json",
      "--",
      "npm",
      "ci",
      "--no-audit",
      "--no-fund",
      "--ignore-scripts",
    ],
    {
      cwd: workDir,
      env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }),
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    }
  );
  const wallMs = Number(process.hrtime.bigint() - t0) / 1e6;
  if (r.status !== 0) {
    throw new Error(`douse (${bin}) exited ${r.status}:\n${r.stderr}\n${r.stdout}`);
  }
  const summary = parseRunSummary(r.stderr);
  if (!summary) {
    throw new Error(`missing run_summary JSON for ${bin}`);
  }
  const graph = recordedGraphDigest(workDir);
  const tel = (summary.summary && summary.summary.telemetry) || {};
  const cov = summary.coverage || {};
  const timing = summary.timing || {};
  return {
    wall_ms: round(wallMs, 1),
    recorded_graph_sha256: graph.sha256,
    recorded_installed_instances: graph.installed_instances,
    timing,
    coverage: cov,
    telemetry: tel,
  };
}

function summarizeRuns(arr) {
  const walls = arr.map((r) => r.wall_ms);
  return {
    wall_ms: {
      n: walls.length,
      median: round(median(walls), 1),
      min: round(Math.min(...walls), 1),
      max: round(Math.max(...walls), 1),
      samples: walls,
    },
    telemetry_cumulative_median: {
      cas_lookup_verify_ms: round(median(arr.map((r) => r.telemetry.cas_lookup_verify_ms || 0)), 1),
      security_packument_ms: round(median(arr.map((r) => r.telemetry.security_packument_ms || 0)), 1),
      osv_target_wait_ms: round(median(arr.map((r) => r.telemetry.osv_target_wait_ms || 0)), 1),
      osv_baseline_wait_ms: round(median(arr.map((r) => r.telemetry.osv_baseline_wait_ms || 0)), 1),
      store_audit_write_ms: round(median(arr.map((r) => r.telemetry.store_audit_write_ms || 0)), 1),
      store_decision_write_ms: round(median(arr.map((r) => r.telemetry.store_decision_write_ms || 0)), 1),
      osv_http_requests: Math.round(median(arr.map((r) => r.telemetry.osv_http_requests || 0))),
      tarball_cache_hits: Math.round(median(arr.map((r) => r.telemetry.tarball_cache_hits || 0))),
      tarball_upstream_fetches: Math.round(median(arr.map((r) => r.telemetry.tarball_upstream_fetches || 0))),
    },
    coverage: {
      installed_tree_source: arr[0].coverage.installed_tree_source,
      installed_instances: arr[0].coverage.installed_instances,
      installed_artifacts: arr[0].coverage.installed_artifacts,
      installed_evaluated_current_policy: Math.round(median(arr.map((r) => r.coverage.installed_evaluated_current_policy || 0))),
      installed_evaluated_fresh: Math.round(median(arr.map((r) => r.coverage.installed_evaluated_fresh || 0))),
      installed_evaluated_warm_cas: Math.round(median(arr.map((r) => r.coverage.installed_evaluated_warm_cas || 0))),
      installed_prior_verdict_reused: Math.round(median(arr.map((r) => r.coverage.installed_prior_verdict_reused || 0))),
      installed_unobserved: Math.round(median(arr.map((r) => r.coverage.installed_unobserved || 0))),
    },
    raw_runs: arr,
  };
}

function runWorkload(w) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `douse-ab-${w.name}-`));
  try {
    const seedDir = path.join(root, "seed");
    fs.mkdirSync(seedDir, { recursive: true });
    const pkgObj = {
      name: `bench-${w.name}`,
      version: "1.0.0",
      private: true,
      dependencies: w.deps,
      ...(w.overrides ? { overrides: w.overrides } : {}),
    };
    fs.writeFileSync(path.join(seedDir, "package.json"), JSON.stringify(pkgObj, null, 2) + "\n");

    const gen = spawnSync("npm", ["install", "--package-lock-only", "--no-audit", "--no-fund", "--ignore-scripts"], {
      cwd: seedDir,
      env: cleanEnv({ NPM_CONFIG_CACHE: path.join(root, "gen-cache") }),
      encoding: "utf8",
    });
    if (gen.status !== 0) throw new Error(`lockfile generation failed: ${gen.stderr}`);
    const lockJSON = fs.readFileSync(path.join(seedDir, "package-lock.json"));
    const pkgJSON = fs.readFileSync(path.join(seedDir, "package.json"));

    const prepDir = (name) => {
      const d = path.join(root, name);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, "package.json"), pkgJSON);
      fs.writeFileSync(path.join(d, "package-lock.json"), lockJSON);
      return d;
    };

    const casA = path.join(root, "cas-a");
    const casB = path.join(root, "cas-b");
    const seedA = runDouseCI(BIN_A, prepDir("seed-a"), casA, path.join(root, "npm-a"));
    const seedB = runDouseCI(BIN_B, prepDir("seed-b"), casB, path.join(root, "npm-b"));
    if (seedA.recorded_graph_sha256 !== seedB.recorded_graph_sha256) {
      throw new Error(`seed recorded graph mismatch: ${seedA.recorded_graph_sha256} vs ${seedB.recorded_graph_sha256}`);
    }
    const wantSHA = seedA.recorded_graph_sha256;

    const runsA = [];
    const runsB = [];
    for (let i = 0; i < ITERS; i++) {
      const order = i % 2 === 0 ? ["A", "B"] : ["B", "A"];
      for (const which of order) {
        const iterRoot = path.join(root, `iter-${i}-${which}`);
        const work = prepDir(`iter-${i}-${which}/work`);
        const casCopy = path.join(iterRoot, "cas");
        fs.cpSync(which === "A" ? casA : casB, casCopy, { recursive: true });
        const npmCache = path.join(iterRoot, "npm-cache");
        const res = runDouseCI(which === "A" ? BIN_A : BIN_B, work, casCopy, npmCache);
        if (res.recorded_graph_sha256 !== wantSHA) {
          throw new Error(`graph sha mismatch on iter ${i} ${which}: ${res.recorded_graph_sha256} != ${wantSHA}`);
        }
        res.iteration = i + 1;
        res.order = order.join("");
        (which === "A" ? runsA : runsB).push(res);
        fs.rmSync(iterRoot, { recursive: true, force: true });
      }
      console.error(
        `[${w.name}] iter ${i + 1}/${ITERS} (${runsA[i].order}): ${LABEL_A}=${runsA[i].wall_ms}ms (cas_vfy=${runsA[i].telemetry.cas_lookup_verify_ms}ms) | ${LABEL_B}=${runsB[i].wall_ms}ms (cas_vfy=${runsB[i].telemetry.cas_lookup_verify_ms}ms)`
      );
    }

    const sumA = summarizeRuns(runsA);
    const sumB = summarizeRuns(runsB);
    return {
      workload: w.name,
      deps: w.deps,
      overrides: w.overrides || null,
      recorded_graph_sha256: wantSHA,
      iterations: ITERS,
      [LABEL_A]: sumA,
      [LABEL_B]: sumB,
      comparison: {
        wall_median_delta_ms: round(sumB.wall_ms.median - sumA.wall_ms.median, 1),
        wall_median_speedup_x: round(sumA.wall_ms.median / sumB.wall_ms.median, 2),
        cas_lookup_verify_ms_delta: round(
          sumB.telemetry_cumulative_median.cas_lookup_verify_ms - sumA.telemetry_cumulative_median.cas_lookup_verify_ms,
          1
        ),
      },
    };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const cpus = os.cpus() || [];
const report = {
  schema_version: 1,
  issue: 93,
  methodology:
    `${ITERS} AB/BA interleaved warm-CAS iterations per workload comparing ${LABEL_A} vs ${LABEL_B} against identical pre-generated pinned package-lock.json files, ` +
    `asserting identical lockfile-derived SHA-256 digests of sorted (path, package, version, integrity) entries in node_modules/.package-lock.json on every run ` +
    `(recorded package identity verification, not filesystem content hashing) with empty npm caches and fresh per-iteration copies of each binary's seeded CAS.`,
  environment: {
    timestamp_utc: new Date().toISOString(),
    node_version: process.version,
    npm_version: spawnSync("npm", ["-v"], { encoding: "utf8" }).stdout.trim(),
    os_platform: process.platform,
    os_arch: process.arch,
    os_release: os.release(),
    cpu_model: cpus[0] ? cpus[0].model.trim() : "unknown",
    logical_cpus: cpus.length,
    total_memory_bytes: os.totalmem(),
    label_a: LABEL_A,
    label_b: LABEL_B,
  },
  workloads: workloads.map(runWorkload),
};

const jsonOut = JSON.stringify(report, null, 2) + "\n";
if (OUT_JSON) {
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, jsonOut);
  console.error(`[ab] wrote ${OUT_JSON}`);
} else {
  process.stdout.write(jsonOut);
}
