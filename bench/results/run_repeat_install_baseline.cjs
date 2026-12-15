#!/usr/bin/env node
"use strict";

const { spawn, spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");

const DOUSE_BIN = path.resolve(process.env.DOUSE_BIN || "./bin/douse");
const MEASURE_BIN = process.env.MEASURE_BIN ? path.resolve(process.env.MEASURE_BIN) : "";
const OUT_JSON = path.resolve(process.env.OUT_JSON || "bench/results/repeat_install_baseline.json");
const ITERS = Number(process.env.ITERS || 5);
if (!Number.isInteger(ITERS) || ITERS < 1) {
  throw new Error("ITERS must be a positive integer");
}

const ALL_WORKLOADS = [
  {
    name: "small_zod",
    label: "Small (zod@3.24.2)",
    deps: { zod: "3.24.2" },
  },
  {
    name: "medium_toolchain",
    label: "Toolchain (esbuild@0.28.2 + typescript@5.8.3)",
    deps: { esbuild: "0.28.2", typescript: "5.8.3" },
  },
  {
    name: "web_vite_react",
    label: "Web App (vite@6.3.5 + react@19.1.0)",
    deps: { vite: "6.3.5", react: "19.1.0" },
    // Pin rollup to a known-aged release so fresh installs do not flake under
    // Douse's default 72h young-platform-binary cooldown on rollup release days.
    overrides: { rollup: "4.40.0" },
  },
  {
    name: "app_express",
    label: "Server App (express@5.1.0)",
    deps: { express: "5.1.0" },
    // Pin content-disposition@1.0.1 (aged clean baseline) so the 66-package
    // pure-JS server workload completes deterministically under default balanced policy.
    overrides: { "content-disposition": "1.0.1" },
  },
];

const workloadFilter = process.env.WORKLOADS
  ? new Set(process.env.WORKLOADS.split(",").map((s) => s.trim()).filter(Boolean))
  : null;
const workloads = workloadFilter
  ? ALL_WORKLOADS.filter((w) => workloadFilter.has(w.name))
  : ALL_WORKLOADS;
if (workloads.length === 0) {
  throw new Error("WORKLOADS filter matched no workloads");
}

function round(n, digits = 3) {
  if (typeof n !== "number" || !Number.isFinite(n)) return 0;
  const f = Math.pow(10, digits);
  return Math.round(n * f) / f;
}

function median(values) {
  if (!values.length) return 0;
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? round(s[mid]) : round((s[mid - 1] + s[mid]) / 2);
}

function summarizeNumbers(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / (s.length || 1);
  return {
    n: s.length,
    samples: samples.map((x) => round(x)),
    min: round(s[0] || 0),
    median: median(s),
    max: round(s[s.length - 1] || 0),
    mean: round(mean),
  };
}

function dirStats(dirPath) {
  let files = 0;
  let bytes = 0;
  if (!fs.existsSync(dirPath)) return { files, bytes };
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const p = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(p);
      } else if (ent.isFile()) {
        files++;
        bytes += fs.statSync(p).size;
      }
    }
  }
  return { files, bytes };
}

function fileSizeOrZero(p) {
  try {
    return fs.statSync(p).size;
  } catch {
    return 0;
  }
}

function pkgNameFromLockPath(p) {
  const idx = p.lastIndexOf("node_modules/");
  if (idx < 0) return "";
  return p.slice(idx + "node_modules/".length);
}

// Compute a canonical SHA-256 digest of the lockfile-derived recorded package
// entries in node_modules/.package-lock.json so every run is verified to have
// matching recorded (path, package, version, integrity) identities. Note that
// this hashes npm's lockfile metadata rather than extracted filesystem bytes.
function computeInstalledGraphDigest(workDir, expectedDeps) {
  const hiddenLockPath = path.join(workDir, "node_modules", ".package-lock.json");
  if (!fs.existsSync(hiddenLockPath)) {
    throw new Error(`missing ${hiddenLockPath}`);
  }
  const lock = JSON.parse(fs.readFileSync(hiddenLockPath, "utf8"));
  const pkgs = lock.packages || {};
  const records = [];
  for (const [lockPath, entry] of Object.entries(pkgs)) {
    if (!lockPath || !lockPath.startsWith("node_modules/") || entry.link) {
      continue;
    }
    const name = entry.name || pkgNameFromLockPath(lockPath);
    const version = entry.version || "";
    const integrity = entry.integrity || "";
    records.push(`${lockPath}\t${name}\t${version}\t${integrity}`);
  }
  for (const [dep, wantVer] of Object.entries(expectedDeps)) {
    const e = pkgs["node_modules/" + dep];
    if (!e || e.version !== wantVer) {
      throw new Error(`missing pinned dependency ${dep}@${wantVer} (got ${e ? e.version : "none"})`);
    }
  }
  records.sort();
  const sha256 = crypto.createHash("sha256").update(records.join("\n")).digest("hex");
  return { count: records.length, sha256 };
}

function parseRunSummaryJSON(stderr) {
  const lines = (stderr || "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line.startsWith("{")) continue;
    try {
      const obj = JSON.parse(line);
      if (obj.event === "run_summary") return obj;
    } catch {
      // ignore non-JSON line
    }
  }
  return null;
}

function parseProxyShutdownJSON(stderr) {
  const lines = (stderr || "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line.startsWith("{")) continue;
    try {
      const obj = JSON.parse(line);
      if (obj.event === "proxy_shutdown") return obj;
    } catch {
      // ignore
    }
  }
  return null;
}

function execMeasured(cmd, args, opts) {
  const usagePath = MEASURE_BIN
    ? path.join(os.tmpdir(), `douse-ru-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`)
    : "";
  const actualCmd = MEASURE_BIN || cmd;
  const actualArgs = MEASURE_BIN ? ["-out", usagePath, "--", cmd, ...args] : args;

  const t0 = process.hrtime.bigint();
  const r = spawnSync(actualCmd, actualArgs, {
    cwd: opts.cwd,
    env: opts.env,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  const wallMs = Number(process.hrtime.bigint() - t0) / 1e6;

  let rusage = null;
  if (usagePath && fs.existsSync(usagePath)) {
    try {
      rusage = JSON.parse(fs.readFileSync(usagePath, "utf8"));
    } finally {
      fs.rmSync(usagePath, { force: true });
    }
  }
  return {
    status: r.status,
    error: r.error,
    stdout: r.stdout || "",
    stderr: r.stderr || "",
    wall_ms: round(rusage ? rusage.wall_ms : wallMs),
    rusage,
  };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function httpGetStatus(url) {
  return new Promise((resolve) => {
    const req = http.get(url, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on("error", () => resolve(0));
    req.setTimeout(1000, () => {
      req.destroy();
      resolve(0);
    });
  });
}

async function startDouseDaemon(casDir) {
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const url = `http://${addr}`;
  const child = spawn(
    DOUSE_BIN,
    ["start", "--addr", addr, "--data-dir", casDir, "--profile", "balanced", "--log-format", "json"],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });

  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`douse start exited early (${child.exitCode}): ${stderr}`);
    }
    const code = await httpGetStatus(`${url}/healthz`);
    if (code === 200) {
      return {
        url,
        stop: () =>
          new Promise((resolve) => {
            child.once("close", () => resolve(parseProxyShutdownJSON(stderr)));
            child.kill("SIGTERM");
          }),
      };
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  child.kill("SIGKILL");
  throw new Error(`douse start healthz timeout: ${stderr}`);
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^npm_config_/i.test(k)) {
      delete env[k];
    }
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

function readRunnerMetadata() {
  const cpus = os.cpus() || [];
  let gitSha = process.env.GIT_SHA || "";
  if (!gitSha) {
    const g = spawnSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" });
    if (g.status === 0) gitSha = g.stdout.trim();
  }
  let goVer = process.env.GO_VERSION || "";
  if (!goVer) {
    const g = spawnSync("go", ["version"], { encoding: "utf8" });
    if (g.status === 0) goVer = g.stdout.trim();
  }
  const npmVer = spawnSync("npm", ["-v"], { encoding: "utf8" }).stdout.trim();
  const douseVer = spawnSync(DOUSE_BIN, ["version"], { encoding: "utf8" }).stdout.trim();
  return {
    timestamp_utc: new Date().toISOString(),
    git_commit: gitSha,
    douse_version: douseVer,
    go_version: goVer,
    node_version: process.version,
    npm_version: npmVer,
    os_platform: process.platform,
    os_arch: process.arch,
    os_release: os.release(),
    cpu_model: cpus[0] ? cpus[0].model.trim() : "unknown",
    logical_cpus: cpus.length,
    total_memory_bytes: os.totalmem(),
    measure_wrapper_enabled: Boolean(MEASURE_BIN),
  };
}

function extractDouseMetrics(runSummary) {
  if (!runSummary) return null;
  const s = runSummary.summary || {};
  const t = s.telemetry || {};
  const m = s.metrics || {};
  const c = runSummary.coverage || {};
  const tm = runSummary.timing || {};
  const r = runSummary.resources || {};
  return {
    timing: tm,
    coverage: c,
    resources: r,
    metrics: m,
    telemetry: t,
  };
}

function summarizeMode(runs) {
  const wallSummary = summarizeNumbers(runs.map((r) => r.wall_ms));
  const out = {
    wall_ms: wallSummary,
  };

  const withRU = runs.filter((r) => r.rusage);
  if (withRU.length > 0) {
    out.os_rusage_median = {
      user_cpu_ms: median(withRU.map((r) => r.rusage.user_cpu_ms)),
      system_cpu_ms: median(withRU.map((r) => r.rusage.system_cpu_ms)),
      total_cpu_ms: median(withRU.map((r) => r.rusage.user_cpu_ms + r.rusage.system_cpu_ms)),
      max_rss_bytes: Math.round(median(withRU.map((r) => r.rusage.max_rss_bytes))),
      in_blocks: Math.round(median(withRU.map((r) => r.rusage.in_blocks))),
      out_blocks: Math.round(median(withRU.map((r) => r.rusage.out_blocks))),
    };
  }

  const withDouse = runs.filter((r) => r.douse);
  if (withDouse.length > 0) {
    const medOf = (fn) => median(withDouse.map(fn));
    out.douse_timing_median_ms = {
      total_ms: medOf((r) => r.douse.timing.total_ms || 0),
      config_probe_ms: medOf((r) => r.douse.timing.config_probe_ms || 0),
      proxy_startup_ms: medOf((r) => r.douse.timing.proxy_startup_ms || 0),
      child_command_ms: medOf((r) => r.douse.timing.child_command_ms || 0),
      proxy_shutdown_ms: medOf((r) => r.douse.timing.proxy_shutdown_ms || 0),
      lockfile_normalize_ms: medOf((r) => r.douse.timing.lockfile_normalize_ms || 0),
      coverage_audit_ms: medOf((r) => r.douse.timing.coverage_audit_ms || 0),
    };
    out.proxy_stage_cumulative_median_ms = {
      startup_verify_audit_ms: medOf((r) => r.douse.telemetry.startup_verify_audit_ms || 0),
      startup_seed_state_ms: medOf((r) => r.douse.telemetry.startup_seed_state_ms || 0),
      packument_fetch_ms: medOf((r) => r.douse.telemetry.packument_fetch_ms || 0),
      security_packument_ms: medOf((r) => r.douse.telemetry.security_packument_ms || 0),
      packument_rewrite_ms: medOf((r) => r.douse.telemetry.packument_rewrite_ms || 0),
      cas_lookup_verify_ms: medOf((r) => r.douse.telemetry.cas_lookup_verify_ms || 0),
      tarball_upstream_fetch_ms: medOf((r) => r.douse.telemetry.tarball_upstream_fetch_ms || 0),
      tarball_inspect_ms: medOf((r) => r.douse.telemetry.tarball_inspect_ms || 0),
      predecessor_baseline_ms: medOf((r) => r.douse.telemetry.predecessor_baseline_ms || 0),
      osv_target_wait_ms: medOf((r) => r.douse.telemetry.osv_target_wait_ms || 0),
      osv_baseline_wait_ms: medOf((r) => r.douse.telemetry.osv_baseline_wait_ms || 0),
      policy_eval_ms: medOf((r) => r.douse.telemetry.policy_eval_ms || 0),
      store_audit_write_ms: medOf((r) => r.douse.telemetry.store_audit_write_ms || 0),
      store_decision_write_ms: medOf((r) => r.douse.telemetry.store_decision_write_ms || 0),
      store_cas_commit_ms: medOf((r) => r.douse.telemetry.store_cas_commit_ms || 0),
      tarball_deliver_ms: medOf((r) => r.douse.telemetry.tarball_deliver_ms || 0),
    };
    out.requests_median = {
      requests_total: Math.round(medOf((r) => r.douse.metrics.requests_total || 0)),
      packument_requests: Math.round(medOf((r) => r.douse.telemetry.packument_requests || 0)),
      packument_upstream_fetches: Math.round(medOf((r) => r.douse.telemetry.packument_upstream_fetches || 0)),
      security_packument_fetches: Math.round(medOf((r) => r.douse.telemetry.security_packument_fetches || 0)),
      tarball_requests: Math.round(medOf((r) => r.douse.telemetry.tarball_requests || 0)),
      tarball_cache_hits: Math.round(medOf((r) => r.douse.telemetry.tarball_cache_hits || 0)),
      tarball_upstream_fetches: Math.round(medOf((r) => r.douse.telemetry.tarball_upstream_fetches || 0)),
      predecessor_tarball_fetches: Math.round(medOf((r) => r.douse.telemetry.predecessor_tarball_fetches || 0)),
      osv_target_lookups: Math.round(medOf((r) => r.douse.telemetry.osv_target_lookups || 0)),
      osv_baseline_lookups: Math.round(medOf((r) => r.douse.telemetry.osv_baseline_lookups || 0)),
      osv_http_requests: Math.round(medOf((r) => r.douse.telemetry.osv_http_requests || 0)),
      osv_cache_hits: Math.round(medOf((r) => r.douse.telemetry.osv_cache_hits || 0)),
    };
    out.bytes_median = {
      packument_upstream_bytes: Math.round(medOf((r) => r.douse.telemetry.packument_upstream_bytes || 0)),
      security_packument_bytes: Math.round(medOf((r) => r.douse.telemetry.security_packument_bytes || 0)),
      packument_response_bytes: Math.round(medOf((r) => r.douse.telemetry.packument_response_bytes || 0)),
      tarball_upstream_bytes: Math.round(medOf((r) => r.douse.telemetry.tarball_upstream_bytes || 0)),
      tarball_response_bytes: Math.round(medOf((r) => r.douse.telemetry.tarball_response_bytes || 0)),
    };
    out.douse_resources_median = {
      douse_user_cpu_ms: medOf((r) => r.douse.resources.douse_user_cpu_ms || 0),
      douse_system_cpu_ms: medOf((r) => r.douse.resources.douse_system_cpu_ms || 0),
      douse_max_rss_bytes: Math.round(medOf((r) => r.douse.resources.douse_max_rss_bytes || 0)),
      children_user_cpu_ms: medOf((r) => r.douse.resources.children_user_cpu_ms || 0),
      children_system_cpu_ms: medOf((r) => r.douse.resources.children_system_cpu_ms || 0),
      children_max_rss_bytes: Math.round(medOf((r) => r.douse.resources.children_max_rss_bytes || 0)),
      douse_io_rchar_bytes: Math.round(medOf((r) => r.douse.resources.douse_io_rchar_bytes || 0)),
      douse_io_wchar_bytes: Math.round(medOf((r) => r.douse.resources.douse_io_wchar_bytes || 0)),
      douse_io_read_bytes: Math.round(medOf((r) => r.douse.resources.douse_io_read_bytes || 0)),
      douse_io_write_bytes: Math.round(medOf((r) => r.douse.resources.douse_io_write_bytes || 0)),
      douse_io_syscr: Math.round(medOf((r) => r.douse.resources.douse_io_syscr || 0)),
      douse_io_syscw: Math.round(medOf((r) => r.douse.resources.douse_io_syscw || 0)),
      go_heap_alloc_bytes: Math.round(medOf((r) => r.douse.resources.go_heap_alloc_bytes || 0)),
      go_heap_inuse_bytes: Math.round(medOf((r) => r.douse.resources.go_heap_inuse_bytes || 0)),
      go_total_alloc_bytes: Math.round(medOf((r) => r.douse.resources.go_total_alloc_bytes || 0)),
      go_sys_bytes: Math.round(medOf((r) => r.douse.resources.go_sys_bytes || 0)),
      go_num_gc: Math.round(medOf((r) => r.douse.resources.go_num_gc || 0)),
      go_gc_pause_total_ms: medOf((r) => r.douse.resources.go_gc_pause_total_ms || 0),
    };
    const lastCov = withDouse[withDouse.length - 1].douse.coverage;
    out.coverage = {
      installed_tree_source: lastCov.installed_tree_source,
      installed_instances: lastCov.installed_instances,
      installed_artifacts: lastCov.installed_artifacts,
      installed_evaluated_current_policy: Math.round(medOf((r) => r.douse.coverage.installed_evaluated_current_policy || 0)),
      installed_evaluated_fresh: Math.round(medOf((r) => r.douse.coverage.installed_evaluated_fresh || 0)),
      installed_evaluated_warm_cas: Math.round(medOf((r) => r.douse.coverage.installed_evaluated_warm_cas || 0)),
      installed_prior_verdict_reused: Math.round(medOf((r) => r.douse.coverage.installed_prior_verdict_reused || 0)),
      installed_unobserved: Math.round(medOf((r) => r.douse.coverage.installed_unobserved || 0)),
    };
  }

  out.raw_runs = runs;
  return out;
}

async function runWorkload(w) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `douse-bench93-${w.name}-`));
  const pkgObj = {
    name: `bench-${w.name}`,
    version: "1.0.0",
    private: true,
    dependencies: w.deps,
  };
  if (w.overrides) {
    pkgObj.overrides = w.overrides;
  }
  const pkgJSON = JSON.stringify(pkgObj, null, 2) + "\n";

  const seedCanonDir = path.join(root, "seed-canonical");
  const seedWarmNpm = path.join(root, "seed-warm-npm");
  const seedWarmCas = path.join(root, "seed-warm-cas");
  const seedOmittedDir = path.join(root, "seed-omitted-resolved");
  const daemonCasDir = path.join(root, "daemon-cas");
  fs.mkdirSync(seedCanonDir, { recursive: true });
  fs.mkdirSync(seedWarmNpm, { recursive: true });
  fs.mkdirSync(seedWarmCas, { recursive: true });
  fs.mkdirSync(seedOmittedDir, { recursive: true });
  fs.writeFileSync(path.join(seedCanonDir, "package.json"), pkgJSON);

  console.error(`\n[bench93] === Workload: ${w.name} (${w.label}) ===`);
  console.error(`[bench93] 1. Generating canonical pinned package-lock.json + priming npm cache...`);
  const lockGen = execMeasured(
    "npm",
    ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--cache", seedWarmNpm],
    { cwd: seedCanonDir, env: cleanEnv() }
  );
  if (lockGen.status !== 0) {
    throw new Error(`seed npm install failed (${lockGen.status}): ${lockGen.stderr.slice(-1000)}`);
  }
  const canonicalLock = fs.readFileSync(path.join(seedCanonDir, "package-lock.json"), "utf8");
  const expectedGraph = computeInstalledGraphDigest(seedCanonDir, w.deps);
  console.error(
    `[bench93]    canonical graph: ${expectedGraph.count} installed packages, sha256=${expectedGraph.sha256.slice(0, 16)}...`
  );

  // Prime Douse warm CAS against the exact canonical lockfile. douse run gives
  // npm an empty cache of its own and refuses a --cache flag.
  console.error(`[bench93] 2. Priming Douse warm CAS via npm ci (empty npm cache)...`);
  const casSeedWork = path.join(root, "seed-cas-work");
  fs.mkdirSync(casSeedWork, { recursive: true });
  fs.writeFileSync(path.join(casSeedWork, "package.json"), pkgJSON);
  fs.writeFileSync(path.join(casSeedWork, "package-lock.json"), canonicalLock);
  const casSeed = execMeasured(
    DOUSE_BIN,
    [
      "run",
      "--data-dir",
      seedWarmCas,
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
    { cwd: casSeedWork, env: cleanEnv() }
  );
  if (casSeed.status !== 0) {
    throw new Error(`seed douse CAS failed (${casSeed.status}): ${casSeed.stderr.slice(-1500)}`);
  }
  const casSeedGraph = computeInstalledGraphDigest(casSeedWork, w.deps);
  if (casSeedGraph.sha256 !== expectedGraph.sha256) {
    throw new Error(`CAS seed graph mismatch: got ${casSeedGraph.sha256}, want ${expectedGraph.sha256}`);
  }
  fs.rmSync(casSeedWork, { recursive: true, force: true });

  // Also produce the Douse-normalized omitted-resolved lockfile for the warm-npm
  // omitted-resolved comparison row (using a copy of warm CAS so priming is fast).
  console.error(`[bench93] 3. Generating Douse-normalized omitted-resolved lockfile...`);
  const omittedCas = path.join(root, "seed-omitted-cas");
  fs.cpSync(seedWarmCas, omittedCas, { recursive: true });
  fs.writeFileSync(path.join(seedOmittedDir, "package.json"), pkgJSON);
  const omittedSeed = execMeasured(
    DOUSE_BIN,
    [
      "run",
      "--data-dir",
      omittedCas,
      "--profile",
      "balanced",
      "--log-format",
      "json",
      "--",
      "npm",
      "install",
      "--no-audit",
      "--no-fund",
      "--ignore-scripts",
    ],
    { cwd: seedOmittedDir, env: cleanEnv() }
  );
  if (omittedSeed.status !== 0) {
    throw new Error(`seed omitted-resolved failed (${omittedSeed.status}): ${omittedSeed.stderr.slice(-1500)}`);
  }
  const omittedGraph = computeInstalledGraphDigest(seedOmittedDir, w.deps);
  if (omittedGraph.sha256 !== expectedGraph.sha256) {
    throw new Error(`omitted-resolved graph mismatch: got ${omittedGraph.sha256}, want ${expectedGraph.sha256}`);
  }
  const omittedResolvedLock = fs.readFileSync(path.join(seedOmittedDir, "package-lock.json"), "utf8");
  fs.rmSync(omittedCas, { recursive: true, force: true });

  // Start persistent `douse start` daemon with a copy of warm CAS for comparison.
  fs.cpSync(seedWarmCas, daemonCasDir, { recursive: true });
  const daemon = await startDouseDaemon(daemonCasDir);

  const casStats = dirStats(seedWarmCas);
  const npmCacheStats = dirStats(seedWarmNpm);
  const workloadMeta = {
    name: w.name,
    label: w.label,
    dependencies_requested: w.deps,
    installed_package_count: expectedGraph.count,
    installed_graph_sha256: expectedGraph.sha256,
    canonical_lockfile_bytes: Buffer.byteLength(canonicalLock, "utf8"),
    omitted_resolved_lockfile_bytes: Buffer.byteLength(omittedResolvedLock, "utf8"),
    seed_cas_files: casStats.files,
    seed_cas_bytes: casStats.bytes,
    seed_cas_audit_bytes: fileSizeOrZero(path.join(seedWarmCas, "audit.jsonl")),
    seed_cas_decisions_bytes: fileSizeOrZero(path.join(seedWarmCas, "decisions.json")),
    seed_npm_cache_files: npmCacheStats.files,
    seed_npm_cache_bytes: npmCacheStats.bytes,
  };

  const modes = [
    "npm_cold_ci",
    "npm_warm_ci",
    "npm_repeat_existing_nm",
    "douse_cold_npm_cold_cas_ci",
    "douse_cold_npm_warm_cas_ci",
    "douse_warm_npm_cold_cas_ci",
    "douse_warm_npm_warm_cas_ci",
    "douse_repeat_existing_nm",
    "douse_warm_npm_warm_cas_omitted_resolved_ci",
    "douse_start_cold_npm_warm_cas_ci",
  ];
  const resultsByMode = Object.fromEntries(modes.map((m) => [m, []]));

  function executeSingle(mode, iterIdx) {
    const work = fs.mkdtempSync(path.join(root, `run-${mode}-${iterIdx}-`));
    const npmCache = path.join(work, "_npm_cache");
    const casDir = path.join(work, "_douse_cas");
    const projectDir = path.join(work, "proj");
    fs.mkdirSync(projectDir, { recursive: true });

    const useWarmNpm =
      mode === "npm_warm_ci" ||
      mode === "npm_repeat_existing_nm" ||
      mode === "douse_warm_npm_cold_cas_ci" ||
      mode === "douse_warm_npm_warm_cas_ci" ||
      mode === "douse_repeat_existing_nm" ||
      mode === "douse_warm_npm_warm_cas_omitted_resolved_ci";
    const useWarmCas =
      mode === "douse_cold_npm_warm_cas_ci" ||
      mode === "douse_warm_npm_warm_cas_ci" ||
      mode === "douse_repeat_existing_nm" ||
      mode === "douse_warm_npm_warm_cas_omitted_resolved_ci";
    const isRepeatExistingNM =
      mode === "npm_repeat_existing_nm" || mode === "douse_repeat_existing_nm";
    const useOmittedLock = mode === "douse_warm_npm_warm_cas_omitted_resolved_ci";

    if (useWarmNpm) {
      fs.cpSync(seedWarmNpm, npmCache, { recursive: true });
    } else {
      fs.mkdirSync(npmCache, { recursive: true });
    }
    if (useWarmCas) {
      fs.cpSync(seedWarmCas, casDir, { recursive: true });
    } else {
      fs.mkdirSync(casDir, { recursive: true });
    }

    fs.writeFileSync(path.join(projectDir, "package.json"), pkgJSON);
    fs.writeFileSync(
      path.join(projectDir, "package-lock.json"),
      useOmittedLock ? omittedResolvedLock : canonicalLock
    );
    if (isRepeatExistingNM) {
      fs.cpSync(path.join(seedCanonDir, "node_modules"), path.join(projectDir, "node_modules"), {
        recursive: true,
      });
    }

    const npmSubcmd = isRepeatExistingNM ? "install" : "ci";
    const baseNpmArgs = [npmSubcmd, "--no-audit", "--no-fund", "--ignore-scripts"];
    // Plain npm, and npm against a douse start daemon, use the cache directory
    // for the mode. douse run refuses a --cache flag and gives npm an empty
    // cache of its own, so a "warm_npm" douse run mode starts from an empty npm
    // cache too.
    const plainNpmArgs = [...baseNpmArgs, "--cache", npmCache];

    let cmd, args, env;
    if (mode.startsWith("npm_")) {
      cmd = "npm";
      args = plainNpmArgs;
      env = cleanEnv();
    } else if (mode === "douse_start_cold_npm_warm_cas_ci") {
      cmd = "npm";
      args = plainNpmArgs;
      env = cleanEnv({ NPM_CONFIG_REGISTRY: daemon.url });
    } else {
      cmd = DOUSE_BIN;
      args = [
        "run",
        "--data-dir",
        casDir,
        "--profile",
        "balanced",
        "--log-format",
        "json",
        "--",
        "npm",
        ...baseNpmArgs,
      ];
      env = cleanEnv();
    }

    let rec;
    try {
      const res = execMeasured(cmd, args, { cwd: projectDir, env });
      if (res.error) throw res.error;
      if (res.status !== 0) {
        throw new Error(`${mode} iter ${iterIdx + 1} failed (exit ${res.status}): ${res.stderr.slice(-1500)}`);
      }
      const g = computeInstalledGraphDigest(projectDir, w.deps);
      if (g.sha256 !== expectedGraph.sha256 || g.count !== expectedGraph.count) {
        throw new Error(
          `${mode} iter ${iterIdx + 1} graph digest drift: got ${g.count}/${g.sha256}, want ${expectedGraph.count}/${expectedGraph.sha256}`
        );
      }
      const parsedSummary = cmd === DOUSE_BIN ? parseRunSummaryJSON(res.stderr) : null;
      if (cmd === DOUSE_BIN && !parsedSummary) {
        throw new Error(`${mode} iter ${iterIdx + 1} missing run_summary JSON in stderr`);
      }
      rec = {
        iteration: iterIdx + 1,
        wall_ms: res.wall_ms,
        rusage: res.rusage,
        douse: extractDouseMetrics(parsedSummary),
      };
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
    return rec;
  }

  let daemonShutdown = null;
  try {
    console.error(`[bench93] 4. Running ${ITERS} interleaved iterations across ${modes.length} modes...`);
    for (let i = 0; i < ITERS; i++) {
      const lineParts = [];
      for (const m of modes) {
        const rec = executeSingle(m, i);
        resultsByMode[m].push(rec);
        lineParts.push(`${m}=${rec.wall_ms}ms`);
      }
      console.error(`  iter ${i + 1}/${ITERS}: ${lineParts.join(" | ")}`);
    }
    daemonShutdown = await daemon.stop();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  const modeSummaries = {};
  for (const m of modes) {
    modeSummaries[m] = summarizeMode(resultsByMode[m]);
  }
  const med = (m) => modeSummaries[m].wall_ms.median;
  return {
    ...workloadMeta,
    iterations: ITERS,
    modes: modeSummaries,
    daemon_aggregate_shutdown: daemonShutdown
      ? {
          metrics: daemonShutdown.metrics || null,
          telemetry: daemonShutdown.telemetry || null,
        }
      : null,
    ratios: {
      douse_cold_vs_npm_cold_pct: round(((med("douse_cold_npm_cold_cas_ci") - med("npm_cold_ci")) / med("npm_cold_ci")) * 100, 1),
      douse_cold_npm_warm_cas_vs_npm_cold_pct: round(((med("douse_cold_npm_warm_cas_ci") - med("npm_cold_ci")) / med("npm_cold_ci")) * 100, 1),
      douse_cold_npm_warm_cas_vs_npm_warm_x: round(med("douse_cold_npm_warm_cas_ci") / med("npm_warm_ci"), 2),
      douse_warm_npm_warm_cas_vs_npm_warm_x: round(med("douse_warm_npm_warm_cas_ci") / med("npm_warm_ci"), 2),
      douse_repeat_nm_vs_npm_repeat_nm_x: round(med("douse_repeat_existing_nm") / med("npm_repeat_existing_nm"), 2),
      douse_start_warm_cas_vs_douse_run_warm_cas_x: round(med("douse_start_cold_npm_warm_cas_ci") / med("douse_cold_npm_warm_cas_ci"), 2),
    },
  };
}

async function main() {
  const report = {
    schema_version: 1,
    issue: 93,
    methodology:
      `${ITERS} interleaved iterations per mode against identical pre-generated pinned package-lock.json files, ` +
      `verifying matching lockfile-derived SHA-256 digests of the sorted (path, package, version, integrity) records in ` +
      `node_modules/.package-lock.json on every run (recorded package identity verification, not filesystem content hashing). ` +
      `All douse run invocations include the three parallel npm-native pre-run configuration probes. ` +
      `Warm npm cache and warm Douse CAS directories are copied cleanly before each iteration to prevent cross-iteration drift. ` +
      `douse run gives npm an empty cache of its own on every run, so the douse_warm_npm modes start from an empty npm cache like the douse_cold_npm modes.`,
    environment: readRunnerMetadata(),
    workloads: [],
  };

  for (const w of workloads) {
    report.workloads.push(await runWorkload(w));
  }

  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
  console.error(`\n[bench93] Wrote ${OUT_JSON}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
