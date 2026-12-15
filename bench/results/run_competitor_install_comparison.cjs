#!/usr/bin/env node
"use strict";

// Head-to-head install-time comparison on pinned npm workloads:
// plain npm, Douse (douse run & douse start), Aikido Safe Chain (aikido-npm),
// Socket Firewall Free (sfw), and Datadog GuardDog (post-install CLI scan).
//
// Measures end-to-end wall time (cold & warm cache states), verifies installed
// package counts match plain npm, and logs npm --loglevel=http tarball fetches
// so warm-cache bypass vs. active inspection is transparent for every tool.

const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");

const DOUSE_BIN = path.resolve(process.env.DOUSE_BIN || "./bin/douse");
const OUT_JSON = path.resolve(process.env.OUT_JSON || "bench/results/competitor_install_comparison.json");
const ITERS = Number(process.env.ITERS || 5);
const GD_ITERS = Number(process.env.GD_ITERS || 3);
const GD_WORKERS = Number(process.env.GD_WORKERS || 4);

const WORKLOADS = [
  {
    name: "small_zod",
    label: "Small (zod@3.24.2)",
    deps: { zod: "3.24.2" },
  },
  {
    name: "medium_toolchain",
    label: "Toolchain (esbuild + typescript)",
    deps: { esbuild: "0.28.2", typescript: "5.8.3" },
  },
  {
    name: "web_vite_react",
    label: "Web App (vite + react)",
    deps: { vite: "6.3.5", react: "19.1.0" },
    overrides: { rollup: "4.40.0" },
  },
];

function round1(n) {
  return Math.round(n * 10) / 10;
}

function summarize(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  const med = s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  const mean = s.reduce((a, b) => a + b, 0) / (s.length || 1);
  return {
    n: s.length,
    samples_ms: samples.map(round1),
    min_ms: round1(s[0] || 0),
    median_ms: round1(med || 0),
    max_ms: round1(s[s.length - 1] || 0),
    mean_ms: round1(mean || 0),
  };
}

function copyDir(src, dst) {
  fs.cpSync(src, dst, { recursive: true });
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^(npm_config_|NPM_CONFIG_)/i.test(k)) delete env[k];
  }
  return { ...env, SFW_SKIP_UPDATE_CHECK: "1", ...extra };
}

function runSyncTimed(cmd, args, opts = {}) {
  const t0 = process.hrtime.bigint();
  const r = spawnSync(cmd, args, {
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
    timeout: 5 * 60 * 1000,
    ...opts,
  });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  return { ...r, ms };
}

function parseNpmHttpFetches(stderr) {
  const lines = String(stderr || "").split(/\r?\n/);
  let tarballTotal = 0;
  let tarballLoopback = 0;
  let tarballDirectRegistry = 0;
  let packumentTotal = 0;
  for (const line of lines) {
    const m = line.match(/http fetch (?:GET|POST) \d+ (https?:\/\/\S+)/);
    if (!m) continue;
    const url = m[1];
    const isTgz = url.includes("/-/") && url.endsWith(".tgz");
    const isLoopback = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\//.test(url);
    const isNpmReg = /^https?:\/\/registry\.npmjs\.org\//.test(url);
    if (isTgz) {
      tarballTotal++;
      if (isLoopback) tarballLoopback++;
      if (isNpmReg) tarballDirectRegistry++;
    } else {
      packumentTotal++;
    }
  }
  return {
    tarball_fetches: tarballTotal,
    tarball_loopback: tarballLoopback,
    tarball_direct_registry: tarballDirectRegistry,
    other_fetches: packumentTotal,
  };
}

function parseDouseRunSummary(stderr) {
  for (const line of String(stderr || "").split(/\r?\n/)) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    try {
      const obj = JSON.parse(t);
      if (obj.event === "run_summary") return obj;
    } catch {
      // ignore non-json lines
    }
  }
  return null;
}

function countInstalledPackages(projDir) {
  const lp = path.join(projDir, "node_modules", ".package-lock.json");
  if (!fs.existsSync(lp)) return 0;
  const doc = JSON.parse(fs.readFileSync(lp, "utf8"));
  return Object.keys(doc.packages || {}).filter((k) => k !== "").length;
}

function listInstalledPackageDirs(projDir) {
  const lp = path.join(projDir, "node_modules", ".package-lock.json");
  const doc = JSON.parse(fs.readFileSync(lp, "utf8"));
  const dirs = [];
  for (const rel of Object.keys(doc.packages || {})) {
    if (!rel) continue;
    const full = path.join(projDir, rel);
    if (fs.existsSync(full)) dirs.push({ rel, full });
  }
  return dirs;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

function waitForHealth(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const req = http.get(url, (res) => {
        res.resume();
        if (res.statusCode === 200) return resolve();
        retry();
      });
      req.on("error", retry);
      req.setTimeout(1000, () => {
        req.destroy();
        retry();
      });
    };
    const retry = () => {
      if (Date.now() > deadline) return reject(new Error(`timeout waiting for ${url}`));
      setTimeout(attempt, 100);
    };
    attempt();
  });
}

async function startDouseDaemon(dataDir) {
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const proc = spawn(
    DOUSE_BIN,
    ["start", "--addr", addr, "--data-dir", dataDir, "--profile", "balanced", "--log-format", "json"],
    { stdio: ["ignore", "pipe", "pipe"], env: cleanEnv() }
  );
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr += d.toString()));
  await waitForHealth(`http://${addr}/healthz`);
  return {
    url: `http://${addr}/`,
    stop: () =>
      new Promise((resolve) => {
        proc.once("exit", () => resolve(stderr));
        proc.kill("SIGTERM");
        setTimeout(() => {
          try { proc.kill("SIGKILL"); } catch {}
        }, 5000);
      }),
  };
}

function runGuardDogParallel(pkgDirs, workers) {
  return new Promise((resolve, reject) => {
    const queue = [...pkgDirs];
    const perPkgMs = [];
    let issuesTotal = 0;
    let errorsTotal = 0;
    let active = 0;
    const t0 = process.hrtime.bigint();

    const next = () => {
      while (active < workers && queue.length > 0) {
        const item = queue.shift();
        active++;
        const pt0 = process.hrtime.bigint();
        const child = spawn("guarddog", ["npm", "scan", item.full, "--output-format", "json"], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let out = "";
        child.stdout.on("data", (d) => (out += d.toString()));
        child.on("error", (err) => reject(err));
        child.on("exit", () => {
          const pms = Number(process.hrtime.bigint() - pt0) / 1e6;
          perPkgMs.push(pms);
          try {
            const doc = JSON.parse(out);
            issuesTotal += Number(doc.issues || 0);
          } catch {
            errorsTotal++;
          }
          active--;
          if (queue.length === 0 && active === 0) {
            const wallMs = Number(process.hrtime.bigint() - t0) / 1e6;
            resolve({ wallMs, perPkgMs, issuesTotal, errorsTotal });
          } else {
            next();
          }
        });
      }
    };
    if (queue.length === 0) {
      resolve({ wallMs: 0, perPkgMs: [], issuesTotal: 0, errorsTotal: 0 });
    } else {
      next();
    }
  });
}

function probeTool(name, cmd, args) {
  const r = runSyncTimed(cmd, args, { env: cleanEnv() });
  const text = ((r.stdout || "") + "\n" + (r.stderr || "")).trim();
  return {
    name,
    available: !r.error && r.status === 0,
    version: text.split(/\r?\n/).find((l) => l.trim()) || "",
    error: r.error ? String(r.error) : r.status !== 0 ? text.slice(-400) : "",
  };
}

function smokeInstall(label, cmd, args, extraEnv = {}) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), `cmp-smoke-${label}-`));
  try {
    const cacheDir = path.join(work, "npm-cache");
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(
      path.join(work, "package.json"),
      JSON.stringify({ name: "smoke", version: "1.0.0", private: true, dependencies: { zod: "3.24.2" } })
    );
    const lockGen = runSyncTimed("npm", ["install", "--package-lock-only", "--no-audit", "--no-fund"], {
      cwd: work,
      env: cleanEnv({ NPM_CONFIG_CACHE: cacheDir }),
    });
    if (lockGen.status !== 0) throw new Error(`smoke lockfile failed: ${lockGen.stderr}`);
    const r = runSyncTimed(cmd, args, {
      cwd: work,
      env: cleanEnv({ NPM_CONFIG_CACHE: cacheDir, ...extraEnv }),
    });
    const ok = !r.error && r.status === 0 && countInstalledPackages(work) === 1;
    return {
      ok,
      exit_code: r.status,
      ms: round1(r.ms),
      installed: countInstalledPackages(work),
      http: parseNpmHttpFetches(r.stderr),
      stderr_tail: ok ? "" : (r.stderr || r.stdout || String(r.error || "")).slice(-1200),
    };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function main() {
  const tools = {
    npm: probeTool("npm", "npm", ["-v"]),
    douse: probeTool("douse", DOUSE_BIN, ["version"]),
    aikido: probeTool("aikido-safe-chain", "safe-chain", ["--version"]),
    sfw: probeTool("socket-sfw", "sfw", ["--version"]),
    guarddog: probeTool("guarddog", "guarddog", ["--version"]),
  };

  console.error("[bench] Tool probes:", JSON.stringify(tools, null, 2));

  // Pre-warm sfw binary download and verify aikido-npm / sfw run cleanly without accounts.
  const smoke = {};
  if (tools.aikido.available) {
    smoke.aikido = smokeInstall("aikido", "aikido-npm", [
      "ci", "--no-audit", "--no-fund", "--ignore-scripts", "--loglevel=http",
    ]);
    console.error("[bench] Aikido smoke:", JSON.stringify(smoke.aikido));
  }
  if (tools.sfw.available) {
    // First invocation allows sfw to download its cached native binary before timed runs.
    const first = smokeInstall("sfw-init", "sfw", [
      "npm", "ci", "--no-audit", "--no-fund", "--ignore-scripts", "--loglevel=http",
    ], { SFW_SKIP_UPDATE_CHECK: "0" });
    smoke.sfw = first;
    console.error("[bench] Socket sfw smoke:", JSON.stringify(smoke.sfw));
  }

  const out = {
    timestamp_utc: new Date().toISOString(),
    methodology: `Interleaved runs (${ITERS} per install-wrapper mode, ${GD_ITERS} for GuardDog post-install scan with ${GD_WORKERS} workers) of npm ci --no-audit --no-fund --ignore-scripts from an identical canonical package-lock.json in a fresh directory per run. Cold modes use a fresh empty npm cache (and empty Douse CAS). Warm modes use a fresh copy of a pre-seeded warm npm cache (and pre-seeded Douse CAS). npm --loglevel=http tarball fetch counts are recorded to distinguish active proxy/registry inspection from local npm cache hits.`,
    environment: {
      node: process.version,
      os: `${process.platform}/${process.arch}`,
      cpu: os.cpus()[0]?.model || "unknown",
      logical_cpus: os.cpus().length,
      tools,
      smoke,
    },
    workloads: [],
  };

  const npmCiFlags = ["ci", "--no-audit", "--no-fund", "--ignore-scripts", "--loglevel=http"];

  for (const w of WORKLOADS) {
    console.error(`\n[bench] === Workload: ${w.name} (${w.label}) ===`);
    const seedRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cmp-seed-${w.name}-`));
    const pkgJsonObj = { name: `bench-${w.name}`, version: "1.0.0", private: true, dependencies: w.deps };
    if (w.overrides) pkgJsonObj.overrides = w.overrides;
    const pkgJson = JSON.stringify(pkgJsonObj, null, 2) + "\n";

    try {
      // 1. Seed canonical package-lock.json and warm npm cache via plain npm.
      const npmSeedProj = path.join(seedRoot, "npm-proj");
      const warmNpmCache = path.join(seedRoot, "warm-npm-cache");
      fs.mkdirSync(npmSeedProj, { recursive: true });
      fs.mkdirSync(warmNpmCache, { recursive: true });
      fs.writeFileSync(path.join(npmSeedProj, "package.json"), pkgJson);
      const seedNpmRes = runSyncTimed("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts"], {
        cwd: npmSeedProj,
        env: cleanEnv({ NPM_CONFIG_CACHE: warmNpmCache }),
      });
      if (seedNpmRes.status !== 0) throw new Error(`seed npm failed for ${w.name}: ${seedNpmRes.stderr}`);
      const lockfileText = fs.readFileSync(path.join(npmSeedProj, "package-lock.json"), "utf8");
      const expectedPkgs = countInstalledPackages(npmSeedProj);
      console.error(`  seeded canonical lockfile: ${expectedPkgs} packages`);

      // 2. Seed warm Douse CAS via douse run npm ci.
      const douseSeedProj = path.join(seedRoot, "douse-proj");
      const warmDouseCas = path.join(seedRoot, "warm-douse-cas");
      fs.mkdirSync(douseSeedProj, { recursive: true });
      fs.mkdirSync(warmDouseCas, { recursive: true });
      fs.writeFileSync(path.join(douseSeedProj, "package.json"), pkgJson);
      fs.writeFileSync(path.join(douseSeedProj, "package-lock.json"), lockfileText);
      const seedDouseRes = runSyncTimed(
        DOUSE_BIN,
        ["run", "--data-dir", warmDouseCas, "--profile", "balanced", "--log-format", "json", "--", "npm", ...npmCiFlags],
        { cwd: douseSeedProj, env: cleanEnv() }
      );
      if (seedDouseRes.status !== 0) throw new Error(`seed douse failed for ${w.name}: ${seedDouseRes.stderr}`);

      // Build list of active install modes.
      const modes = [
        "npm_cold",
        "npm_warm",
        "douse_run_cold",
        "douse_run_warm",
        "douse_start_warm_npm_cold",
        "douse_start_warm_npm_warm",
      ];
      if (smoke.aikido?.ok) modes.push("aikido_cold", "aikido_warm");
      if (smoke.sfw?.ok) modes.push("sfw_cold", "sfw_warm");

      const raw = Object.fromEntries(modes.map((m) => [m, { samples: [], http: [], douse_coverage: [], errors: [] }]));

      // Start one persistent douse start daemon (backed by a fresh copy per round or shared warm CAS) per iteration.
      for (let iter = 0; iter < ITERS; iter++) {
        // Rotate mode order slightly across iterations.
        const order = [...modes.slice(iter % modes.length), ...modes.slice(0, iter % modes.length)];
        console.error(`  round ${iter + 1}/${ITERS}:`);
        for (const mode of order) {
          const runDir = fs.mkdtempSync(path.join(os.tmpdir(), `cmp-run-${w.name}-${mode}-`));
          const proj = path.join(runDir, "proj");
          const npmCache = path.join(runDir, "npm-cache");
          const casDir = path.join(runDir, "douse-cas");
          fs.mkdirSync(proj, { recursive: true });
          fs.writeFileSync(path.join(proj, "package.json"), pkgJson);
          fs.writeFileSync(path.join(proj, "package-lock.json"), lockfileText);

          try {
            const useWarmNpm = mode.endsWith("_warm") && !mode.startsWith("douse_run");
            if (useWarmNpm) copyDir(warmNpmCache, npmCache);
            else fs.mkdirSync(npmCache, { recursive: true });

            if (mode.includes("douse") && mode.includes("warm")) copyDir(warmDouseCas, casDir);
            else fs.mkdirSync(casDir, { recursive: true });

            let r;
            if (mode === "npm_cold" || mode === "npm_warm") {
              r = runSyncTimed("npm", npmCiFlags, {
                cwd: proj,
                env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }),
              });
            } else if (mode === "douse_run_cold" || mode === "douse_run_warm") {
              r = runSyncTimed(
                DOUSE_BIN,
                ["run", "--data-dir", casDir, "--profile", "balanced", "--log-format", "json", "--", "npm", ...npmCiFlags],
                { cwd: proj, env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }) }
              );
            } else if (mode === "douse_start_warm_npm_cold" || mode === "douse_start_warm_npm_warm") {
              const daemon = await startDouseDaemon(casDir);
              try {
                r = runSyncTimed("npm", npmCiFlags, {
                  cwd: proj,
                  env: cleanEnv({ NPM_CONFIG_CACHE: npmCache, NPM_CONFIG_REGISTRY: daemon.url }),
                });
              } finally {
                await daemon.stop();
              }
            } else if (mode === "aikido_cold" || mode === "aikido_warm") {
              r = runSyncTimed("aikido-npm", npmCiFlags, {
                cwd: proj,
                env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }),
              });
            } else if (mode === "sfw_cold" || mode === "sfw_warm") {
              r = runSyncTimed("sfw", ["npm", ...npmCiFlags], {
                cwd: proj,
                env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }),
              });
            }

            const installed = countInstalledPackages(proj);
            if (r.error || r.status !== 0 || installed !== expectedPkgs) {
              raw[mode].errors.push({
                iter: iter + 1,
                status: r.status,
                installed,
                expected: expectedPkgs,
                stderr_tail: (r.stderr || r.stdout || String(r.error || "")).slice(-800),
              });
              console.error(`    ! ${mode}: FAILED (exit=${r.status}, installed=${installed}/${expectedPkgs})`);
            } else {
              raw[mode].samples.push(r.ms);
              const httpInfo = parseNpmHttpFetches(r.stderr);
              raw[mode].http.push(httpInfo);
              if (mode.startsWith("douse_run")) {
                const sum = parseDouseRunSummary(r.stderr);
                if (sum && sum.coverage) raw[mode].douse_coverage.push(sum.coverage);
              }
              console.error(`    ${mode.padEnd(28)} ${round1(r.ms)}ms (tgz_fetches=${httpInfo.tarball_fetches}, loopback=${httpInfo.tarball_loopback}, direct=${httpInfo.tarball_direct_registry})`);
            }
          } finally {
            fs.rmSync(runDir, { recursive: true, force: true });
          }
        }
      }

      // GuardDog post-install CLI scan timings (npm ci + parallel guarddog scan of installed packages).
      const guarddogRes = { available: tools.guarddog.available, workers: GD_WORKERS, iterations: GD_ITERS, cold_total_ms: [], warm_total_ms: [], scan_only_ms: [], issues_last: 0, errors_last: 0 };
      if (tools.guarddog.available) {
        console.error(`  GuardDog post-install scan (${GD_ITERS} runs, ${GD_WORKERS} workers)...`);
        for (let i = 0; i < GD_ITERS; i++) {
          for (const cacheKind of ["cold", "warm"]) {
            const runDir = fs.mkdtempSync(path.join(os.tmpdir(), `cmp-gd-${w.name}-${cacheKind}-`));
            const proj = path.join(runDir, "proj");
            const npmCache = path.join(runDir, "npm-cache");
            fs.mkdirSync(proj, { recursive: true });
            fs.writeFileSync(path.join(proj, "package.json"), pkgJson);
            fs.writeFileSync(path.join(proj, "package-lock.json"), lockfileText);
            try {
              if (cacheKind === "warm") copyDir(warmNpmCache, npmCache);
              else fs.mkdirSync(npmCache, { recursive: true });
              const inst = runSyncTimed("npm", npmCiFlags, {
                cwd: proj,
                env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }),
              });
              if (inst.status !== 0) throw new Error(`guarddog npm ci failed: ${inst.stderr}`);
              const dirs = listInstalledPackageDirs(proj);
              const scan = await runGuardDogParallel(dirs, GD_WORKERS);
              const totalMs = inst.ms + scan.wallMs;
              if (cacheKind === "cold") guarddogRes.cold_total_ms.push(totalMs);
              else guarddogRes.warm_total_ms.push(totalMs);
              guarddogRes.scan_only_ms.push(scan.wallMs);
              guarddogRes.issues_last = scan.issuesTotal;
              guarddogRes.errors_last = scan.errorsTotal;
              console.error(`    guarddog_${cacheKind} iter ${i + 1}: npm=${round1(inst.ms)}ms + scan=${round1(scan.wallMs)}ms = ${round1(totalMs)}ms (pkgs=${dirs.length}, issues=${scan.issuesTotal}, errs=${scan.errorsTotal})`);
            } finally {
              fs.rmSync(runDir, { recursive: true, force: true });
            }
          }
        }
      }

      const modeSummary = {};
      for (const mode of modes) {
        const entry = raw[mode];
        modeSummary[mode] = {
          ...summarize(entry.samples),
          error_count: entry.errors.length,
          errors: entry.errors,
          http_last: entry.http[entry.http.length - 1] || null,
          douse_coverage_last: entry.douse_coverage[entry.douse_coverage.length - 1] || null,
        };
      }

      out.workloads.push({
        name: w.name,
        label: w.label,
        dependencies: w.deps,
        overrides: w.overrides || {},
        resolved_package_count: expectedPkgs,
        iterations: ITERS,
        modes: modeSummary,
        guarddog: {
          available: guarddogRes.available,
          workers: guarddogRes.workers,
          iterations: guarddogRes.iterations,
          cold_npm_plus_scan: summarize(guarddogRes.cold_total_ms),
          warm_npm_plus_scan: summarize(guarddogRes.warm_total_ms),
          scan_only: summarize(guarddogRes.scan_only_ms),
          issues_last: guarddogRes.issues_last,
          errors_last: guarddogRes.errors_last,
        },
      });
    } finally {
      fs.rmSync(seedRoot, { recursive: true, force: true });
    }
  }

  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(out, null, 2) + "\n");
  console.error("\n[bench] Wrote", OUT_JSON);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
