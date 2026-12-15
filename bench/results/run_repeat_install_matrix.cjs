#!/usr/bin/env node
"use strict";

// Repeat-install matrix for issue #93.
//
// Every cell installs the same pinned dependency graph and differs in one
// state at a time: npm's cache (cold or warm), Douse's CAS (cold or warm),
// what the project brings (no lockfile, npm's canonical lockfile, the
// lockfile `douse run` writes, or an existing node_modules), how Douse runs
// (`douse run`, `douse start`, or `douse scan`), and whether the policy or an
// OSV advisory changed after the CAS was seeded. Each run keeps its raw
// record: wall time, exit code, npm's own HTTP fetch lines, the requests the
// OSV stub answered, and Douse's run_summary (timing, telemetry request
// counts, coverage) or, for `douse start`, the daemon's shutdown summary and,
// on Linux, its own CPU time and peak memory.
//
// OSV: api.osv.dev is not reachable from every place this runs, so by default
// a stub in this process answers /v1/query and /v1/querybatch (empty answers,
// or a MAL- advisory for the package an advisory cell flags). OSV_LATENCY_MS
// delays each stub answer. OSV_MODE=live uses api.osv.dev instead (advisory
// cells are then skipped, because the stub cannot flag anything), and
// OSV_MODE=off runs Douse with --osv=false.
//
// Environment:
//   DOUSE_BIN       douse binary (default ./bin/douse)
//   OUT_JSON        output file (default bench/results/repeat_install_matrix.json)
//   ITERS           runs per cell (default 5)
//   WORKLOADS       comma-separated workload names (default cli_tools,web_vite_react)
//   CELLS           comma-separated cell names or name prefixes to run (default all)
//   OSV_MODE        stub (default), live or off
//   OSV_LATENCY_MS  delay added to each stub answer (default 0)
//   MEASURE_BIN     optional rusage wrapper (bench/results/testdata/measure_cmd.go)
//   RUNNER_LABEL    where this ran, recorded verbatim (default "unlabelled")
//   SOURCE_LABEL    what source tree the binary was built from, recorded verbatim
//   SOURCE_DIR      git tree the binary was built from (default the current
//                   directory); its commit and parents are recorded
//   PROFILE_DIR     when set, each Douse process gets DOUSE_PROFILE_DIR under it
//                   (only a binary built with -tags profile writes profiles)
//   COMPARE_BIN     a second douse binary. Every Douse cell then also runs
//                   with it, as <cell>@compare, in the same rounds and from the
//                   same seeds (the seeds are always built with DOUSE_BIN)
//   COMPARE_LABEL, COMPARE_SOURCE_DIR
//                   as SOURCE_LABEL and SOURCE_DIR, for COMPARE_BIN

const { spawn, spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");

const DOUSE_BIN = path.resolve(process.env.DOUSE_BIN || "./bin/douse");
const COMPARE_BIN = process.env.COMPARE_BIN ? path.resolve(process.env.COMPARE_BIN) : "";
const MEASURE_BIN = process.env.MEASURE_BIN ? path.resolve(process.env.MEASURE_BIN) : "";
const OUT_JSON = path.resolve(process.env.OUT_JSON || "bench/results/repeat_install_matrix.json");
const ITERS = Number(process.env.ITERS || 5);
const OSV_MODE = (process.env.OSV_MODE || "stub").trim().toLowerCase();
const OSV_LATENCY_MS = Number(process.env.OSV_LATENCY_MS || 0);
const PROFILE_DIR = process.env.PROFILE_DIR ? path.resolve(process.env.PROFILE_DIR) : "";
const RUN_TIMEOUT_MS = 20 * 60 * 1000;
const STUB_MALWARE_ID = "MAL-2026-9393";
// A policy change that can only let more through: one more allowed egress
// host. It changes the digest of the settings verdicts are reached under, so
// verdicts on record stop speaking for the new policy, without making any
// install in this matrix fail.
const CHANGED_POLICY = { allowed_egress_hosts: ["telemetry.example.com"] };

if (!Number.isInteger(ITERS) || ITERS < 1) {
  throw new Error("ITERS must be a positive integer");
}
if (!["stub", "live", "off"].includes(OSV_MODE)) {
  throw new Error("OSV_MODE must be stub, live or off");
}
if (!Number.isFinite(OSV_LATENCY_MS) || OSV_LATENCY_MS < 0) {
  throw new Error("OSV_LATENCY_MS must be a non-negative number");
}

const ALL_WORKLOADS = [
  {
    name: "cli_tools",
    label: "CLI tool (commander, yargs, chalk, semver)",
    deps: { commander: "12.1.0", yargs: "17.7.2", chalk: "5.3.0", semver: "7.6.3" },
    advisoryTarget: "y18n",
  },
  {
    name: "web_vite_react",
    label: "Web app (vite@6.3.5 + react@19.1.0)",
    deps: { vite: "6.3.5", react: "19.1.0" },
    // Same pin as run_repeat_install_baseline.cjs: an aged rollup keeps fresh
    // installs clear of the young platform binary cooldown.
    overrides: { rollup: "4.40.0" },
    advisoryTarget: "picocolors",
  },
  {
    name: "app_express",
    label: "Server app (express@5.1.0)",
    deps: { express: "5.1.0" },
    overrides: { "content-disposition": "1.0.1" },
    advisoryTarget: "ms",
  },
];

// Cells. tool: npm (no Douse), run (douse run), start (npm against a douse
// start daemon) or scan (douse scan on the lockfile). lock: none, canonical
// (written by plain npm, resolved URLs on registry.npmjs.org) or
// douse_written (written by douse run, which leaves resolved out). nm: the
// project already has node_modules from an earlier install. change: what
// changed after the CAS was seeded. expect: whether the command should
// succeed.
function cell(name, spec) {
  return {
    name,
    tool: spec.tool,
    cmd: spec.cmd || "",
    npm_cache: spec.npmCache || "none",
    cas: spec.cas || "none",
    lockfile: spec.lock || "none",
    node_modules: spec.nm ? "present" : "absent",
    change: spec.change || "none",
    expect: spec.expect || "success",
    describe: spec.describe,
  };
}

const ALL_CELLS = [
  // Plain npm: the reference for each state.
  cell("npm.install.nolock.npm_cold", { tool: "npm", cmd: "install", npmCache: "cold", describe: "npm install, no lockfile, empty npm cache" }),
  cell("npm.install.nolock.npm_warm", { tool: "npm", cmd: "install", npmCache: "warm", describe: "npm install, no lockfile, warm npm cache" }),
  cell("npm.ci.lock.npm_cold", { tool: "npm", cmd: "ci", npmCache: "cold", lock: "canonical", describe: "npm ci, empty npm cache (CI without a cache)" }),
  cell("npm.ci.lock.npm_warm", { tool: "npm", cmd: "ci", npmCache: "warm", lock: "canonical", describe: "npm ci, warm npm cache (CI with a restored cache)" }),
  cell("npm.install.lock.npm_warm", { tool: "npm", cmd: "install", npmCache: "warm", lock: "canonical", describe: "npm install with a lockfile and no node_modules (fresh clone)" }),
  cell("npm.install.existing_nm", { tool: "npm", cmd: "install", npmCache: "warm", lock: "canonical", nm: true, describe: "npm install over an installed tree (repeat install)" }),

  // douse run, every npm cache and CAS state, without a lockfile.
  cell("run.install.nolock.npm_cold.cas_cold", { tool: "run", cmd: "install", npmCache: "cold", cas: "cold", describe: "first install through Douse" }),
  cell("run.install.nolock.npm_cold.cas_warm", { tool: "run", cmd: "install", npmCache: "cold", cas: "warm", describe: "no lockfile, Douse data directory restored" }),
  cell("run.install.nolock.npm_warm.cas_cold", { tool: "run", cmd: "install", npmCache: "warm", cas: "cold", describe: "no lockfile, npm cache restored" }),
  cell("run.install.nolock.npm_warm.cas_warm", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", describe: "no lockfile, both caches restored" }),
  // douse run with npm's canonical lockfile (CI).
  cell("run.ci.lock.npm_cold.cas_cold", { tool: "run", cmd: "ci", npmCache: "cold", cas: "cold", lock: "canonical", describe: "CI with no caches" }),
  cell("run.ci.lock.npm_cold.cas_warm", { tool: "run", cmd: "ci", npmCache: "cold", cas: "warm", lock: "canonical", describe: "CI that restores only the Douse data directory" }),
  cell("run.ci.lock.npm_warm.cas_cold", { tool: "run", cmd: "ci", npmCache: "warm", cas: "cold", lock: "canonical", describe: "CI that restores only the npm cache" }),
  cell("run.ci.lock.npm_warm.cas_warm", { tool: "run", cmd: "ci", npmCache: "warm", cas: "warm", lock: "canonical", describe: "CI that restores both caches" }),
  // douse run, lockfile present, other commands and lockfile origins.
  cell("run.install.lock.npm_cold.cas_warm", { tool: "run", cmd: "install", npmCache: "cold", cas: "warm", lock: "canonical", describe: "fresh clone, npm install" }),
  cell("run.install.lock.npm_warm.cas_warm", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", lock: "canonical", describe: "fresh clone with both caches restored, npm install" }),
  cell("run.ci.douse_lock.npm_cold.cas_warm", { tool: "run", cmd: "ci", npmCache: "cold", cas: "warm", lock: "douse_written", describe: "npm ci on a lockfile douse run wrote (no resolved URLs)" }),
  cell("run.ci.douse_lock.npm_warm.cas_warm", { tool: "run", cmd: "ci", npmCache: "warm", cas: "warm", lock: "douse_written", describe: "npm ci on a lockfile douse run wrote, both caches restored" }),
  cell("run.install.existing_nm.cas_cold", { tool: "run", cmd: "install", npmCache: "warm", cas: "cold", lock: "canonical", nm: true, describe: "repeat install, tree installed without Douse" }),
  cell("run.install.existing_nm.cas_warm", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", lock: "canonical", nm: true, describe: "repeat install, tree judged by Douse earlier" }),

  // douse start: npm keeps using its own cache.
  cell("start.ci.lock.npm_cold.cas_warm", { tool: "start", cmd: "ci", npmCache: "cold", cas: "warm", lock: "canonical", describe: "npm ci against a douse start daemon with a warm data directory" }),
  cell("start.ci.lock.npm_warm.cas_warm", { tool: "start", cmd: "ci", npmCache: "warm", cas: "warm", lock: "canonical", describe: "npm ci against a douse start daemon, npm cache restored too" }),

  // Policy and advisory changes after the CAS was seeded.
  cell("run.ci.lock.npm_cold.cas_warm.policy_changed", { tool: "run", cmd: "ci", npmCache: "cold", cas: "warm", lock: "canonical", change: "policy", describe: "warm CAS after a policy change" }),
  cell("run.install.existing_nm.cas_warm.policy_changed", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", lock: "canonical", nm: true, change: "policy", describe: "repeat install after a policy change" }),
  cell("run.ci.lock.npm_cold.cas_warm.advisory", { tool: "run", cmd: "ci", npmCache: "cold", cas: "warm", lock: "canonical", change: "advisory", expect: "failure", describe: "warm CAS after OSV flags one installed package" }),
  cell("run.install.existing_nm.cas_warm.advisory_unrecorded", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", lock: "canonical", nm: true, change: "advisory", describe: "repeat install after OSV flags one installed package, before anything fetched it through Douse" }),
  cell("run.install.existing_nm.cas_warm.advisory_recorded", { tool: "run", cmd: "install", npmCache: "warm", cas: "warm", lock: "canonical", nm: true, change: "advisory_recorded", describe: "repeat install after a CI run through Douse recorded the advisory" }),
  cell("scan.lock.cas_warm", { tool: "scan", cas: "warm", lock: "canonical", describe: "douse scan on the lockfile" }),
  cell("scan.lock.cas_warm.advisory", { tool: "scan", cas: "warm", lock: "canonical", change: "advisory", expect: "failure", describe: "douse scan after OSV flags one installed package" }),
];

function selectWorkloads() {
  const names = (process.env.WORKLOADS || "cli_tools,web_vite_react").split(",").map((s) => s.trim()).filter(Boolean);
  const out = names.map((n) => {
    const w = ALL_WORKLOADS.find((x) => x.name === n);
    if (!w) throw new Error(`unknown workload ${n}`);
    return w;
  });
  if (out.length === 0) throw new Error("WORKLOADS selected nothing");
  return out;
}

function selectCells() {
  let cells = ALL_CELLS;
  if (process.env.CELLS) {
    const wanted = process.env.CELLS.split(",").map((s) => s.trim()).filter(Boolean);
    cells = ALL_CELLS.filter((c) => wanted.some((w) => c.name === w || c.name.startsWith(w + ".")));
  }
  if (OSV_MODE !== "stub") {
    // Only the stub can flag a package.
    cells = cells.filter((c) => c.change !== "advisory" && c.change !== "advisory_recorded");
  }
  if (cells.length === 0) throw new Error("CELLS selected nothing");
  cells = cells.map((c) => ({ ...c, binary: "primary" }));
  if (COMPARE_BIN) {
    // Each Douse cell gets a twin that runs COMPARE_BIN; plain npm has none.
    cells = cells.flatMap((c) => (c.tool === "npm" ? [c] : [c, { ...c, name: `${c.name}@compare`, binary: "compare" }]));
  }
  return cells;
}

// douseBin is the binary a cell runs: DOUSE_BIN, or COMPARE_BIN for a twin.
function douseBin(c) {
  return c.binary === "compare" ? COMPARE_BIN : DOUSE_BIN;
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

// medianFields returns the median of every numeric field that appears in
// any of objs (a field missing from a record counts as 0 there).
function medianFields(objs) {
  const keys = new Set();
  for (const o of objs) {
    if (!o) continue;
    for (const [k, v] of Object.entries(o)) {
      if (typeof v === "number") keys.add(k);
    }
  }
  const out = {};
  for (const k of [...keys].sort()) {
    out[k] = median(objs.map((o) => (o && typeof o[k] === "number" ? o[k] : 0)));
  }
  return out;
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

function copyDir(src, dst) {
  fs.cpSync(src, dst, { recursive: true, verbatimSymlinks: true });
}

function pkgNameFromLockPath(p) {
  const idx = p.lastIndexOf("node_modules/");
  if (idx < 0) return "";
  return p.slice(idx + "node_modules/".length);
}

// installedGraph hashes the sorted (path, name, version, integrity) records
// of node_modules/.package-lock.json, so every successful run is checked to
// have installed the same recorded package identities. It hashes npm's
// metadata, not the extracted files.
function installedGraph(projectDir, expectedDeps) {
  const hidden = path.join(projectDir, "node_modules", ".package-lock.json");
  if (!fs.existsSync(hidden)) {
    throw new Error(`missing ${hidden}`);
  }
  const lock = JSON.parse(fs.readFileSync(hidden, "utf8"));
  const pkgs = lock.packages || {};
  const records = [];
  const byName = {};
  for (const [lockPath, entry] of Object.entries(pkgs)) {
    if (!lockPath || !lockPath.startsWith("node_modules/") || entry.link) continue;
    const name = entry.name || pkgNameFromLockPath(lockPath);
    records.push(`${lockPath}\t${name}\t${entry.version || ""}\t${entry.integrity || ""}`);
    if (!byName[name]) byName[name] = entry.version || "";
  }
  for (const [dep, want] of Object.entries(expectedDeps)) {
    const e = pkgs["node_modules/" + dep];
    if (!e || e.version !== want) {
      throw new Error(`missing pinned dependency ${dep}@${want} (got ${e ? e.version : "none"})`);
    }
  }
  records.sort();
  return {
    count: records.length,
    sha256: crypto.createHash("sha256").update(records.join("\n")).digest("hex"),
    byName,
  };
}

function countResolvedFields(lockText) {
  const lock = JSON.parse(lockText);
  let resolved = 0;
  let entries = 0;
  for (const [p, e] of Object.entries(lock.packages || {})) {
    if (!p) continue;
    entries++;
    if (e.resolved) resolved++;
  }
  return { entries, resolved };
}

function parseJSONEvent(stderr, event) {
  const lines = (stderr || "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line.startsWith("{")) continue;
    try {
      const obj = JSON.parse(line);
      if (obj.event === event) return obj;
    } catch {
      // not a JSON line
    }
  }
  return null;
}

// npmHTTPLines counts the "npm http fetch" lines npm logs at loglevel http,
// by kind (tarball or packument) and by the cache status npm reports in
// parentheses. Each such line is a request npm made, answered by the network
// or revalidated against it ("cache revalidated" is a conditional request).
// Archives npm takes from its cache by integrity log "npm http cache"
// instead, and are counted under cache_lines.
function npmHTTPLines(stderr) {
  const out = { fetch_total: 0, fetch_tarball: 0, fetch_packument: 0, cache_lines: 0, by_status: {} };
  const re = /^npm http fetch (\S+) (\d+) (\S+) [\d.]+m?s(?: \(([^)]*)\))?/;
  for (const raw of (stderr || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("npm http cache ")) {
      out.cache_lines++;
      continue;
    }
    const m = re.exec(line);
    if (!m) continue;
    out.fetch_total++;
    const isTarball = /\/-\/[^/]+\.tgz(\?|$)/.test(m[3]);
    if (isTarball) out.fetch_tarball++;
    else out.fetch_packument++;
    const status = `${isTarball ? "tarball" : "packument"} ${m[2]} ${m[4] || "no cache status"}`;
    out.by_status[status] = (out.by_status[status] || 0) + 1;
  }
  return out;
}

function spawnMeasured(cmd, args, opts) {
  const usagePath = MEASURE_BIN
    ? path.join(os.tmpdir(), `douse-ru-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`)
    : "";
  const actualCmd = MEASURE_BIN || cmd;
  const actualArgs = MEASURE_BIN ? ["-out", usagePath, "--", cmd, ...args] : args;
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint();
    const child = spawn(actualCmd, actualArgs, { cwd: opts.cwd, env: opts.env, stdio: ["ignore", "pipe", "pipe"] });
    const out = [];
    const err = [];
    child.stdout.on("data", (c) => out.push(c));
    child.stderr.on("data", (c) => err.push(c));
    const timer = setTimeout(() => child.kill("SIGKILL"), RUN_TIMEOUT_MS);
    let spawnError = null;
    child.on("error", (e) => {
      spawnError = e;
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const wallMs = Number(process.hrtime.bigint() - t0) / 1e6;
      let rusage = null;
      if (usagePath && fs.existsSync(usagePath)) {
        try {
          rusage = JSON.parse(fs.readFileSync(usagePath, "utf8"));
        } finally {
          fs.rmSync(usagePath, { force: true });
        }
      }
      resolve({
        status: code,
        signal,
        error: spawnError,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
        wall_ms: round(rusage ? rusage.wall_ms : wallMs),
        rusage,
      });
    });
  });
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

// startOSVStub answers OSV's /v1/query and /v1/querybatch: empty for every
// package except those in state.malware, which get one MAL- advisory.
async function startOSVStub(latencyMs) {
  const state = { malware: new Set(), counts: null };
  const resetCounts = () => {
    state.counts = { query: 0, querybatch: 0, querybatch_queries: 0, other: 0 };
  };
  resetCounts();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const respond = (code, obj) => {
        const payload = JSON.stringify(obj);
        const send = () => {
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) });
          res.end(payload);
        };
        if (latencyMs > 0) setTimeout(send, latencyMs);
        else send();
      };
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch {
        state.counts.other++;
        return respond(400, {});
      }
      const flagged = (q) => q && q.package && state.malware.has(`${q.package.name}@${q.version}`);
      if (req.method === "POST" && req.url === "/v1/query") {
        state.counts.query++;
        return respond(200, flagged(body) ? { vulns: [{ id: STUB_MALWARE_ID, aliases: [] }] } : {});
      }
      if (req.method === "POST" && req.url === "/v1/querybatch") {
        const queries = Array.isArray(body.queries) ? body.queries : [];
        state.counts.querybatch++;
        state.counts.querybatch_queries += queries.length;
        return respond(200, { results: queries.map((q) => (flagged(q) ? { vulns: [{ id: STUB_MALWARE_ID }] } : {})) });
      }
      state.counts.other++;
      return respond(404, {});
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    state,
    resetCounts,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function osvFlags(stub) {
  if (OSV_MODE === "off") return ["--osv=false"];
  if (OSV_MODE === "live") return [];
  return ["--osv-url", stub.url];
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^npm_config_/i.test(k) || k === "DOUSE_PROFILE_DIR") delete env[k];
  }
  return {
    ...env,
    NPM_CONFIG_AUDIT: "false",
    NPM_CONFIG_FUND: "false",
    NPM_CONFIG_UPDATE_NOTIFIER: "false",
    NPM_CONFIG_IGNORE_SCRIPTS: "true",
    NPM_CONFIG_LOGLEVEL: "http",
    ...extra,
  };
}

function profileEnv(workload, cellName, iter) {
  if (!PROFILE_DIR) return {};
  return { DOUSE_PROFILE_DIR: path.join(PROFILE_DIR, workload, cellName, String(iter)) };
}

function tryRun(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : "";
}

// readSourceTree describes the git tree the binary was built from
// (SOURCE_DIR, default the current directory): its commit, that commit's
// parents (two or more for a merge) and whether the tree had uncommitted
// changes.
function readSourceTree(sourceDir) {
  const dir = path.resolve(sourceDir || ".");
  const git = (...args) => tryRun("git", ["-C", dir, ...args]);
  return {
    commit: git("rev-parse", "HEAD"),
    parents: git("log", "-1", "--format=%P").split(/\s+/).filter(Boolean),
    subject: git("log", "-1", "--format=%s"),
    uncommitted_changes: git("status", "--porcelain", "--untracked-files=no") !== "",
  };
}

// binaryInfo describes a douse binary: its version line and what the Go
// toolchain recorded when it was built.
function binaryInfo(bin) {
  const buildInfo = tryRun("go", ["version", "-m", bin]);
  const setting = (k) => {
    const m = new RegExp(`^\\s*build\\s+${k.replace(/\./g, "\\.")}=(.*)$`, "m").exec(buildInfo);
    return m ? m[1].trim() : "";
  };
  const goLine = /^\S+: (go\S+)/m.exec(buildInfo);
  return {
    douse_version: tryRun(bin, ["version"]),
    douse_build: {
      go_version: goLine ? goLine[1] : "",
      vcs_revision: setting("vcs.revision"),
      vcs_time: setting("vcs.time"),
      vcs_modified: setting("vcs.modified"),
      build_tags: setting("-tags"),
    },
  };
}

function readRunnerMetadata() {
  const cpus = os.cpus() || [];
  return {
    timestamp_utc: new Date().toISOString(),
    runner_label: process.env.RUNNER_LABEL || "unlabelled",
    source_label: process.env.SOURCE_LABEL || "",
    ...binaryInfo(DOUSE_BIN),
    source: readSourceTree(process.env.SOURCE_DIR),
    harness: {
      file: "bench/results/run_repeat_install_matrix.cjs",
      sha256: crypto.createHash("sha256").update(fs.readFileSync(__filename)).digest("hex"),
    },
    compare: COMPARE_BIN
      ? {
          source_label: process.env.COMPARE_LABEL || "",
          ...binaryInfo(COMPARE_BIN),
          source: readSourceTree(process.env.COMPARE_SOURCE_DIR),
        }
      : null,
    node_version: process.version,
    npm_version: tryRun("npm", ["-v"]),
    os_platform: process.platform,
    os_arch: process.arch,
    os_release: os.release(),
    cpu_model: cpus[0] ? cpus[0].model.trim() : "unknown",
    logical_cpus: cpus.length,
    total_memory_bytes: os.totalmem(),
    measure_wrapper_enabled: Boolean(MEASURE_BIN),
    osv: {
      mode: OSV_MODE,
      stub_latency_ms: OSV_MODE === "stub" ? OSV_LATENCY_MS : null,
      stub_malware_id: OSV_MODE === "stub" ? STUB_MALWARE_ID : null,
    },
    changed_policy: CHANGED_POLICY,
  };
}

// daemonResources reads a douse start daemon's own CPU time and peak resident
// set from /proc just before the harness stops it: its startup and the work
// it did for npm are counted, its shutdown is not. Linux only; null elsewhere.
function daemonResources(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const hwm = /^VmHWM:\s+(\d+) kB$/m.exec(status);
    const tick = 1000 / clockTicks();
    return {
      user_cpu_ms: Number(fields[11]) * tick,
      system_cpu_ms: Number(fields[12]) * tick,
      max_rss_bytes: hwm ? Number(hwm[1]) * 1024 : 0,
    };
  } catch {
    return null;
  }
}

let clockTicksPerSecond = 0;
function clockTicks() {
  if (!clockTicksPerSecond) {
    const r = spawnSync("getconf", ["CLK_TCK"], { encoding: "utf8" });
    clockTicksPerSecond = Number(String(r.stdout || "").trim()) || 100;
  }
  return clockTicksPerSecond;
}

async function startDaemon(bin, casDir, stub, extraEnv) {
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const child = spawn(
    bin,
    ["start", "--addr", addr, "--data-dir", casDir, "--profile", "balanced", "--log-format", "json", ...osvFlags(stub)],
    { stdio: ["ignore", "pipe", "pipe"], env: cleanEnv(extraEnv) }
  );
  let stderr = "";
  child.stderr.on("data", (c) => {
    stderr += c.toString("utf8");
  });
  child.stdout.resume();
  const url = `http://${addr}`;
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`douse start exited early (${child.exitCode}): ${stderr.slice(-1500)}`);
    if ((await httpGetStatus(`${url}/healthz`)) === 200) {
      return {
        url,
        stop: () =>
          new Promise((resolve) => {
            const resources = daemonResources(child.pid);
            child.once("close", () => resolve({ shutdown: parseJSONEvent(stderr, "proxy_shutdown"), resources }));
            child.kill("SIGTERM");
          }),
      };
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  child.kill("SIGKILL");
  throw new Error(`douse start did not become healthy: ${stderr.slice(-1500)}`);
}

function douseRecord(summary) {
  if (!summary) return null;
  const s = summary.summary || {};
  const ids = (events) => (Array.isArray(events) ? events.map((e) => `${e.package || e.pkg || ""}@${e.version || ""}`) : []);
  return {
    exit_code: summary.exit_code,
    child_exit_code: summary.child_exit_code,
    timing: summary.timing || {},
    coverage: summary.coverage || {},
    resources: summary.resources || {},
    metrics: s.metrics || {},
    telemetry: s.telemetry || {},
    decisions: {
      tarball_decisions: s.tarball_decisions || 0,
      observed_evaluated_fresh: s.observed_evaluated_fresh || 0,
      observed_evaluated_warm_cas: s.observed_evaluated_warm_cas || 0,
      observed_prior_verdict_reused: s.observed_prior_verdict_reused || 0,
      osv_answered: s.osv_answered || 0,
      osv_unavailable: s.osv_unavailable || 0,
      osv_disabled: s.osv_disabled || 0,
      unresolved_refusals: summary.unresolved_refusals || 0,
      unresolved_quarantines: summary.unresolved_quarantines || 0,
      refused: ids(s.refusals),
      quarantined: ids(s.quarantined),
    },
  };
}

// shapeKey names what npm is asked to install: the command, the lockfile the
// project brings and whether node_modules is already there. Plain npm sets
// the expected graph for each shape, because npm itself installs different
// trees for some of them: npm 10 records no libc in lockfiles, so npm ci
// installs a musl-only optional binary that npm install, resolving from
// packuments, leaves out.
function shapeKey(cmd, lockfile, nodeModules) {
  return `${cmd}/${lockfile}/${nodeModules}`;
}

async function prepareWorkload(w, root, stub) {
  const pkgObj = { name: `bench-${w.name}`, version: "1.0.0", private: true, dependencies: w.deps };
  if (w.overrides) pkgObj.overrides = w.overrides;
  const pkgJSON = JSON.stringify(pkgObj, null, 2) + "\n";
  const seed = {
    pkgJSON,
    canonDir: path.join(root, "seed-canonical"),
    treeDir: path.join(root, "seed-tree"),
    warmNpm: path.join(root, "seed-warm-npm"),
    warmCas: path.join(root, "seed-warm-cas"),
    graphs: {},
  };
  for (const d of [seed.canonDir, seed.warmNpm, seed.warmCas]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(seed.canonDir, "package.json"), pkgJSON);

  // plainNPM runs plain npm in a fresh directory with the warm npm cache, so
  // the cache ends up holding every archive any cell installs.
  const plainNPM = async (label, cmd, lockText, opts = {}) => {
    const dir = opts.dir || path.join(root, `seed-${label}`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), pkgJSON);
    if (lockText) fs.writeFileSync(path.join(dir, "package-lock.json"), lockText);
    if (opts.tree) copyDir(path.join(opts.tree, "node_modules"), path.join(dir, "node_modules"));
    const r = await spawnMeasured("npm", [cmd], { cwd: dir, env: cleanEnv({ NPM_CONFIG_CACHE: seed.warmNpm }) });
    if (r.status !== 0) throw new Error(`seed ${label} failed (${r.status}): ${r.stderr.slice(-1500)}`);
    const g = installedGraph(dir, w.deps);
    if (!opts.dir) fs.rmSync(dir, { recursive: true, force: true });
    return g;
  };
  const douseSeed = async (label, casDir, cmd, lockText) => {
    const dir = path.join(root, `seed-${label}`);
    const npmCache = path.join(root, `seed-${label}-npm`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), pkgJSON);
    if (lockText) fs.writeFileSync(path.join(dir, "package-lock.json"), lockText);
    const r = await spawnMeasured(
      DOUSE_BIN,
      ["run", "--data-dir", casDir, "--profile", "balanced", "--log-format", "json", ...osvFlags(stub), "--", "npm", cmd],
      { cwd: dir, env: cleanEnv({ NPM_CONFIG_CACHE: npmCache }) }
    );
    if (r.status !== 0) throw new Error(`seed ${label} failed (${r.status}): ${r.stderr.slice(-2000)}`);
    const out = { graph: installedGraph(dir, w.deps), lock: fs.readFileSync(path.join(dir, "package-lock.json"), "utf8") };
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(npmCache, { recursive: true, force: true });
    return out;
  };
  const expectGraph = (label, got, key) => {
    const want = seed.graphs[key];
    if (got.sha256 !== want.sha256) {
      throw new Error(`seed ${label} installed graph ${got.count}/${got.sha256.slice(0, 16)}, plain npm installs ${want.count}/${want.sha256.slice(0, 16)} for ${key}`);
    }
  };

  console.error(`[matrix] ${w.name}: canonical lockfile, installed tree and warm npm cache (plain npm)`);
  const lockGen = await spawnMeasured("npm", ["install"], { cwd: seed.canonDir, env: cleanEnv({ NPM_CONFIG_CACHE: seed.warmNpm }) });
  if (lockGen.status !== 0) throw new Error(`seed npm install failed (${lockGen.status}): ${lockGen.stderr.slice(-1500)}`);
  seed.canonicalLock = fs.readFileSync(path.join(seed.canonDir, "package-lock.json"), "utf8");
  const resolvedGraph = installedGraph(seed.canonDir, w.deps);
  seed.graphs[shapeKey("install", "none", "absent")] = resolvedGraph;
  // The installed tree that repeat-install cells start from is the one npm ci
  // installs from the lockfile, so a repeat npm install has nothing to add.
  seed.graphs[shapeKey("ci", "canonical", "absent")] = await plainNPM("tree", "ci", seed.canonicalLock, { dir: seed.treeDir });
  seed.graphs[shapeKey("install", "canonical", "present")] = await plainNPM("npm-repeat", "install", seed.canonicalLock, { tree: seed.treeDir });
  seed.graphs[shapeKey("install", "canonical", "absent")] = await plainNPM("npm-install-lock", "install", seed.canonicalLock);

  // The warm CAS is the data directory after this project was installed
  // through douse run every way a cell installs it, each with an empty npm
  // cache: from the lockfile (npm ci), without one (npm install, which also
  // writes the lockfile douse run leaves resolved out of), and from that
  // lockfile (npm ci). It holds the archives, their fingerprints, the
  // verdicts and the packument caches all three leave behind. The last run
  // matters: without resolved URLs npm asks for the abbreviated packument of
  // every package, which no other run asks for, and Douse keeps those on
  // disk, so a data directory saved after such a run revalidates them.
  console.error(`[matrix] ${w.name}: warm CAS (douse run npm ci, douse run npm install, then douse run npm ci on the lockfile it wrote; empty npm caches)`);
  expectGraph("CAS", (await douseSeed("cas", seed.warmCas, "ci", seed.canonicalLock)).graph, shapeKey("ci", "canonical", "absent"));
  const dl = await douseSeed("douse-lock", seed.warmCas, "install", "");
  expectGraph("douse-written lockfile", dl.graph, shapeKey("install", "none", "absent"));
  seed.douseLock = dl.lock;
  seed.graphs[shapeKey("ci", "douse_written", "absent")] = await plainNPM("npm-ci-douse-lock", "ci", seed.douseLock);
  expectGraph("CAS from the douse-written lockfile", (await douseSeed("douse-lock-ci", seed.warmCas, "ci", seed.douseLock)).graph,
    shapeKey("ci", "douse_written", "absent"));

  const target = w.advisoryTarget;
  for (const [key, g] of Object.entries(seed.graphs)) {
    if (!g.byName[target]) throw new Error(`advisory target ${target} is not installed for ${key} in ${w.name}`);
  }
  seed.advisoryKey = `${target}@${resolvedGraph.byName[target]}`;
  for (const [key, g] of Object.entries(seed.graphs)) {
    console.error(`[matrix]   ${key}: ${g.count} packages, graph ${g.sha256.slice(0, 16)}`);
  }
  console.error(`[matrix]   advisory target ${seed.advisoryKey}`);

  const cas = dirStats(seed.warmCas);
  const npmCache = dirStats(seed.warmNpm);
  const nm = dirStats(path.join(seed.treeDir, "node_modules"));
  seed.meta = {
    name: w.name,
    label: w.label,
    dependencies_requested: w.deps,
    overrides: w.overrides || {},
    installed_graphs: Object.fromEntries(
      Object.entries(seed.graphs).map(([k, g]) => [k, { packages: g.count, sha256: g.sha256 }])
    ),
    advisory_target: seed.advisoryKey,
    canonical_lockfile: { bytes: Buffer.byteLength(seed.canonicalLock), ...countResolvedFields(seed.canonicalLock) },
    douse_written_lockfile: { bytes: Buffer.byteLength(seed.douseLock), ...countResolvedFields(seed.douseLock) },
    seed_cas: { files: cas.files, bytes: cas.bytes },
    seed_npm_cache: { files: npmCache.files, bytes: npmCache.bytes },
    seed_node_modules: { files: nm.files, bytes: nm.bytes },
  };
  return seed;
}

async function runCell(w, seed, c, iter, root, stub) {
  const work = fs.mkdtempSync(path.join(root, `run-${iter}-`));
  const proj = path.join(work, "proj");
  const npmCache = path.join(work, "npm-cache");
  const casDir = path.join(work, "cas");
  fs.mkdirSync(proj, { recursive: true });
  try {
    fs.writeFileSync(path.join(proj, "package.json"), seed.pkgJSON);
    if (c.lockfile === "canonical") fs.writeFileSync(path.join(proj, "package-lock.json"), seed.canonicalLock);
    if (c.lockfile === "douse_written") fs.writeFileSync(path.join(proj, "package-lock.json"), seed.douseLock);
    if (c.node_modules === "present") copyDir(path.join(seed.treeDir, "node_modules"), path.join(proj, "node_modules"));
    if (c.npm_cache === "warm") copyDir(seed.warmNpm, npmCache);
    else fs.mkdirSync(npmCache, { recursive: true });
    if (c.cas === "warm") copyDir(seed.warmCas, casDir);
    else fs.mkdirSync(casDir, { recursive: true });

    const douseFlags = ["--data-dir", casDir, "--profile", "balanced", "--log-format", "json", ...osvFlags(stub)];
    if (c.change === "policy") {
      const policyPath = path.join(work, "policy.json");
      fs.writeFileSync(policyPath, JSON.stringify(CHANGED_POLICY));
      douseFlags.push("--policy", policyPath);
    }
    stub.state.malware.clear();
    if (c.change === "advisory" || c.change === "advisory_recorded") stub.state.malware.add(seed.advisoryKey);

    let prepared = null;
    if (c.change === "advisory_recorded") {
      // A CI run through Douse fetches the flagged package and records the
      // advisory; it is expected to fail. Not measured.
      const prep = path.join(work, "prep");
      fs.mkdirSync(prep, { recursive: true });
      fs.writeFileSync(path.join(prep, "package.json"), seed.pkgJSON);
      fs.writeFileSync(path.join(prep, "package-lock.json"), seed.canonicalLock);
      const r = await spawnMeasured(douseBin(c), ["run", ...douseFlags, "--", "npm", "ci"], {
        cwd: prep,
        env: cleanEnv({ NPM_CONFIG_CACHE: path.join(work, "prep-npm-cache") }),
      });
      if (r.status === 0) throw new Error(`${c.name}: the CI run that should record the advisory succeeded`);
      prepared = { exit_code: r.status, wall_ms: r.wall_ms };
    }

    const env = cleanEnv({ NPM_CONFIG_CACHE: npmCache, ...profileEnv(w.name, c.name, iter) });
    let res;
    let daemonShutdown = null;
    stub.resetCounts();
    if (c.tool === "npm") {
      res = await spawnMeasured("npm", [c.cmd], { cwd: proj, env });
    } else if (c.tool === "run") {
      res = await spawnMeasured(douseBin(c), ["run", ...douseFlags, "--", "npm", c.cmd], { cwd: proj, env });
    } else if (c.tool === "start") {
      const daemon = await startDaemon(douseBin(c), casDir, stub, profileEnv(w.name, c.name, iter));
      stub.resetCounts();
      try {
        res = await spawnMeasured("npm", [c.cmd], { cwd: proj, env: { ...env, NPM_CONFIG_REGISTRY: daemon.url } });
      } finally {
        daemonShutdown = await daemon.stop();
      }
    } else if (c.tool === "scan") {
      res = await spawnMeasured(
        douseBin(c),
        ["scan", "--lockfile", path.join(proj, "package-lock.json"), "--data-dir", casDir, "--json", ...osvFlags(stub)],
        { cwd: proj, env }
      );
    } else {
      throw new Error(`unknown tool ${c.tool}`);
    }
    if (res.error) throw res.error;
    const ok = res.status === 0;
    if ((c.expect === "success") !== ok) {
      throw new Error(`${w.name} ${c.name} run ${iter + 1}: exit ${res.status}, expected ${c.expect}: ${(res.stderr || "").slice(-2000)}`);
    }

    const rec = {
      iteration: iter + 1,
      wall_ms: res.wall_ms,
      exit_code: res.status,
      rusage: res.rusage,
      npm_http: c.tool === "scan" ? null : npmHTTPLines(res.stderr),
      osv_stub: OSV_MODE === "stub" ? { ...stub.state.counts } : null,
      prepared,
    };
    if (c.tool === "run") {
      const summary = parseJSONEvent(res.stderr, "run_summary");
      if (!summary) throw new Error(`${w.name} ${c.name} run ${iter + 1}: no run_summary in stderr`);
      rec.douse = douseRecord(summary);
    }
    if (c.tool === "start") {
      const shutdown = daemonShutdown && daemonShutdown.shutdown;
      rec.daemon = shutdown
        ? { metrics: shutdown.metrics || {}, telemetry: shutdown.telemetry || {}, resources: daemonShutdown.resources }
        : null;
    }
    if (c.tool === "scan") {
      let report = null;
      try {
        report = JSON.parse(res.stdout);
      } catch {
        report = null;
      }
      rec.scan = scanRecord(report);
    }
    if (ok && c.tool !== "scan") {
      const want = seed.graphs[shapeKey(c.cmd, c.lockfile, c.node_modules)];
      if (!want) throw new Error(`${c.name}: no plain npm graph for ${shapeKey(c.cmd, c.lockfile, c.node_modules)}`);
      const g = installedGraph(proj, w.deps);
      if (g.sha256 !== want.sha256) {
        throw new Error(`${w.name} ${c.name} run ${iter + 1}: installed graph ${g.count}/${g.sha256} differs from plain npm's ${want.count}/${want.sha256}`);
      }
      rec.installed_packages = g.count;
    }
    return rec;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

function scanRecord(report) {
  if (!report || typeof report !== "object") return null;
  const out = {};
  for (const [k, v] of Object.entries(report)) {
    // The lockfile path and scan time name this run's temporary directory and
    // clock, not anything the scan found.
    if (k === "lockfile" || k === "scanned_at") continue;
    if (typeof v === "number" || typeof v === "boolean" || typeof v === "string") out[k] = v;
  }
  if (report.summary && typeof report.summary === "object") out.summary = report.summary;
  for (const [k, v] of Object.entries(report)) {
    if (Array.isArray(v)) out[`${k}_count`] = v.length;
  }
  return out;
}

function summarizeCell(c, runs) {
  const out = { ...c, wall_ms: summarizeNumbers(runs.map((r) => r.wall_ms)), exit_codes: runs.map((r) => r.exit_code) };
  const withRU = runs.filter((r) => r.rusage);
  if (withRU.length) {
    out.os_rusage_median = medianFields(
      withRU.map((r) => ({ ...r.rusage, total_cpu_ms: (r.rusage.user_cpu_ms || 0) + (r.rusage.system_cpu_ms || 0) }))
    );
  }
  const withNPM = runs.filter((r) => r.npm_http);
  if (withNPM.length) {
    out.npm_http_median = medianFields(withNPM.map((r) => r.npm_http));
    out.npm_http_by_status_median = medianFields(withNPM.map((r) => r.npm_http.by_status));
  }
  const withStub = runs.filter((r) => r.osv_stub);
  if (withStub.length) out.osv_stub_median = medianFields(withStub.map((r) => r.osv_stub));
  const withDouse = runs.filter((r) => r.douse);
  if (withDouse.length) {
    out.douse_timing_median_ms = medianFields(withDouse.map((r) => r.douse.timing));
    out.douse_telemetry_median = medianFields(withDouse.map((r) => r.douse.telemetry));
    out.douse_metrics_median = medianFields(withDouse.map((r) => r.douse.metrics));
    out.douse_resources_median = medianFields(withDouse.map((r) => r.douse.resources));
    out.coverage_median = medianFields(withDouse.map((r) => r.douse.coverage));
    const last = withDouse[withDouse.length - 1].douse.coverage;
    out.coverage_last = last;
  }
  const withDaemon = runs.filter((r) => r.daemon);
  if (withDaemon.length) {
    out.daemon_telemetry_median = medianFields(withDaemon.map((r) => r.daemon.telemetry));
    out.daemon_metrics_median = medianFields(withDaemon.map((r) => r.daemon.metrics));
    out.daemon_resources_median = medianFields(withDaemon.map((r) => r.daemon.resources));
  }
  const withScan = runs.filter((r) => r.scan);
  if (withScan.length) out.scan_last = withScan[withScan.length - 1].scan;
  out.raw_runs = runs;
  return out;
}

// roundOrder lists the cells of one round. A Douse cell and its COMPARE_BIN
// twin form one unit and run back to back; the units rotate each round, and
// the twin goes first in odd rounds, so neither binary always runs in the
// same place or right after the other.
function roundOrder(cells, round) {
  const units = [];
  for (const c of cells) {
    const last = units[units.length - 1];
    if (c.binary === "compare" && last && `${last[0].name}@compare` === c.name) last.push(c);
    else units.push([c]);
  }
  const out = [];
  for (let k = 0; k < units.length; k++) {
    const unit = units[(k + round) % units.length];
    out.push(...(round % 2 === 1 ? [...unit].reverse() : unit));
  }
  return out;
}

async function runWorkload(w, cells, stub) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `douse-matrix-${w.name}-`));
  try {
    const seed = await prepareWorkload(w, root, stub);
    const results = Object.fromEntries(cells.map((c) => [c.name, []]));
    console.error(`[matrix] ${w.name}: ${ITERS} rounds over ${cells.length} cells (order rotates each round)`);
    for (let i = 0; i < ITERS; i++) {
      const order = roundOrder(cells, i);
      const parts = [];
      for (const c of order) {
        const rec = await runCell(w, seed, c, i, root, stub);
        results[c.name].push(rec);
        parts.push(`${c.name}=${Math.round(rec.wall_ms)}`);
      }
      console.error(`[matrix]   round ${i + 1}/${ITERS}: ${parts.join(" ")}`);
    }
    const cellSummaries = {};
    for (const c of cells) {
      cellSummaries[c.name] = summarizeCell(c, results[c.name].sort((a, b) => a.iteration - b.iteration));
    }
    return { ...seed.meta, iterations: ITERS, cells: cellSummaries };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

async function main() {
  const workloads = selectWorkloads();
  const cells = selectCells();
  const stub = OSV_MODE === "stub" ? await startOSVStub(OSV_LATENCY_MS) : { url: "", state: { malware: new Set(), counts: {} }, resetCounts() {} };
  const report = {
    schema_version: 1,
    issue: 93,
    methodology:
      `${ITERS} runs per cell, cells interleaved and their order rotated each round${COMPARE_BIN ? " (a cell and its @compare twin run back to back, the twin first in odd rounds)" : ""}. Every cell starts from fresh ` +
      `copies of the seeded npm cache, Douse CAS and node_modules, and every successful install is checked to have ` +
      `the same SHA-256 over the sorted (path, package, version, integrity) records of node_modules/.package-lock.json ` +
      `as plain npm installs for the same command, lockfile and node_modules state (recorded package identity, not ` +
      `file contents). The warm npm cache holds every archive any cell installs. The warm Douse CAS is the data ` +
      `directory left by douse run npm ci on the canonical lockfile, douse run npm install without a lockfile and ` +
      `douse run npm ci on the lockfile that install wrote, each with an empty npm cache. The npm cache is chosen with ` +
      `NPM_CONFIG_CACHE and install scripts are off. Request counts come from npm's own "http fetch" log lines, the ` +
      `OSV stub's counters and Douse's run_summary or proxy_shutdown telemetry.`,
    environment: readRunnerMetadata(),
    workloads: [],
  };
  try {
    for (const w of workloads) {
      report.workloads.push(await runWorkload(w, cells, stub));
    }
  } finally {
    if (stub.close) await stub.close();
  }
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
  console.error(`[matrix] wrote ${OUT_JSON}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
