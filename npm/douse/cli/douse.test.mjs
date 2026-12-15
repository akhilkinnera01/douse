import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const CLI_DIR = path.dirname(fileURLToPath(import.meta.url));
const LAUNCHER_SRC = path.join(CLI_DIR, "douse.js");
const PKG_JSON_SRC = path.join(CLI_DIR, "..", "package.json");

function hostTarget() {
  if (process.platform === "linux" && process.arch === "x64") return "linux-amd64";
  if (process.platform === "linux" && process.arch === "arm64") return "linux-arm64";
  if (process.platform === "darwin" && process.arch === "x64") return "darwin-amd64";
  if (process.platform === "darwin" && process.arch === "arm64") return "darwin-arm64";
  if (process.platform === "win32" && (process.arch === "x64" || process.arch === "arm64")) {
    return "windows-amd64";
  }
  throw new Error(`unsupported test platform: ${process.platform}/${process.arch}`);
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

// Creates an isolated copy of the npm package layout using a real host
// executable (on POSIX: a small shell script; on Windows: node.exe itself so
// Windows can execute the copied .exe natively without extra compilers).
function setupSandbox(t, { binaryBytes, manifestOverride } = {}) {
  const root = mkdtempSync(path.join(tmpdir(), "douse-launcher-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const pkgDir = path.join(root, "pkg");
  const cliDir = path.join(pkgDir, "cli");
  const vendorDir = path.join(pkgDir, "vendor");
  const runTemp = path.join(root, "tmp");
  mkdirSync(cliDir, { recursive: true });
  mkdirSync(vendorDir, { recursive: true });
  mkdirSync(runTemp, { recursive: true });

  copyFileSync(LAUNCHER_SRC, path.join(cliDir, "douse.js"));
  copyFileSync(PKG_JSON_SRC, path.join(pkgDir, "package.json"));

  const target = hostTarget();
  let payload = binaryBytes;
  if (!payload) {
    if (process.platform === "win32") {
      payload = readFileSync(process.execPath);
    } else {
      payload = Buffer.from(
        [
          "#!/bin/sh",
          'if [ "$1" = "sleep" ]; then',
          '  trap \'echo got-term; exit 0\' TERM',
          '  trap \'echo got-int; exit 0\' INT',
          "  echo ready",
          "  while true; do sleep 1; done",
          "fi",
          'if [ "$1" = "exit" ]; then exit "$2"; fi',
          'echo "args:$*"',
          "",
        ].join("\n"),
        "utf8",
      );
    }
  }

  const binPath = path.join(vendorDir, `${target}.bin`);
  writeFileSync(binPath, payload);
  if (process.platform !== "win32") {
    chmodSync(binPath, 0o644);
  }

  const manifest =
    manifestOverride === undefined ? { [target]: sha256(payload) } : manifestOverride;
  if (manifest !== null) {
    writeFileSync(path.join(vendorDir, "manifest.json"), JSON.stringify(manifest), "utf8");
  }

  const env = {
    ...process.env,
    TMPDIR: runTemp,
    TEMP: runTemp,
    TMP: runTemp,
  };

  return {
    launcher: path.join(cliDir, "douse.js"),
    runTemp,
    env,
    vendorDir,
    target,
  };
}

function leftoverTempDirs(runTemp) {
  return readdirSync(runTemp).filter((name) => name.startsWith("douse-npm-"));
}

test("verifies SHA-256, forwards arguments and exit codes, and cleans temp dir", (t) => {
  const sb = setupSandbox(t);
  const okArgs =
    process.platform === "win32"
      ? ["-e", 'console.log("args:" + process.argv.slice(1).join(" "))', "alpha", "beta"]
      : ["alpha", "beta"];

  const ok = spawnSync(process.execPath, [sb.launcher, ...okArgs], {
    env: sb.env,
    encoding: "utf8",
  });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), "args:alpha beta");
  assert.deepEqual(leftoverTempDirs(sb.runTemp), []);

  const failArgs =
    process.platform === "win32"
      ? ["-e", "process.exit(42)"]
      : ["exit", "42"];
  const fail = spawnSync(process.execPath, [sb.launcher, ...failArgs], {
    env: sb.env,
    encoding: "utf8",
  });
  assert.equal(fail.status, 42, fail.stderr);
  assert.deepEqual(leftoverTempDirs(sb.runTemp), []);
});

test("refuses tampered binary before creating temp directory", (t) => {
  const sb = setupSandbox(t, {
    binaryBytes: Buffer.from("tampered-payload"),
    manifestOverride: { [hostTarget()]: "0".repeat(64) },
  });
  const res = spawnSync(process.execPath, [sb.launcher, "--version"], {
    env: sb.env,
    encoding: "utf8",
  });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /SHA-256 integrity check/);
  assert.deepEqual(leftoverTempDirs(sb.runTemp), []);
});

test("fails cleanly when manifest is missing", (t) => {
  const sb = setupSandbox(t, {
    binaryBytes: Buffer.from("dummy-payload"),
    manifestOverride: null,
  });
  const res = spawnSync(process.execPath, [sb.launcher, "--version"], {
    env: sb.env,
    encoding: "utf8",
  });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /missing its bundled/);
  assert.deepEqual(leftoverTempDirs(sb.runTemp), []);
});

test(
  "forwards SIGTERM to child and leaves no temp directory behind",
  { skip: process.platform === "win32" },
  async (t) => {
    const sb = setupSandbox(t);
    const proc = spawn(process.execPath, [sb.launcher, "sleep"], {
      env: sb.env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let sentSignal = false;

    const exit = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        proc.kill("SIGKILL");
        reject(new Error(`launcher timed out; stdout=${stdout} stderr=${stderr}`));
      }, 10000);

      proc.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
        if (!sentSignal && stdout.includes("ready")) {
          sentSignal = true;
          proc.kill("SIGTERM");
        }
      });
      proc.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf8");
      });
      proc.on("error", (err) => {
        clearTimeout(timeout);
        reject(err);
      });
      proc.on("close", (code, signal) => {
        clearTimeout(timeout);
        resolve({ code, signal });
      });
    });

    assert.equal(sentSignal, true, "child never signaled readiness");
    assert.match(stdout, /got-term/);
    assert.equal(exit.code, 0, `unexpected exit: ${JSON.stringify(exit)} stderr=${stderr}`);
    assert.deepEqual(leftoverTempDirs(sb.runTemp), []);
  },
);
