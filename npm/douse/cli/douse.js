#!/usr/bin/env node
"use strict";

const { createHash } = require("node:crypto");
const {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
} = require("node:fs");
const { constants: osConstants, tmpdir } = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const packageInfo = require("../package.json");

const supportedTargets = [
  "linux-amd64",
  "linux-arm64",
  "darwin-amd64",
  "darwin-arm64",
  "windows-amd64",
];

function resolveTarget(platform, arch) {
  if (platform === "linux" && arch === "x64") return "linux-amd64";
  if (platform === "linux" && arch === "arm64") return "linux-arm64";
  if (platform === "darwin" && arch === "x64") return "darwin-amd64";
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64";
  if (platform === "win32" && (arch === "x64" || arch === "arm64")) {
    return "windows-amd64";
  }
  return null;
}

const target = resolveTarget(process.platform, process.arch);

if (!target || !supportedTargets.includes(target)) {
  console.error(
    "Douse " +
      packageInfo.version +
      " does not include a binary for " +
      process.platform +
      "/" +
      process.arch +
      ". Supported targets: " +
      supportedTargets.join(", "),
  );
  process.exit(1);
}

const vendorRoot = path.resolve(__dirname, "..", "vendor");
const payloadPath = path.join(vendorRoot, target + ".bin");
const manifestPath = path.join(vendorRoot, "manifest.json");

if (!existsSync(payloadPath) || !existsSync(manifestPath)) {
  console.error(
    "The Douse npm package is missing its bundled " + target + " binary.",
  );
  process.exit(1);
}

let expectedDigest;
try {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  expectedDigest =
    manifest && typeof manifest === "object" ? manifest[target] : null;
} catch (err) {
  console.error("Could not read the Douse binary manifest: " + err.message);
  process.exit(1);
}

const payload = readFileSync(payloadPath);
const actualDigest = createHash("sha256").update(payload).digest("hex");

if (
  typeof expectedDigest !== "string" ||
  !/^[0-9a-f]{64}$/.test(expectedDigest) ||
  actualDigest !== expectedDigest
) {
  console.error("The bundled Douse binary failed its SHA-256 integrity check.");
  process.exit(1);
}

const tempRoot = path.resolve(tmpdir());
const runDirectory = mkdtempSync(path.join(tempRoot, "douse-npm-"));
const executable = process.platform === "win32" ? "douse.exe" : "douse";
const executablePath = path.join(runDirectory, executable);

let cleaned = false;
function cleanup() {
  if (cleaned) {
    return;
  }
  const resolvedRunDirectory = path.resolve(runDirectory);
  const relativeRunPath = path.relative(tempRoot, resolvedRunDirectory);
  if (
    path.basename(resolvedRunDirectory).startsWith("douse-npm-") &&
    relativeRunPath !== "" &&
    relativeRunPath !== ".." &&
    !relativeRunPath.startsWith(".." + path.sep) &&
    !path.isAbsolute(relativeRunPath)
  ) {
    try {
      rmSync(resolvedRunDirectory, { recursive: true, force: true });
      cleaned = true;
    } catch {
      // On Windows a briefly-lingering handle can raise EBUSY; process exit
      // will retry if cleanup is invoked again.
    }
  }
}

process.on("exit", cleanup);

try {
  copyFileSync(payloadPath, executablePath);
  if (process.platform !== "win32") {
    chmodSync(executablePath, 0o700);
  }
} catch (err) {
  cleanup();
  console.error("Could not prepare Douse binary: " + err.message);
  process.exit(1);
}

const child = spawn(executablePath, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: true,
});

const forwardedSignals =
  process.platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP"];
const signalHandlers = new Map();

for (const sig of forwardedSignals) {
  const handler = () => {
    if (child.exitCode === null && child.signalCode === null) {
      try {
        child.kill(sig);
      } catch {
        // Ignore ESRCH if the child already exited.
      }
    }
  };
  signalHandlers.set(sig, handler);
  process.on(sig, handler);
}

function removeSignalHandlers() {
  for (const [sig, handler] of signalHandlers.entries()) {
    process.removeListener(sig, handler);
  }
  signalHandlers.clear();
}

child.on("error", (err) => {
  removeSignalHandlers();
  cleanup();
  console.error("Could not start Douse: " + err.message);
  process.exitCode = 1;
});

child.on("close", (code, signal) => {
  removeSignalHandlers();
  cleanup();
  if (signal) {
    if (process.platform !== "win32") {
      try {
        process.kill(process.pid, signal);
        return;
      } catch {
        // Fall back to standard 128 + signum exit code below.
      }
    }
    const sigNum =
      osConstants && osConstants.signals && osConstants.signals[signal]
        ? osConstants.signals[signal]
        : 1;
    process.exitCode = 128 + sigNum;
    return;
  }
  process.exitCode = code === null ? 1 : code;
});
