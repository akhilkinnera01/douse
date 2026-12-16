#!/usr/bin/env node
// Smoke-test a prebuilt npm tarball. The caller retains this exact file for
// other runners and, for tagged releases, npm publish.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const windows = process.platform === "win32";
const fixtureName = "douse-packed-smoke-fixture";
const fixtureVersion = "1.0.0";
const installFlags = ["--ignore-scripts", "--no-audit", "--no-fund"];

function parseArgs(argv) {
  const [tarballFlag, tarball, digestFlag, sha256, versionFlag, expectedVersion] = argv;
  if (argv.length !== 6 || tarballFlag !== "--tarball" || !tarball?.endsWith(".tgz") ||
      digestFlag !== "--sha256" || !/^[a-f0-9]{64}$/.test(sha256) ||
      versionFlag !== "--expected-version" || !/^v\d+\.\d+\.\d+$/.test(expectedVersion)) {
    throw new Error("usage: npm-pack-install-smoke.mjs --tarball <file.tgz> --sha256 <hex> --expected-version vX.Y.Z");
  }
  return { tarball: path.resolve(tarball), sha256, expectedVersion };
}

function runTool(command, args, opts = {}) {
  const options = { encoding: "utf8", timeout: 90_000, windowsHide: true, ...opts };
  return windows
    ? run("cmd.exe", ["/d", "/c", command, ...args], options)
    : run(command, args, options);
}

function runNpm(args, opts) {
  return runTool(windows ? "npm.cmd" : "npm", args, opts);
}

function writeJSON(file, value) {
  writeFileSync(file, JSON.stringify(value));
}

async function smokeWrappedInstall(runShim, workDir, env) {
  const source = path.join(workDir, "fixture-source");
  const project = path.join(workDir, "fixture-project");
  const dataDir = path.join(workDir, "fixture-data");
  mkdirSync(source);
  mkdirSync(project);
  writeJSON(path.join(source, "package.json"), {
    name: fixtureName,
    version: fixtureVersion,
    main: "index.js",
  });
  writeFileSync(path.join(source, "index.js"), 'module.exports = "douse-packed-fixture-ok";\n');
  const pack = await runNpm(["pack", "--ignore-scripts", "--json"], { cwd: source, env });
  const [{ filename }] = JSON.parse(pack.stdout);
  const bytes = readFileSync(path.join(source, filename));
  const integrity = "sha512-" + createHash("sha512").update(bytes).digest("base64");
  const tarballPath = `/${fixtureName}/-/${filename}`;
  let origin;
  let tarballRequests = 0;
  const registry = createServer((req, res) => {
    if (req.method === "GET" && req.url === "/" + fixtureName) {
      const versionDoc = {
        name: fixtureName,
        version: fixtureVersion,
        dist: { tarball: origin + tarballPath, integrity },
      };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        name: fixtureName,
        "dist-tags": { latest: fixtureVersion },
        versions: { [fixtureVersion]: versionDoc },
        time: { [fixtureVersion]: "2020-01-01T00:00:00Z" },
      }));
    } else if (req.method === "GET" && req.url === tarballPath) {
      tarballRequests++;
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": bytes.length });
      res.end(bytes);
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve, reject) => {
    registry.once("error", reject);
    registry.listen(0, "127.0.0.1", resolve);
  });
  origin = "http://127.0.0.1:" + registry.address().port;
  try {
    // Direct npm wrapping deliberately only supports the public registry.
    // Use Douse's generic command mode for this local-registry-only fixture;
    // the Node child starts real npm and inherits Douse's proxy config.
    await runShim([
      "run", "--allow-private-upstream", "--upstream", origin, "--osv=false", "--data-dir", dataDir,
      "--", process.execPath, fileURLToPath(import.meta.url), "--fixture-install",
    ], { cwd: project });
    const fixtureDir = path.join(project, "global-prefix", ...(windows ? [] : ["lib"]), "node_modules", fixtureName);
    const installed = await run(process.execPath, ["-e", "process.stdout.write(require(process.argv[1]))", fixtureDir], { cwd: project, env });
    assert.equal(installed.stdout.trim(), "douse-packed-fixture-ok");
    const manifest = JSON.parse(readFileSync(path.join(fixtureDir, "package.json"), "utf8"));
    assert.equal(manifest.version, fixtureVersion);
    assert.ok(tarballRequests > 0, "the fixture registry did not serve the package");
    const audit = await runShim(["audit", "--data-dir", dataDir, "--json"], { cwd: project });
    assert.ok(JSON.parse(audit.stdout).some((event) =>
      event.package === fixtureName && event.new_version === fixtureVersion &&
      event.sha512 === createHash("sha512").update(bytes).digest("hex") &&
      ["ALLOW_FAST_LANE", "ALLOW_WARN", "ALLOW_APPROVED"].includes(event.decision)),
    "the installed Douse shim did not record an allow decision for the fixture");
  } finally {
    await new Promise((resolve, reject) => registry.close((err) => err ? reject(err) : resolve()));
  }
}

async function main() {
  const { tarball, sha256, expectedVersion } = parseArgs(process.argv.slice(2));
  assert.equal(createHash("sha256").update(readFileSync(tarball)).digest("hex"), sha256, "npm tarball SHA-256 mismatch");
  const workDir = mkdtempSync(path.join(tmpdir(), "douse-npm-pack-smoke-"));
  const prefix = path.join(workDir, "prefix");
  const shimTmpDir = path.join(workDir, "shim-tmp");
  try {
    mkdirSync(prefix);
    mkdirSync(shimTmpDir);
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^npm_config_/i.test(key)));
    const userConfig = path.join(workDir, "user.npmrc");
    const globalConfig = path.join(workDir, "global.npmrc");
    writeFileSync(userConfig, "");
    writeFileSync(globalConfig, "");
    Object.assign(env, {
      NPM_CONFIG_USERCONFIG: userConfig,
      NPM_CONFIG_GLOBALCONFIG: globalConfig,
      NPM_CONFIG_CACHE: path.join(workDir, "npm-cache"),
      NPM_CONFIG_REGISTRY: "https://registry.npmjs.org/",
      NPM_CONFIG_FETCH_RETRIES: "0",
      NPM_CONFIG_FETCH_TIMEOUT: "30000",
      TMPDIR: shimTmpDir,
      TEMP: shimTmpDir,
      TMP: shimTmpDir,
    });
    await runNpm(["install", "--global", ...installFlags, "--prefix", prefix, tarball], { cwd: workDir, env });

    const shimPath = windows ? path.join(prefix, "douse.cmd") : path.join(prefix, "bin", "douse");
    assert.ok(existsSync(shimPath), "npm did not create the expected executable shim");
    const pathKey = Object.keys(env).find((key) => key.toLowerCase() === "path") ?? "PATH";
    const shimEnv = windows ? { ...env, [pathKey]: prefix + path.delimiter + env[pathKey] } : env;
    const runShim = (args, opts) => runTool(windows ? "douse.cmd" : shimPath, args, { cwd: workDir, env: shimEnv, ...opts });
    const version = await runShim(["version"]);
    assert.equal(version.stdout.trim(), "douse " + expectedVersion);
    const doctor = await runShim(["doctor", "--osv=false", "--data-dir", path.join(workDir, "doctor-data")]);
    assert.ok(doctor.stdout.trim(), "installed npm shim produced no doctor output");
    await smokeWrappedInstall(runShim, workDir, env);

    const leftovers = readdirSync(shimTmpDir).filter((name) => name.startsWith("douse-npm-"));
    assert.deepEqual(leftovers, [], "the installed npm launcher left temporary extraction directories");
    console.log(`Verified ${process.platform} npm tarball ${sha256}: ${version.stdout.trim()}, wrapped fixture install and audit, no temp leftovers`);
  } finally {
    rmSync(workDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  }
}

try {
  if (process.argv.length === 3 && process.argv[2] === "--fixture-install") {
    // Install into a throwaway global prefix so the local fixture does not
    // create a project lockfile referring to the ephemeral registry.
    const result = await runNpm(
      ["install", "--global", "--prefix", "global-prefix", ...installFlags, fixtureName + "@" + fixtureVersion],
      { env: process.env },
    );
    process.stdout.write(result.stdout);
  } else {
    await main();
  }
} catch (error) {
  console.error(error.message);
  if (error.stdout) console.error(error.stdout);
  if (error.stderr) console.error(error.stderr);
  process.exitCode = 1;
}
