#!/usr/bin/env node
// Packs npm/douse into a real .tgz tarball, installs that exact tarball into an
// isolated npm prefix, executes the installed `douse` bin shim (bin/douse on
// Unix, douse.cmd on Windows), verifies version and doctor execution, and
// confirms the launcher leaves zero temporary extraction directories behind.
//
// Usage:
//   node scripts/ci/npm-pack-install-smoke.mjs --package-dir npm/douse --expected-version v1.2.1

import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

function parseArgs(argv) {
  let packageDir = "npm/douse";
  let expectedVersion = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--package-dir" && i + 1 < argv.length) {
      packageDir = argv[++i];
    } else if (argv[i] === "--expected-version" && i + 1 < argv.length) {
      expectedVersion = argv[++i];
    } else {
      throw new Error("unknown argument: " + argv[i]);
    }
  }
  if (!expectedVersion) {
    throw new Error("usage: npm-pack-install-smoke.mjs --package-dir <dir> --expected-version vX.Y.Z");
  }
  return { packageDir: path.resolve(packageDir), expectedVersion };
}

function runNpm(args, opts = {}) {
  if (process.platform === "win32") {
    return execFileSync("cmd.exe", ["/d", "/s", "/c", "npm.cmd", ...args], {
      encoding: "utf8",
      ...opts,
    });
  }
  return execFileSync("npm", args, {
    encoding: "utf8",
    ...opts,
  });
}

function runInstalledShim(shimPath, args, env) {
  if (process.platform === "win32") {
    return execFileSync("cmd.exe", ["/d", "/s", "/c", shimPath, ...args], {
      encoding: "utf8",
      env,
    });
  }
  return execFileSync(shimPath, args, {
    encoding: "utf8",
    env,
  });
}

function main() {
  const { packageDir, expectedVersion } = parseArgs(process.argv.slice(2));
  const workDir = mkdtempSync(path.join(tmpdir(), "douse-npm-pack-smoke-"));
  const packDir = path.join(workDir, "pack");
  const prefixDir = path.join(workDir, "prefix");
  const dataDir = path.join(workDir, "data");
  const shimTmpDir = path.join(workDir, "shim-tmp");
  mkdirSync(packDir, { recursive: true });
  mkdirSync(prefixDir, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  mkdirSync(shimTmpDir, { recursive: true });

  try {
    const packOut = runNpm(["pack", "--pack-destination", packDir], {
      cwd: packageDir,
    });
    const tgzName = packOut
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .pop();
    if (!tgzName || !tgzName.endsWith(".tgz")) {
      throw new Error("npm pack did not report a .tgz filename: " + packOut);
    }
    const tgzPath = path.join(packDir, tgzName);
    if (!existsSync(tgzPath) || statSync(tgzPath).size === 0) {
      throw new Error("packed tarball missing or empty: " + tgzPath);
    }

    runNpm(
      [
        "install",
        "--global",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--prefix",
        prefixDir,
        tgzPath,
      ],
      { cwd: workDir },
    );

    const shimPath =
      process.platform === "win32"
        ? path.join(prefixDir, "douse.cmd")
        : path.join(prefixDir, "bin", "douse");
    if (!existsSync(shimPath)) {
      throw new Error("installed npm bin shim not found at " + shimPath);
    }

    const shimEnv = {
      ...process.env,
      TMPDIR: shimTmpDir,
      TEMP: shimTmpDir,
      TMP: shimTmpDir,
    };

    const versionOut = runInstalledShim(shimPath, ["version"], shimEnv).trim();
    const wantVersion = "douse " + expectedVersion;
    if (versionOut !== wantVersion) {
      throw new Error(
        `installed npm shim reported ${JSON.stringify(versionOut)}, want ${JSON.stringify(wantVersion)}`,
      );
    }

    const doctorOut = runInstalledShim(
      shimPath,
      ["doctor", "--osv=false", "--data-dir", dataDir],
      shimEnv,
    );
    if (!doctorOut || doctorOut.trim().length === 0) {
      throw new Error("installed npm shim produced empty doctor output");
    }

    const leftovers = readdirSync(shimTmpDir).filter((name) =>
      name.startsWith("douse-npm-"),
    );
    if (leftovers.length > 0) {
      throw new Error(
        "installed npm launcher left temporary directories behind: " +
          leftovers.join(", "),
      );
    }

    console.log(
      `Verified installed npm tarball (${tgzName}) via ${shimPath}: ${versionOut} (0 temp leftovers)`,
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

main();
