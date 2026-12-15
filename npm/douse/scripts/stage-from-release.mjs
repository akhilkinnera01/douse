#!/usr/bin/env node
// Stages verified GoReleaser release archives into npm/douse/vendor/ with a
// SHA-256 manifest, copies LICENSE and NOTICE from the repository root, and
// sets npm/douse/package.json to the release version.
//
// Usage:
//   node npm/douse/scripts/stage-from-release.mjs --release-dir <dir> --version v1.2.1

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TARGETS = [
  { key: "linux-amd64", archiveSuffix: "linux_amd64.tar.gz", binName: "douse", kind: "tgz" },
  { key: "linux-arm64", archiveSuffix: "linux_arm64.tar.gz", binName: "douse", kind: "tgz" },
  { key: "darwin-amd64", archiveSuffix: "darwin_amd64.tar.gz", binName: "douse", kind: "tgz" },
  { key: "darwin-arm64", archiveSuffix: "darwin_arm64.tar.gz", binName: "douse", kind: "tgz" },
  { key: "windows-amd64", archiveSuffix: "windows_amd64.zip", binName: "douse.exe", kind: "zip" },
];

function parseArgs(argv) {
  let releaseDir = "";
  let version = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--release-dir" && i + 1 < argv.length) {
      releaseDir = argv[++i];
    } else if (argv[i] === "--version" && i + 1 < argv.length) {
      version = argv[++i];
    } else {
      throw new Error("unknown argument: " + argv[i]);
    }
  }
  if (!releaseDir || !version) {
    throw new Error("usage: stage-from-release.mjs --release-dir <dir> --version vX.Y.Z");
  }
  if (!/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(version)) {
    throw new Error("version must match vMAJOR.MINOR.PATCH, got: " + version);
  }
  return { releaseDir: path.resolve(releaseDir), version };
}

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function loadChecksums(checksumsPath) {
  const map = new Map();
  const lines = readFileSync(checksumsPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length !== 2 || !/^[0-9a-f]{64}$/.test(parts[0])) {
      throw new Error("malformed checksums.txt line: " + line);
    }
    if (map.has(parts[1])) {
      throw new Error("duplicate checksums.txt entry for " + parts[1]);
    }
    map.set(parts[1], parts[0]);
  }
  return map;
}

function extractArchive(archivePath, kind, binName, destDir) {
  if (kind === "tgz") {
    // Stream the tarball via stdin and use cwd so MSYS/GNU tar on Windows does
    // not interpret a Windows drive letter (e.g. D:\...) as a remote host.
    execFileSync("tar", ["-xzf", "-", binName], {
      cwd: destDir,
      input: readFileSync(archivePath),
      stdio: ["pipe", "inherit", "inherit"],
    });
    return;
  }
  if (process.platform === "win32") {
    execFileSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory($env:DOUSE_ZIP_SRC, $env:DOUSE_ZIP_DST)",
      ],
      {
        stdio: "inherit",
        env: {
          ...process.env,
          DOUSE_ZIP_SRC: archivePath,
          DOUSE_ZIP_DST: destDir,
        },
      },
    );
    return;
  }
  execFileSync("unzip", ["-o", "-q", archivePath, binName, "-d", destDir], {
    stdio: "inherit",
  });
}

function main() {
  const { releaseDir, version } = parseArgs(process.argv.slice(2));
  const semver = version.slice(1);
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const pkgDir = path.resolve(scriptDir, "..");
  const repoRoot = path.resolve(pkgDir, "..", "..");
  const vendorDir = path.join(pkgDir, "vendor");

  const checksumsPath = path.join(releaseDir, "checksums.txt");
  if (!existsSync(checksumsPath)) {
    throw new Error("missing checksums.txt in " + releaseDir);
  }
  const checksums = loadChecksums(checksumsPath);

  rmSync(vendorDir, { recursive: true, force: true });
  mkdirSync(vendorDir, { recursive: true });

  const work = mkdtempSync(path.join(tmpdir(), "douse-npm-stage-"));
  const manifest = {};
  try {
    for (const target of TARGETS) {
      const archiveName = `douse_${semver}_${target.archiveSuffix}`;
      const archivePath = path.join(releaseDir, archiveName);
      if (!existsSync(archivePath)) {
        throw new Error("missing release archive: " + archivePath);
      }
      const expectedArchiveHash = checksums.get(archiveName);
      if (!expectedArchiveHash) {
        throw new Error("checksums.txt has no entry for " + archiveName);
      }
      const actualArchiveHash = sha256File(archivePath);
      if (actualArchiveHash !== expectedArchiveHash) {
        throw new Error(
          `SHA-256 mismatch for ${archiveName}: expected ${expectedArchiveHash}, got ${actualArchiveHash}`,
        );
      }

      const extractDir = path.join(work, target.key);
      mkdirSync(extractDir, { recursive: true });
      extractArchive(archivePath, target.kind, target.binName, extractDir);

      const extractedBin = path.join(extractDir, target.binName);
      if (!existsSync(extractedBin)) {
        throw new Error(`${archiveName} did not contain ${target.binName}`);
      }
      const stagedBin = path.join(vendorDir, `${target.key}.bin`);
      copyFileSync(extractedBin, stagedBin);
      manifest[target.key] = sha256File(stagedBin);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  writeFileSync(
    path.join(vendorDir, "manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
    "utf8",
  );

  for (const doc of ["LICENSE", "NOTICE"]) {
    const src = path.join(repoRoot, doc);
    if (!existsSync(src)) {
      throw new Error("missing repository file: " + src);
    }
    copyFileSync(src, path.join(pkgDir, doc));
  }

  const pkgJsonPath = path.join(pkgDir, "package.json");
  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
  pkgJson.version = semver;
  writeFileSync(pkgJsonPath, JSON.stringify(pkgJson, null, 2) + "\n", "utf8");

  console.log(`Staged @akhilkinnera/douse@${semver} (${TARGETS.length} binaries verified).`);
}

main();
