#!/usr/bin/env node
// Measurement helper for Douse pilots. See docs/pilot/README.md.
//
// It installs an existing project from fresh checkouts with the package
// manager alone and through Douse, and writes one JSON record of what
// happened: timings, request counts, lockfile and working tree changes,
// Douse's run summary and what is left behind after Douse is removed.
// The record holds counts and categories, not logs. Before it is written,
// tokens, registry credentials, user paths, private registry hosts and
// private scope names are replaced, and the script refuses to write a
// record in which a known secret or a home path survives.
//
// It runs no project code. Install scripts are ignored for every install,
// with and without Douse, unless --scripts run is given.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import os from 'node:os';
import { basename, delimiter, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';

const SCHEMA = 1;
const RECORD_KIND = 'douse-pilot-record';
const STEP_KIND = 'douse-pilot-step';
const WINDOWS = process.platform === 'win32';
const PM_TOOLS = new Set(['npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'corepack']);
const PUBLIC_HOSTS = new Set(['registry.npmjs.org', 'registry.yarnpkg.com']);
const KEPT_HOSTS = new Set([...PUBLIC_HOSTS, 'localhost', '127.0.0.1', '[::1]', '::1', 'api.osv.dev', 'github.com', 'codeload.github.com', 'npm.pkg.github.com']);
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const LOOPBACK_URL_RE = /https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\//gi;

// Registries the project or user configuration already points at, such as a
// local Verdaccio on localhost:4873. Loopback URLs on these origins belong
// to the project's setup, not to Douse.
const configuredOrigins = new Set();
const OUTPUT_CAP = 64 << 20;
const REDACTED = '[REDACTED]';

const USAGE = `Usage:
  node scripts/pilot/pilot.mjs measure --repo <git dir> [options]
  node scripts/pilot/pilot.mjs step --label <name> [--out <file>] -- <command> [args...]
  node scripts/pilot/pilot.mjs residue [--project <dir>] [--npm-cache <dir>] [--data-dir <dir>]
  node scripts/pilot/pilot.mjs compare-lockfiles <before> <after>
  node scripts/pilot/pilot.mjs redact [--secret-env NAME]... < input > output
  node scripts/pilot/pilot.mjs check <record.json> [--secret-env NAME]...

measure options:
  --repo <dir>            local git repository of the project (required)
  --ref <rev>             commit to check out (default HEAD)
  --subdir <path>         project directory inside the repository (default .)
  --label <name>          anonymized label stored in the record (default project)
  --out <file>            write the record here (default: standard output)
  --douse <path>          Douse binary (default: douse on PATH)
  --douse-mode run|start  how Douse is introduced (default run)
  --douse-arg=<arg>       extra argument for douse run (run mode) or douse start (repeatable)
  --start-arg=<arg>       extra argument for douse start only (repeatable)
  --start-upstream <url>  registry behind douse start (start mode default: public npm)
  --start-scope <@scope>  route only this scope through douse start; in run mode,
                          run a scope-only douse start beside douse run
  --start-auth-env <NAME> env var holding the token npm sends to douse start
  --start-data-dir <dir>  run mode with --start-scope: data directory of that douse start
  --install <command>     install command (default: npm ci, or pnpm install --frozen-lockfile)
  --add <command>         also measure a command that changes the lockfile
  --check <command>       extra usability check run after each install
  --scripts ignore|run    install scripts (default ignore)
  --phases <list>         comma-separated phases (default: all)
  --repeat <n>            repeat the phases n times (default 1)
  --data-dir <dir>        use this Douse data directory instead of a temporary one
  --seed                  run douse seed on the measured lockfile before the first
                          Douse install of each trial, as when onboarding a project
  --npm-defaults          keep npm audit and fund requests (default: off for every install)
  --secret-env <NAME>     extra env var whose value must never appear (repeatable)
  --rehearsal             mark the record as a rehearsal, not a pilot
  --record-commit         store the commit hash in the record
  --keep                  keep the work directory
  --work <dir>            work directory (default: a new temporary directory)
  --timeout <seconds>     timeout per command (default 1800)
`;

const INSTALL_PHASES = ['baseline-cold', 'baseline-warm', 'douse-cold', 'douse-warm', 'douse-ci'];
const ADD_PHASES = ['baseline-add', 'douse-add', 'add-churn', 'add-ci'];
const REMOVE_PHASES = ['remove'];
const KNOWN_PHASES = [...INSTALL_PHASES, ...ADD_PHASES, ...REMOVE_PHASES];

// ---------------------------------------------------------------------------
// Entry point

let activeRedaction = null;

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  switch (command) {
    case 'measure':
      return measure(rest);
    case 'step':
      return step(rest);
    case 'residue':
      return residueCommand(rest);
    case 'compare-lockfiles':
      return compareCommand(rest);
    case 'redact':
      return redactCommand(rest);
    case 'check':
      return checkCommand(rest);
    case undefined:
    case '-h':
    case '--help':
    case 'help':
      process.stdout.write(USAGE);
      return;
    default:
      process.stderr.write('pilot: unknown command ' + JSON.stringify(command) + '\n' + USAGE);
      process.exit(2);
  }
}

// ---------------------------------------------------------------------------
// measure

async function measure(argv) {
  const { values: o } = parseArgs({
    args: argv,
    options: {
      repo: { type: 'string' },
      ref: { type: 'string', default: 'HEAD' },
      subdir: { type: 'string', default: '.' },
      label: { type: 'string', default: 'project' },
      out: { type: 'string' },
      douse: { type: 'string', default: 'douse' },
      'douse-mode': { type: 'string', default: 'run' },
      'douse-arg': { type: 'string', multiple: true, default: [] },
      'start-arg': { type: 'string', multiple: true, default: [] },
      'start-upstream': { type: 'string' },
      'start-scope': { type: 'string' },
      'start-auth-env': { type: 'string' },
      'start-data-dir': { type: 'string' },
      install: { type: 'string' },
      add: { type: 'string' },
      check: { type: 'string' },
      scripts: { type: 'string', default: 'ignore' },
      phases: { type: 'string' },
      repeat: { type: 'string', default: '1' },
      'data-dir': { type: 'string' },
      seed: { type: 'boolean', default: false },
      'npm-defaults': { type: 'boolean', default: false },
      'secret-env': { type: 'string', multiple: true, default: [] },
      rehearsal: { type: 'boolean', default: false },
      'record-commit': { type: 'boolean', default: false },
      keep: { type: 'boolean', default: false },
      work: { type: 'string' },
      timeout: { type: 'string', default: '1800' },
    },
    strict: true,
  });
  if (!o.repo) {
    throw new Error('measure needs --repo <git dir>\n' + USAGE);
  }
  if (!['run', 'start'].includes(o['douse-mode'])) {
    throw new Error('--douse-mode must be run or start');
  }
  if (!['ignore', 'run'].includes(o.scripts)) {
    throw new Error('--scripts must be ignore or run');
  }
  if (o['start-scope'] && !/^@[a-z0-9][a-z0-9._-]*$/i.test(o['start-scope'])) {
    throw new Error('--start-scope must look like @scope');
  }
  if (o['start-auth-env'] && !process.env[o['start-auth-env']]) {
    throw new Error('--start-auth-env names ' + o['start-auth-env'] + ', which is not set');
  }
  // In run mode, --start-scope adds a scope-only douse start beside douse
  // run: the setup docs/CLI.md recommends for inspecting a scope that has
  // its own registry.
  const scopeEndpoint = o['douse-mode'] === 'start' || Boolean(o['start-scope']);
  if (!scopeEndpoint && (o['start-upstream'] || o['start-auth-env'] || o['start-data-dir'] || o['start-arg'].length)) {
    throw new Error('--start-upstream, --start-auth-env, --start-data-dir and --start-arg need --douse-mode start or --start-scope');
  }
  if (o['douse-mode'] === 'run' && o['start-scope'] && !o['start-upstream']) {
    throw new Error('--start-scope in run mode needs --start-upstream, the registry that serves the scope');
  }
  if (o['douse-mode'] === 'start' && o['start-data-dir']) {
    throw new Error('--start-data-dir is for run mode with --start-scope; in start mode use --data-dir');
  }
  o['start-upstream'] ??= 'https://registry.npmjs.org/';
  const repeat = Number.parseInt(o.repeat, 10);
  if (!(repeat >= 1 && repeat <= 20)) {
    throw new Error('--repeat must be between 1 and 20');
  }
  const timeoutMs = Number.parseInt(o.timeout, 10) * 1000;
  const repoTop = realpathSync((await mustRun(['git', '-C', resolve(o.repo), 'rev-parse', '--show-toplevel'])).trim());
  const commit = (await mustRun(['git', '-C', repoTop, 'rev-parse', '--verify', o.ref + '^{commit}'])).trim();
  if (isAbsolute(o.subdir) || o.subdir.split(/[\\/]/).includes('..')) {
    throw new Error('--subdir must be a relative path inside the repository');
  }
  const work = o.work ? resolve(o.work) : mkdtempSync(join(os.tmpdir(), 'douse-pilot-'));
  let result;
  try {
    result = await measureIn(o, { work, scopeEndpoint, repeat, timeoutMs, repoTop, commit });
  } finally {
    // A failed measurement removes its work directory too: it holds clones,
    // npm caches and Douse data directories that nobody asked to keep.
    if (!o.keep && !o.work) {
      rmSync(work, { recursive: true, force: true });
    }
  }
  writeRecord(result.record, o.out, result.ctx);
}

async function measureIn(o, { work, scopeEndpoint, repeat, timeoutMs, repoTop, commit }) {
  mkdirSync(work, { recursive: true });
  const workReal = realpathSync(work);
  const douseBin = o.douse.includes('/') || o.douse.includes('\\') ? resolve(o.douse) : o.douse;
  const dataDirGiven = o['data-dir'] ? resolve(o['data-dir']) : null;
  const scopeDataDirGiven = o['start-data-dir'] ? resolve(o['start-data-dir']) : null;

  const scopes = readScopeConfig(join(repoTop, o.subdir));
  for (const origin of scopes.registryOrigins) {
    configuredOrigins.add(origin);
  }
  const ctx = baseRedaction(o['secret-env']);
  ctx.paths.push(...pathVariants(workReal, '<work>'), ...pathVariants(work, '<work>'), ...pathVariants(repoTop, '<repo>'));
  if (dataDirGiven) {
    ctx.paths.push(...pathVariants(dataDirGiven, '<data-dir>'));
  }
  if (scopeDataDirGiven) {
    ctx.paths.push(...pathVariants(scopeDataDirGiven, '<scope-data-dir>'));
  }
  if (douseBin !== 'douse') {
    ctx.paths.push(...pathVariants(dirname(douseBin), '<douse-dir>'));
  }
  for (const scope of scopes.privateScopes) {
    ctx.scopes.set(scope, '@<scope-' + (ctx.scopes.size + 1) + '>');
  }
  const startScope = o['start-scope'] ? o['start-scope'].toLowerCase() : null;
  if (startScope && !ctx.scopes.has(startScope)) {
    ctx.scopes.set(startScope, '@<scope-' + (ctx.scopes.size + 1) + '>');
  }
  for (const host of scopes.privateHosts) {
    hostAlias(ctx, host);
  }
  const upstreamHost = hostOf(o['start-upstream']);
  if (upstreamHost && !KEPT_HOSTS.has(upstreamHost)) {
    hostAlias(ctx, upstreamHost);
  }
  for (const value of scopes.secretValues) {
    addSecret(ctx, value);
  }
  sortRedaction(ctx);
  activeRedaction = ctx;

  // Inspect the project once, from a checkout of the commit being measured.
  const probe = join(work, 'probe');
  await checkout(repoTop, commit, probe);
  const projectDir = join(probe, o.subdir);
  const project = describeProject(projectDir, scopes);
  if (!project.package_manager) {
    throw new Error('no package-lock.json, npm-shrinkwrap.json or pnpm-lock.yaml in ' + o.subdir);
  }
  if (!['npm', 'pnpm'].includes(project.package_manager)) {
    throw new Error(project.package_manager + ' projects are not supported by this kit; see docs/pilot/PROTOCOL.md');
  }
  const pm = project.package_manager;
  if (o.seed && project.lockfile === 'pnpm-lock.yaml') {
    throw new Error('--seed needs a package-lock.json or npm-shrinkwrap.json; douse seed does not read pnpm-lock.yaml');
  }
  const installArgv = splitCommand(o.install ?? (pm === 'pnpm' ? 'pnpm install --frozen-lockfile' : 'npm ci'));
  const addArgv = o.add ? splitCommand(o.add) : null;
  const checkArgv = o.check ? splitCommand(o.check) : null;
  const originalLockfile = readFileSync(join(projectDir, project.lockfile));
  rmSync(probe, { recursive: true, force: true });

  const phases = o.phases ? o.phases.split(',').map((s) => s.trim()).filter(Boolean) : [...INSTALL_PHASES, ...(addArgv ? ADD_PHASES : []), ...REMOVE_PHASES];
  for (const name of phases) {
    if (!KNOWN_PHASES.includes(name)) {
      throw new Error('unknown phase ' + name);
    }
    if (ADD_PHASES.includes(name) && !addArgv) {
      throw new Error('phase ' + name + ' needs --add');
    }
  }
  for (const [name, needs] of [['remove', 'douse-warm'], ['add-churn', 'douse-add'], ['add-ci', 'douse-add']]) {
    if (phases.includes(name) && !(phases.includes(needs) && phases.indexOf(needs) < phases.indexOf(name))) {
      throw new Error('the ' + name + ' phase reuses the ' + needs + ' checkout; run ' + needs + ' before it');
    }
  }

  const env = baseEnv(pm, o.scripts, o['npm-defaults']);
  const douseVersion = await toolVersion([douseBin, 'version']);
  const record = {
    kind: RECORD_KIND,
    schema: SCHEMA,
    rehearsal: o.rehearsal,
    label: o.label,
    created: new Date().toISOString(),
    environment: await describeEnvironment(pm, douseVersion, binaryDigest(douseBin)),
    project: { ...project, ...(o['record-commit'] ? { commit } : {}) },
    settings: {
      install: installArgv.join(' '),
      add: addArgv ? addArgv.join(' ') : null,
      check: checkArgv ? checkArgv.join(' ') : null,
      scripts: o.scripts === 'ignore' ? 'ignored' : 'run',
      npm_audit_and_fund: o['npm-defaults'] ? 'npm defaults' : 'off',
      douse_mode: o['douse-mode'],
      douse_args: o['douse-arg'],
      start_args: scopeEndpoint ? o['start-arg'] : null,
      start_upstream: scopeEndpoint ? o['start-upstream'] : null,
      start_scope_routed: Boolean(o['start-scope']),
      start_auth_routed: Boolean(o['start-auth-env']),
      douse_data_dir: dataDirGiven ? 'provided' : 'temporary',
      seed: o.seed,
      scope_data_dir: o['douse-mode'] === 'run' && o['start-scope'] ? (scopeDataDirGiven ? 'provided' : 'temporary') : null,
      repeat,
      phases,
    },
    trials: [],
  };

  const startPort = scopeEndpoint ? await freePort() : 0;
  for (let trial = 1; trial <= repeat; trial++) {
    const trialDir = join(work, 't' + trial);
    mkdirSync(trialDir, { recursive: true });
    const state = {
      trialDir,
      dataDir: dataDirGiven ?? join(trialDir, 'douse-data'),
      scopeDataDir: scopeDataDirGiven ?? join(trialDir, 'douse-scope-data'),
      caches: {},
      checkouts: {},
      changes: {},
      douse: null,
    };
    const results = [];
    try {
      for (const name of phases) {
        progress(o.label + ' trial ' + trial + ': ' + name);
        const result = await runPhase(name, {
          o, pm, env, repoTop, commit, installArgv, addArgv, checkArgv, timeoutMs, douseBin, startPort,
          project, originalLockfile, state, ctx,
        });
        results.push(result);
        progress(o.label + ' trial ' + trial + ': ' + name + (result.skipped ? ' skipped: ' + result.skipped : ' exit ' + result.exit_code + ' in ' + (result.install_ms / 1000).toFixed(1) + 's'));
      }
    } finally {
      if (state.douse) {
        await state.douse.stop();
        state.douse = null;
      }
    }
    const trialRecord = { trial, phases: results, data_dir: describeDataDir(state.dataDir) };
    if (o['douse-mode'] === 'run' && o['start-scope']) {
      trialRecord.scope_data_dir = describeDataDir(state.scopeDataDir);
    }
    record.trials.push(trialRecord);
    if (!o.keep) {
      rmSync(trialDir, { recursive: true, force: true });
    }
  }
  record.summary = summarize(record.trials);
  return { record, ctx };
}

async function runPhase(name, p) {
  const { o, pm, state } = p;
  const douse = name.startsWith('douse-');
  const def = {
    'baseline-cold': { cache: 'baseline', fresh: true },
    'baseline-warm': { cache: 'baseline' },
    'douse-cold': { cache: 'douse', fresh: true },
    'douse-warm': { cache: 'douse', keep: true },
    'douse-ci': { cache: 'ci', fresh: true, restart: true },
    remove: { cache: 'douse', reuse: 'douse-warm' },
    'baseline-add': { cache: 'baseline', add: true },
    'douse-add': { cache: 'douse', add: true, keep: true },
    'add-churn': { cache: 'baseline', reuse: 'douse-add', plain: true },
    'add-ci': { cache: 'add-ci', fresh: true, from: 'douse-add' },
  }[name];

  const cacheDir = join(state.trialDir, 'cache-' + def.cache);
  if (def.fresh) {
    rmSync(cacheDir, { recursive: true, force: true });
  }
  mkdirSync(cacheDir, { recursive: true });

  let checkoutDir;
  if (def.reuse) {
    checkoutDir = state.checkouts[def.reuse];
    if (!checkoutDir) {
      return { name, douse, skipped: def.reuse + ' did not run' };
    }
    if (def.plain && !state.douseAddSucceeded) {
      return { name, douse, skipped: def.reuse + ' did not succeed' };
    }
  } else if (def.from) {
    // add-ci installs, without Douse, from a fresh clone and an empty cache,
    // the change that douse-add made: what a teammate or a CI job without
    // Douse gets once that change is committed.
    const change = state.changes[def.from];
    if (change === undefined) {
      return { name, douse, skipped: def.from + ' did not run' };
    }
    if (!state.douseAddSucceeded) {
      return { name, douse, skipped: def.from + ' did not succeed' };
    }
    checkoutDir = join(state.trialDir, name);
    await checkout(p.repoTop, p.commit, checkoutDir);
    await commitChange(change, checkoutDir, join(state.trialDir, name + '.patch'));
  } else {
    checkoutDir = join(state.trialDir, name);
    await checkout(p.repoTop, p.commit, checkoutDir);
  }
  const projectDir = join(checkoutDir, o.subdir);
  const env = { ...p.env, ...cacheEnv(pm, cacheDir) };

  const result = {
    name,
    douse,
    cache: def.fresh ? 'cold' : 'warm',
    checkout: def.reuse ? 'reused from ' + def.reuse : def.from ? 'fresh, with the ' + def.from + ' change committed' : 'fresh',
  };
  if (douse) {
    result.douse_data = name === 'douse-cold' && !o['data-dir'] ? 'cold' : 'warm';
  }

  // add-churn runs a plain install, as a contributor without Douse would,
  // in the checkout where a dependency was just added through Douse.
  let argv = def.add ? p.addArgv : def.plain ? (pm === 'pnpm' ? ['pnpm', 'install'] : ['npm', 'install']) : p.installArgv;
  let metricsBefore = null;
  let auditOffset = 0;
  // In start mode douse start is the only endpoint. In run mode with
  // --start-scope it serves the scope, with a data directory of its own,
  // while douse run serves the public registry.
  const startDataDir = o['douse-mode'] === 'start' ? state.dataDir : state.scopeDataDir;
  if (!douse && state.douse) {
    // Installs without Douse run with douse start stopped, so a lockfile
    // that still points at it fails here as it would after removal.
    await state.douse.stop();
    state.douse = null;
  }
  if (douse && name === 'douse-cold') {
    // A first install starts from empty data directories unless the pilot
    // keeps its own. A running douse start keeps files open, so stop it.
    if (state.douse) {
      await state.douse.stop();
      state.douse = null;
    }
    if (!o['data-dir']) {
      rmSync(state.dataDir, { recursive: true, force: true });
    }
    if (o['douse-mode'] === 'run' && o['start-scope'] && !o['start-data-dir']) {
      rmSync(state.scopeDataDir, { recursive: true, force: true });
    }
    state.seeded = false;
  }
  if (douse && o.seed && !state.seeded) {
    if (state.douse) {
      await state.douse.stop();
      state.douse = null;
    }
    const dirs = o['douse-mode'] === 'run' && o['start-scope'] ? [state.dataDir, state.scopeDataDir] : [state.dataDir];
    result.seed = [];
    for (const dir of dirs) {
      result.seed.push(await seedDataDir(p, projectDir, dir));
    }
    state.seeded = true;
  }
  if (douse && (o['douse-mode'] === 'start' || o['start-scope'])) {
    if (!state.douse || def.restart) {
      if (state.douse) {
        await state.douse.stop();
      }
      state.douse = await startDouse(p, startDataDir);
    }
    Object.assign(env, startRouting(o, state.douse.url));
    metricsBefore = await state.douse.metrics();
    auditOffset = fileSize(join(startDataDir, 'audit.jsonl'));
  }
  if (douse && o['douse-mode'] === 'run') {
    const runArgs = ['run', '--data-dir', state.dataDir, '--log-format', 'json'];
    if (o.scripts === 'run') {
      runArgs.push('--ignore-scripts=false');
    }
    argv = [p.douseBin, ...runArgs, ...o['douse-arg'], '--', ...windowsShim(argv)];
  }

  const run = await runCommand(argv, { cwd: projectDir, env, timeoutMs: p.timeoutMs });
  result.exit_code = run.code;
  result.install_ms = round(run.ms);
  if (run.spawnError) {
    result.spawn_error = run.spawnError;
  }
  if (run.timedOut) {
    result.timed_out = true;
  }
  result.requests = pm === 'npm' ? countNpmRequests(run.stderr, douse) : countPnpmEvents(run.stdout);
  result.errors = errorCodes(run.stdout + '\n' + run.stderr);
  if (douse && o['douse-mode'] === 'run') {
    result.douse_summary = extractRunSummary(run.stderr, p.ctx);
    result.douse_requests = result.douse_summary && result.douse_summary.metrics ? result.douse_summary.metrics.requests_total : null;
  }
  if (metricsBefore) {
    result.douse_metrics = metricsDelta(metricsBefore, await state.douse.metrics());
    if (o['douse-mode'] === 'start') {
      result.douse_requests = result.douse_metrics.requests_total ?? null;
    } else {
      result.douse_scope_requests = result.douse_metrics.requests_total ?? null;
    }
    result.douse_audit = auditSince(join(startDataDir, 'audit.jsonl'), auditOffset, isPublicRegistry(o['start-upstream']), p.ctx);
  }

  result.usable = await usability(projectDir, pm, p, env, run.code === 0, argv);
  result.worktree = await worktreeState(checkoutDir, o.subdir, p.project.lockfile);
  const lockPath = join(projectDir, p.project.lockfile);
  const lockNow = existsSync(lockPath) ? readFileSync(lockPath) : Buffer.alloc(0);
  // add-ci starts from the lockfile douse-add wrote, so it is compared with
  // that one; every other phase is compared with the measured commit's.
  const lockBefore = def.from ? state.addedLockfiles[def.from] : p.originalLockfile;
  result.lockfile = { changed: !lockNow.equals(lockBefore) };
  if (def.from) {
    result.lockfile.compared_with = def.from;
  }
  if (result.lockfile.changed) {
    result.lockfile.diff = compareLockfileBuffers(p.project.lockfile, lockBefore, lockNow);
  }
  if (def.plain) {
    const added = state.addedLockfiles && state.addedLockfiles['douse-add'];
    if (added) {
      result.lockfile.churn_after_douse_add = !lockNow.equals(added);
      if (result.lockfile.churn_after_douse_add) {
        result.lockfile.versus_douse_add = compareLockfileBuffers(p.project.lockfile, added, lockNow);
      }
    }
  }
  if (name === 'douse-add') {
    state.douseAddSucceeded = run.code === 0;
    // Keep the change now: add-churn installs again in this checkout and
    // removes it afterwards, and add-ci must start from douse-add's result.
    state.changes[name] = await mustRun(['git', '-C', checkoutDir, 'diff', '--binary', 'HEAD']);
  }
  if (def.add) {
    state.addedLockfiles = state.addedLockfiles ?? {};
    state.addedLockfiles[name] = lockNow;
    const other = state.addedLockfiles[name === 'douse-add' ? 'baseline-add' : 'douse-add'];
    if (other) {
      const before = name === 'douse-add' ? other : lockNow;
      const after = name === 'douse-add' ? lockNow : other;
      result.lockfile.versus_other_add = compareLockfileBuffers(p.project.lockfile, before, after);
    }
  }
  result.residue = scanResidue({ projectDir, npmCache: pm === 'npm' ? cacheDir : null, dataDir: null });
  if (def.keep) {
    state.checkouts[name] = checkoutDir;
  } else if (!o.keep) {
    rmSync(checkoutDir, { recursive: true, force: true });
  }
  return result;
}

// commitChange applies patch, the tracked changes a phase made, to another
// checkout and commits it there, without hooks or signing.
async function commitChange(patch, dest, patchFile) {
  if (!patch) {
    return;
  }
  writeFileSync(patchFile, patch);
  try {
    await mustRun(['git', '-C', dest, 'apply', '--binary', patchFile]);
    await mustRun(['git', '-C', dest, '-c', 'user.name=pilot', '-c', 'user.email=pilot@example.invalid', '-c', 'commit.gpgsign=false',
      'commit', '--quiet', '--no-verify', '--all', '--message', 'Apply the change made through Douse']);
  } finally {
    rmSync(patchFile, { force: true });
  }
}

// seedDataDir runs douse seed with the lockfile of the measured commit, the
// way a team accepts its reviewed lockfile as Douse's baseline when it
// starts using Douse on an existing project.
async function seedDataDir(p, projectDir, dataDir) {
  const lockfile = join(projectDir, p.project.lockfile);
  const run = await runCommand([p.douseBin, 'seed', '--lockfile', lockfile, '--data-dir', dataDir, '--json'], { cwd: projectDir, env: p.env, timeoutMs: p.timeoutMs });
  const out = { exit_code: run.code, ms: round(run.ms) };
  const summary = parseJSON(run.stdout.trim());
  if (summary && typeof summary === 'object') {
    out.seeded = summary.seeded ?? null;
    out.skipped = summary.skipped ?? null;
  }
  if (run.code !== 0) {
    out.error = redactText(run.stderr.trim().slice(-500), p.ctx);
  }
  return out;
}

// baseEnv applies to every install, with and without Douse. npm logs each
// request at the http level and pnpm writes one JSON event per line; both
// outputs are read for counts only.
function baseEnv(pm, scripts, npmDefaults) {
  const env = { ...process.env };
  env.npm_config_update_notifier = 'false';
  env.npm_config_ignore_scripts = scripts === 'ignore' ? 'true' : 'false';
  if (!npmDefaults) {
    env.npm_config_audit = 'false';
    env.npm_config_fund = 'false';
  }
  if (pm === 'npm') {
    env.npm_config_loglevel = 'http';
    env.npm_config_progress = 'false';
  } else {
    env.npm_config_reporter = 'ndjson';
  }
  return env;
}

function cacheEnv(pm, cacheDir) {
  if (pm === 'pnpm') {
    return { npm_config_store_dir: join(cacheDir, 'store'), npm_config_cache_dir: join(cacheDir, 'metadata') };
  }
  return { npm_config_cache: cacheDir };
}

function startRouting(o, url) {
  const env = {};
  const origin = new URL(url);
  if (o['start-scope']) {
    env['npm_config_' + o['start-scope'] + ':registry'] = url;
  } else {
    env.npm_config_registry = url;
  }
  if (o['start-auth-env']) {
    // npm expands ${NAME} in configuration values, so the token itself never
    // passes through this script.
    env['npm_config_//' + origin.host + '/:_authToken'] = '${' + o['start-auth-env'] + '}';
  }
  return env;
}

async function startDouse(p, dataDir) {
  const { o } = p;
  const url = 'http://127.0.0.1:' + p.startPort + '/';
  const args = ['start', '--addr', '127.0.0.1:' + p.startPort, '--data-dir', dataDir, '--log-format', 'json', '--upstream', o['start-upstream']];
  args.push(...(o['douse-mode'] === 'start' ? o['douse-arg'] : []), ...o['start-arg']);
  const child = spawn(p.douseBin, args, { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
  let stderr = '';
  child.stderr.on('data', (d) => {
    if (stderr.length < 1 << 20) {
      stderr += d;
    }
  });
  let exited = null;
  child.on('exit', (code) => {
    exited = code;
  });
  child.on('error', (err) => {
    exited = err.code ?? 'spawn error';
  });
  const deadline = Date.now() + 30_000;
  for (;;) {
    if (exited !== null) {
      throw new Error('douse start exited with ' + exited + ':\n' + redactText(stderr.slice(-2000), p.ctx));
    }
    const health = await httpGet(url + 'healthz').catch(() => null);
    if (health && health.status === 200) {
      break;
    }
    if (Date.now() > deadline) {
      child.kill('SIGKILL');
      throw new Error('douse start did not become healthy within 30 seconds');
    }
    await sleep(100);
  }
  return {
    url,
    async metrics() {
      const res = await httpGet(url + 'metrics');
      return JSON.parse(res.body);
    },
    async stop() {
      if (exited !== null) {
        return;
      }
      const done = new Promise((r) => child.once('exit', r));
      child.kill('SIGINT');
      const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
      await done;
      clearTimeout(timer);
    },
  };
}

function fileSize(path) {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

function isPublicRegistry(url) {
  const host = hostOf(url);
  return Boolean(host && PUBLIC_HOSTS.has(host));
}

// auditSince summarizes the audit entries a persistent Douse wrote during one
// install. Under a private upstream, package names outside the configured
// private scopes are replaced too, because they may be internal.
function auditSince(path, offset, publicUpstream, ctx) {
  const out = { decisions: {}, quarantined: [], warned: [] };
  let text;
  try {
    const buf = readFileSync(path);
    if (buf.length < offset) {
      out.rotated = true;
      text = buf.toString('utf8');
    } else {
      text = buf.subarray(offset).toString('utf8');
    }
  } catch {
    return out;
  }
  const names = new Map();
  for (const line of text.split('\n')) {
    const e = parseJSON(line);
    if (!e || !e.decision) {
      continue;
    }
    out.decisions[e.decision] = (out.decisions[e.decision] ?? 0) + 1;
    let name = e.package;
    if (!publicUpstream && name && !applyScopes(name, ctx).startsWith('@<scope-')) {
      if (!names.has(name)) {
        names.set(name, '<package-' + (names.size + 1) + '>');
      }
      name = names.get(name);
    }
    const item = { package: name, version: e.new_version, prev_version: e.prev_version, decision: e.decision, reason: e.reason, added_caps: e.added_caps };
    if (e.decision === 'QUARANTINE') {
      out.quarantined.push(item);
    } else if (e.decision === 'WARN') {
      out.warned.push(item);
    }
  }
  return out;
}

function metricsDelta(before, after) {
  const delta = {};
  for (const [key, value] of Object.entries(after)) {
    if (typeof value === 'number' && typeof before[key] === 'number') {
      delta[key] = value - before[key];
    }
  }
  return delta;
}

async function usability(projectDir, pm, p, env, installOk, argv) {
  const omitDev = argv.some((a) => a === '--production' || a === '--prod' || a === '--omit=dev' || a === '-P');
  const deps = resolveCheck(projectDir, pm, omitDev);
  const out = { install_ok: installOk, direct_dependencies: deps };
  let ok = installOk && deps.missing === 0;
  if (pm === 'npm' && installOk) {
    const ls = await runCommand(windowsShim(['npm', 'ls', '--all', '--json']), { cwd: projectDir, env, timeoutMs: 600_000 });
    let problems = null;
    try {
      problems = (JSON.parse(ls.stdout).problems ?? []).length;
    } catch {
      problems = null;
    }
    out.npm_ls = { exit_code: ls.code, problems };
  }
  if (p.checkArgv && installOk) {
    const check = await runCommand(windowsShim(p.checkArgv), { cwd: projectDir, env, timeoutMs: p.timeoutMs });
    out.check = { exit_code: check.code, ms: round(check.ms) };
    ok = ok && check.code === 0;
  }
  out.ok = ok;
  return out;
}

// resolveCheck confirms that every direct dependency of every workspace
// package resolves to an installed package.json, the way Node looks for it.
function resolveCheck(projectDir, pm, omitDev) {
  const importers = [projectDir, ...workspaceDirs(projectDir, pm)];
  let total = 0;
  let missing = 0;
  let missingOptional = 0;
  for (const dir of importers) {
    const manifest = readJSON(join(dir, 'package.json')) ?? {};
    const groups = [['dependencies', false], ['optionalDependencies', true]];
    if (!omitDev) {
      groups.push(['devDependencies', false]);
    }
    const seen = new Set();
    for (const [field, optional] of groups) {
      for (const name of Object.keys(manifest[field] ?? {})) {
        if (seen.has(name)) {
          continue;
        }
        seen.add(name);
        total++;
        if (!resolvesFrom(dir, projectDir, name)) {
          if (optional) {
            missingOptional++;
          } else {
            missing++;
          }
        }
      }
    }
  }
  return { importers: importers.length, total, missing, missing_optional: missingOptional };
}

function resolvesFrom(dir, root, name) {
  let current = dir;
  for (;;) {
    if (existsSync(join(current, 'node_modules', name, 'package.json'))) {
      return true;
    }
    if (current === root) {
      return false;
    }
    const parent = dirname(current);
    if (parent === current) {
      return false;
    }
    current = parent;
  }
}

async function worktreeState(checkoutDir, subdir, lockfile) {
  const status = await runCommand(['git', '-C', checkoutDir, 'status', '--porcelain=v1', '--untracked-files=normal'], { timeoutMs: 120_000 });
  const lockRel = join(subdir, lockfile).split(sep).join('/').replace(/^\.\//, '');
  let modified = 0;
  let untracked = 0;
  let lockfileChanged = false;
  let npmrcChanged = false;
  for (const line of status.stdout.split('\n')) {
    if (!line.trim()) {
      continue;
    }
    const path = line.slice(3).trim().replace(/^"|"$/g, '');
    if (line.startsWith('??')) {
      untracked++;
    } else {
      modified++;
    }
    if (path === lockRel) {
      lockfileChanged = true;
    }
    if (basename(path) === '.npmrc') {
      npmrcChanged = true;
    }
  }
  return { clean: modified === 0 && untracked === 0, modified, untracked, lockfile_changed: lockfileChanged, npmrc_changed: npmrcChanged };
}

function summarize(trials) {
  const byPhase = {};
  for (const t of trials) {
    for (const ph of t.phases) {
      (byPhase[ph.name] ??= []).push(ph);
    }
  }
  const phases = {};
  for (const [name, all] of Object.entries(byPhase)) {
    const list = all.filter((x) => !x.skipped);
    const ok = list.filter((x) => x.exit_code === 0);
    phases[name] = {
      runs: list.length,
      skipped: all.length - list.length,
      succeeded: ok.length,
      usable: list.filter((x) => x.usable && x.usable.ok).length,
      install_ms_median: median(list.map((x) => x.install_ms)),
      install_ms_min: list.length ? Math.min(...list.map((x) => x.install_ms)) : null,
      install_ms_max: list.length ? Math.max(...list.map((x) => x.install_ms)) : null,
      install_ms_median_succeeded: median(ok.map((x) => x.install_ms)),
      requests_median: median(list.map((x) => (x.requests ? x.requests.total : 0))),
    };
    const seeds = list.filter((x) => x.seed).map((x) => x.seed.reduce((sum, s) => sum + s.ms, 0));
    if (seeds.length) {
      phases[name].seed_ms_median = median(seeds);
    }
  }
  // Ratios compare successful installs only: a blocked install stops early
  // and says nothing about speed.
  const ratio = (a, b) => {
    const x = phases[a] && phases[a].install_ms_median_succeeded;
    const y = phases[b] && phases[b].install_ms_median_succeeded;
    return x && y ? round(x / y, 2) : null;
  };
  const blocked = new Set();
  for (const t of trials) {
    for (const ph of t.phases) {
      const items = [...((ph.douse_summary && ph.douse_summary.quarantined) || []), ...((ph.douse_audit && ph.douse_audit.quarantined) || [])];
      for (const q of items) {
        blocked.add(q.package + '@' + q.version);
      }
    }
  }
  return {
    phases,
    douse_over_baseline: {
      cold: ratio('douse-cold', 'baseline-cold'),
      warm: ratio('douse-warm', 'baseline-warm'),
      ci_data_dir_only: ratio('douse-ci', 'baseline-cold'),
      add: ratio('douse-add', 'baseline-add'),
    },
    first_usable_douse_phase: trials.map((t) => {
      const first = t.phases.find((ph) => ph.douse && ph.usable && ph.usable.ok);
      return { trial: t.trial, phase: first ? first.name : null };
    }),
    quarantined: [...blocked].sort(),
  };
}

// ---------------------------------------------------------------------------
// Output parsing

const NPM_FETCH_RE = /^npm http fetch ([A-Z]+) (\d{3}) (\S+) (\d+)ms(?: \(([^)]*)\))?/;
const NPM_CACHE_RE = /^npm http cache (\S+) (\d+)ms \(cache hit\)/;

// countNpmRequests reads npm's http log lines. npm logs "http cache ...
// (cache hit)" when it tries to read a tarball from its cache, before it
// knows whether the cache has it, and logs "http fetch" for every network
// request. A tarball counts as served from npm's cache when it was tried
// there and never fetched. Paths are compared, not hosts, because npm may
// fetch a canonical registry.npmjs.org lockfile URL through Douse.
function countNpmRequests(stderr, douse) {
  const out = { total: 0, by_origin: {}, by_status: {}, by_cache: {}, tarball_cache_attempts: 0, tarballs_from_npm_cache: 0 };
  const fetchedPaths = new Set();
  const attemptedPaths = new Set();
  for (const raw of stderr.split('\n')) {
    const line = raw.trimEnd();
    let m = NPM_FETCH_RE.exec(line);
    if (m) {
      out.total++;
      const [, , status, url, , cache] = m;
      const key = originOf(url, douse) + '/' + kindOf(url);
      out.by_origin[key] = (out.by_origin[key] ?? 0) + 1;
      out.by_status[status] = (out.by_status[status] ?? 0) + 1;
      const c = (cache ?? 'none').replace(/^cache /, '');
      out.by_cache[c] = (out.by_cache[c] ?? 0) + 1;
      const path = pathOf(url);
      if (path) {
        fetchedPaths.add(path);
      }
      continue;
    }
    m = NPM_CACHE_RE.exec(line);
    if (m) {
      out.tarball_cache_attempts++;
      const at = m[1].lastIndexOf('@http');
      const path = at >= 0 ? pathOf(m[1].slice(at + 1)) : null;
      if (path) {
        attemptedPaths.add(path);
      }
    }
  }
  for (const path of attemptedPaths) {
    if (!fetchedPaths.has(path)) {
      out.tarballs_from_npm_cache++;
    }
  }
  return out;
}

function pathOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return null;
  }
}

function countPnpmEvents(stdout) {
  const out = { total: 0, tarball_downloads: 0, resolved: 0, found_in_store: 0, fetched: 0, imported: 0, retries: 0 };
  for (const line of stdout.split('\n')) {
    if (!line.startsWith('{')) {
      continue;
    }
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      continue;
    }
    if (ev.name === 'pnpm:fetching-progress' && ev.status === 'started') {
      out.tarball_downloads++;
    } else if (ev.name === 'pnpm:progress' && typeof ev.status === 'string' && ev.status in out) {
      out[ev.status]++;
    } else if (ev.name === 'pnpm:request-retry') {
      out.retries++;
    }
  }
  out.total = out.tarball_downloads;
  return out;
}

function originOf(url, douse) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return 'unknown';
  }
  if (LOOPBACK_HOSTS.has(host) && !configuredOrigins.has(originKey(url))) {
    return douse ? 'douse' : 'loopback';
  }
  if (PUBLIC_HOSTS.has(host)) {
    return 'public';
  }
  return 'other';
}

function kindOf(url) {
  let path;
  try {
    path = new URL(url).pathname;
  } catch {
    return 'unknown';
  }
  if (path.includes('/-/npm/v1/security/')) {
    return 'audit';
  }
  if (/\/-\/[^/]+\.tgz$/.test(path)) {
    return 'tarball';
  }
  return 'metadata';
}

function errorCodes(text) {
  const codes = {};
  for (const m of text.matchAll(/\b(ERR_PNPM_[A-Z0-9_]+|E(?:401|403|404|409|500|502|503|INTEGRITY|CONNREFUSED|CONNRESET|NOTFOUND|AI_AGAIN|TIMEDOUT|LOCKFILE|USAGE|RESOLVE|NOTARGET|ETARGET))\b/g)) {
    codes[m[1]] = (codes[m[1]] ?? 0) + 1;
  }
  for (const m of text.matchAll(/npm (?:error|ERR!) code (\S+)/g)) {
    const key = 'npm:' + m[1];
    codes[key] = (codes[key] ?? 0) + 1;
  }
  return codes;
}

function extractRunSummary(stderr, ctx) {
  let found = null;
  for (const line of stderr.split('\n')) {
    if (!line.startsWith('{') || !line.includes('"run_summary"')) {
      continue;
    }
    try {
      const obj = JSON.parse(line);
      if (obj.event === 'run_summary') {
        found = obj;
      }
    } catch {
      // Not a summary line.
    }
  }
  if (!found) {
    return null;
  }
  const s = found.summary ?? {};
  const pick = (obj, keys) => Object.fromEntries(keys.filter((k) => obj && k in obj).map((k) => [k, obj[k]]));
  const event = (e) => ({
    package: packageLabel(e.package, e.registry, ctx),
    version: e.version,
    decision: e.decision,
    reason: e.reason,
    prev_version: e.prev_version,
    added_caps: e.added_caps,
    osv_status: e.osv_status,
  });
  return {
    version: found.version,
    profile: found.profile,
    exit_code: found.exit_code,
    child_exit_code: found.child_exit_code,
    osv_enabled: found.osv_enabled,
    unresolved_quarantines: found.unresolved_quarantines,
    unresolved_refusals: found.unresolved_refusals,
    recovered_refusals: found.recovered_refusals,
    metrics: s.metrics ?? null,
    tarball_decisions: s.tarball_decisions,
    observed: pick(s, ['observed_evaluated_fresh', 'observed_evaluated_warm_cas', 'observed_prior_verdict_reused', 'observed_quarantined']),
    osv: pick(s, ['osv_answered', 'osv_unavailable', 'osv_disabled']),
    coverage: found.coverage ? Object.fromEntries(Object.entries(found.coverage).filter(([k, v]) => typeof v !== 'object' || v === null)) : null,
    timing: found.timing ?? null,
    quarantined: (s.quarantined ?? []).map(event),
    warned: (s.warned ?? []).map(event),
    refusals: (s.refusals ?? []).map((r) => ({ package: packageLabel(r.package, r.registry, ctx), version: r.version, status_code: r.status_code, message: r.message })),
    errors: ['child_error', 'proxy_error', 'lockfile_error'].filter((k) => found[k]).map((k) => k + ': ' + String(found[k]).slice(0, 400)),
  };
}

function packageLabel(name, registry, ctx) {
  if (!name) {
    return name;
  }
  if (registry) {
    try {
      if (!PUBLIC_HOSTS.has(new URL(registry).hostname.toLowerCase())) {
        return applyScopes(name, ctx).startsWith('@<scope-') ? applyScopes(name, ctx) : '<private-package>';
      }
    } catch {
      return '<private-package>';
    }
  }
  return name;
}

// ---------------------------------------------------------------------------
// Project description

function describeProject(dir, scopes) {
  const manifest = readJSON(join(dir, 'package.json')) ?? {};
  const has = (f) => existsSync(join(dir, f));
  const declared = typeof manifest.packageManager === 'string' ? manifest.packageManager.split('@')[0] : null;
  let pm = null;
  let lockfile = null;
  if (has('pnpm-lock.yaml') && (declared === 'pnpm' || !has('package-lock.json'))) {
    pm = 'pnpm';
    lockfile = 'pnpm-lock.yaml';
  } else if (has('npm-shrinkwrap.json')) {
    pm = 'npm';
    lockfile = 'npm-shrinkwrap.json';
  } else if (has('package-lock.json')) {
    pm = 'npm';
    lockfile = 'package-lock.json';
  } else if (has('yarn.lock')) {
    pm = 'yarn';
    lockfile = 'yarn.lock';
  } else if (has('bun.lock') || has('bun.lockb')) {
    pm = 'bun';
    lockfile = has('bun.lock') ? 'bun.lock' : 'bun.lockb';
  }
  const out = {
    package_manager: pm,
    declared_package_manager: declared,
    lockfile,
    workspaces: pm ? workspaceDirs(dir, pm).length : 0,
    npmrc: {
      project_file: has('.npmrc'),
      scoped_registries: scopes.projectScoped,
      private_scoped_registries: scopes.privateScopes.length,
      default_registry: scopes.defaultRegistry,
      auth_entries: scopes.authEntries,
    },
  };
  if (lockfile) {
    Object.assign(out, lockfileStats(lockfile, readFileSync(join(dir, lockfile))));
  }
  return out;
}

function lockfileStats(name, buf) {
  if (name.endsWith('.json')) {
    const lock = parseJSON(buf.toString('utf8')) ?? {};
    const packages = lock.packages ?? {};
    const origins = {};
    let entries = 0;
    let links = 0;
    for (const [key, entry] of Object.entries(packages)) {
      if (key === '') {
        continue;
      }
      if (entry.link) {
        links++;
        continue;
      }
      entries++;
      const o = resolvedOrigin(entry.resolved);
      origins[o] = (origins[o] ?? 0) + 1;
    }
    return { lockfile_version: lock.lockfileVersion ?? null, packages: entries, links, resolved_origins: origins };
  }
  if (name === 'pnpm-lock.yaml') {
    const text = buf.toString('utf8');
    const version = /^lockfileVersion:\s*'?([^'\s]+)'?/m.exec(text);
    let inPackages = false;
    let count = 0;
    for (const line of text.split('\n')) {
      if (/^\S/.test(line)) {
        inPackages = line.startsWith('packages:');
        continue;
      }
      if (inPackages && /^ {2}\S.*:\s*$/.test(line)) {
        count++;
      }
    }
    const tarballs = [...text.matchAll(/tarball:\s*(\S+)/g)].map((m) => resolvedOrigin(m[1].replace(/[,}]+$/, '')));
    const origins = {};
    for (const o of tarballs) {
      origins[o] = (origins[o] ?? 0) + 1;
    }
    return { lockfile_version: version ? version[1] : null, packages: count, tarball_urls: origins };
  }
  return { lockfile_version: null, packages: null };
}

function resolvedOrigin(resolved) {
  if (!resolved) {
    return 'none';
  }
  if (/^(git\+|git:|github:|file:)/.test(resolved)) {
    return resolved.split(':')[0];
  }
  let host;
  try {
    host = new URL(resolved).hostname.toLowerCase();
  } catch {
    return 'other';
  }
  if (LOOPBACK_HOSTS.has(host) && !configuredOrigins.has(originKey(resolved))) {
    return 'loopback';
  }
  if (PUBLIC_HOSTS.has(host)) {
    return 'public';
  }
  return 'other';
}

function workspaceDirs(dir, pm) {
  let patterns = [];
  if (pm === 'pnpm') {
    const file = join(dir, 'pnpm-workspace.yaml');
    if (existsSync(file)) {
      let inPackages = false;
      for (const line of readFileSync(file, 'utf8').split('\n')) {
        if (/^\S/.test(line)) {
          inPackages = /^packages:\s*$/.test(line);
          continue;
        }
        const m = inPackages && /^\s+-\s*['"]?([^'"#]+?)['"]?\s*(?:#.*)?$/.exec(line);
        if (m) {
          patterns.push(m[1].trim());
        }
      }
    }
  } else {
    const ws = (readJSON(join(dir, 'package.json')) ?? {}).workspaces;
    patterns = Array.isArray(ws) ? ws : Array.isArray(ws?.packages) ? ws.packages : [];
  }
  const include = new Set();
  for (const pattern of patterns.filter((x) => typeof x === 'string' && !x.startsWith('!'))) {
    for (const d of globDirs(dir, pattern)) {
      include.add(d);
    }
  }
  for (const pattern of patterns.filter((x) => typeof x === 'string' && x.startsWith('!'))) {
    for (const d of globDirs(dir, pattern.slice(1))) {
      include.delete(d);
    }
  }
  include.delete(dir);
  return [...include].filter((d) => existsSync(join(d, 'package.json'))).sort();
}

function globDirs(root, pattern) {
  const segments = pattern.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '').split('/').filter(Boolean);
  const out = [];
  const walk = (dir, i, depth) => {
    if (depth > 8) {
      return;
    }
    if (i === segments.length) {
      out.push(dir);
      return;
    }
    const seg = segments[i];
    if (seg === '**') {
      walk(dir, i + 1, depth);
      for (const child of subdirs(dir)) {
        walk(child, i, depth + 1);
      }
      return;
    }
    if (!seg.includes('*') && !seg.includes('?')) {
      const next = join(dir, seg);
      if (isDir(next)) {
        walk(next, i + 1, depth + 1);
      }
      return;
    }
    const re = new RegExp('^' + seg.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]') + '$');
    for (const child of subdirs(dir)) {
      if (re.test(basename(child))) {
        walk(child, i + 1, depth + 1);
      }
    }
  };
  walk(root, 0, 0);
  return out;
}

function subdirs(dir) {
  let names;
  try {
    names = readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return names.filter((d) => d.isDirectory() && d.name !== 'node_modules' && !d.name.startsWith('.')).map((d) => join(dir, d.name));
}

// readScopeConfig reads the project's .npmrc and the user's npm config file
// for registry mappings and credentials. Only counts, scope names and hosts
// leave this function, and the credentials only as values to redact.
function readScopeConfig(projectDir) {
  const out = { projectScoped: 0, privateScopes: [], privateHosts: [], registryOrigins: [], defaultRegistry: { project: null, user: null, env: null }, authEntries: 0, secretValues: [] };
  const envRegistry = process.env.npm_config_registry || process.env.NPM_CONFIG_REGISTRY;
  if (envRegistry) {
    out.defaultRegistry.env = registryKind(envRegistry);
  }
  const files = [[join(projectDir, '.npmrc'), true]];
  const userConfig = process.env.npm_config_userconfig || process.env.NPM_CONFIG_USERCONFIG || join(os.homedir(), '.npmrc');
  files.push([userConfig, false]);
  for (const [file, isProject] of files) {
    let text;
    try {
      text = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith(';')) {
        continue;
      }
      const eq = line.indexOf('=');
      if (eq < 0) {
        continue;
      }
      const key = line.slice(0, eq).trim();
      const value = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      const scoped = /^(@[^:]+):registry$/.exec(key);
      if (scoped || key === 'registry') {
        const origin = originKey(value);
        if (origin) {
          out.registryOrigins.push(origin);
        }
      }
      if (scoped) {
        if (isProject) {
          out.projectScoped++;
        }
        const host = hostOf(value);
        if (!host || !PUBLIC_HOSTS.has(host)) {
          out.privateScopes.push(scoped[1]);
          if (host && !KEPT_HOSTS.has(host)) {
            out.privateHosts.push(host);
          }
        }
        continue;
      }
      if (key === 'registry') {
        out.defaultRegistry[isProject ? 'project' : 'user'] = registryKind(value);
        const host = hostOf(value);
        if (host && !KEPT_HOSTS.has(host)) {
          out.privateHosts.push(host);
        }
        continue;
      }
      if (/(_authToken|_auth|_password|username|email|certfile|keyfile|cafile)$/i.test(key)) {
        if (isProject && /(_authToken|_auth|_password)$/i.test(key)) {
          out.authEntries++;
        }
        const nerf = /^\/\/([^/:]+)/.exec(key);
        if (nerf && !KEPT_HOSTS.has(nerf[1].toLowerCase())) {
          out.privateHosts.push(nerf[1].toLowerCase());
        }
        const ref = /^\$\{([^}]+)\}$/.exec(value);
        const resolved = ref ? process.env[ref[1]] : value;
        if (resolved) {
          out.secretValues.push(resolved);
        }
      }
    }
  }
  out.privateScopes = [...new Set(out.privateScopes)];
  out.privateHosts = [...new Set(out.privateHosts)];
  return out;
}

// registryKind says whether a registry URL is the public npm registry, which
// is the only default registry douse run accepts.
function registryKind(value) {
  return PUBLIC_HOSTS.has(hostOf(value) ?? '') ? 'public' : 'other';
}

function hostOf(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return null;
  }
}

async function describeEnvironment(pm, douseVersion, douseDigest) {
  const npmVersion = await toolVersion(windowsShim(['npm', '--version']));
  const pnpmVersion = pm === 'pnpm' ? await toolVersion(windowsShim(['pnpm', '--version'])) : null;
  const cpus = os.cpus();
  return {
    platform: process.platform,
    arch: process.arch,
    cpus: cpus.length,
    cpu_model: cpus[0] ? cpus[0].model.trim() : null,
    memory_gib: round(os.totalmem() / 2 ** 30, 1),
    node: process.version,
    npm: npmVersion,
    pnpm: pnpmVersion,
    douse: douseVersion,
    douse_sha256: douseDigest,
    ci: process.env.GITHUB_ACTIONS === 'true' ? 'github-actions' : process.env.CI ? 'ci' : null,
  };
}

// binaryDigest returns the SHA-256 of the douse binary, so that a record can
// be matched to a release checksum or to the branch build it came from. It
// returns null when the binary cannot be found or read.
function binaryDigest(bin) {
  const candidates = [];
  if (bin.includes('/') || bin.includes('\\')) {
    candidates.push(bin);
  } else {
    const exts = process.platform === 'win32' ? ['.exe', ''] : [''];
    for (const dir of (process.env.PATH ?? '').split(delimiter)) {
      for (const ext of dir ? exts : []) {
        candidates.push(join(dir, bin + ext));
      }
    }
  }
  for (const file of candidates) {
    try {
      if (statSync(file).isFile()) {
        return createHash('sha256').update(readFileSync(file)).digest('hex');
      }
    } catch {
      // Not here; try the next candidate.
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Lockfile comparison

function compareLockfileBuffers(name, before, after) {
  if (name.endsWith('.json')) {
    const a = (parseJSON(before.toString('utf8')) ?? {}).packages ?? {};
    const b = (parseJSON(after.toString('utf8')) ?? {}).packages ?? {};
    const out = { added: 0, removed: 0, version_changed: 0, integrity_changed: 0, resolved_changed: 0, other_changed: 0, resolved_origins_after_changes: {} };
    for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
      if (key === '') {
        if (JSON.stringify(a[key]) !== JSON.stringify(b[key])) {
          out.other_changed++;
        }
        continue;
      }
      const x = a[key];
      const y = b[key];
      if (!x) {
        out.added++;
      } else if (!y) {
        out.removed++;
        continue;
      } else {
        let changed = false;
        if (x.version !== y.version) {
          out.version_changed++;
          changed = true;
        }
        if (x.integrity !== y.integrity) {
          out.integrity_changed++;
          changed = true;
        }
        if (x.resolved !== y.resolved) {
          out.resolved_changed++;
          changed = true;
        }
        if (!changed) {
          if (JSON.stringify(x) === JSON.stringify(y)) {
            continue;
          }
          out.other_changed++;
        }
      }
      const o = resolvedOrigin(y.resolved);
      out.resolved_origins_after_changes[o] = (out.resolved_origins_after_changes[o] ?? 0) + 1;
    }
    out.identical = before.equals(after);
    return out;
  }
  const la = before.toString('utf8').split('\n');
  const lb = after.toString('utf8').split('\n');
  const count = (lines) => lines.reduce((m, l) => m.set(l, (m.get(l) ?? 0) + 1), new Map());
  const ca = count(la);
  const cb = count(lb);
  let added = 0;
  let removed = 0;
  for (const [l, n] of cb) {
    added += Math.max(0, n - (ca.get(l) ?? 0));
  }
  for (const [l, n] of ca) {
    removed += Math.max(0, n - (cb.get(l) ?? 0));
  }
  const loopback = (lines) => lines.filter((l) => countLoopbackUrls(l) > 0).length;
  return { identical: before.equals(after), lines_added: added, lines_removed: removed, loopback_lines_after: loopback(lb) };
}

function compareCommand(argv) {
  if (argv.length !== 2) {
    throw new Error('usage: compare-lockfiles <before> <after>');
  }
  const ctx = baseRedaction([]);
  sortRedaction(ctx);
  const name = basename(argv[1]);
  const result = compareLockfileBuffers(name, readFileSync(argv[0]), readFileSync(argv[1]));
  process.stdout.write(redactText(JSON.stringify(result, null, 2), ctx) + '\n');
}

// ---------------------------------------------------------------------------
// Residue

const STATE_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'node_modules/.package-lock.json', 'pnpm-lock.yaml', 'node_modules/.modules.yaml', 'node_modules/.pnpm/lock.yaml', 'yarn.lock', 'bun.lock', '.npmrc'];

function scanResidue({ projectDir, npmCache, dataDir }) {
  const out = {};
  if (projectDir) {
    const files = {};
    for (const f of STATE_FILES) {
      const path = join(projectDir, f);
      if (!existsSync(path)) {
        continue;
      }
      const text = readFileSync(path, 'utf8');
      files[f] = { loopback_urls: countLoopbackUrls(text) };
      if (f === '.npmrc') {
        files[f].registry_lines_to_loopback = text.split(/\r?\n/).filter((l) => /registry\s*=/.test(l) && countLoopbackUrls(l) > 0).length;
      }
    }
    out.project = files;
  }
  if (npmCache) {
    out.npm_cache = scanNpmCacheIndex(npmCache);
  }
  if (dataDir) {
    out.douse_data_dir = describeDataDir(dataDir);
  }
  return out;
}

// countLoopbackUrls counts loopback URLs that are not a configured registry.
function countLoopbackUrls(text) {
  return (text.match(LOOPBACK_URL_RE) ?? []).filter((u) => !configuredOrigins.has(originKey(u))).length;
}

function originKey(url) {
  try {
    const u = new URL(url);
    const port = u.port || (u.protocol === 'https:' ? '443' : '80');
    return u.hostname.toLowerCase() + ':' + port;
  } catch {
    return '';
  }
}

function scanNpmCacheIndex(cacheDir) {
  const index = join(cacheDir, '_cacache', 'index-v5');
  const out = { index_entries: 0, loopback_keys: 0, scanned_bytes: 0 };
  if (!existsSync(index)) {
    return out;
  }
  const stack = [index];
  while (stack.length) {
    const dir = stack.pop();
    for (const d of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, d.name);
      if (d.isDirectory()) {
        stack.push(path);
        continue;
      }
      if (out.scanned_bytes > 512 << 20) {
        out.truncated = true;
        return out;
      }
      const text = readFileSync(path, 'utf8');
      out.scanned_bytes += text.length;
      for (const line of text.split('\n')) {
        if (!line.trim()) {
          continue;
        }
        out.index_entries++;
        const key = /"key":"([^"]*)"/.exec(line);
        if (key && countLoopbackUrls(key[1]) > 0) {
          out.loopback_keys++;
        }
      }
    }
  }
  return out;
}

function describeDataDir(dataDir) {
  if (!dataDir || !existsSync(dataDir)) {
    return { exists: false };
  }
  const out = { exists: true, bytes: 0, files: 0, entries: {} };
  for (const d of readdirSync(dataDir, { withFileTypes: true })) {
    const size = treeSize(join(dataDir, d.name));
    out.entries[d.name] = size;
    out.bytes += size.bytes;
    out.files += size.files;
  }
  return out;
}

function treeSize(path) {
  let st;
  try {
    st = lstatSync(path);
  } catch {
    return { bytes: 0, files: 0 };
  }
  if (!st.isDirectory()) {
    return { bytes: st.size, files: 1 };
  }
  let bytes = 0;
  let files = 0;
  for (const name of readdirSync(path)) {
    const sub = treeSize(join(path, name));
    bytes += sub.bytes;
    files += sub.files;
  }
  return { bytes, files };
}

function residueCommand(argv) {
  const { values: o } = parseArgs({
    args: argv,
    options: {
      project: { type: 'string' },
      'npm-cache': { type: 'string' },
      'data-dir': { type: 'string' },
      'secret-env': { type: 'string', multiple: true, default: [] },
    },
    strict: true,
  });
  const ctx = baseRedaction(o['secret-env']);
  sortRedaction(ctx);
  for (const origin of readScopeConfig(o.project ? resolve(o.project) : process.cwd()).registryOrigins) {
    configuredOrigins.add(origin);
  }
  const result = scanResidue({
    projectDir: o.project ? resolve(o.project) : null,
    npmCache: o['npm-cache'] ? resolve(o['npm-cache']) : null,
    dataDir: o['data-dir'] ? resolve(o['data-dir']) : null,
  });
  const loopback = Object.values(result.project ?? {}).reduce((n, f) => n + f.loopback_urls, 0) + (result.npm_cache ? result.npm_cache.loopback_keys : 0);
  result.loopback_references = loopback;
  process.stdout.write(redactText(JSON.stringify(result, null, 2), ctx) + '\n');
}

// ---------------------------------------------------------------------------
// step: time one command in CI or by hand, keeping its exit code

async function step(argv) {
  const dash = argv.indexOf('--');
  if (dash < 0 || dash === argv.length - 1) {
    throw new Error('usage: step --label <name> [--out file] -- <command> [args...]');
  }
  const { values: o } = parseArgs({
    args: argv.slice(0, dash),
    options: {
      label: { type: 'string', default: 'step' },
      out: { type: 'string' },
      'secret-env': { type: 'string', multiple: true, default: [] },
      rehearsal: { type: 'boolean', default: false },
    },
    strict: true,
  });
  const command = argv.slice(dash + 1);
  const ctx = baseRedaction(o['secret-env']);
  ctx.paths.push(...pathVariants(process.cwd(), '<cwd>'));
  sortRedaction(ctx);
  activeRedaction = ctx;
  const run = await runCommand(windowsShim(command), { cwd: process.cwd(), env: process.env, timeoutMs: 6 * 3600_000, tee: true });
  // A douse run prints a run summary; look for it rather than at the name of
  // the binary, which may be a renamed or wrapped build.
  const summary = extractRunSummary(run.stderr, ctx);
  const usesDouse = summary !== null || (basename(command[0]).replace(/\.exe$/i, '') === 'douse' && command[1] === 'run');
  const record = {
    kind: STEP_KIND,
    schema: SCHEMA,
    rehearsal: o.rehearsal,
    label: o.label,
    created: new Date().toISOString(),
    command: command.join(' '),
    exit_code: run.code,
    ms: round(run.ms),
    requests: countNpmRequests(run.stderr, usesDouse),
    errors: errorCodes(run.stdout + '\n' + run.stderr),
    douse_summary: summary,
    environment: { platform: process.platform, arch: process.arch, node: process.version, ci: process.env.GITHUB_ACTIONS === 'true' ? 'github-actions' : process.env.CI ? 'ci' : null },
  };
  writeRecord(record, o.out, ctx);
  process.exitCode = run.code ?? 1;
}

// ---------------------------------------------------------------------------
// Redaction

const SECRET_NAME_RE = /(TOKEN|SECRET|PASSW|PASSPHRASE|_AUTH|AUTH_|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|COOKIE|SESSION|AUTHOR)/i;
const BORING_VALUES = new Set(['true', 'false', 'null', 'none', 'legacy', 'web', 'bearer', 'basic', 'always', 'never', 'npmjs', 'undefined']);
const COMMON_NAMES = new Set(['root', 'runner', 'user', 'users', 'admin', 'node', 'ubuntu', 'vagrant', 'build', 'builder', 'ci', 'jenkins', 'docker', 'default', 'localhost', 'home', 'test', 'tests', 'vm', 'app', 'apps', 'work', 'project', 'public', 'private', 'temp', 'tmp']);
const TOKEN_PATTERNS = [
  /\bnpm_[A-Za-z0-9]{36}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

function baseRedaction(extraEnv) {
  const ctx = { secrets: [], paths: [], scopes: new Map(), hosts: new Map(), words: [] };
  for (const [name, value] of Object.entries(process.env)) {
    if (!value) {
      continue;
    }
    if (SECRET_NAME_RE.test(name) || extraEnv.includes(name) || /^npm_config_.*(_auth|_authtoken|_password)$/i.test(name)) {
      addSecret(ctx, value);
    }
  }
  for (const name of extraEnv) {
    if (process.env[name]) {
      addSecret(ctx, process.env[name]);
    }
  }
  const home = os.homedir();
  ctx.paths.push(...pathVariants(os.tmpdir(), '<tmp>'));
  if (home && home.length > 1) {
    ctx.paths.push(...pathVariants(home, '<home>'));
  }
  let user = '';
  try {
    user = os.userInfo().username;
  } catch {
    user = process.env.USER || process.env.USERNAME || '';
  }
  if (user.length >= 3 && !COMMON_NAMES.has(user.toLowerCase())) {
    ctx.words.push([user, '<user>']);
  }
  const host = os.hostname().split('.')[0];
  if (host.length >= 4 && !COMMON_NAMES.has(host.toLowerCase())) {
    ctx.words.push([os.hostname(), '<hostname>'], [host, '<hostname>']);
  }
  return ctx;
}

function addSecret(ctx, value) {
  const v = String(value).trim();
  if (v.length < 6 || BORING_VALUES.has(v.toLowerCase()) || /^\d+$/.test(v) || /^\$\{[^}]+\}$/.test(v)) {
    return;
  }
  for (const form of [v, JSON.stringify(v).slice(1, -1), encodeURIComponent(v), Buffer.from(v).toString('base64')]) {
    if (form.length >= 6 && !ctx.secrets.includes(form)) {
      ctx.secrets.push(form);
    }
  }
}

function pathVariants(path, label) {
  if (!path) {
    return [];
  }
  const forms = new Set([path]);
  try {
    forms.add(realpathSync(path));
  } catch {
    // The path may not exist yet.
  }
  for (const f of [...forms]) {
    forms.add(f.replace(/\\/g, '/'));
    forms.add(JSON.stringify(f).slice(1, -1));
  }
  return [...forms].filter((f) => f.length > 1).map((f) => [f, label]);
}

function sortRedaction(ctx) {
  ctx.secrets.sort((a, b) => b.length - a.length);
  ctx.paths.sort((a, b) => b[0].length - a[0].length);
}

function hostAlias(ctx, host) {
  const h = host.toLowerCase();
  if (!ctx.hosts.has(h)) {
    ctx.hosts.set(h, '<host-' + (ctx.hosts.size + 1) + '>');
  }
  return ctx.hosts.get(h);
}

// applyScopes replaces private scope names wherever they stand alone, as in
// @scope/name, @scope%2fname, @scope:registry or "@scope".
function applyScopes(text, ctx) {
  let out = text;
  for (const [scope, alias] of ctx.scopes) {
    out = out.replace(new RegExp(escapeRegExp(scope) + '(?![A-Za-z0-9._-])', 'gi'), alias);
  }
  return out;
}

function redactText(input, ctx) {
  let text = String(input);
  for (const secret of ctx.secrets) {
    text = text.split(secret).join(REDACTED);
  }
  text = text.replace(/([a-z][a-z0-9+.-]*:\/\/)([^\s/@'"<>]+)@/gi, (m, scheme, info) => (info === REDACTED ? m : scheme + REDACTED + '@'));
  text = text.replace(/(\b(?:_authToken|_auth|_password|password|passwd|token|secret|api[_-]?key)"?\s*[=:]\s*"?)(?!\[REDACTED\]|\$\{)[^\s"',&}\]]+/gi, '$1' + REDACTED);
  text = text.replace(/(\bauthorization"?\s*[:=]\s*"?(?:(?:bearer|basic|token)\s+)?)(?!(?:bearer|basic|token)\b)([A-Za-z0-9._~+/=-]{6,})/gi, '$1' + REDACTED);
  text = text.replace(/\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{8,})/gi, (m, scheme, space, value) => (value === REDACTED ? m : scheme + space + REDACTED));
  for (const re of TOKEN_PATTERNS) {
    text = text.replace(re, REDACTED);
  }
  text = text.replace(/(https?:\/\/[^\s"'?#<>]+)\?[^\s"'#<>]+/g, '$1?' + REDACTED);
  for (const [path, label] of ctx.paths) {
    text = replacePath(text, path, label);
  }
  text = text.replace(/\/home\/(?!<)([^/\s"':]+)/g, '/home/<user>');
  text = text.replace(/\/Users\/(?!<|Shared\b)([^/\s"':]+)/g, '/Users/<user>');
  text = text.replace(/([A-Za-z]:(?:\\\\|\\|\/)Users(?:\\\\|\\|\/))(?!<|Public\b)([^\\/\s"':]+)/g, '$1<user>');
  for (const [word, label] of ctx.words) {
    text = text.replace(new RegExp('\\b' + escapeRegExp(word) + '\\b', 'g'), label);
  }
  text = text.replace(/(https?:\/\/)(\[[0-9a-f:]+\]|[a-z0-9.-]+)/gi, (m, scheme, host) => (KEPT_HOSTS.has(host.toLowerCase()) ? m : scheme + hostAlias(ctx, host)));
  for (const [host, alias] of ctx.hosts) {
    text = text.replace(new RegExp('\\b' + escapeRegExp(host) + '\\b', 'gi'), alias);
  }
  return applyScopes(text, ctx);
}

// findLeaks reports what kind of sensitive value is still present in text.
function findLeaks(text, ctx) {
  const leaks = [];
  if (ctx.secrets.some((s) => text.includes(s))) {
    leaks.push('a known secret value');
  }
  if (TOKEN_PATTERNS.some((re) => new RegExp(re.source).test(text))) {
    leaks.push('a token-shaped string');
  }
  if (/\b(bearer|basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{8,}/i.test(text)) {
    leaks.push('an authorization header value');
  }
  if (/[a-z][a-z0-9+.-]*:\/\/(?!\[REDACTED\]@)[^\s/@'"<>]+@/i.test(text)) {
    leaks.push('credentials in a URL');
  }
  if (/_(?:authToken|auth|password)"?\s*[=:]\s*"?(?!\[REDACTED\]|\$\{)[^\s"',}]+/i.test(text)) {
    leaks.push('an npm auth setting');
  }
  if (ctx.paths.some(([p, label]) => label === '<home>' && replacePath(text, p, label) !== text)) {
    leaks.push('the home directory');
  }
  if (/\/home\/(?!<)[^/\s"':]+|\/Users\/(?!<|Shared\b)[^/\s"':]+|[A-Za-z]:(?:\\\\|\\|\/)Users(?:\\\\|\\|\/)(?!<|Public\b)/.test(text)) {
    leaks.push('a user directory path');
  }
  if (ctx.words.some(([w]) => new RegExp('\\b' + escapeRegExp(w) + '\\b').test(text))) {
    leaks.push('the user or host name');
  }
  return leaks;
}

function writeRecord(record, out, ctx) {
  const text = redactText(JSON.stringify(record, null, 2), ctx) + '\n';
  const leaks = findLeaks(text, ctx);
  if (leaks.length) {
    process.stderr.write('pilot: refusing to write the record; after redaction it still contains ' + leaks.join(', ') + '\n');
    process.exit(3);
  }
  if (out) {
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(out, text);
  } else {
    process.stdout.write(text);
  }
}

async function redactCommand(argv) {
  const { values: o } = parseArgs({ args: argv, options: { 'secret-env': { type: 'string', multiple: true, default: [] } }, strict: true });
  const ctx = baseRedaction(o['secret-env']);
  const scopes = readScopeConfig(process.cwd());
  for (const value of scopes.secretValues) {
    addSecret(ctx, value);
  }
  for (const scope of scopes.privateScopes) {
    ctx.scopes.set(scope, '@<scope-' + (ctx.scopes.size + 1) + '>');
  }
  for (const host of scopes.privateHosts) {
    hostAlias(ctx, host);
  }
  ctx.paths.push(...pathVariants(process.cwd(), '<cwd>'));
  sortRedaction(ctx);
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  process.stdout.write(redactText(Buffer.concat(chunks).toString('utf8'), ctx));
}

function checkCommand(argv) {
  const { values: o, positionals } = parseArgs({ args: argv, options: { 'secret-env': { type: 'string', multiple: true, default: [] } }, allowPositionals: true, strict: true });
  if (positionals.length !== 1) {
    throw new Error('usage: check <record.json> [--secret-env NAME]...');
  }
  const ctx = baseRedaction(o['secret-env']);
  sortRedaction(ctx);
  const text = readFileSync(positionals[0], 'utf8');
  const leaks = findLeaks(text, ctx);
  if (leaks.length) {
    process.stderr.write('pilot: ' + positionals[0] + ' contains ' + leaks.join(', ') + '\n');
    process.exit(3);
  }
  process.stdout.write('pilot: no known secret, credential or user path found\n');
}

// ---------------------------------------------------------------------------
// Processes and small helpers

function windowsShim(argv) {
  // npm, pnpm and npx are batch files on Windows; run them through cmd.exe
  // explicitly, as Douse expects for wrapped commands.
  return WINDOWS && PM_TOOLS.has(argv[0]) ? ['cmd.exe', '/d', '/c', ...argv] : argv;
}

function runCommand(argv, { cwd, env, timeoutMs = 1800_000, tee = false } = {}) {
  const [cmd, ...args] = argv;
  return new Promise((resolvePromise) => {
    const started = process.hrtime.bigint();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let child;
    try {
      child = spawn(cmd, args, { cwd, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      resolvePromise({ code: 127, stdout: '', stderr: '', ms: 0, spawnError: err.code ?? 'spawn failed' });
      return;
    }
    child.stdout.on('data', (d) => {
      if (tee) {
        process.stdout.write(d);
      }
      if (stdout.length < OUTPUT_CAP) {
        stdout += d;
      }
    });
    child.stderr.on('data', (d) => {
      if (tee) {
        process.stderr.write(d);
      }
      if (stderr.length < OUTPUT_CAP) {
        stderr += d;
      }
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    child.on('error', (err) => {
      clearTimeout(timer);
      resolvePromise({ code: 127, stdout, stderr, ms: elapsed(started), spawnError: err.code ?? 'spawn failed' });
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolvePromise({ code: code ?? (signal ? 128 : 1), signal, stdout, stderr, ms: elapsed(started), timedOut });
    });
  });
}

async function mustRun(argv, opts = {}) {
  const r = await runCommand(argv, opts);
  if (r.code !== 0) {
    throw new Error(argv.slice(0, 3).join(' ') + ' failed with exit ' + r.code + ': ' + (r.stderr || r.spawnError || '').slice(-1000));
  }
  return r.stdout;
}

async function toolVersion(argv) {
  const r = await runCommand(argv, { timeoutMs: 60_000 });
  return r.code === 0 ? r.stdout.trim().split('\n')[0] : null;
}

async function checkout(repo, commit, dest) {
  rmSync(dest, { recursive: true, force: true });
  await mustRun(['git', 'clone', '--quiet', '--shared', '--no-checkout', repo, dest]);
  await mustRun(['git', '-C', dest, '-c', 'advice.detachedHead=false', 'checkout', '--quiet', '--detach', commit]);
}

function freePort() {
  return new Promise((resolvePromise, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolvePromise(port));
    });
  });
}

function httpGet(url) {
  return new Promise((resolvePromise, reject) => {
    const req = httpRequest(url, { method: 'GET', timeout: 5000 }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => {
        body += d;
      });
      res.on('end', () => resolvePromise({ status: res.statusCode, body }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function splitCommand(text) {
  const out = [];
  let cur = '';
  let quote = null;
  let any = false;
  for (const ch of text) {
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      any = true;
    } else if (/\s/.test(ch)) {
      if (cur || any) {
        out.push(cur);
      }
      cur = '';
      any = false;
    } else {
      cur += ch;
    }
  }
  if (quote) {
    throw new Error('unbalanced quote in command: ' + text);
  }
  if (cur || any) {
    out.push(cur);
  }
  if (!out.length) {
    throw new Error('empty command');
  }
  return out;
}

function readJSON(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

function parseJSON(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function isDir(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function median(list) {
  const xs = list.filter((x) => typeof x === 'number').sort((a, b) => a - b);
  if (!xs.length) {
    return null;
  }
  const mid = Math.floor(xs.length / 2);
  return xs.length % 2 ? xs[mid] : round((xs[mid - 1] + xs[mid]) / 2);
}

function round(x, digits = 1) {
  const f = 10 ** digits;
  return Math.round(x * f) / f;
}

function elapsed(started) {
  return Number(process.hrtime.bigint() - started) / 1e6;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// replacePath replaces a directory path where it stands as a whole path
// component, so /tmp does not touch /tmpl.
function replacePath(text, path, label) {
  return text.replace(new RegExp(escapeRegExp(path) + '(?=$|[\\\\/\\s"\'<>:,;)\\]}])', 'g'), label);
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function progress(message) {
  process.stderr.write('[pilot] ' + redactText(message, activeRedaction ?? baseRedaction([])) + '\n');
}

main().catch((err) => {
  const text = String(err && err.stack ? err.stack : err);
  process.stderr.write('pilot: ' + redactText(text, activeRedaction ?? baseRedaction([])) + '\n');
  process.exit(2);
});
