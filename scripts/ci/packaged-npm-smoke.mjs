import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const douse = resolve(process.argv[2] ?? 'douse');
const pkg = 'semver';
const version = '7.7.2';
const spec = pkg + '@' + version;
const root = mkdtempSync(join(tmpdir(), 'douse-packaged-npm-'));
const npmFlags = ['--ignore-scripts', '--no-audit', '--no-fund'];
const windows = process.platform === 'win32';
const userConfig = join(root, 'user.npmrc');
const globalConfig = join(root, 'global.npmrc');
writeFileSync(userConfig, '');
writeFileSync(globalConfig, '');

function npmCommand(tool, args) {
  // Explicit cmd.exe for npm's Windows batch shims; no user-controlled shell arguments.
  return windows ? ['cmd.exe', ['/d', '/c', tool, ...args]] : [tool, args];
}

function run(label, cmd, args, cwd) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^npm_config_/i.test(key)));
  Object.assign(env, {
    NPM_CONFIG_USERCONFIG: userConfig,
    NPM_CONFIG_GLOBALCONFIG: globalConfig,
    NPM_CONFIG_REGISTRY: 'https://registry.npmjs.org/',
    NPM_CONFIG_CACHE: mkdtempSync(join(root, 'npm-cache-')),
    NPM_CONFIG_FETCH_RETRIES: '0',
    NPM_CONFIG_FETCH_TIMEOUT: '30000',
    NPM_CONFIG_IGNORE_SCRIPTS: 'true',
    NPM_CONFIG_AUDIT: 'false',
    NPM_CONFIG_FUND: 'false',
  });
  const result = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', timeout: 90_000, windowsHide: true });
  if (result.status !== 0) {
    const details = [result.error?.message, result.stdout, result.stderr].filter(Boolean).join('\n').trim();
    throw new Error(label + ' failed (exit ' + result.status + ', signal ' + result.signal + ')\n' + details.slice(-2400));
  }
  return result.stdout.trim();
}

function project(label) {
  const cwd = join(root, label);
  mkdirSync(cwd);
  writeFileSync(join(cwd, 'package.json'), JSON.stringify({ name: 'douse-ci-fixture', version: '1.0.0', private: true }));
  return cwd;
}

function npm(label, tool, args, cwd, store) {
  const [cmd, commandArgs] = npmCommand(tool, args);
  if (!store) return run(label, cmd, commandArgs, cwd);
  return run(label, douse, ['run', '--data-dir', store, '--', cmd, ...commandArgs], cwd);
}

function verifyRouting(cwd, store) {
  const audit = JSON.parse(run('read Douse audit', douse, ['audit', '--data-dir', store, '--json'], cwd));
  assert.ok(audit.some(event => event.package === pkg && event.new_version === version &&
    ['ALLOW_FAST_LANE', 'ALLOW_WARN', 'ALLOW_APPROVED'].includes(event.decision)),
    'Douse did not record an allow decision for the expected tarball');
}

function verifyInstalledCLI(cwd) {
  const dir = join(cwd, 'node_modules', pkg);
  const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  assert.equal(manifest.version, version);
  assert.equal(run('installed semver CLI', process.execPath, [join(dir, 'bin', 'semver.js'), '1.2.3'], cwd), '1.2.3');
}

const failures = [];
function scenario(label, fn) {
  try {
    fn();
    console.log('PASS ' + process.platform + ' / ' + label);
    return true;
  } catch (error) {
    failures.push(label);
    console.error('FAIL ' + process.platform + ' / ' + label + ': ' + error.message);
    return false;
  }
}

try {
  const initial = project('protected-install');
  const installed = scenario('protected install and installed CLI', () => {
    const store = join(root, 'install-store');
    npm('protected install', 'npm', ['install', '--save-exact', ...npmFlags, spec], initial, store);
    verifyInstalledCLI(initial);
    verifyRouting(initial, store);
  });
  if (installed) {
    scenario('portable lockfile integrity', () => {
      const lock = JSON.parse(readFileSync(join(initial, 'package-lock.json'), 'utf8'));
      const entry = lock.packages['node_modules/' + pkg];
      assert.match(entry.integrity, /^sha512-/);
      if (entry.resolved) {
        const url = new URL(entry.resolved);
        assert.equal(url.origin, 'https://registry.npmjs.org', 'lockfile must not retain a transient Douse address');
      }
    });
    for (const wrapped of [false, true]) {
      const label = wrapped ? 'protected clean npm ci' : 'ordinary clean npm ci';
      scenario(label, () => {
        const cwd = project(wrapped ? 'protected-reinstall' : 'ordinary-reinstall');
        for (const file of ['package.json', 'package-lock.json']) {
          copyFileSync(join(initial, file), join(cwd, file));
        }
        const store = wrapped ? join(root, 'reinstall-store') : undefined;
        npm(label, 'npm', ['ci', ...npmFlags], cwd, store);
        verifyInstalledCLI(cwd);
        if (store) verifyRouting(cwd, store);
      });
    }
  } else {
    console.error('SKIP clean reinstalls: prerequisite protected install failed');
  }
  scenario('protected npx in a fresh directory', () => {
    const cwd = project('protected-npx');
    const store = join(root, 'npx-store');
    assert.equal(npm('protected npx', 'npx', ['--yes', '--package=' + spec, '--', 'semver', '1.2.3'], cwd, store), '1.2.3');
    verifyRouting(cwd, store);
  });
  if (failures.length) {
    console.error('Failed scenarios: ' + failures.join(', '));
    process.exitCode = 1;
  }
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
}
