#!/usr/bin/env node
// A tiny npm registry that serves one scope and requires a bearer token.
//
// It exists to rehearse the authenticated scoped-registry part of a Douse
// pilot (see docs/pilot/PROTOCOL.md) without real credentials or a real
// private registry. Nothing it serves is meant to be executed: the packages
// are generated in memory. Version 1.0.1 changes only a string, and version
// 1.1.0 adds an install script only so that Douse has a capability change to
// review.
//
// Usage:
//   PILOT_STUB_TOKEN=<fake token> node scripts/pilot/stub-registry.mjs [--port 0]
//
// On start it prints one JSON line with the listening URL. It never prints
// the token or any request header. GET /-/pilot-stub/stats returns request
// counts without authentication.

import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { parseArgs } from 'node:util';

const { values: opts } = parseArgs({
  options: {
    host: { type: 'string', default: '127.0.0.1' },
    port: { type: 'string', default: '0' },
    scope: { type: 'string', default: '@pilot-fixture' },
    'token-env': { type: 'string', default: 'PILOT_STUB_TOKEN' },
  },
  strict: true,
});

const scope = opts.scope;
if (!/^@[a-z0-9][a-z0-9._-]*$/.test(scope)) {
  fail('--scope must look like @name');
}
const token = process.env[opts['token-env']] ?? '';
if (token.length < 8) {
  fail('set ' + opts['token-env'] + ' to a fake token of at least 8 characters');
}
const expectedAuth = Buffer.from('Bearer ' + token);

// Fixed archive timestamps keep the tarballs, and so their integrity values,
// stable between runs on the same machine.
const ARCHIVE_MTIME = 499162500;
const DAY_MS = 24 * 60 * 60 * 1000;

const catalog = {
  greeting: [
    {
      version: '1.0.0',
      ageDays: 30,
      files: { 'index.js': "module.exports = 'hello from the pilot fixture';\n" },
    },
    {
      version: '1.0.1',
      ageDays: 20,
      files: { 'index.js': "module.exports = 'hello from the pilot fixture, again';\n" },
    },
    {
      version: '1.1.0',
      ageDays: 10,
      scripts: { postinstall: 'node install.js' },
      files: {
        'index.js': "module.exports = 'hello again from the pilot fixture';\n",
        'install.js': "console.log('pilot fixture install step');\n",
      },
    },
  ],
};

const archives = new Map();
for (const [name, versions] of Object.entries(catalog)) {
  for (const v of versions) {
    const manifest = { name: scope + '/' + name, version: v.version, main: 'index.js', license: 'MIT' };
    if (v.scripts) {
      manifest.scripts = v.scripts;
    }
    const files = { 'package.json': JSON.stringify(manifest, null, 2) + '\n', ...v.files };
    const tgz = gzipTar(files);
    archives.set(name + '@' + v.version, {
      manifest,
      tgz,
      integrity: 'sha512-' + createHash('sha512').update(tgz).digest('base64'),
      shasum: createHash('sha1').update(tgz).digest('hex'),
      published: new Date(Date.now() - v.ageDays * DAY_MS).toISOString(),
    });
  }
}

const stats = { requests: 0, unauthorized: 0, forbidden: 0, packuments: 0, tarballs: 0, not_found: 0 };

const server = createServer((req, res) => {
  const path = safeDecode((req.url ?? '/').split('?')[0]);
  if (req.method === 'GET' && path === '/-/pilot-stub/stats') {
    return send(res, 200, 'application/json', JSON.stringify(stats) + '\n');
  }
  stats.requests++;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    stats.not_found++;
    return send(res, 405, 'text/plain', 'method not allowed\n');
  }
  const auth = req.headers.authorization;
  if (!auth) {
    stats.unauthorized++;
    res.setHeader('WWW-Authenticate', 'Bearer realm="pilot-stub"');
    return send(res, 401, 'application/json', '{"error":"authentication required"}\n');
  }
  const given = Buffer.from(auth);
  if (given.length !== expectedAuth.length || !timingSafeEqual(given, expectedAuth)) {
    stats.forbidden++;
    return send(res, 403, 'application/json', '{"error":"forbidden"}\n');
  }

  const prefix = '/' + scope + '/';
  if (!path.startsWith(prefix)) {
    stats.not_found++;
    return send(res, 404, 'application/json', '{"error":"not found"}\n');
  }
  const rest = path.slice(prefix.length);
  const tarball = /^([a-z0-9._-]+)\/-\/([a-z0-9._-]+)-(\d+\.\d+\.\d+)\.tgz$/.exec(rest);
  if (tarball && tarball[1] === tarball[2]) {
    const entry = archives.get(tarball[1] + '@' + tarball[3]);
    if (!entry) {
      stats.not_found++;
      return send(res, 404, 'application/json', '{"error":"not found"}\n');
    }
    stats.tarballs++;
    return send(res, 200, 'application/octet-stream', entry.tgz, req.method === 'HEAD');
  }
  if (/^[a-z0-9._-]+$/.test(rest) && catalog[rest]) {
    stats.packuments++;
    const base = 'http://' + (req.headers.host ?? opts.host);
    return send(res, 200, 'application/json', JSON.stringify(packument(rest, base)), req.method === 'HEAD');
  }
  stats.not_found++;
  return send(res, 404, 'application/json', '{"error":"not found"}\n');
});

server.listen(Number(opts.port), opts.host, () => {
  const { port } = server.address();
  process.stdout.write(JSON.stringify({ event: 'listening', url: 'http://' + opts.host + ':' + port + '/', scope }) + '\n');
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => server.close(() => process.exit(0)));
}

function packument(name, base) {
  const full = scope + '/' + name;
  const versions = {};
  const time = {};
  let created = null;
  let latest = null;
  for (const v of catalog[name]) {
    const entry = archives.get(name + '@' + v.version);
    versions[v.version] = {
      ...entry.manifest,
      _id: full + '@' + v.version,
      dist: {
        tarball: base + '/' + scope + '/' + name + '/-/' + name + '-' + v.version + '.tgz',
        integrity: entry.integrity,
        shasum: entry.shasum,
      },
    };
    time[v.version] = entry.published;
    created = created && created < entry.published ? created : entry.published;
    latest = v.version;
  }
  time.created = created;
  time.modified = time[latest];
  return { _id: full, name: full, 'dist-tags': { latest }, versions, time };
}

function gzipTar(files) {
  const blocks = [];
  for (const [name, content] of Object.entries(files)) {
    const body = Buffer.from(content);
    blocks.push(tarHeader('package/' + name, body.length));
    blocks.push(body);
    const pad = (512 - (body.length % 512)) % 512;
    if (pad) {
      blocks.push(Buffer.alloc(pad));
    }
  }
  blocks.push(Buffer.alloc(1024));
  const gz = gzipSync(Buffer.concat(blocks));
  gz[9] = 255; // Operating system "unknown", so the bytes do not depend on the platform.
  return gz;
}

function tarHeader(name, size) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'utf8');
  h.write('0000644\0', 100, 8, 'ascii');
  h.write('0000000\0', 108, 8, 'ascii');
  h.write('0000000\0', 116, 8, 'ascii');
  h.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  h.write(ARCHIVE_MTIME.toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
  h.fill(0x20, 148, 156);
  h.write('0', 156, 1, 'ascii');
  h.write('ustar\0', 257, 6, 'ascii');
  h.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (const byte of h) {
    sum += byte;
  }
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return h;
}

function send(res, status, type, body, headOnly = false) {
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) });
  res.end(headOnly ? undefined : body);
}

function safeDecode(path) {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

function fail(message) {
  process.stderr.write('stub-registry: ' + message + '\n');
  process.exit(2);
}
