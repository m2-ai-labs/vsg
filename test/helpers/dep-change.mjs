// Test helpers for dep-change and its neighbors: a local registry fixture server, lockfile builders, temp git repos and check contexts.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detect } from '../../src/core/detect.mjs';
import { vfetch } from '../../src/core/fetch.mjs';
import { runProcess } from '../../src/core/runner.mjs';
import { serve, tmp } from './index.mjs';

export const FX = fileURLToPath(new URL('../fixtures/dep-change/', import.meta.url));
const HOUR = 3_600_000;

/** Fixture timestamps are written as "@ago:5h" or "@ago:40d" and become real ISO times at load, so ages stay deterministic. */
export const hydrate = (text) => text.replace(/"@ago:(\d+)([hd])"/g, (_m, n, u) => JSON.stringify(new Date(Date.now() - Number(n) * (u === 'h' ? HOUR : 24 * HOUR)).toISOString()));
export const fixtureText = (rel) => hydrate(fs.readFileSync(path.join(FX, rel), 'utf8'));

/**
 * Serves recorded npm packuments, npm download counts and PyPI JSON from test/fixtures/dep-change.
 * `failing` (a Set of request paths) makes those answer 500; `dynamic` (a Map of path to object) serves generated documents.
 */
export async function registryServer() {
  const failing = new Set();
  const dynamic = new Map();
  const handler = (req, res) => {
    const u = decodeURIComponent(req.url.split('?')[0]);
    res.setHeader('content-type', 'application/json');
    if (failing.has(u)) { res.statusCode = 500; return res.end('{"error":"down"}'); }
    if (dynamic.has(u)) return res.end(JSON.stringify(dynamic.get(u)));
    let file = null;
    if (u.startsWith('/npm/')) file = `registry/${u.slice(5).replace('/', '__')}.json`;
    else if (u.startsWith('/dl/')) file = `downloads/${u.slice(4).replace('/', '__')}.json`;
    else if (u.startsWith('/pypi/')) {
      const parts = u.slice(6).split('/');
      file = parts.length === 2 ? `pypi/${parts[0]}.json` : `pypi/${parts[0]}-${parts[1]}.json`;
    }
    if (file && fs.existsSync(path.join(FX, file))) return res.end(fixtureText(file));
    res.statusCode = 404;
    return res.end('{"error":"Not found"}');
  };
  const server = await serve(new Proxy({}, { get: () => handler }));
  return Object.assign(server, { failing, dynamic });
}

/** A fetch that sends the documented registry hostnames to the local fixture server. Everything else is refused by the real wrapper. */
export const rewriterFor = (server) => (url) => {
  const u = new URL(url);
  if (u.hostname === 'registry.npmjs.org') return `${server.url}/npm${u.pathname}`;
  if (u.hostname === 'api.npmjs.org') return `${server.url}/dl${u.pathname.replace('/downloads/point/last-week', '')}`;
  if (u.hostname === 'pypi.org') return `${server.url}${u.pathname}`;
  return url;
};
export function redirectFetch(server) {
  const rewrite = rewriterFor(server);
  return (url, o) => vfetch(rewrite(url), { ...o, retries: 0, allowHosts: ['127.0.0.1'] });
}

/** Generic old, established packages bulk0..bulk<n-1> for volume tests. */
export function addBulk(server, n) {
  const names = {};
  for (let i = 0; i < n; i++) {
    const name = `bulk${i}`;
    names[name] = '1.0.0';
    server.dynamic.set(`/npm/${name}`, {
      name, time: { created: new Date(Date.now() - 400 * 86_400_000).toISOString(), '1.0.0': new Date(Date.now() - 300 * 86_400_000).toISOString() },
      versions: { '1.0.0': { name, version: '1.0.0', _npmUser: { name: 'owner' } } },
    });
    server.dynamic.set(`/dl/${name}`, { downloads: 5000 });
  }
  return names;
}

export function makeCtx(repo, { server, registry = new Map(), flags = {}, config = {}, runProcess: rp = runProcess, fetch, extra = {} } = {}) {
  return {
    repo, detection: detect(repo), registry, flags, config, runProcess: (o) => rp(o), fetch: fetch ?? redirectFetch(server),
    runTool: async () => ({ status: 'not_run', reason: 'no tool in this test' }),
    guarddogCacheDir: null, // the GuardDog result cache is off unless a test asks for a directory (a shared cache would carry results between tests)
    ...extra,
  };
}

// ---- lockfile builders ----
/** pkgs: { name: version } (all installed at top level). direct: names listed in the root package. */
export function npmLock(pkgs, direct = Object.keys(pkgs), { resolved = true } = {}) {
  const packages = { '': { name: 'fixture', version: '1.0.0', dependencies: Object.fromEntries(direct.map((d) => [d, pkgs[d]])) } };
  for (const [name, version] of Object.entries(pkgs)) {
    packages[`node_modules/${name}`] = { version, ...(resolved ? { resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`, integrity: 'sha512-AAAA' } : {}) };
  }
  return `${JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, requires: true, packages }, null, 2)}\n`;
}
export const packageJson = (direct) => `${JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: direct }, null, 2)}\n`;

/** pnpm lockfile v9 style: keys are name@version under packages:. */
export function pnpmLock(pkgs, direct = Object.keys(pkgs)) {
  const lines = ["lockfileVersion: '9.0'", '', 'importers:', '', '  .:', '    dependencies:'];
  for (const d of direct) lines.push(`      ${d.startsWith('@') ? `'${d}'` : d}:`, `        specifier: ${pkgs[d]}`, `        version: ${pkgs[d]}`);
  lines.push('', 'packages:', '');
  for (const [name, version] of Object.entries(pkgs)) {
    const key = `${name}@${version}`;
    lines.push(`  ${name.startsWith('@') ? `'${key}'` : key}:`, '    resolution: {integrity: sha512-AAAA}', '');
  }
  lines.push('snapshots:', '');
  for (const [name, version] of Object.entries(pkgs)) lines.push(`  ${name.startsWith('@') ? `'${name}@${version}'` : `${name}@${version}`}: {}`, '');
  return lines.join('\n');
}

// ---- repositories ----
let counter = 0;
export function makeRepo(files, { prefix = 'vsg-dc-' } = {}) {
  const dir = path.join(tmp(prefix), `repo${counter++}`);
  fs.mkdirSync(dir, { recursive: true });
  writeFiles(dir, files);
  return dir;
}
export function writeFiles(dir, files) {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}
export const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd, stdio: 'pipe', encoding: 'utf8' }).trim();

/** Commits the base files on main and records them as origin/main (no real remote is needed). Returns the base commit. */
export function gitBase(dir) {
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'add', '.');
  git(dir, 'commit', '-q', '-m', 'base');
  git(dir, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
  return git(dir, 'rev-parse', 'HEAD');
}

/** A runProcess that answers docker commands from a script and passes everything else (git) to the real runner. */
export function fakeDocker({ available = true, scans = {}, calls = [] } = {}) {
  return async (o) => {
    if (o.command !== 'docker') return runProcess(o);
    calls.push(o.args);
    const ok = (stdout = '') => ({ status: 'ran', exitCode: 0, stdout, stderr: '', durationMs: 1 });
    const [sub] = o.args;
    if (sub === 'version') return available ? ok('29.8.1') : { status: 'ran', exitCode: 1, stdout: '', stderr: 'error during connect', durationMs: 1 };
    if (sub === 'image' || sub === 'rm' || sub === 'pull') return ok();
    if (sub === 'run') {
      const i = o.args.indexOf('scan');
      const key = `${o.args[i + 1]}@${o.args[o.args.indexOf('--version') + 1]}`;
      const s = scans[key];
      if (typeof s === 'function') return s(o);
      if (s === undefined) return { status: 'ran', exitCode: 1, stdout: '', stderr: `no such package ${key}`, durationMs: 1 };
      return ok(typeof s === 'string' ? s : JSON.stringify(s));
    }
    return ok();
  };
}
