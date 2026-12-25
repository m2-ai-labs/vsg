// Registry, verified installer (good, tampered and path-escaping archives), setup and doctor.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadRegistry, validateTool } from '../src/core/registry.mjs';
import { installTool, installVerifiedArchive, resolveTool, resolveVerifiedArchive } from '../src/core/installer.mjs';
import { platformKey } from '../src/core/paths.mjs';
import { main } from '../src/cli/index.mjs';
import { pinTool, parseChecksums } from '../scripts/pin-tool.mjs';
import { makeTarGz, makeZip, rm, serve, sha256, tmp } from './helpers/index.mjs';

let server;
let work;
const files = {};
const bin = process.platform === 'win32' ? 'bin/stub.cmd' : 'bin/stub';

before(async () => {
  work = tmp('vsg-installer-');
  process.env.VSG_TOOLS_DIR = path.join(work, 'tools');
  files.good = makeZip([{ name: 'bin/', data: '' }, { name: bin, data: 'echo stub 1.2.3', deflate: true }, { name: 'README.txt', data: 'x' }]);
  files.escape = makeZip([{ name: bin, data: 'echo stub' }, { name: '../evil.txt', data: 'pwned' }]);
  files.escapeBackslash = makeZip([{ name: bin, data: 'echo stub' }, { name: '..\\evil2.txt', data: 'pwned' }]);
  files.absolute = makeZip([{ name: bin, data: 'echo stub' }, { name: '/tmp/evil3.txt', data: 'pwned' }]);
  files.tarGood = makeTarGz([{ name: 'bin/stub', data: 'echo stub' }]);
  files.tarEscape = makeTarGz([{ name: 'bin/stub', data: 'echo stub' }, { name: '../evil4.txt', data: 'pwned' }]);
  files.tarLink = makeTarGz([{ name: 'bin/stub', data: 'echo stub' }, { name: 'link', data: '', type: '2' }]);
  files.raw = Buffer.from('plain binary');
  server = await serve({
    '/good.zip': files.good, '/tampered.zip': Buffer.concat([files.good, Buffer.from('tamper')]), '/escape.zip': files.escape,
    '/escape2.zip': files.escapeBackslash, '/absolute.zip': files.absolute, '/good.tar.gz': files.tarGood, '/escape.tar.gz': files.tarEscape,
    '/link.tar.gz': files.tarLink, '/raw.bin': files.raw,
    '/SHA256SUMS': `${sha256(files.good)}  good.zip\n${'0'.repeat(64)}  other.zip\n`,
  });
});
after(async () => { await server.close(); rm(work); delete process.env.VSG_TOOLS_DIR; });

const toolFor = (name, urlPath, archive, binPath, data) => ({
  name, version: '1.2.3', license: 'MIT', homepage: 'https://example.com', releaseUrl: 'https://example.com/r',
  platforms: { [platformKey()]: { url: `${server.url}${urlPath}`, sha256: sha256(data), archive, bin: binPath } },
});

test('registry accepts the documented format and rejects bad entries', () => {
  const ok = {
    name: 'osv-scanner', version: '2.6.0', license: 'Apache-2.0', homepage: 'https://github.com/google/osv-scanner',
    releaseUrl: 'https://github.com/google/osv-scanner/releases/tag/v2.6.0',
    checksumsUrl: 'https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_SHA256SUMS',
    platforms: {
      'win32-x64': { url: 'https://github.com/x/y/osv-scanner.exe', sha256: 'a'.repeat(64), archive: 'none', bin: 'osv-scanner.exe' },
      'linux-x64': { url: 'https://github.com/x/y/osv-scanner', sha256: 'b'.repeat(64), archive: 'none', bin: 'osv-scanner' },
    },
    verify: { args: ['--version'], expect: '2.6.0' }, timeoutSec: 300,
  };
  assert.deepEqual(validateTool(ok), []);
  assert.deepEqual(validateTool({ ...ok, platforms: undefined, image: `ghcr.io/datadog/guarddog@sha256:${'c'.repeat(64)}` }), []);
  assert.ok(validateTool({ ...ok, platforms: { 'win32-x64': { ...ok.platforms['win32-x64'], sha256: 'short' } } }).length);
  assert.ok(validateTool({ ...ok, platforms: { 'win32-x64': { ...ok.platforms['win32-x64'], bin: '../up' } } }).length);
  assert.ok(validateTool({ ...ok, platforms: { 'win32-x64': { ...ok.platforms['win32-x64'], url: 'http://evil.example/x' } } }).length);
  assert.ok(validateTool({ ...ok, image: `x@sha256:${'c'.repeat(64)}` }).length, 'platforms and image together');
});

test('loadRegistry reads files and reports a bad one as a configuration error', () => {
  const dir = path.join(work, 'registry');
  fs.mkdirSync(dir, { recursive: true });
  const good = toolFor('stub', '/good.zip', 'zip', bin, files.good);
  fs.writeFileSync(path.join(dir, 'stub.json'), JSON.stringify(good));
  assert.deepEqual([...loadRegistry(dir).keys()], ['stub']);
  fs.writeFileSync(path.join(dir, 'wrong-name.json'), JSON.stringify(good));
  assert.throws(() => loadRegistry(dir), /file name must be stub\.json/);
});

test('good zip installs, verifies and resolves; second install is a no-op', async () => {
  const tool = toolFor('good-zip', '/good.zip', 'zip', bin, files.good);
  const r = await installTool(tool);
  assert.equal(r.status, 'installed');
  assert.ok(fs.existsSync(r.path));
  assert.equal(resolveTool(tool).path, r.path);
  assert.equal((await installTool(tool)).status, 'already');
  assert.ok(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, 'good-zip', '1.2.3', 'README.txt')));
});

test('tampered asset is refused and nothing is extracted', async () => {
  const tool = toolFor('tampered', '/tampered.zip', 'zip', bin, files.good); // pinned hash is the good archive's
  await assert.rejects(installTool(tool), /Checksum mismatch/);
  assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, 'tampered')), false);
});

for (const [label, urlPath, kind, data, evil] of [
  ['zip with ../ entry', '/escape.zip', 'zip', () => files.escape, 'evil.txt'],
  ['zip with ..\\ entry', '/escape2.zip', 'zip', () => files.escapeBackslash, 'evil2.txt'],
  ['zip with absolute entry', '/absolute.zip', 'zip', () => files.absolute, 'evil3.txt'],
  ['tar.gz with ../ entry', '/escape.tar.gz', 'tar.gz', () => files.tarEscape, 'evil4.txt'],
  ['tar.gz with a symbolic link', '/link.tar.gz', 'tar.gz', () => files.tarLink, null],
]) {
  test(`path-escaping archive is rejected: ${label}`, async () => {
    const name = `esc-${urlPath.replace(/\W/g, '')}`;
    const tool = toolFor(name, urlPath, kind, kind === 'zip' ? bin : 'bin/stub', data());
    await assert.rejects(installTool(tool), /escape|symbolic|unsupported type|not allowed/i);
    assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, name, '1.2.3')), false, 'no install directory');
    if (evil) {
      assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, name, evil)), false);
      assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, evil)), false);
      assert.equal(fs.existsSync(path.join(work, evil)), false);
    }
  });
}

test('good tar.gz and a raw (archive none) asset install', async () => {
  const tar = await installTool(toolFor('good-tar', '/good.tar.gz', 'tar.gz', 'bin/stub', files.tarGood));
  assert.ok(fs.readFileSync(tar.path, 'utf8').includes('echo stub'));
  const raw = await installTool(toolFor('raw-tool', '/raw.bin', 'none', 'raw-tool.exe', files.raw));
  assert.equal(fs.readFileSync(raw.path, 'utf8'), 'plain binary');
});

test('archive-only install verifies every entry without extracting onto the host', async () => {
  const tool = toolFor('rules-archive', '/good.tar.gz', 'tar.gz', 'bin/stub', files.tarGood);
  const installed = await installVerifiedArchive(tool);
  assert.equal(installed.status, 'installed');
  const resolved = resolveVerifiedArchive(tool);
  assert.ok(resolved);
  assert.deepEqual(Object.keys(resolved.files), ['bin/stub']);
  assert.deepEqual(fs.readdirSync(resolved.dir).sort(), ['.vsg-archive-only.json', '.vsg-verified-archive']);
  fs.appendFileSync(resolved.path, 'tamper');
  assert.equal(resolveVerifiedArchive(tool), null, 'archive tampering fails closed');
});

test('missing extracted fixture rejects the native tree but preserves the independently verified archive', async () => {
  const tool = toolFor('legacy-rules', '/good.zip', 'zip', bin, files.good);
  await installTool(tool);
  const native = resolveTool(tool);
  const markerPath = path.join(native.dir, '.vsg-installed.json');
  const markerBytes = fs.readFileSync(markerPath);
  fs.unlinkSync(path.join(native.dir, 'README.txt'));
  assert.equal(resolveTool(tool), null, 'incomplete native installation still fails closed');
  const archive = resolveVerifiedArchive(tool);
  assert.ok(archive, 'compressed artifact is usable only through independent archive verification');
  assert.equal(archive.files['README.txt'], sha256(Buffer.from('x')));
  assert.equal(fs.existsSync(path.join(native.dir, 'README.txt')), false, 'resolver never restores an extracted file');
  const marker = JSON.parse(markerBytes);
  delete marker.files['README.txt'];
  fs.writeFileSync(markerPath, JSON.stringify(marker));
  assert.equal(resolveVerifiedArchive(tool), null, 'removing a manifest entry is not an acceptance');
  fs.writeFileSync(markerPath, markerBytes);
  fs.appendFileSync(archive.path, 'tamper');
  assert.equal(resolveVerifiedArchive(tool), null, 'legacy archive corruption fails closed too');
});

test('archive-only installation rejects bad checksums and unsafe paths before storing a package', async () => {
  const corrupt = toolFor('archive-corrupt', '/tampered.zip', 'zip', bin, files.good);
  await assert.rejects(installVerifiedArchive(corrupt), /Checksum mismatch/);
  const unsafe = toolFor('archive-unsafe', '/escape.tar.gz', 'tar.gz', 'bin/stub', files.tarEscape);
  await assert.rejects(installVerifiedArchive(unsafe), /unsafe archive entry/);
  for (const tool of [corrupt, unsafe]) {
    assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, tool.name)), false);
  }
});

test('foreign binaries have separate caches and cannot resolve with another platform marker', async () => {
  const tool = toolFor('platform-raw', '/raw.bin', 'none', 'stub', files.raw);
  const host = platformKey();
  const foreign = host === 'win32-x64' ? 'linux-x64' : 'win32-x64';
  tool.platforms[foreign] = { ...tool.platforms[host] };
  await installTool(tool);
  await installTool(tool, { platform: foreign });
  const native = resolveTool(tool);
  const other = resolveTool(tool, foreign);
  assert.ok(native && other);
  assert.notEqual(native.dir, other.dir);
  const markerPath = path.join(other.dir, '.vsg-installed.json');
  const marker = JSON.parse(fs.readFileSync(markerPath, 'utf8'));
  marker.platform = host;
  fs.writeFileSync(markerPath, JSON.stringify(marker));
  assert.equal(resolveTool(tool, foreign), null);
  assert.ok(resolveTool(tool), 'foreign corruption does not replace the native cache');
});

test('vsg setup and doctor work end to end against the local server', async () => {
  const dir = path.join(work, 'cli-registry');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'cli-raw.json'), JSON.stringify(toolFor('cli-raw', '/raw.bin', 'none', 'cli-raw.exe', files.raw)));
  const out = [];
  const io = { stdout: (l) => out.push(l), stderr: () => {}, registryDir: dir, cwd: work, env: process.env };
  assert.equal(await main(['doctor'], io), 0);
  assert.match(out.join('\n'), /NOT READY for extended checks: 1 of 1 tools missing/);
  out.length = 0;
  assert.equal(await main(['setup'], io), 0);
  assert.match(out[0], /^SETUP OK: 1 of 1 tools ready/);
  // tamper with the registry pin: setup fails closed with exit 2
  const bad = toolFor('cli-bad', '/raw.bin', 'none', 'cli-bad.exe', Buffer.from('different'));
  fs.writeFileSync(path.join(dir, 'cli-bad.json'), JSON.stringify(bad));
  out.length = 0;
  assert.equal(await main(['setup', 'cli-bad'], io), 2);
  assert.match(out.join('\n'), /Checksum mismatch/);
  assert.equal(fs.existsSync(path.join(process.env.VSG_TOOLS_DIR, 'cli-bad')), false);
});

test('pin-tool writes the registry file and aborts on an upstream checksum mismatch', async () => {
  const outDir = path.join(work, 'pinned');
  const asset = (p) => `platform=${platformKey()},url=${server.url}${p},archive=zip,bin=${bin}`;
  const base = { name: 'pinme', version: '1.2.3', license: 'MIT', homepage: 'https://example.com', releaseUrl: 'https://example.com/r', outDir, verifyArgs: [] };
  const ok = await pinTool({ ...base, assets: [asset('/good.zip')], checksumsUrl: `${server.url}/SHA256SUMS` });
  assert.equal(ok.crossChecked, true);
  assert.equal(JSON.parse(fs.readFileSync(ok.file, 'utf8')).platforms[platformKey()].sha256, sha256(files.good));
  await assert.rejects(pinTool({ ...base, name: 'pinbad', assets: [asset('/tampered.zip')], checksumsUrl: `${server.url}/SHA256SUMS` }), /no entry|mismatch/);
  assert.equal(fs.existsSync(path.join(outDir, 'pinbad.json')), false);
  assert.equal(parseChecksums(`${'a'.repeat(64)} *dir/file.zip\n`).get('file.zip'), 'a'.repeat(64));
});
