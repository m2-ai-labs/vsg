// THIRD-PARTY.md must list exactly the packages in package-lock.json, with the versions and licenses the lockfile and the installed packages report.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const ALLOWED = new Set(['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', '0BSD']);

test('THIRD-PARTY.md matches package-lock.json, and every license is on the permissive list', () => {
  const lock = JSON.parse(fs.readFileSync(`${root}package-lock.json`, 'utf8'));
  const direct = new Set(Object.keys(JSON.parse(fs.readFileSync(`${root}package.json`, 'utf8')).dependencies ?? {}));
  const locked = Object.entries(lock.packages).filter(([key]) => key.startsWith('node_modules/')).map(([key, meta]) => {
    const name = key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    return { name, version: meta.version, license: meta.license, kind: direct.has(name) ? 'direct' : 'transitive', dev: meta.dev === true, scripts: meta.hasInstallScript === true };
  }).sort((x, y) => x.name.localeCompare(y.name));
  assert.ok(locked.length > 0);
  for (const p of locked) {
    assert.equal(p.dev, false, `${p.name}: VSG has no development-only packages`);
    assert.equal(p.scripts, false, `${p.name} must not run an install script`);
    assert.ok(ALLOWED.has(p.license), `${p.name} has license "${p.license}", which is not on the permissive list`);
  }
  const rows = fs.readFileSync(`${root}THIRD-PARTY.md`, 'utf8').split('\n').filter((l) => /^\| (?!Package|---)/.test(l))
    .map((l) => l.split('|').slice(1, -1).map((c) => c.trim())).map(([name, version, license, kind]) => ({ name, version, license, kind }))
    .sort((x, y) => x.name.localeCompare(y.name));
  assert.deepEqual(rows, locked.map(({ name, version, license, kind }) => ({ name, version, license, kind })));
});

test('installed packages carry the license the lockfile claims', (t) => {
  if (!fs.existsSync(`${root}node_modules`)) return t.skip('node_modules is not installed');
  const lock = JSON.parse(fs.readFileSync(`${root}package-lock.json`, 'utf8'));
  for (const [key, meta] of Object.entries(lock.packages)) {
    if (!key.startsWith('node_modules/')) continue;
    const pkg = JSON.parse(fs.readFileSync(`${root}${key}/package.json`, 'utf8'));
    assert.equal(pkg.version, meta.version, key);
    assert.equal(pkg.license, meta.license, key);
    assert.ok(fs.readdirSync(`${root}${key}`).some((n) => /^licen[cs]e/i.test(n)), `${key} ships a license file`);
  }
});
