// Portfolio of three fixture products (one failing) gives a summary and the worst verdict, continues on failure, never writes inside a product.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blockingFinding, cleanStubs, makeSecrets, rm, tmp, writeMarkerRepo, writeStubChecks } from './helpers/index.mjs';
import { loadPortfolio, prune, summaryMarkdown, worst } from '../src/portfolio/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const stubbed = fileURLToPath(new URL('./helpers/vsg-stubbed.mjs', import.meta.url));
let work;
let n = 0;
before(() => { work = tmp('vsg-portfolio-'); });
after(() => rm(work));

const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
const product = () => { const d = path.join(work, `product${n++}`); fs.mkdirSync(d); writeMarkerRepo(d); return d; };
const stubs = (spec = {}) => {
  const dir = path.join(work, `checks${n++}`);
  writeStubChecks(dir, { workflows: { modes: [] }, 'project-scripts': { modes: [] }, ...cleanStubs(), ...spec });
  return dir;
};
const setup = (products, { home = path.join(work, `home${n++}`) } = {}) => {
  fs.mkdirSync(home, { recursive: true });
  const config = path.join(home, 'portfolio.json');
  fs.writeFileSync(config, JSON.stringify({ schemaVersion: 1, products }));
  return { home, config };
};
const vsg = (args, { home, checks }) => spawnSync(process.execPath, [stubbed, ...args], { encoding: 'utf8', env: { ...process.env, VSG_HOME: home, VSG_TEST_STUB_DIR: checks } });
const today = () => new Date().toISOString().slice(0, 10);

test('three products, one missing: a summary, the worst verdict, and the run continues past the failure', () => {
  const clean = product();
  const bad = product();
  const gone = path.join(work, 'does-not-exist');
  const secret = makeSecrets().github;
  const { home, config } = setup([
    { name: 'alpha', path: clean, mode: 'scan' },
    { name: 'broken', path: gone, mode: 'scan' },
    { name: 'gamma', path: bad, mode: 'deep' },
  ]);
  const checks = stubs({ 'secrets-tree': { findings: [blockingFinding(secret)] }, 'secrets-history': {}, malware: {}, licenses: {}, 'supabase-static': {}, 'agent-review': {} });
  const r = vsg(['portfolio', '--json'], { home, checks });
  assert.equal(r.status, 1, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.verdict, 'BLOCKED');
  assert.deepEqual(out.products.map((p) => p.name), ['alpha', 'broken', 'gamma']);
  const broken = out.products[1];
  assert.equal(broken.verdict, 'INCOMPLETE');
  assert.match(broken.error, /not a directory/);
  assert.equal(out.products[2].verdict, 'BLOCKED', 'the product after the failure still ran');
  assert.equal(out.products[2].mustFix, 1);

  const dir = path.join(home, 'portfolio', today());
  const md = fs.readFileSync(path.join(dir, 'summary.md'), 'utf8');
  assert.match(md, /^# Portfolio BLOCKED/);
  assert.match(md, /\| gamma \| deep \| BLOCKED \| 1 \|/);
  assert.match(md, /\| broken \| scan \| INCOMPLETE \| 0 \| run failed:/);
  const json = JSON.parse(fs.readFileSync(path.join(dir, 'summary.json'), 'utf8'));
  assert.equal(json.exitCode, 1);
  for (const name of ['alpha', 'gamma']) {
    assert.ok(fs.existsSync(path.join(dir, name, 'report.md')), name);
    assert.equal(json.products.find((p) => p.name === name).report, path.join(dir, name, 'report.md'));
  }
  assert.ok(!md.includes(secret) && !r.stdout.includes(secret));
});

test('a clean product plus a failing one exits 2; all clean exits 0; outputs never land inside a product', () => {
  const a = product();
  const b = product();
  const { home } = setup([{ name: 'a', path: a, mode: 'scan' }, { name: 'b', path: b, mode: 'scan' }]);
  const checks = stubs();
  const pass = vsg(['portfolio'], { home, checks });
  assert.equal(pass.status, 0, pass.stderr);
  assert.match(pass.stdout, /^Portfolio PASS: 2 product\(s\)/);
  for (const p of [a, b]) {
    assert.deepEqual(fs.readdirSync(p).sort(), ['index.js', 'package.json'], 'product folder is untouched (no .vsg, no marker)');
    assert.equal(walk(p).some((f) => f.includes(`${path.sep}.vsg${path.sep}`)), false);
  }
  const mixed = setup([{ name: 'a', path: a, mode: 'scan' }, { name: 'missing', path: path.join(work, 'nope'), mode: 'scan' }]);
  assert.equal(vsg(['portfolio'], { home: mixed.home, checks }).status, 2);
});

test('an output folder that would sit inside a product is refused for that product, not written', () => {
  const p = product();
  const { home } = setup([{ name: 'p', path: p, mode: 'scan' }], { home: path.join(p, 'vsg-home') });
  const r = vsg(['portfolio', '--json'], { home, checks: stubs() });
  assert.equal(r.status, 2);
  assert.match(JSON.parse(r.stdout).products[0].error, /inside the product/);
  assert.equal(fs.existsSync(path.join(home, 'portfolio', today(), 'p')), false);
});

test('pruning removes dated folders older than 90 days and nothing else', () => {
  const root = path.join(work, 'prune-root');
  const day = 24 * 60 * 60 * 1000;
  const now = Date.parse('2026-10-06T12:00:00Z');
  const name = (daysAgo) => new Date(now - daysAgo * day).toISOString().slice(0, 10);
  for (const d of [name(120), name(91), name(89), name(1), 'keep-me', '2026-13-45x']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.writeFileSync(path.join(root, '2020-01-01'), 'a file, not a folder');
  assert.deepEqual(prune(root, now).sort(), [name(120), name(91)].sort());
  assert.deepEqual(fs.readdirSync(root).sort(), [name(89), name(1), 'keep-me', '2026-13-45x', '2020-01-01'].sort());
});

test('a registered url gets the passive checks and is part of the verdict; an unregistered url is recorded as not run', () => {
  const reg = product();
  const unreg = product();
  const { home } = setup([
    { name: 'registered', path: reg, mode: 'scan', url: 'http://127.0.0.1:9' },
    { name: 'unregistered', path: unreg, mode: 'scan', url: 'https://not-registered.example.com' },
  ]);
  fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify([{ product: 'registered', origins: ['http://127.0.0.1:9'], environment: 'local' }]));
  const checks = stubs({ 'live-basic': { modes: ['url'], requiredIn: ['url'], findings: [blockingFinding('not-a-real-secret-value-0000')] }, 'live-js-secrets': { modes: ['url'] } });
  const r = vsg(['portfolio', '--json'], { home, checks });
  const out = JSON.parse(r.stdout);
  const [a, b] = out.products;
  assert.equal(a.url.status, 'ran');
  assert.equal(a.verdict, 'BLOCKED', 'the url verdict counts');
  assert.ok(fs.existsSync(path.join(home, 'portfolio', today(), 'registered', 'url', 'report.md')));
  assert.equal(b.url.status, 'not run');
  assert.match(b.url.reason, /not a registered target/);
  assert.equal(b.verdict, 'INCOMPLETE', 'an unregistered requested url is incomplete even though no request is made');
  assert.equal(r.status, 1);
});

test('portfolio.json validation and worst-verdict ordering', () => {
  const bad = (products, re) => {
    const f = path.join(work, `bad${n++}.json`);
    fs.writeFileSync(f, JSON.stringify({ schemaVersion: 1, products }));
    assert.throws(() => loadPortfolio(f), re);
  };
  bad([{ name: 'x', path: '.', mode: 'wild' }], /mode/);
  bad([{ name: '../x', path: '.', mode: 'scan' }], /folder name/);
  bad([{ name: 'x', path: '.', mode: 'scan' }, { name: 'X', path: '.', mode: 'scan' }], /duplicate/);
  bad([{ name: 'x', mode: 'scan' }], /path/);
  assert.equal(worst(['PASS', 'INCOMPLETE']), 'INCOMPLETE');
  assert.equal(worst(['INCOMPLETE', 'BLOCKED', 'PASS']), 'BLOCKED');
  assert.equal(worst([]), 'PASS');
});

test('doctor reports git presence and version, and which checks need it', () => {
  const r = spawnSync(process.execPath, [bin, 'doctor', '--json'], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout);
  assert.match(out.git, /^git version \d|^not found$/);
  assert.match(out.gitNeededFor, /secrets history.*posture.*dependency-change/);
  const text = spawnSync(process.execPath, [bin, 'doctor'], { encoding: 'utf8' }).stdout;
  assert.match(text, /^git: (git version|NOT FOUND\. These checks cannot run without it: secrets history)/m);
});

test('--offline runs the code scans offline and checks no URL', () => {
  const { home, config } = setup([{ name: 'alpha', path: product(), mode: 'scan', url: 'https://app.example.test' }]);
  const r = vsg(['portfolio', '--offline', '--json', '--config', config], { home, checks: stubs() });
  const [row] = JSON.parse(r.stdout).products;
  assert.match(fs.readFileSync(path.join(home, 'portfolio', today(), 'alpha', 'run.log'), 'utf8'), /profile: .*, offline/);
  assert.equal(row.url.status, 'not run');
  assert.match(row.url.reason, /--offline/);
  assert.equal(row.verdict, 'INCOMPLETE', r.stderr);
});

test('a table cell keeps pipes and backslashes from breaking the summary table', () => {
  const row = (name) => summaryMarkdown({ verdict: 'PASS', date: '2026-01-01', exitCode: 0, products: [{ name, mode: 'scan', verdict: 'PASS', mustFix: 0, notRun: [], report: null, url: null, error: null }] })
    .split('\n').find((l) => l.endsWith('| none |'));
  const cellOf = (name) => row(name).slice(2, row(name).indexOf(' | scan |'));
  assert.equal(cellOf('a|b'), String.raw`a\|b`);
  assert.equal(cellOf(String.raw`a\|b`), String.raw`a\\\|b`, 'the backslash is escaped, so it cannot free the pipe');
  assert.equal(cellOf(String.raw`C:\work\app`), String.raw`C:\work\app`, 'an ordinary Windows path is unchanged');
});
