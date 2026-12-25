// The parts around the checks: the redactor, the time limit on live requests, redirects, the help page, a check that stops, and
// what is published. Network use is loopback only.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import liveJs from '../src/checks/live-js-secrets/index.mjs';
import { main } from '../src/cli/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { makeFinding, scrubText } from '../src/core/findings.mjs';
import { REQUIRED_CHECKS } from '../src/core/gate.mjs';
import { parseSource, walk } from '../src/checks/_lib/js-ast.mjs';
import { readText } from '../src/checks/_lib/source.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { createSession } from '../src/live/session.mjs';
import { rm, tmp } from './helpers/index.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
let work;
let n = 0;
before(() => { work = tmp('vsg-loose-'); });
after(() => rm(work));
const folder = (files = {}) => {
  const dir = path.join(work, `p${n++}`);
  fs.mkdirSync(dir);
  for (const [rel, data] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), data);
  return dir;
};
const serve = async (handler) => {
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
};

// ---- the redactor ----
test('advice that shows code keeps its code; a secret value from the project is still hidden in every field', () => {
  const advice = 'Check the request with a schema, for example z.object({ email: z.string(), password: z.string() }).parse(body).';
  assert.equal(scrubText(advice), advice);
  const secret = 'Zq8kP2mN7vXw4RtY9bLc';
  const text = `const password = "${secret}"; api_key=${secret}`;
  const finding = makeFinding({ category: 'code', severity: 'low', title: text, description: text, evidence: text, fix: text, impact: text, verify: text }, 'nosql-where');
  for (const field of ['title', 'description', 'evidence', 'fix', 'impact', 'verify']) assert.ok(!finding[field].includes(secret), field);
  // quoted, or not a method call, is a value
  for (const value of ['password="a.b()cdefgh"', 'token=Summer(2024)pass', 'secret: abc.def(hunter2hunter2)']) assert.match(scrubText(value), /\[redacted/, value);
});

// ---- the time limit ----
test('after a check runs out of time no further request reaches the site', async () => {
  let requests = 0;
  const site = await serve(() => { requests++; /* never answers */ });
  try {
    const live = createSession({ origin: site.origin, url: `${site.origin}/`, rps: 2 });
    const check = {
      id: 'live-basic', title: 't', modes: ['url'], requiredIn: ['url'], timeoutSec: 0.3, applies: () => true,
      run: async (ctx) => { await Promise.all(['/a', '/b', '/c', '/d'].map((p) => ctx.live.get(p))); return { status: 'ran', reason: '', findings: [] }; },
    };
    const result = await runPipeline({ mode: 'url', repo: folder({ 'package.json': '{}' }), out: path.join(work, `out${n++}`), checks: [check], flags: { live } });
    assert.equal(result.verdict, 'INCOMPLETE');
    await new Promise((r) => setTimeout(r, 2000));
    assert.equal(requests, 1);
  } finally { await site.close(); }
});

// ---- redirects ----
test('an entry page that redirects away from the site is not read, and is never an empty clean result', async () => {
  const other = await serve((q, res) => res.end('<html></html>'));
  const site = await serve((q, res) => { res.writeHead(302, { location: `${other.origin}/` }); res.end(); });
  try {
    const live = createSession({ origin: site.origin, url: `${site.origin}/`, rps: 100 });
    const res = await liveJs.run({ live, mode: 'url', flags: {} });
    assert.equal(res.status, 'not_run');
    assert.match(res.reason, /redirect.*could not be read/);
  } finally { await site.close(); await other.close(); }
});

test('a redirect within the site is followed, and script addresses start where it ended', async () => {
  const asked = [];
  const site = await serve((q, res) => {
    asked.push(q.url);
    if (q.url === '/') { res.writeHead(302, { location: '/app/' }); return res.end(); }
    res.end(q.url === '/app/' ? '<script src="main.js"></script>' : 'var a = 1;');
  });
  try {
    const session = createSession({ origin: site.origin, url: `${site.origin}/`, rps: 100 });
    const { items, failed } = await session.scripts();
    assert.deepEqual(failed, []);
    assert.equal(items.length, 1);
    assert.ok(asked.includes('/app/main.js'), asked.join(' '));
  } finally { await site.close(); }
});

// ---- help ----
test('vsg scan --help lists every Quick check by id and title', async () => {
  const out = [];
  assert.equal(await main(['scan', '--help'], { stdout: (l) => out.push(l), stderr: (l) => out.push(l) }), 0);
  const titles = new Map((await discoverChecks()).map((c) => [c.id, c.title]));
  const quick = REQUIRED_CHECKS.scan.filter((r) => !r.extended);
  assert.ok(quick.length > 15);
  for (const { id } of quick) assert.ok(out.join('\n').includes(`${id}: ${titles.get(id)}`), id);
});

// ---- a check that stops ----
test('a check that stops with an internal error says so in plain words, names the file, and keeps the detail for run.log', async () => {
  const check = {
    id: 'agent-surface', title: 't', modes: ['scan'], requiredIn: ['scan'], applies: () => true,
    run: async () => { const e = new RangeError('Maximum call stack size exceeded'); e.file = 'lib/huge.ts'; throw e; },
  };
  const out = path.join(work, `out${n++}`);
  const result = await runPipeline({ mode: 'scan', repo: folder({ 'package.json': '{}' }), out, checks: [check], flags: { offline: true } });
  const row = result.coverage.find((c) => c.id === 'agent-surface');
  assert.equal(row.status, 'not_run');
  assert.match(row.reason, /stopped on a file it could not process \(lib\/huge\.ts\)/);
  assert.doesNotMatch(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /call stack/);
  assert.match(fs.readFileSync(path.join(out, 'run.log'), 'utf8'), /Maximum call stack size exceeded/);
});

test('an error raised while a check walks a file names that file, without the check doing anything', async () => {
  for (const [Fault, words] of [[RangeError, /file it could not process \(deep\.ts\)/], [TypeError, /fault inside VSG, while it was reading a file of yours \(deep\.ts\)/]]) {
    const check = {
      id: 'agent-surface', title: 't', modes: ['scan'], requiredIn: ['scan'], applies: () => true,
      run: async (ctx) => {
        walk(parseSource(readText(ctx, 'deep.ts'), 'deep.ts').ast, (node) => { if (node.type === 'NumericLiteral') throw new Fault('boom'); });
      },
    };
    const out = path.join(work, `out${n++}`);
    const result = await runPipeline({ mode: 'scan', repo: folder({ 'package.json': '{}', 'deep.ts': 'export const a = 1;\n' }), out, checks: [check], flags: { offline: true } });
    assert.match(result.coverage.find((c) => c.id === 'agent-surface').reason, words);
  }
});

// ---- what is published ----
test('the publish job runs no install script, and the CI template reads each url on its own line', () => {
  const release = fs.readFileSync(path.join(root, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(release.slice(release.indexOf('\n  publish:')), /- run: npm ci --ignore-scripts\r?\n/);
  const ci = fs.readFileSync(path.join(root, 'ci', 'vsg-security.yml'), 'utf8');
  assert.doesNotMatch(ci, /for u in \$urls/);
  assert.match(ci, /done 3<<< "\$urls"/);
});

test('every document the packaged CONTRIBUTING.md links to is in the package', () => {
  const { files } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const linked = [...fs.readFileSync(path.join(root, 'CONTRIBUTING.md'), 'utf8').matchAll(/\]\((docs\/[^)#]+)/g)].map((m) => m[1]);
  assert.ok(linked.length >= 2);
  for (const target of [...linked, 'docs/examples/check-template/README.md']) assert.ok(files.some((f) => target === f || (f.endsWith('/') && target.startsWith(f))), target);
});

test('a fault inside VSG is said to be one, and is not blamed on a file of the project', async () => {
  const check = {
    id: 'agent-surface', title: 't', modes: ['scan'], requiredIn: ['scan'], applies: () => true,
    run: async () => { throw new TypeError("Cannot read properties of undefined (reading 'x')"); },
  };
  const out = path.join(work, `out${n++}`);
  const result = await runPipeline({ mode: 'scan', repo: folder({ 'package.json': '{}' }), out, checks: [check], flags: { offline: true } });
  const row = result.coverage.find((c) => c.id === 'agent-surface');
  assert.equal(row.status, 'not_run');
  assert.match(row.reason, /fault inside VSG/);
  assert.doesNotMatch(row.reason, /file it could not process|Cannot read properties/);
  assert.match(fs.readFileSync(path.join(out, 'run.log'), 'utf8'), /Cannot read properties/);
});
