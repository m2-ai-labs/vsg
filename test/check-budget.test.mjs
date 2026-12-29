// No static check can hang a run: tracing keeps what it has worked out and stops at a step limit, and every static check has a time
// budget. A check that runs out ends with reduced coverage, says what it did not finish, and the run goes on.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as unsafeHtml from '../src/checks/unsafe-html/index.mjs';
import { walk } from '../src/checks/_lib/js-ast.mjs';
import { readText } from '../src/checks/_lib/source.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';

async function withRepo(files, use) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-budget-'));
  try {
    const repo = path.join(work, 'app');
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: { react: '1', pg: '1' } }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    return await use(repo, path.join(work, 'out'));
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

/**
 * Functions that each hand their parameter to the one before in three places, so the ways a value can arrive multiply by three at every
 * step. The named handler makes each parameter also a question about window messages, and the database write makes the app follow
 * them again from the writing side.
 */
function manyWays(functions) {
  const lines = ["import { db } from './db';", "function show0(value) { document.getElementById('out').innerHTML = value; }"];
  for (let i = 1; i <= functions; i += 1) lines.push(`function show${i}(value) { show${i - 1}(value); show${i - 1}(value + '.'); show${i - 1}(\`\${value}\`); }`);
  for (let i = 0; i < 200; i += 1) lines.push(`function extra${i}(x) { return x; }`);
  lines.push(`export async function start(id) { const row = await db.query('select bio from people where id = $1', [id]); show${functions}(row.bio); }`);
  lines.push(`export async function save(form) { await db.query('update people set bio = $1', [show${functions}(form.bio)]); }`);
  return lines.join('\n');
}
const sinks = (repo, out, check, extra = {}) => runPipeline({ mode: 'scan', repo, out, checks: [{ ...check, ...extra }], flags: { offline: true, noReview: true } });
const covered = (result, id) => result.coverage.find((c) => c.id === id);

test('a module where the ways to a value multiply is traced in seconds, with the same answer', async () => {
  await withRepo({ 'src/many.ts': manyWays(18) }, async (repo, out) => {
    const started = Date.now();
    const result = await sinks(repo, out, unsafeHtml);
    assert.ok(Date.now() - started < 15_000, `took ${Date.now() - started} ms`);
    assert.equal(covered(result, 'unsafe-html').status, 'ran');
    assert.equal(covered(result, 'unsafe-html').degraded, false);
    assert.deepEqual(result.findings.filter((f) => f.check === 'unsafe-html').map((f) => f.location.file), ['src/many.ts']);
  });
});

test('past the step limit a value is unverified, the file is named and the coverage is reduced', async () => {
  const limited = { ...unsafeHtml, run: (ctx) => unsafeHtml.run({ ...ctx, reads: ctx.reads, traceLimits: { steps: 20 } }) };
  await withRepo({ 'src/many.ts': manyWays(8) }, async (repo, out) => {
    const result = await sinks(repo, out, limited);
    const entry = covered(result, 'unsafe-html');
    assert.equal(entry.degraded, true);
    assert.match(entry.reason, /too many steps in src\/many\.ts/);
    assert.deepEqual(result.findings.filter((f) => f.check === 'unsafe-html').map((f) => f.sources[0].ruleId), ['unsafe-html-unverified']);
  });
});

test('a check that uses up its time budget ends with reduced coverage and the scan goes on', async () => {
  const all = await discoverChecks();
  const other = all.find((c) => c.id === 'install-posture');
  await withRepo({ 'src/a.ts': 'export function f(el, v) { el.innerHTML = v; }', 'src/b.ts': 'export const b = 1;' }, async (repo, out) => {
    const result = await runPipeline({ mode: 'scan', repo, out, checks: [{ ...unsafeHtml, applies: () => true, timeBudgetSec: 0 }, other], flags: { offline: true, noReview: true } });
    const entry = covered(result, 'unsafe-html');
    assert.equal(entry.status, 'ran');
    assert.equal(entry.degraded, true);
    assert.match(entry.reason, /^degraded: stopped at its time budget of 0 s; .*src\/a\.ts/);
    assert.equal(covered(result, 'install-posture').status, 'ran');
    assert.equal(covered(result, 'install-posture').degraded, false);
    assert.notEqual(result.verdict, undefined);
  });
});

test('the budget also stops a check that handles no error itself, and one that swallows every error', async () => {
  // about a tenth of a second of work, far past a budget of zero
  const work = (ctx) => { for (let i = 0; i < 1000; i += 1) walk({ type: 'Program', body: [] }, () => readText(ctx, 'src/a.ts')); };
  const make = (id, run) => ({ id, title: id, modes: ['scan'], requiredIn: ['scan'], applies: () => true, run, timeBudgetSec: 0 });
  const stops = make('stops', async (ctx) => { work(ctx); return { status: 'ran', findings: [] }; });
  const swallows = make('swallows', async (ctx) => { try { work(ctx); } catch { /* carries on as if nothing was wrong */ } return { status: 'ran', reason: '', findings: [] }; });
  await withRepo({ 'src/a.ts': 'export const a = 1;' }, async (repo, out) => {
    const result = await runPipeline({ mode: 'scan', repo, out, checks: [stops, swallows], flags: { offline: true, noReview: true } });
    for (const id of ['stops', 'swallows']) {
      assert.equal(covered(result, id).status, 'ran', id);
      assert.equal(covered(result, id).degraded, true, id);
      assert.match(covered(result, id).reason, /time budget/, id);
    }
    assert.equal(result.verdict, 'INCOMPLETE');
  });
});
