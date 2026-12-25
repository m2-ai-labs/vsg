// docs/coverage.md is what people read before trusting a PASS, so it must be current and must say what every check misses.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { readReadme } from '../scripts/build-coverage.mjs';
import { REVIEW_ENTRY, TEST_FILES } from '../scripts/coverage-data.mjs';
import { isTestPath } from '../src/checks/_lib/test-files.mjs';
import { REQUIRED_CHECKS } from '../src/core/gate.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const checksDir = path.join(root, 'src', 'checks');
const ids = fs.readdirSync(checksDir).filter((id) => fs.existsSync(path.join(checksDir, id, 'index.mjs'))).sort();

test('docs/coverage.md is current', () => {
  const r = spawnSync(process.execPath, [path.join(root, 'scripts', 'build-coverage.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});

test('every check says what it does not cover', () => {
  for (const id of ids) {
    // the expert review is documented in docs/review.md and described by a fixed entry
    const doc = id === 'agent-review' ? REVIEW_ENTRY : readReadme(fs.readFileSync(path.join(checksDir, id, 'README.md'), 'utf8'));
    assert.ok(doc.limits.length, `${id} has no limits section`);
  }
});

test('every check in the gate table is on the page', () => {
  const page = fs.readFileSync(path.join(root, 'docs', 'coverage.md'), 'utf8');
  for (const row of Object.values(REQUIRED_CHECKS).flat()) {
    if (typeof row === 'object') assert.ok(page.includes(`\`${row.id}\``), `${row.id} is not in docs/coverage.md`);
  }
});

// ---- what the page says for each check ----
const page = () => fs.readFileSync(path.join(root, 'docs', 'coverage.md'), 'utf8').replace(/\r\n/g, '\n');
const sectionOf = (text, id) => text.split(/\n(?=###? )/).find((s) => s.split('\n')[0].endsWith(`(\`${id}\`)`)) ?? '';
const listOf = (section, label) => (new RegExp(`\\*\\*${label}\\*\\*\\n\\n((?:- .*\\n?)+)`).exec(section)?.[1] ?? '').split('\n').filter(Boolean);

test('every check has a list of what it finds, which is not a sentence about when it runs, and a list of what it misses', () => {
  const text = page();
  for (const id of ids) {
    const section = sectionOf(text, id);
    const finds = listOf(section, 'Finds');
    assert.ok(finds.length, `${id} has no Finds list`);
    for (const item of finds) assert.doesNotMatch(item, /^- (?:Applies\b|Model output is reported by\b)/, id);
    assert.ok(listOf(section, 'Does not cover').length, `${id} has no list of limits`);
  }
});

test('a README results table is read as what the check finds, and an introduction that only says when it runs is not', () => {
  const doc = readReadme('# x\n\nFinds a bad thing. Applies when the project uses Y.\n\n| Result | Rule | Gate |\n| --- | --- | --- |\n| A bad thing in code | `x-bad` | blocks |\n| Could not decide | `x-unverified` | never blocks |\n\n## Limits\n\n- One.\n');
  assert.deepEqual(doc.finds, ['A bad thing in code (blocks).']);
  assert.deepEqual(readReadme('# x\n\n## Limits\n\n- One.\n').finds, []);
});

test('level and blocking on the page agree with the gate table and with each README', () => {
  const text = page();
  const glance = text.slice(text.indexOf('## At a glance'), text.indexOf('## What VSG does not check'));
  const rowOf = (id) => {
    const at = glance.indexOf(`| \`${id}\` |`);
    assert.ok(at >= 0, `${id} is not in the table`);
    const [, , , , block, command] = glance.slice(at, glance.indexOf('\n', at)).split(/(?<!\\)\|/).map((c) => c.trim());
    return { group: glance.slice(0, at).split('\n').filter((l) => l.startsWith('### ')).at(-1), block, command };
  };
  const rows = (mode) => REQUIRED_CHECKS[mode].filter((r) => typeof r === 'object');
  for (const r of rows('scan')) {
    const row = rowOf(r.id);
    if (r.extended) assert.match(row.command, /--extended/, r.id);
    else { assert.match(row.group, /^### Quick/, r.id); assert.equal(row.command, '`vsg scan`', r.id); }
  }
  for (const r of rows('deep')) assert.match(rowOf(r.id).command, r.extended ? /^`vsg deep --extended`$/ : /^`vsg deep`$/, r.id);
  for (const id of ids) {
    if (id === 'agent-review') continue;
    const readme = fs.readFileSync(path.join(checksDir, id, 'README.md'), 'utf8');
    const gates = [...readme.matchAll(/^\|.*`[\w-]+`.*\|\s*(blocks|never blocks|does not block)\s*\|\s*$/gm)].map((m) => m[1]);
    if (gates.includes('blocks')) assert.notEqual(rowOf(id).block, 'No', `${id}: its README says it blocks`);
    else if (gates.length) assert.equal(rowOf(id).block, 'No', `${id}: its README says it never blocks`);
  }
});

test('the page states the rule for test files, and the statement matches the rule', () => {
  const text = page();
  const section = text.slice(text.indexOf(`## ${TEST_FILES.title}`), text.indexOf('## Per check'));
  for (const folder of ['__tests__', '__mocks__', '__fixtures__', '__snapshots__', 'test', 'tests', 'e2e', 'cypress', 'playwright', 'spec', 'specs']) {
    assert.ok(section.includes(`\`${folder}\``), folder);
    assert.ok(isTestPath(`${folder}/a.ts`), folder);
  }
  for (const routed of ['app', 'pages', 'routes', 'api', 'functions', 'server']) { assert.ok(section.includes(`\`${routed}\``), routed); assert.ok(!isTestPath(`${routed}/test/a.ts`), routed); }
  assert.ok(isTestPath('a.spec.js') && isTestPath('test_a.py') && isTestPath('a_test.go') && !isTestPath('pages/a.test.ts'));
});
