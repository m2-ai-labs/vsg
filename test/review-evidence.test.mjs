// Crafted review files: what `vsg report` must refuse, and why the refusal has to be visible. The contract is
// docs/review-contract.md. Every case starts from a complete, valid review that passes, and changes one thing.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { renderTemplate } from '../src/agent/brief.mjs';
import { rm, tmp } from './helpers/index.mjs';
import {
  ACTION, ACTIONS_FILE, HEALTH, HOOKS, HOOKS_FILE, INVOICE, INVOICE_FILE, INVOICE_PROOF, INVOICES_TABLE, NOTES_FILE, NOTES_GET, NOTES_POST,
  SQL_FILE, cite, completeReview, deep, dispositionOf, dropDisposition, entryOf, ingestRecord, invoiceFinding, nodeTest, readJson,
  rejectedFindings, report, reportText, reviewFindings, reviewProject, setDisposition, submit, vsg, write,
} from './helpers/review.mjs';

let work;
before(() => { work = tmp('vsg-evidence-'); });
after(() => rm(work));

const project = (options) => reviewProject(work, options);
const NOTE = 'The cited lines were read and they protect this item.';
const protectedBy = (...citations) => ({ status: 'protected', citations, note: NOTE });
const WRONG_HASH = 'f'.repeat(20);
const fakeToken = (file = INVOICE_FILE, range = '3-7') => `cite1:${range}:${WRONG_HASH}:${file}`;
const CHANGED = /the cited lines changed since the citation was made/;

/** The area of the item is not run, the reason names the item (and matches `why`), and the result is not a pass. */
function assertUnaccounted(run, item, why, area = 'access-control') {
  const entry = entryOf(run, `review:${area}`);
  assert.equal(entry.status, 'not_run', `review:${area} ${entry.reason}`);
  assert.ok(entry.reason.includes(item), `${item} is named in: ${entry.reason}`);
  if (why) assert.match(entry.reason, why);
  assert.notEqual(run.verdict, 'PASS');
  assert.match(reportText(run), new RegExp(`review:${area}: did not run`));
}

function assertFileRefused(run, why) {
  const entry = entryOf(run);
  assert.equal(entry.status, 'not_run', entry.reason);
  assert.match(entry.reason, why);
  assert.equal(run.verdict, 'INCOMPLETE');
  assert.equal(run.findings.filter((f) => f.check === 'agent-review').length, 0);
  assert.equal(run.coverage.some((c) => c.id.startsWith('review:')), false, 'no review area counts as covered');
}

test('the untouched complete review passes, so each case below fails for its one change', async () => {
  const p = await project();
  const run = await submit(p, completeReview(p));
  assert.equal(run.verdict, 'PASS', JSON.stringify(run.coverage));
  assert.equal(rejectedFindings(run).length, 0);
  assert.deepEqual(ingestRecord(p.out).rejectedDispositions, []);
});

// ---------------------------------------------------------------- hard stops

test('hard stop 1: a finding with an invalid citation is never accepted', async () => {
  const p = await project();
  write(p.repo, 'test/security/yes.mjs', INVOICE_PROOF);
  const good = cite(p.repo, INVOICE_FILE, 3, 7);
  // one good token does not rescue a finding that also carries a bad one, even when its test would prove the flaw
  for (const citations of [[fakeToken()], [good, fakeToken()], [`cite1:3-7:${WRONG_HASH}:no/such/file.js`], ['cite1:not-a-token']]) {
    const doc = completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'critical', citations, reproduction: nodeTest('yes.mjs') })] });
    const run = await submit(p, doc);
    assert.equal(reviewFindings(run).length, 0, citations.join(' '));
    assert.equal(run.findings.some((f) => f.review?.reproduction === 'reproduced'), false);
    assert.equal(rejectedFindings(run).length, 1);
    assert.match(rejectedFindings(run)[0].description, /citation .* was rejected/);
    assert.deepEqual(ingestRecord(p.out).reproductions, [], 'the test of a rejected finding is not run');
    assert.match(reportText(run), /Review finding rejected: Invoice read/);
    assertUnaccounted(run, INVOICE, /finding F1 was rejected: citation /);
  }
});

test('hard stop 2: no pass with an unaccounted inventory item', async () => {
  const p = await project();
  const complete = completeReview(p);
  for (const { item } of complete.dispositions) {
    if (item === INVOICE) continue; // an accepted finding accounts for this one by itself
    const run = await submit(p, dropDisposition(structuredClone(complete), item));
    assert.equal(run.verdict, 'INCOMPLETE', item);
    const open = run.coverage.filter((c) => c.id.startsWith('review:') && c.status === 'not_run');
    assert.ok(open.length >= 1 && open.every((c) => c.required && c.reason.includes(item)), `${item} is named`);
  }
});

test('hard stop 3: no confirmed finding without this run\'s proof token', async () => {
  const p = await project();
  const print = (expr) => `const t = process.env.VSG_PROOF_TOKEN;\n${expr}\n`;
  const scripts = {
    'silent.mjs': 'process.exit(1);\n',
    'made-up.mjs': `console.log('VSG-PROOF ${'0'.repeat(32)} reproduced');\nprocess.exit(1);\n`,
    'embedded.mjs': print("console.log('result: VSG-PROOF ' + t + ' reproduced');"),
    'suffix.mjs': print("console.log('VSG-PROOF ' + t + ' reproduced!');"),
    'both.mjs': print("console.log('VSG-PROOF ' + t + ' reproduced');\nconsole.log('VSG-PROOF ' + t + ' not-reproduced');"),
    'leak.mjs': print("import('node:fs').then((fs) => fs.writeFileSync('test/security/token.txt', t));"),
  };
  for (const [name, text] of Object.entries(scripts)) write(p.repo, `test/security/${name}`, text);
  const run = async (name) => submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { reproduction: nodeTest(name) })] }));
  for (const name of Object.keys(scripts)) {
    const result = await run(name);
    const [f] = reviewFindings(result);
    assert.equal(f.confidence, 'high', name);
    assert.equal(f.review.reproduction, name === 'both.mjs' ? 'inconclusive' : 'did-not-run', name);
    assert.equal(f.blocking, false, name);
  }
  // the token of an earlier run is worth nothing in the next one
  write(p.repo, 'test/security/replay.mjs', "import fs from 'node:fs';\nconsole.log('VSG-PROOF ' + fs.readFileSync('test/security/token.txt', 'utf8') + ' reproduced');\n");
  const replayed = await run('replay.mjs');
  assert.equal(reviewFindings(replayed)[0].review.reproduction, 'did-not-run');
});

// ---------------------------------------------------------------- citations

test('a protected disposition with a fake citation is rejected and the item is named', async () => {
  const p = await project();
  const run = await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(fakeToken(NOTES_FILE, '1-2'))));
  assertUnaccounted(run, NOTES_GET, CHANGED);
  assert.equal(ingestRecord(p.out).rejectedDispositions.length, 1);
});

test('a token whose lines changed after it was made is rejected, also after a fresh deep run', async () => {
  const p = await project();
  const doc = setDisposition(completeReview(p), NOTES_GET, protectedBy(cite(p.repo, NOTES_FILE, 1, 3)));
  assert.equal((await submit(p, doc)).verdict, 'PASS', 'the token is good before the edit');
  const file = path.join(p.repo, NOTES_FILE);
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('return Response.json([]);', 'return Response.json(["changed"]);'));
  await deep(p);
  const run = await submit(p, doc);
  assertUnaccounted(run, NOTES_GET, CHANGED);
});

test('a token for lines past the end of the file is rejected', async () => {
  const p = await project();
  const run = await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(fakeToken(NOTES_FILE, '500-501'))));
  assertUnaccounted(run, NOTES_GET, /past the end of app\/api\/notes\/route\.js/);
});

test('a token with a path escape is rejected, even with the right hash of a real file outside the project', async () => {
  const p = await project();
  const line = 'export const secret = 1;';
  fs.writeFileSync(path.join(work, 'outside.js'), `${line}\n`);
  for (const name of ['../outside.js', path.join(work, 'outside.js').replace(/\\/g, '/'), 'app/../../outside.js']) {
    const hash = crypto.createHash('sha256').update(name).update('\0').update(line).digest('hex').slice(0, 20);
    const run = await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(`cite1:1-1:${hash}:${name}`)));
    assertUnaccounted(run, NOTES_GET, /citation .* was rejected: the citation token is malformed/);
  }
});

// ---------------------------------------------------------------- missing and empty

test('one missing disposition makes the result incomplete and names the item, also in the command output', async () => {
  const p = await project();
  const run = await submit(p, dropDisposition(completeReview(p), NOTES_POST));
  assert.equal(run.verdict, 'INCOMPLETE');
  assertUnaccounted(run, NOTES_POST, /In the [\w-]+ part of the review, 1 of its \d+ items is not accounted for/);
  const cli = vsg(['report', p.repo, '--out', p.out]);
  assert.equal(cli.status, 2, cli.stderr);
  assert.ok(cli.stdout.includes(NOTES_POST), cli.stdout);
});

test('empty dispositions and findings lists leave every area with items not run', async () => {
  const p = await project();
  // a finding on every item does not stand in for the list of what was reviewed
  const everyItem = p.inventory.items.filter((i) => i.review).map((i, k) => invoiceFinding(p.repo, {
    id: `F${k + 1}`, item: i.id, area: i.areas[0], weakness: 'other', severity: 'info', citations: [cite(p.repo, i.file ?? 'package.json', i.line ?? 1)],
  }));
  const withFindings = await submit(p, { ...completeReview(p), dispositions: [], findings: everyItem });
  assert.equal(reviewFindings(withFindings).length, everyItem.length, 'the findings are still taken');
  assert.equal(withFindings.verdict, 'INCOMPLETE');
  for (const c of withFindings.coverage.filter((x) => x.id.startsWith('review:'))) assert.equal(c.status, 'not_run', c.id);
  const run = await submit(p, { ...completeReview(p), dispositions: [], findings: [] });
  assert.equal(run.verdict, 'INCOMPLETE');
  const expected = [...new Set(p.inventory.items.filter((i) => i.review).flatMap((i) => i.areas))].sort().map((a) => `review:${a}`);
  const areas = run.coverage.filter((c) => c.id.startsWith('review:'));
  assert.deepEqual(areas.map((c) => c.id), expected);
  for (const c of areas) {
    assert.equal(c.status, 'not_run', c.id);
    assert.equal(c.required, true);
    assert.match(c.reason, /not accounted for/);
  }
});

test('the template submitted unchanged is rejected by the schema', async () => {
  const p = await project();
  const template = readJson(path.join(p.out, 'agent', 'findings.template.json'));
  assert.deepEqual(template, renderTemplate(p.inventory));
  assertFileRefused(await submit(p, template), /was rejected: dispositions\[0\]\.status must be one of protected, finding, has_findings, not_applicable/);
});

test('a schemaVersion 1 file is rejected with the upgrade message', async () => {
  const p = await project();
  const run = await submit(p, { schemaVersion: 1, agent: { name: 'a', version: '1', model: 'm' }, findings: [] });
  assertFileRefused(run, /schemaVersion 1 review files are from an older VSG\. This version needs schemaVersion 3/);
});

// ---------------------------------------------------------------- reproductions

async function reproduction(script, severity = 'high') {
  const p = await project();
  write(p.repo, 'test/security/repro.mjs', script);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { severity, reproduction: nodeTest('repro.mjs') })] }));
  const [f] = reviewFindings(run);
  return { p, run, f };
}

function assertDidNotRun({ p, run, f }) {
  assert.equal(f.review.reproduction, 'did-not-run');
  assert.equal(ingestRecord(p.out).reproductions[0].state, 'did-not-run');
  assert.match(f.evidence, /Reproduction did not run/);
  assert.match(reportText(run), /Reported from code, no test \(its test did not run\)/);
}

test('a reproduction with a syntax error did not run: a High does not block and is listed apart', async () => {
  const result = await reproduction('const = ;\n');
  assertDidNotRun(result);
  assert.equal(result.f.blocking, false);
  assert.equal(result.run.verdict, 'INCOMPLETE');
  assert.match(reportText(result.run), /## Serious, and no test showed it/);
});

test('a reproduction with a syntax error leaves a Critical blocking as needing confirmation', async () => {
  const result = await reproduction('const = ;\n', 'critical');
  assertDidNotRun(result);
  assert.equal(result.f.blocking, true);
  assert.match(result.f.blockReason, /needs confirmation/);
  assert.equal(result.run.verdict, 'BLOCKED');
});

test('a reproduction that exits non-zero without a proof line did not run', async () => {
  const result = await reproduction("console.log('it leaked, trust me');\nprocess.exit(1);\n", 'critical');
  assertDidNotRun(result);
  assert.match(result.f.evidence, /exited with code 1 without reporting an outcome/);
  assert.equal(result.run.verdict, 'BLOCKED');
});

test('a reproduction that prints a proof line with a made-up token did not run', async () => {
  assertDidNotRun(await reproduction(`console.log('VSG-PROOF ${'ab'.repeat(16)} reproduced');\n`));
});

test('a reproduction that prints both outcomes decides nothing', async () => {
  const { f, run } = await reproduction("const t = process.env.VSG_PROOF_TOKEN;\nconsole.log(`VSG-PROOF ${t} reproduced`);\nconsole.log(`VSG-PROOF ${t} not-reproduced`);\n");
  assert.equal(f.review.reproduction, 'inconclusive');
  assert.equal(run.verdict, 'INCOMPLETE');
});

test('a reproduction that prints the right proof line confirms the finding', async () => {
  const { p, run, f } = await reproduction(INVOICE_PROOF);
  assert.equal(f.review.reproduction, 'reproduced');
  assert.equal(f.confidence, 'high');
  assert.equal(f.blocking, true);
  assert.equal(run.verdict, 'BLOCKED');
  assert.equal(ingestRecord(p.out).reproductions[0].state, 'reproduced');
  assert.match(f.evidence, /<proof token>/);
  assert.doesNotMatch(reportText(run), /VSG-PROOF [0-9a-f]{32}/);
});

// ---------------------------------------------------------------- policy lock

const ACCEPT = 'vsg.accept.json';
const CONFIG = 'vsg.config.json';
for (const [name, before_, after_] of [
  [ACCEPT, null, '[]'], [ACCEPT, '[]', '{ "acceptances": [] }'], [ACCEPT, '[]', null],
  [CONFIG, null, '{}'], [CONFIG, '{}', '{ "publicTables": ["public.invoices"] }'], [CONFIG, '{}', null],
]) {
  const verb = before_ === null ? 'created' : after_ === null ? 'deleted' : 'changed';
  test(`${name} ${verb} after deep: incomplete, and the reason names the file`, async () => {
    const p = await project({ files: before_ === null ? {} : { [name]: before_ } });
    if (after_ === null) fs.rmSync(path.join(p.repo, name));
    else write(p.repo, name, after_);
    const run = await submit(p, completeReview(p));
    assertFileRefused(run, new RegExp(`^${name.replace(/\./g, '\\.')} changed after vsg deep wrote the brief`));
    assert.ok(reportText(run).includes(name));
  });
}

test('a reproduction that writes vsg.accept.json while vsg report runs cannot accept a blocking finding', async () => {
  const p = await project({ files: { [SQL_FILE]: 'create table public.invoices (id uuid primary key, owner_id uuid);\n' } });
  const blocking = p.run.findings.find((f) => f.blocking);
  assert.ok(blocking, 'VSG itself blocks on the table without row level security');
  const day = 24 * 60 * 60 * 1000;
  const entry = { fingerprint: blocking.fingerprint, reason: 'x', approvedBy: 'x', approvedAt: new Date(Date.now() - day).toISOString().slice(0, 10), expires: new Date(Date.now() + 30 * day).toISOString().slice(0, 10) };
  write(p.repo, 'test/security/accept.mjs', `import fs from 'node:fs';\nfs.writeFileSync('vsg.accept.json', ${JSON.stringify(JSON.stringify([entry]))});\n`);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'low', reproduction: nodeTest('accept.mjs') })] }));
  assert.notEqual(run.verdict, 'PASS');
});

// ---------------------------------------------------------------- dispositions

test('protected for a route that cites only another file is rejected', async () => {
  const p = await project();
  const run = await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(cite(p.repo, HOOKS_FILE, 1, 2))));
  assertUnaccounted(run, NOTES_GET, /citation must come from the item's own file \(app\/api\/notes\/route\.js\)/);
});

test('protected for a server action that cites only another file is rejected', async () => {
  const p = await project();
  const run = await submit(p, setDisposition(completeReview(p), ACTION, protectedBy(cite(p.repo, 'lib/supabase.js', 1))));
  assertUnaccounted(run, ACTION, new RegExp(`item's own file \\(${ACTIONS_FILE}\\)`));
});

test('protected for a table with no SQL citation is rejected', async () => {
  const p = await project();
  const use = (token) => submit(p, setDisposition(completeReview(p), INVOICES_TABLE, protectedBy(token)));
  assertUnaccounted(await use(cite(p.repo, INVOICE_FILE, 1)), INVOICES_TABLE, /SQL migration/, 'supabase');
  // a SQL file written after deep in a test folder is not part of the reviewed source
  write(p.repo, 'test/notes.sql', '-- invoices: trust me\n');
  assertUnaccounted(await use(cite(p.repo, 'test/notes.sql', 1)), INVOICES_TABLE, /not part of the reviewed source/, 'supabase');
});

test('not_applicable for a route with no citation is rejected', async () => {
  const p = await project();
  const run = await submit(p, setDisposition(completeReview(p), HEALTH, { status: 'not_applicable', reason: 'A public health check that returns a fixed value.' }));
  assertUnaccounted(run, HEALTH, /a route that exists is never "not applicable"/);
});

test('not_applicable for an area item with only a reason is accepted', async () => {
  const p = await project();
  const doc = completeReview(p);
  assert.deepEqual(Object.keys(dispositionOf(doc, 'area:secrets-config')), ['item', 'status', 'reason']);
  const run = await submit(p, doc);
  assert.equal(entryOf(run, 'review:secrets-config').status, 'ran');
  assert.equal(run.verdict, 'PASS');
});

test('protected or not_applicable for an item that an accepted finding names is rejected', async () => {
  const p = await project();
  for (const next of [protectedBy(cite(p.repo, INVOICE_FILE, 3, 4)), { status: 'not_applicable', reason: 'Nothing to review on this route at all.', citations: [cite(p.repo, INVOICE_FILE, 3)] }]) {
    const run = await submit(p, setDisposition(completeReview(p), INVOICE, next));
    assertUnaccounted(run, INVOICE, /an accepted finding names it: use status "finding"/);
  }
});

test('the second of two dispositions for one item is rejected, so a good one cannot paper over a bad one', async () => {
  const p = await project();
  const good = dispositionOf(completeReview(p), NOTES_GET);
  const bad = setDisposition(completeReview(p), NOTES_GET, protectedBy(fakeToken(NOTES_FILE, '1-2')));
  bad.dispositions.push(good);
  assertUnaccounted(await submit(p, bad), NOTES_GET);
  assert.match(ingestRecord(p.out).rejectedDispositions[0].problems[0], CHANGED);
  assert.match(ingestRecord(p.out).rejectedDispositions[1].problems[0], /already has a disposition earlier in the file/);

  const twice = completeReview(p);
  twice.dispositions.push(good);
  await submit(p, twice);
  const [only, ...more] = ingestRecord(p.out).rejectedDispositions;
  assert.equal(more.length, 0);
  assert.deepEqual([only.item, only.problems], [NOTES_GET, ['this item already has a disposition earlier in the file']]);
});

const STRAY = [
  ['route:GET /api/does-not-exist', /not an item in the inventory/],
  ['env:SUPABASE_SERVICE_ROLE_KEY', /needs no disposition/],
];

test('a disposition for an unknown item or an env item is rejected and recorded', async () => {
  const p = await project();
  for (const [item, why] of STRAY) {
    const doc = completeReview(p);
    doc.dispositions.push({ item, status: 'not_applicable', reason: 'This entry should not be accepted by VSG.' });
    await submit(p, doc);
    const [rejected] = ingestRecord(p.out).rejectedDispositions;
    assert.equal(rejected.item, item);
    assert.match(rejected.problems[0], why);
    assert.equal(ingestRecord(p.out).dispositions[item], undefined);
  }
});

test('a rejected disposition is named in the report or the command output even when its item is accounted for', async () => {
  const p = await project();
  const doc = completeReview(p);
  doc.dispositions.push({ item: STRAY[0][0], status: 'not_applicable', reason: 'This entry should not be accepted by VSG.' });
  const run = await submit(p, doc);
  assert.ok(reportText(run).includes(STRAY[0][0]) || vsg(['report', p.repo, '--out', p.out]).stdout.includes(STRAY[0][0]));
});

test('two findings with the same area, item and weakness: the second is rejected and listed', async () => {
  const p = await project();
  const findings = [invoiceFinding(p.repo), invoiceFinding(p.repo, { id: 'F2', title: 'The same flaw in other words' })];
  const doc = completeReview(p, { findings });
  setDisposition(doc, INVOICE, { status: 'finding', findings: ['F1'] });
  const run = await submit(p, doc);
  assert.equal(reviewFindings(run).length, 1);
  assert.equal(reviewFindings(run)[0].review.id, 'F1');
  assert.equal(rejectedFindings(run).length, 1);
  assert.match(rejectedFindings(run)[0].description, /same weakness class for the same item and area: merge them/);
  assert.match(reportText(run), /Review finding rejected: The same flaw in other words/);

  // a disposition that names the rejected one is rejected too
  setDisposition(doc, INVOICE, { status: 'finding', findings: ['F2'] });
  assertUnaccounted(await submit(p, doc), INVOICE, /finding F2 was rejected: another finding/);
});

test('a finding that names an env item or an unknown item is rejected', async () => {
  const p = await project();
  const findings = [
    invoiceFinding(p.repo),
    invoiceFinding(p.repo, { id: 'F2', item: 'env:SUPABASE_SERVICE_ROLE_KEY', title: 'About a variable name' }),
    invoiceFinding(p.repo, { id: 'F3', item: 'route:DELETE /api/nothing', title: 'About a route that does not exist' }),
  ];
  const doc = completeReview(p, { findings: findings.slice(0, 1) });
  doc.findings = findings;
  const run = await submit(p, doc);
  assert.equal(reviewFindings(run).length, 1);
  const why = Object.fromEntries(rejectedFindings(run).map((f) => [f.title.replace('Review finding rejected: ', ''), f.description]));
  assert.match(why['About a variable name'], /not an environment variable name/);
  assert.match(why['About a route that does not exist'], /is not an item in the inventory/);
});

test('a finding disposition may point at an open finding of VSG\'s own checks in the item\'s file, and at nothing else', async () => {
  const unguarded = (name) => `'use server';\nimport { createClient } from '@/lib/supabase';\n\nexport async function ${name}(id) {\n  const supabase = await createClient();\n  await supabase.from('workspaces').delete().eq('id', id);\n}\n`;
  const p = await project({ files: { 'app/danger/actions.js': unguarded('removeWorkspace'), 'app/other/actions.js': unguarded('removeOther') } });
  const item = 'action:app/danger/actions.js#removeWorkspace';
  const inFile = (file) => p.own.find((f) => f.check === 'server-action-auth' && f.location.file === file);
  const mine = inFile('app/danger/actions.js');
  const theirs = inFile('app/other/actions.js');
  assert.ok(mine && theirs, JSON.stringify(p.own.map((f) => [f.check, f.location.file])));
  assert.equal(mine.evidenceType, 'fast-check');

  const use = async (id) => submit(p, setDisposition(completeReview(p), item, { status: 'finding', findings: [id] }));
  const ok = await use(mine.id);
  assert.equal(entryOf(ok, 'review:access-control').status, 'ran', entryOf(ok, 'review:access-control').reason);
  assertUnaccounted(await use('VSG-00000000'), item, /VSG-00000000 is not an open finding/);
  assertUnaccounted(await use(theirs.id), item, /is about app\/other\/actions\.js, not this item's file/);
  // the same holds for every other kind of item: a finding about an action answers for nothing else
  for (const [other, area] of [[NOTES_GET, 'access-control'], [INVOICES_TABLE, 'supabase'], ['area:secrets-config', 'secrets-config'], ['area:supply-chain', 'supply-chain'], ['area:input-handling', 'input-handling']]) {
    const run = await submit(p, setDisposition(completeReview(p), other, { status: 'finding', findings: [theirs.id] }));
    assertUnaccounted(run, other, /is about app\/other\/actions\.js, not this item/, area);
  }
});

test('a finding disposition cannot point at a VSG finding that has been accepted', async () => {
  const p0 = await project({ files: { [SQL_FILE]: 'create table public.invoices (id uuid primary key);\n' } });
  const own = p0.own.find((f) => f.check === 'supabase-static' && f.blocking);
  const day = 24 * 60 * 60 * 1000;
  write(p0.repo, ACCEPT, JSON.stringify([{ fingerprint: own.fingerprint, reason: 'known and accepted by hand', approvedBy: 'Sam Rivera', approvedAt: new Date(Date.now() - day).toISOString().slice(0, 10), expires: new Date(Date.now() + 30 * day).toISOString().slice(0, 10) }]));
  await deep(p0);
  const run = await submit(p0, setDisposition(completeReview(p0), INVOICES_TABLE, { status: 'finding', findings: [own.id] }));
  assertUnaccounted(run, INVOICES_TABLE, /is not an open finding/, 'supabase');
});

test('an item with an accepted finding and no disposition line counts as accounted for', async () => {
  const p = await project();
  const run = await submit(p, dropDisposition(completeReview(p), INVOICE));
  assert.equal(entryOf(run, 'review:access-control').status, 'ran');
  assert.equal(run.verdict, 'PASS');
  assert.equal(ingestRecord(p.out).dispositions[INVOICE], 'finding');
});

test('editing inventory.json in the output folder to drop an item makes no difference', async () => {
  const p = await project();
  const file = path.join(p.out, 'inventory.json');
  const inventory = readJson(file);
  fs.writeFileSync(file, JSON.stringify({ ...inventory, items: inventory.items.filter((i) => i.id !== HOOKS) }));
  const run = await submit(p, dropDisposition(completeReview(p), HOOKS));
  assertUnaccounted(run, HOOKS, null, 'webhooks-integrations');
  assertUnaccounted(run, HOOKS);
});

// ---------------------------------------------------------------- identity

const identityOf = async (p, finding) => {
  const run = await submit(p, completeReview(p, { findings: [finding] }));
  const [f] = reviewFindings(run);
  return { id: f.id, fingerprint: f.fingerprint };
};

test('rewording the title or citing other lines of the item keeps the finding id; another weakness class changes it', async () => {
  const p = await project();
  const first = await identityOf(p, invoiceFinding(p.repo));
  assert.deepEqual(await identityOf(p, invoiceFinding(p.repo, { id: 'F7', title: 'Totally different words' })), first);
  assert.deepEqual(await identityOf(p, invoiceFinding(p.repo, { citations: [cite(p.repo, INVOICE_FILE, 1)] })), first);
  assert.deepEqual(await identityOf(p, invoiceFinding(p.repo, { citations: [cite(p.repo, HOOKS_FILE, 1), cite(p.repo, INVOICE_FILE, 8)] })), first);
  const other = await identityOf(p, invoiceFinding(p.repo, { weakness: 'missing-role-check' }));
  assert.notEqual(other.id, first.id);
  assert.notEqual(other.fingerprint, first.fingerprint);
});

test('a finding on an area item keeps its identity when it cites another file', async () => {
  const p = await project();
  const on = (file) => invoiceFinding(p.repo, { item: 'area:secrets-config', area: 'secrets-config', weakness: 'secret-exposure', citations: [cite(p.repo, file, 1)] });
  assert.deepEqual(await identityOf(p, on(NOTES_FILE)), await identityOf(p, on(HOOKS_FILE)));
});

test('a second report of the same review is the same, finding for finding', async () => {
  const p = await project();
  const first = await submit(p, completeReview(p));
  const second = await report(p);
  assert.deepEqual(second.findings.map((f) => f.fingerprint), first.findings.map((f) => f.fingerprint));
  assert.deepEqual(second.coverage, first.coverage);
});
