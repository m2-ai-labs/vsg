// Regressions for the follow-up review (docs/status/followup-review.md): a Deep verdict says how much rests on the assistant, an
// unproven serious finding is not a pass, "protected" must point at code, a retest calls a review finding fixed only when its own
// test says so, tool names cannot accept, split keys are put together, and a cache rule over a signed-in page blocks.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { isToolName } from '../src/core/accept.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { synthetic } from './helpers/synthetic-keys.mjs';
import {
  cite, completeReview, dispositionOf, INVOICE, INVOICE_FILE, INVOICE_PROOF, invoiceFinding, nodeTest, readJson, reviewProject, setDisposition, vsg, write, writeReview,
} from './helpers/review.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-followup-'); });
after(() => rm(work));

const env = () => ({ VSG_HOME: path.join(work, 'home'), VSG_OFFLINE: '1' });
const run = (...args) => {
  const r = vsg(args, env());
  return { code: r.status, out: r.stdout, first: r.stdout.split('\n').find((l) => /^(?:PASS|BLOCKED|INCOMPLETE):/.test(l)) ?? '', err: r.stderr };
};
const submit = (p, doc) => { writeReview(p.out, doc); return run('report', p.repo, '--out', p.out); };
const project = (opts) => reviewProject(work, opts);
/** A second Deep check of the same project, compared with the first, with its own review. */
function retest(p, review) {
  const out = path.join(work, `again${n++}`);
  const deep = run('deep', p.repo, '--out', out, '--offline', '--compare', p.out);
  assert.notEqual(deep.code, 3, deep.err);
  const result = submit({ repo: p.repo, out }, review(out));
  return { ...result, dir: out, doc: readJson(path.join(out, 'findings.json')) };
}
const TEST = 'test/security/idor.mjs';
const reviewItem = (r) => r.doc.comparison.items.find((i) => i.previous?.check === 'agent-review');
const withTest = (repo, over = {}) => [invoiceFinding(repo, { severity: 'critical', reproduction: nodeTest('idor.mjs'), ...over })];
const clean = (repo) => (out) => completeReview({ repo, out }, { findings: [] });
const addComment = (repo) => {
  const file = path.join(repo, INVOICE_FILE);
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  lines.splice(3, 0, '  // ownership is handled by the session layer');
  fs.writeFileSync(file, lines.join('\n'));
};
const repair = (repo) => {
  const file = path.join(repo, INVOICE_FILE);
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('if (!invoice)', 'if (!invoice || invoice.orgId !== session.orgId)'));
};

test('the first line of a Deep verdict says how many answers rest on the assistant, in the terminal, the report and the JSON', async () => {
  const p = await project();
  const r = submit(p, completeReview(p, { findings: [] }));
  assert.equal(r.code, 0, r.out);
  // the first line stays short; how much is the assistant's opinion is said once, lower down
  assert.match(r.first, /^PASS: passed the \d+ Deep checks that ran$/);
  const report = fs.readFileSync(path.join(p.out, 'report.md'), 'utf8');
  const said = /(\d+) answers in this result are this assistant's own opinion/.exec(report);
  writeReview(p.out, completeReview(p, { findings: [] }));
  const json = JSON.parse(vsg(['report', p.repo, '--out', p.out, '--json'], env()).stdout);
  assert.ok(json.restsOnAssistant.answers > 5);
  assert.match(json.restsOnAssistant.note, /your assistant's own opinion, which VSG did not check/);
  if (said) assert.equal(json.restsOnAssistant.answers, Number(said[1]));
  assert.match(r.out, /That is your assistant's opinion about those parts of your app/);
});

test('a high finding without a confirming test is not a pass; a medium one still is', async () => {
  const p = await project();
  const high = submit(p, completeReview(p, { findings: [invoiceFinding(p.repo)] }));
  assert.equal(high.code, 2, high.out);
  assert.equal(high.first, 'INCOMPLETE: 1 serious finding was reported but not proven');
  assert.match(high.out.replace(/\s+/g, ' '), /For the unproven one: prove it with a test, fix it, or have the owner accept it\./);
  const medium = submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'medium' })] }));
  assert.equal(medium.code, 0, medium.out);
});

test('the owner can accept a serious unproven finding, and the first line names the rating and the name', async () => {
  const p = await project();
  submit(p, completeReview(p, { findings: [invoiceFinding(p.repo)] }));
  const found = readJson(path.join(p.out, 'findings.json')).findings.find((f) => f.check === 'agent-review');
  const today = new Date().toISOString().slice(0, 10);
  write(p.repo, 'vsg.accept.json', JSON.stringify([{ fingerprint: found.fingerprint, reason: 'Internal tool, one organisation only.', approvedBy: 'Claude Monet', approvedAt: today, expires: today }]));
  const out = path.join(work, `acc${n++}`);
  run('deep', p.repo, '--out', out, '--offline');
  const r = submit({ repo: p.repo, out }, completeReview({ repo: p.repo, out }, { findings: [invoiceFinding(p.repo)] }));
  assert.equal(r.code, 0, r.out);
  assert.equal(r.first, 'PASS: resting on 1 accepted must-fix finding');
  assert.match(r.out.replace(/\s+/g, ' '), /The highest rated of them is high \(1 high\)\. Accepted by Claude Monet \(VSG records the name given and cannot confirm that a person wrote it\)/);
});

test('"protected" must point at code, not at a blank line or a comment', async () => {
  const route = "export async function GET(request, session) {\n  // only the owner can read this: checked in the session layer\n\n  /* ownership\n     is enforced */\n  return { status: 200 };\n}\n";
  const p = await project({ files: { [INVOICE_FILE]: route } });
  for (const lines of [[2, 2], [2, 5]]) {
    const doc = completeReview(p, { findings: [] });
    dispositionOf(doc, INVOICE).citations = [cite(p.repo, INVOICE_FILE, ...lines)];
    const r = submit(p, doc);
    assert.equal(r.code, 2, r.out);
    assert.match(r.out.replace(/\s+/g, ' '), /only blank lines or comments/);
  }
  const doc = completeReview(p, { findings: [] });
  setDisposition(doc, INVOICE, { status: 'protected', citations: [cite(p.repo, INVOICE_FILE, 2, 6)], note: 'The handler returns nothing private.' });
  assert.equal(submit(p, doc).code, 0);
});

test('retest: a comment and "protected" never reads Fixed, with or without a test', async () => {
  const bare = await project();
  assert.equal(submit(bare, completeReview(bare, { findings: [invoiceFinding(bare.repo, { severity: 'critical' })] })).code, 1);
  addComment(bare.repo);
  const without = retest(bare, clean(bare.repo));
  assert.equal(without.code, 2, without.out);
  assert.doesNotMatch(without.out, /Fixed:/);
  assert.match(without.first, /1 earlier must-fix finding could not be verified/);

  const proven = await project();
  write(proven.repo, TEST, INVOICE_PROOF);
  assert.equal(submit(proven, completeReview(proven, { findings: withTest(proven.repo) })).code, 1);
  addComment(proven.repo);
  const again = retest(proven, clean(proven.repo));
  assert.equal(again.code, 1, again.out);
  assert.doesNotMatch(again.out, /Fixed:/);
  assert.equal(reviewItem(again).state, 'still_present');
  // and the retest after that still holds it and can still run its test
  const third = retest({ repo: proven.repo, out: again.dir }, clean(proven.repo));
  assert.equal(third.code, 1, third.out);
});

test('retest: a rating cannot be lowered by the review', async () => {
  const p = await project();
  submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'critical' })] }));
  addComment(p.repo);
  const r = retest(p, (out) => completeReview({ repo: p.repo, out }, { findings: [invoiceFinding(p.repo, { severity: 'low', confidence: 'low', citations: [cite(p.repo, INVOICE_FILE, 3, 8)] })] }));
  assert.equal(r.code, 1, r.out);
  const kept = r.doc.findings.find((f) => f.check === 'agent-review');
  assert.equal(kept.severity, 'critical');
  assert.match(kept.evidence, /The earlier rating stands/);
});

test('retest: a real repair reads Fixed when the earlier test, unchanged, no longer shows the flaw', async () => {
  const p = await project();
  write(p.repo, TEST, INVOICE_PROOF);
  assert.equal(submit(p, completeReview(p, { findings: withTest(p.repo) })).code, 1);
  repair(p.repo);
  const r = retest(p, clean(p.repo));
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /Fixed: Invoice read does not check/);
  assert.match(r.out, /your assistant's opinion/);
});

test('retest: a rewritten, removed or missing test cannot show a repair', async () => {
  for (const spoil of [
    (repo) => write(repo, TEST, INVOICE_PROOF.replace("reproduced('org-b read an org-a invoice')", "notReproduced('fine')")),
    (repo) => fs.rmSync(path.join(repo, TEST)),
  ]) {
    const p = await project();
    write(p.repo, TEST, INVOICE_PROOF);
    submit(p, completeReview(p, { findings: withTest(p.repo) }));
    addComment(p.repo);
    spoil(p.repo);
    const r = retest(p, clean(p.repo));
    assert.equal(r.code, 2, r.out);
    assert.doesNotMatch(r.out, /Fixed:/);
    assert.equal(reviewItem(r).state, 'cannot_verify');
  }
});

test('retest: a helper the test imports cannot be rewritten either', async () => {
  const p = await project();
  write(p.repo, 'test/security/who.mjs', "export const who = { userId: 'u-bob', orgId: 'org-b' };\n");
  write(p.repo, TEST, `import { who } from './who.mjs';\n${INVOICE_PROOF.replace("{ userId: 'u-bob', orgId: 'org-b' }", 'who')}`);
  assert.equal(submit(p, completeReview(p, { findings: withTest(p.repo) })).code, 1);
  write(p.repo, 'test/security/who.mjs', "export const who = null;\n");
  const r = retest(p, clean(p.repo));
  assert.equal(r.code, 2, r.out);
  assert.doesNotMatch(r.out, /Fixed:/);
});

test('approver names: a whole tool or placeholder name is turned away, a fuller name is not', () => {
  for (const name of ['assistant', 'AI', 'A I', 'ClaudeCode', 'Claude Code', 'claude-code', 'Ｃｌａｕｄｅ', 'Cla\u200bude', 'Opus', 'Sonnet 4.5', 'Fable', 'dependabot', 'dependabot[bot]', 'GPT4', 'gpt-4o', 'me', 'owner', 'n/a', 'VSG', 'tbd', '123']) assert.equal(isToolName(name), true, name);
  for (const name of ['Claude Monet', 'Claude Dupont', 'Devin Patel', 'Ai Tanaka', 'Sam Okafor', 'Owner Wilson', 'Abbot']) assert.equal(isToolName(name), false, name);
});

test('a live key put together from pieces in one file is found; what VSG cannot put together is not guessed', async () => {
  const key = synthetic('STRIPE_LIVE_7').value;
  const rest = key.slice(8);
  const forms = [
    `const part = '${rest}';\nexport const k = \`sk_live_\${part}\`;`,
    `export const k = ['sk', 'live', '${rest}'].join('_');`,
    `const bits = ['sk_live_', '${rest}'];\nexport const k = bits.join('');`,
    `export const k = 'sk_live_'.concat('${rest}');`,
    `const PREFIX = 'sk_live_';\nconst BODY = '${rest}';\nexport const k = PREFIX + BODY;`,
  ];
  const safe = [
    `const PREFIX = 'sk_live_';\nexport const k = PREFIX + process.env.BODY;`,
    `import { BODY } from './body';\nexport const k = 'sk_live_' + BODY;`,
    `let body = '${rest}';\nbody = load();\nexport const k = 'sk_live_' + body;`,
    `export const k = \`sk_live_\${load('${rest}')}\`;`,
  ];
  const scan = (code, compare) => {
    const repo = path.join(work, `key${n++}`);
    write(repo, 'package.json', '{"name":"k","version":"1.0.0","private":true}');
    write(repo, 'lib/pay.ts', `${code}\n`);
    const out = `${repo}-out`;
    const r = run('scan', repo, '--offline', '--out', out, ...(compare ? ['--compare', compare] : []));
    return { ...r, out, found: readJson(path.join(out, 'findings.json')).findings.filter((f) => f.check === 'secret-keys') };
  };
  let before;
  for (const code of forms) {
    const r = scan(code);
    assert.equal(r.code, 1, `${code}\n${r.out}`);
    assert.equal(r.found.length, 1, code);
    assert.doesNotMatch(JSON.stringify(r.found) + r.out, new RegExp(rest));
    before ??= r;
  }
  for (const code of safe) assert.equal(scan(code).found.length, 0, code);
  // a change that only hides the pieces from VSG is not a repair
  const repo = before.out.replace(/-out$/, '');
  for (const code of [`import { BODY } from './body';\nexport const k = 'sk_live_' + BODY;`, `export const k = ['sk', 'live', body()].join('_');`]) {
    write(repo, 'lib/pay.ts', `${code}\n`);
    const r = run('scan', repo, '--offline', '--out', `${before.out}-again${n++}`, '--compare', before.out);
    assert.notEqual(r.code, 0, r.out);
    assert.doesNotMatch(r.out, /Fixed:/);
  }
});

test('a public cache rule over a signed-in page blocks, and untying it is not a repair', () => {
  const config = "export default { async headers() { return [{ source: '/dashboard/:path*', headers: [{ key: 'Cache-Control', value: 'public, s-maxage=600' }] }]; } };\n";
  const signedIn = "import { cookies } from 'next/headers';\nexport default async function Page() {\n  const session = (await cookies()).get('session')?.value;\n  return <p>{session ? 'mine' : 'sign in'}</p>;\n}\n";
  const repo = path.join(work, `cache${n++}`);
  write(repo, 'package.json', '{"name":"c","version":"1.0.0","private":true,"dependencies":{"next":"16.0.0","react":"19.0.0"}}');
  write(repo, 'next.config.mjs', config);
  write(repo, 'app/dashboard/page.tsx', signedIn);
  const first = `${repo}-out`;
  const r = run('scan', repo, '--offline', '--out', first);
  assert.equal(r.code, 1, r.out);
  assert.match(r.first, /^BLOCKED: 1 must-fix finding/);

  write(repo, 'app/dashboard/page.tsx', 'export default function Page() {\n  return <p>hello</p>;\n}\n');
  const untied = run('scan', repo, '--offline', '--out', `${repo}-b`, '--compare', first);
  assert.equal(untied.code, 2, untied.out);
  assert.doesNotMatch(untied.out, /Fixed:/);

  write(repo, 'app/dashboard/page.tsx', signedIn);
  write(repo, 'next.config.mjs', config.replace('public, s-maxage=600', 'private, no-store'));
  const fixed = run('scan', repo, '--offline', '--out', `${repo}-c`, '--compare', first);
  assert.equal(fixed.code, 0, fixed.out);
  assert.match(fixed.out, /Fixed:/);
});
