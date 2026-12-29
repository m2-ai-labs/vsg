// Retest of the review's own findings (docs/review-contract.md, "Retest"). A new review that says "protected", or says nothing, is
// the assistant's word. So an earlier finding can read "fixed" only when the test that confirmed it then, unchanged, is run again by
// VSG against the code as it is now and no longer shows the flaw. The earlier rating also stands: a review cannot lower it.
import { readOwnerRules, withAnswer } from './rules.mjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseSource, walk } from '../checks/_lib/js-ast.mjs';
import { cleanLine, severityRank } from '../core/findings.mjs';
import { isTestFile } from '../inventory/common.mjs';
import { tokenize } from './tokenize.mjs';

const MAX_TEST_FILES = 50;
const EXTENSIONS = ['', '.mjs', '.js', '.cjs', '.ts', '.tsx', '.jsx', '/index.mjs', '/index.js', '/index.ts'];

const relOf = (repo, abs) => {
  const rel = path.relative(repo, abs);
  return !rel || rel.startsWith('..') || path.isAbsolute(rel) ? null : rel.split(path.sep).join('/');
};
const isFile = (file) => { try { return fs.statSync(file).isFile(); } catch { return false; } };
const hashOf = (file) => { try { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex').slice(0, 32); } catch { return null; } };

/** The files a test script imports by a relative path written out in it. */
function importsOf(repo, rel) {
  let parsed = null;
  try { parsed = parseSource(fs.readFileSync(path.join(repo, rel), 'utf8'), rel); } catch { return []; }
  if (!parsed) return [];
  const sources = [];
  walk(parsed.ast, (n) => {
    const source = /^(?:ImportDeclaration|ExportNamedDeclaration|ExportAllDeclaration|ImportExpression)$/.test(n.type) ? n.source
      : n.type === 'CallExpression' && (n.callee.type === 'Import' || n.callee.name === 'require') ? n.arguments[0] : null;
    if (source?.type === 'StringLiteral' && source.value.startsWith('.')) sources.push(source.value);
    return true;
  });
  return sources.flatMap((value) => {
    const base = path.resolve(repo, path.dirname(rel), value);
    const found = EXTENSIONS.map((e) => base + e).find(isFile);
    return found ? [relOf(repo, found)].filter(Boolean) : [];
  });
}

/**
 * What a confirming test is made of: { command, testFile, direct, files: { path: hash } }. The files are the test file, every test
 * file the command names, and the test files they import. App code is left out: changing it is how a flaw gets fixed.
 * `direct` says that the command names the test file itself; without that, VSG cannot tell which file a later run would execute.
 */
export function pinTest(repo, { command, testFile }) {
  const root = path.resolve(repo);
  const test = relOf(root, path.resolve(root, testFile));
  if (!test) return null;
  const named = (tokenize(command).argv ?? []).map((a) => path.resolve(root, a)).filter(isFile).map((a) => relOf(root, a)).filter(Boolean);
  const same = (a, b) => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
  const files = {};
  const queue = [test, ...named];
  while (queue.length && Object.keys(files).length < MAX_TEST_FILES) {
    const rel = queue.shift();
    if (files[rel]) continue;
    files[rel] = hashOf(path.join(root, rel));
    queue.push(...importsOf(root, rel).filter(isTestFile));
  }
  return { command, testFile: test, direct: named.some((n) => same(n, test)), files };
}

/** Why the earlier test cannot be trusted to speak now, or null when it is the same test. */
function testProblem(repo, test) {
  if (!test || typeof test.command !== 'string' || typeof test.testFile !== 'string' || !test.files?.[test.testFile]) {
    return 'No test that VSG ran confirmed this finding in the earlier run, so nothing but your assistant\'s word says it is gone.';
  }
  if (test.direct !== true) return 'The command of the earlier test did not name its test file, so VSG cannot tell that the same test would run.';
  for (const [rel, hash] of Object.entries(test.files)) {
    const now = hashOf(path.join(repo, rel));
    if (now === null) return `The test that confirmed it can no longer be run as it was: ${cleanLine(rel)} is gone.`;
    if (now !== hash) return `The test that confirmed it was changed since the earlier run (${cleanLine(rel)}), so its answer does not count.`;
  }
  return null;
}

/** Every finding the earlier run holds open against this one: its own, and the must-fix ones it could not verify. */
const earlierReview = (previous) => {
  const listed = previous.findings.filter((f) => f.check === 'agent-review' && f.category === 'agent-finding');
  const seen = new Set(listed.map((f) => f.fingerprint));
  return [...listed, ...(previous.unresolvedMustFix ?? []).filter((f) => f?.check === 'agent-review' && f.category === 'agent-finding' && !seen.has(f.fingerprint))];
};

const CARRIED = 'VSG ran the test that confirmed this in the earlier run again, and it still shows the flaw.';

/**
 * Applies the earlier run to the findings of a run whose review was accepted. Changes `findings` in place: an earlier rating is
 * kept, and a finding whose earlier test still shows the flaw is put back when the new review leaves it out.
 * `run(command)` runs one reproduction and resolves to { state }. Returns Map fingerprint -> { state, reason }, where state is
 * 'reproduced', 'not-reproduced' or 'cannot'.
 */
export async function retestReview({ previous, findings, repo, run, note = () => {} }) {
  const results = new Map();
  const earlier = earlierReview(previous).sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  for (const p of earlier) {
    const own = findings.find((f) => f.fingerprint === p.fingerprint);
    // or the finding that this one was folded into this time
    let current = own ?? findings.find((f) => f.absorbedFingerprints?.includes(p.fingerprint));
    // a second look that showed with code that the problem cannot hold a release back is more than another opinion about its level
    if (current && severityRank(p.severity) > severityRank(current.severity) && !current.review?.holds?.fails?.length) {
      current.evidence = `The earlier run rated this ${p.severity}; your assistant now says ${current.severity}. The earlier rating stands unless the owner accepts the finding.\n${current.evidence}`;
      current.severity = p.severity;
    }
    const problem = testProblem(repo, p.review?.test);
    if (problem) { results.set(p.fingerprint, { state: 'cannot', reason: problem }); continue; }
    const outcome = await run(p.review.test.command);
    note(`earlier test for ${p.id}: ${outcome.state}`);
    // a test that rewrote itself while running says nothing
    let after = testProblem(repo, p.review.test);
    let state = after ? 'did-not-run' : outcome.state;
    // the earlier entry also answered for repeats: their tests have to stop showing the flaw too
    for (const repeat of state === 'reproduced' ? [] : p.review.sameProblem ?? []) {
      let why = null;
      if (repeat.test) {
        why = testProblem(repo, repeat.test);
        const again = why ? null : await run(repeat.test.command);
        if (again?.state === 'reproduced') { state = 'reproduced'; after = null; break; }
        if (again && again.state !== 'not-reproduced') why = 'The test of another place in the same entry did not report a result.';
      } else if (repeat.item !== p.review.item) why = `The same entry also covered ${cleanLine(repeat.item)}, which no confirming test checks. Check it by hand.`;
      if (why) { state = 'did-not-run'; after ??= why; }
    }
    if (state === 'reproduced') {
      results.set(p.fingerprint, { state, reason: CARRIED });
      if (!current) {
        current = { ...p, status: 'open', evidence: `${CARRIED} Your assistant's new review does not report it.\n${p.evidence ?? ''}`.trim() };
        delete current.blocking;
        if (p.review.rule) current.review = { ...current.review, rule: withAnswer(p.review.rule, readOwnerRules(repo).rules) };
        delete current.repairRecorded; // the test shows the flaw again: only a later change can repair it
        findings.push(current);
      }
      // the test is recorded beside what the reviewer said, and never in its place
      current.review = { ...current.review, reproduction: 'reproduced', evidence: p.review.evidence ?? current.review?.evidence ?? 'unstated', uncertain: (current.review?.uncertain ?? []).filter((c) => !c.startsWith('test-')), ...(own || !current.review?.test ? { test: p.review.test } : {}) };
    } else {
      results.set(p.fingerprint, state === 'not-reproduced'
        ? { state, reason: 'VSG ran the test that confirmed it, unchanged, and it no longer shows the flaw.' }
        : { state: 'cannot', reason: after ?? 'VSG ran the test that confirmed it in the earlier run, and it did not report a result. A test that cannot run does not show that the flaw is gone.' });
      // still reported: keep the test with the finding, so that the next retest can run it again
      if (current && !current.review?.test) current.review = { ...current.review, test: p.review.test };
    }
  }
  return results;
}
