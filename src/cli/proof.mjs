// `vsg proof [id]`: runs the tests of the last review again and says in plain words whether each flaw shows. It sets what the tests need
// (the helper, the limits, no way out to the network) and changes neither the result nor the project.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { findingsPath, reproduce } from '../agent/ingest.mjs';
import { withProofs } from '../agent/proof-store.mjs';
import { UsageError } from '../core/errors.mjs';
import { byHand } from '../core/report.mjs';
import { cleanLine } from '../core/findings.mjs';
import { runProcess } from '../core/runner.mjs';
import { OFFLINE_NO_EFFECT } from './parse.mjs';

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const hashOf = (file) => { try { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex').slice(0, 32); } catch { return null; } };

/** Every problem of the last result that has a test, or holds the release back without one: [{ id, assistantId, title, names, tests: [{ command, testFile, drives, files }], hand: null | { why, steps } }]. */
export function proofsOf(out) {
  const result = readJson(path.join(out, 'findings.json'));
  const written = new Map((readJson(findingsPath(out))?.findings ?? []).filter((f) => f?.id).map((f) => [f.id, f]));
  return (Array.isArray(result?.findings) ? result.findings : []).filter((f) => (f?.check === 'agent-review' && f.review) || (f?.blocking && f.status !== 'accepted' && !f.sameAs && byHand(f))).map((f) => {
    if (!f.review) return { id: f.id, title: cleanLine(f.title), names: [f.id], tests: [], hand: byHand(f) };
    const own = written.get(f.review.id)?.reproduction;
    const all = [f.review.test ?? (own?.type === 'test' ? own : null), ...(f.review.sameProblem ?? []).map((x) => x.test ?? null)].filter((t) => typeof t?.command === 'string');
    const tests = [...new Map(all.map((t) => [t.command, { command: t.command, testFile: t.testFile, drives: t.drives ?? (own?.command === t.command ? own.drives : f.review.evidence), files: t.files }])).values()];
    return { id: f.id, assistantId: f.review.id, title: cleanLine(f.title), names: [f.id, f.review.id, f.sameAs, ...(f.alsoFoundBy ?? []).map((x) => x.id)].filter(Boolean), tests, hand: f.status === 'accepted' || f.sameAs ? null : byHand(f) };
  });
}

const SAYS = {
  reproduced: 'The flaw shows.', 'shown-on-copy': 'The flaw shows on a copy your assistant wrote, not on your app itself.', 'not-reproduced': 'The flaw did not show in this run.',
};
/** What the test itself said beside its outcome. */
const detailOf = (tail) => { const lines = String(tail ?? '').split('\n').map((l) => l.replace(/^# /, '').trim()); const at = lines.findIndex((l) => /^VSG-PROOF <proof token> /.test(l)); return at < 0 ? '' : cleanLine(lines[at + 1] ?? '').slice(0, 300); };

async function runOne(repo, proof) {
  let best = null;
  for (const t of proof.tests) {
    const res = await reproduce({ reproduction: { type: 'test', command: t.command, ...(t.drives === 'stand_in' ? { drives: 'stand_in' } : {}) } }, { runProcess, repo, budget: { left: 1 } });
    const changed = Object.entries(t.files ?? {}).some(([rel, hash]) => hashOf(path.join(repo, rel)) !== hash);
    const seen = { state: res.state, command: t.command, testFile: t.testFile, reason: res.reason, detail: detailOf(res.tail), ...(changed ? { changed } : {}) };
    if (res.state === 'reproduced') return seen;
    // one place that could not be tested weighs more than another that shows nothing
    if (!best || (best.state === 'not-reproduced' && seen.state !== 'not-reproduced')) best = seen;
  }
  return best;
}

export default {
  name: 'proof',
  summary: 'Run the proof tests of the last review and see whether a flaw shows',
  usage: '[id]',
  maxPositionals: 1,
  purpose: 'Runs the test behind one problem of the last vsg review, or all of them when no id is given, and says whether the flaw shows. For a problem that holds the release back and has no test, it says why there is none and how to see the problem by hand. Run it before and after a repair. The tests run on this computer only, with a time limit and without a way to the network. It changes no result: to have a repair confirmed, run vsg review again with --compare. Exit code here: 1 when a flaw shows, 0 when none does, 2 when a test could not say.',
  options: [
    { flag: '--repo', type: 'string', arg: 'dir', help: 'The project folder (default: the current folder)' },
    { flag: '--out', type: 'string', arg: 'dir', help: 'The output folder of the review (default: .vsg in the project folder)' },
    OFFLINE_NO_EFFECT,
  ],
  examples: ['vsg proof', 'vsg proof VSG-1a2b3c4d', 'vsg proof VSG-1a2b3c4d --repo ../my-app'],
  async run({ flags, positionals }, io) {
    const repo = path.resolve(io.cwd, flags.repo ?? '.');
    if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`"${repo}" is not a directory. Run vsg proof in the project folder, or pass --repo.`);
    const out = flags.out ? path.resolve(io.cwd, flags.out) : path.join(repo, '.vsg');
    if (!fs.existsSync(path.join(out, 'findings.json'))) throw new UsageError(`There is no result in ${out}. Run vsg proof in the project folder, after vsg review.`);
    const all = proofsOf(out);
    const wanted = positionals[0];
    const same = (a) => a.toLowerCase() === wanted.toLowerCase();
    const chosen = wanted ? all.filter((p) => p.names.some(same)) : all.filter((p) => p.tests.length || p.hand);
    if (wanted && !chosen.length) throw new UsageError(`The last result has no problem with the id ${cleanLine(wanted)} that a test or a look by hand could show. Run vsg proof without an id to see every one.`);
    const say = flags.json ? () => {} : io.stdout;
    const done = [];
    await withProofs({ repo, out }, async () => {
      for (const p of chosen) {
        if (!flags.json && p.tests.length) io.stderr(`Running the test for ${p.id}`);
        const res = p.tests.length ? await runOne(repo, p) : { state: 'no-test', reason: p.hand?.why ?? 'It was reported from reading the code, so look at the lines the report names.' };
        done.push({ id: p.id, title: p.title, ...res, ...(p.hand ? { byHand: p.hand.steps } : {}) });
        say(`${p.id}: ${p.title}`);
        say(`  ${SAYS[res.state] ?? `${res.state === 'no-test' ? 'There is no test.' : 'The test could not say.'} ${cleanLine(res.reason)}`}${res.detail ? ` The test says: ${res.detail}` : ''}`);
        if (p.hand && res.state !== 'reproduced') say(`  See it by hand: ${cleanLine(p.hand.steps)}`);
        if (res.changed) say('  The test file is not the one of the review any more, so this answer is about the changed test.');
        say('');
      }
    });
    const showing = done.filter((d) => d.state === 'reproduced' || d.state === 'shown-on-copy').length;
    const quiet = done.filter((d) => d.state === 'not-reproduced').length;
    const untested = done.filter((d) => d.state === 'no-test').length;
    const code = showing ? 1 : quiet && quiet === done.length - (wanted ? 0 : untested) ? 0 : 2;
    if (flags.json) { io.stdout(JSON.stringify({ proofs: done, showing, exitCode: code })); return code; }
    if (!done.length) { say('The last result has no proof tests. Its problems were reported from reading the code.'); return code; }
    const tested = done.length - untested;
    if (done.length > 1) say(`${tested ? `${showing} of ${tested} tests show their flaw.` : 'There are no tests to run.'}${tested - showing - quiet ? ` ${tested - showing - quiet} could not say.` : ''}${untested ? ` ${untested} ${untested === 1 ? 'problem has' : 'problems have'} no test, and ${untested === 1 ? 'is' : 'are'} to be seen by hand.` : ''}`);
    if (quiet) say('A test that shows nothing means that the flaw is repaired, or that the test does not fit any more. To have a repair confirmed, run vsg review --compare .vsg.');
    return code;
  },
};
