// `vsg rules`: the owner says how the app is meant to work. Shows the rules the last review went by, asks about the ones VSG guessed, and
// works the result out again with the answers. It starts no assistant and reviews no code. Only a person at a terminal can answer.
import fs from 'node:fs';
import path from 'node:path';
import { findingsPath, policyHashes, readReviewMeta, relockRules, reviewIdentityError } from '../agent/ingest.mjs';
import { askOwner, ownerWords, questionsFor, readOwnerRules, resolveRule, RULES_FILE } from '../agent/rules.mjs';
import { UsageError } from '../core/errors.mjs';
import { cleanLine } from '../core/findings.mjs';
import { needsDecision } from '../core/gate.mjs';
import { terminalAsker } from './ask.mjs';
import { OFFLINE_NO_EFFECT } from './parse.mjs';
import report from './report.mjs';
import { reviewCommand } from './run-common.mjs';

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const FROM = { documented: 'your app says so', inferred: 'a guess', unknown: 'a guess, the code points both ways' };

export default {
  name: 'rules',
  summary: 'Tell VSG how your app is meant to work: what is paid, who may see or change what',
  usage: '[path]',
  maxPositionals: 1,
  purpose: `Shows the rules the last vsg review went by and asks you about the ones VSG had to guess, up to eight at a time. Your answers are saved in ${RULES_FILE} in the project, used by every later review, and the result of the last review is worked out again with them. Nothing is reviewed again and no assistant is started. Without a person at the terminal it only prints the rules.`,
  options: [{ flag: '--out', type: 'string', arg: 'dir', help: 'Output directory of the review (default: <path>/.vsg)' }, OFFLINE_NO_EFFECT],
  examples: ['vsg rules', 'vsg rules ../my-app'],
  async run({ flags, positionals }, io) {
    const repo = path.resolve(io.cwd, positionals[0] ?? '.');
    if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`"${repo}" is not a directory. Pass the repository path.`);
    const out = flags.out ? path.resolve(io.cwd, flags.out) : path.join(repo, '.vsg');
    const owner = readOwnerRules(repo);
    const rules = (readJson(findingsPath(out))?.rules ?? []).filter((r) => typeof r?.id === 'string' && typeof r.statement === 'string');
    const now = rules.map((r) => resolveRule(r.id, rules, owner.rules)).filter((r) => r && r.provenance !== 'owner_recorded' && !r.outdated);
    if (flags.json) { io.stdout(JSON.stringify({ file: RULES_FILE, owner: owner.rules, assumed: now, problems: owner.problems })); return 0; }
    for (const p of owner.problems) io.stdout(`Note: ${cleanLine(p)}.`);
    if (!owner.rules.length && !rules.length) { io.stdout('There are no rules yet. Run vsg review first: it works out the rules of your app and asks you about the ones it has to guess.'); return 0; }
    if (owner.rules.length) { io.stdout(`What you said (${RULES_FILE}):`); for (const r of owner.rules) io.stdout(`  ${r.id}: ${cleanLine(ownerWords(r))}`); }
    if (now.length) { io.stdout('What VSG went by in the last review:'); for (const r of now) io.stdout(`  ${cleanLine(r.statement)} (${FROM[r.provenance]})`); }

    const ask = terminalAsker(io);
    if (!ask) { io.stdout('To answer, run vsg rules yourself in a terminal.'); return 0; }
    const meta = readReviewMeta(out);
    let changed = false;
    // the file was changed by hand after the review started: only the owner may do that
    if (meta?.policy && (meta.policy[RULES_FILE] ?? null) !== policyHashes(repo)[RULES_FILE]) {
      const said = await ask(`${RULES_FILE} was changed since the review started. Are the answers above yours? Type yes to keep them: `);
      if (!/^\s*y(?:es)?\s*$/i.test(said ?? '')) { io.stdout(`Nothing was changed. If you did not write those answers, undo the change to ${RULES_FILE}.`); return 2; }
      relockRules(out, repo);
      changed = true;
    }
    const waiting = (readJson(path.join(out, 'findings.json'))?.findings ?? []).filter(needsDecision).map((f) => f.review?.rule?.id);
    const questions = questionsFor(rules, owner.rules, { first: waiting });
    if (questions.length) {
      const told = await askOwner({ repo, questions, ask, say: (l) => io.stdout(l) });
      if (told.answered) { relockRules(out, repo); changed = true; }
    } else io.stdout(`VSG has nothing to ask you. To change an answer, edit ${RULES_FILE} and run vsg rules again.`);
    if (!changed) return 0;
    const problem = meta ? reviewIdentityError({ repo, out }) : 'none';
    if (problem) { io.stdout(`Your answers are saved in ${RULES_FILE}. The project changed since the last review, so run vsg review to use them.`); return 0; }
    io.stdout('');
    return report.run({ flags: { out }, positionals: [repo] }, io, { byReview: true, review: reviewCommand(positionals, flags) });
  },
};
