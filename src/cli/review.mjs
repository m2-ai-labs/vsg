// `vsg review`: the whole expert review in one command. It runs what `vsg deep` runs, has the builder's own coding assistant do the
// review (src/agent/review-run.mjs), and ends with what `vsg report` prints. Without an assistant it is today's manual flow.
import fs from 'node:fs';
import path from 'node:path';
import { chooseAssistant } from '../agent/assistants.mjs';
import { briefPath, findingsPath } from '../agent/ingest.mjs';
import { refusalWords } from '../agent/judged.mjs';
import { clearPasses, lockReview, METHOD, resumeProblem, runReview, settingsPath } from '../agent/review-run.mjs';
import { UsageError } from '../core/errors.mjs';
import { cleanLine } from '../core/findings.mjs';
import { claimOutput } from '../core/lock.mjs';
import { runProcess } from '../core/runner.mjs';
import report from './report.mjs';
import { terminalAsker } from './ask.mjs';
import { createBoard } from './board.mjs';
import { RUN_OPTIONS, runMode } from './run-common.mjs';
import { proofCommand } from '../core/report.mjs';

const CHOICES = ['auto', 'claude', 'codex', 'manual'];
export const CLAUDE_NOTE = 'VSG tells Claude Code not to open .env and key files, and Claude Code refuses it for its file tools and for shell commands that name them. That is not a sealed box: a secret in a file with another name, or in your git history, can still be read.';
export const CODEX_NOTE = 'Codex can read your .env and key files during this review: VSG cannot stop that. VSG has not yet been tried with a real Codex.';
const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const wrap = (text, width = 80) => {
  const lines = [''];
  for (const word of text.split(' ')) {
    if (lines.at(-1) && lines.at(-1).length + 1 + word.length > width) lines.push(word);
    else lines[lines.length - 1] += `${lines.at(-1) ? ' ' : ''}${word}`;
  }
  return lines;
};

/**
 * An io whose output says `next(original)` as its one next step. The result is printed by the code all commands share, so its "Next:"
 * lines are caught here: they start with "Next: " and end before "Report: ".
 */
function withNext(io, next) {
  let held = null;
  return {
    ...io,
    stdout(line) {
      if (line.startsWith('{')) {
        const doc = (() => { try { return JSON.parse(line); } catch { return null; } })();
        if (typeof doc?.next === 'string') { io.stdout(JSON.stringify({ ...doc, next: next(doc.next) })); return; }
      }
      if (held === null && line.startsWith('Next: ')) { held = [line.slice(6)]; return; }
      if (held && !line.startsWith('Report: ')) { held.push(line); return; }
      if (held) {
        // an indented line is a command: it is never wrapped or joined to the words above it
        const words = held.filter((l) => !l.startsWith('  ')).join(' ').replace(/\s+/g, ' ');
        const said = [words, ...held.filter((l) => l.startsWith('  '))].join('\n');
        held = null;
        const [text, ...commands] = next(said).split('\n');
        for (const l of wrap(`Next: ${text}`)) io.stdout(l);
        for (const l of commands) io.stdout(l);
      }
      io.stdout(line);
    },
  };
}

const quoted = (p) => (/[\s"]/.test(p) ? `"${p}"` : p);

export default {
  name: 'review',
  summary: 'The whole expert review in one command, done by the coding assistant you already have',
  usage: '[path]',
  maxPositionals: 1,
  purpose: 'Runs what vsg deep runs, then starts your own coding assistant (Claude Code or Codex, already installed and signed in) as an experienced reviewer who reads the whole app, looks again for what it missed, and then answers fixed questions about your sign-in, data, money and messages. VSG knows from the assistant\'s own log what was opened, runs the tests itself, has serious claims and repairs checked by a fresh run, and prints the final result. Early on it may ask you up to eight short questions about how your app is meant to work; Enter says yes, and you can skip them. Expect half an hour to an hour for a mid-sized app; the result says how long it took and what your assistant says it cost. It uses your assistant\'s plan or credit. VSG itself calls no AI service. Your assistant can read the project and search it. It can write only proof tests, in test/vsg-proofs/ (docs/review.md lists exactly what is allowed). Without an assistant it prints how to do the review by hand.',
  options: [
    { flag: '--assistant', type: 'string', arg: 'name', help: 'auto (default: Claude Code; Codex only when Claude Code is not installed), claude, codex (can read .env and key files), or manual (start no assistant; you do the review with your own)' },
    { flag: '--model', type: 'string', arg: 'name', help: 'The model your assistant should use, passed on as you write it (default: the assistant\'s own choice)' },
    { flag: '--resume', type: 'bool', help: 'Go on with a review that was interrupted or not finished: parts that are done are kept' },
    { flag: '--thorough', type: 'bool', help: 'Two separate reviewers side by side instead of one: the widest net, for about twice the cost' },
    { flag: '--fast', type: 'bool', help: 'Leave out the fixed questions: sooner done, and it finds less' },
    { flag: '--no-questions', type: 'bool', help: 'Do not ask you about the rules of your business. VSG then goes by its own guesses and says so. It never asks when no person is at the terminal' },
    ...RUN_OPTIONS,
    { flag: '--no-validate', type: 'bool', help: 'Do not validate found credentials against their issuers' },
  ],
  examples: ['vsg review', 'vsg review ../my-app --assistant claude', 'vsg review --thorough', 'vsg review --fast', 'vsg review --resume', 'vsg review --compare .vsg', 'vsg review --assistant manual'],
  async run({ flags, positionals }, io) {
    const repo = path.resolve(io.cwd, positionals[0] ?? '.');
    const out = flags.out ? path.resolve(io.cwd, flags.out) : path.join(repo, '.vsg');
    if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`"${repo}" is not a directory. Pass the repository path.`);
    if (flags.assistant && !CHOICES.includes(flags.assistant)) throw new UsageError(`--assistant must be one of ${CHOICES.join(', ')}.`);
    if (flags.model !== undefined && !/^[\w.:@/[\]-]{1,200}$/.test(flags.model)) throw new UsageError('--model must be the name of a model, without spaces.');
    if (flags.resume && flags.thorough) throw new UsageError('--resume goes on with the review as it was started, so it takes no --thorough.');
    if (flags.resume && flags.fast) throw new UsageError('--resume goes on with the review as it was started, so it takes no --fast.');
    if (flags.thorough && flags.fast) throw new UsageError('--thorough and --fast do not go together. Choose one.');
    if (flags.resume && flags.compare) throw new UsageError('--resume goes on with the review as it was started, so it takes no --compare.');
    // the same command again, for the "Next:" line
    const again = (option) => `vsg review${positionals[0] ? ` ${quoted(positionals[0])}` : ''}${flags.out ? ` --out ${quoted(flags.out)}` : ''} ${option}`;

    const settingsFile = settingsPath(out);
    const before = flags.resume ? readJson(settingsFile) ?? {} : {};
    const choice = flags.assistant ?? (CHOICES.includes(before.assistant) ? before.assistant : 'auto');
    const thorough = flags.resume ? before.thorough === true : flags.thorough === true;
    const fast = flags.resume ? before.fast === true : flags.fast === true;
    const model = flags.model ?? (typeof before.model === 'string' ? before.model : null);
    if (flags.resume) {
      const why = resumeProblem({ repo, out });
      if (why) throw new UsageError(why);
    }

    let found = null;
    if (choice !== 'manual') {
      io.stderr('Looking for your coding assistant');
      const seen = await chooseAssistant(choice, { repo, runProcess, env: io.env });
      if (seen.start) {
        found = seen;
        io.stderr(`Using ${found.assistant.name} ${found.version}${model ? ` with model ${model}` : ''}.`);
        io.stderr(found.assistant.id === 'codex' ? CODEX_NOTE : CLAUDE_NOTE);
      } else {
        const why = seen.problems.map((p) => p.problem).join(' ');
        // somebody who asked for one assistant by name, or only has to sign in, gets that said and not another flow
        if (flags.assistant && choice !== 'auto') throw new UsageError(`${why} Or run vsg review --assistant manual to do the review by hand.`);
        if (flags.resume) throw new UsageError(`The review needs a coding assistant to go on. ${why}`);
        for (const p of seen.problems) io.stderr(p.problem);
        io.stderr('VSG goes on without starting an assistant. You can still do the review by hand.');
      }
    }

    if (!found) {
      if (flags.resume) throw new UsageError('--resume needs an assistant that VSG starts. For a review by hand, run vsg report when the review file is written.');
      const pending = `Open your coding assistant in the project folder and tell it: "Follow ${briefPath(out)}". When it has written ${findingsPath(out)}, run vsg report${positionals[0] ? ` ${quoted(positionals[0])}` : ''}${flags.out ? ` --out ${quoted(flags.out)}` : ''}.`;
      return runMode('deep', { flags: { ...flags, out }, positionals: [repo] }, io, { flags: { announce: (line) => io.stderr(line) }, pending });
    }

    claimOutput(out);
    const release = lockReview(out);
    try {
      // The result of the first stage is held back: it is shown only when the review could not add anything to it.
      const first = [];
      if (!flags.resume) {
        clearPasses(out);
        fs.writeFileSync(settingsFile, `${JSON.stringify({ method: METHOD, assistant: found.assistant.id, model, ...(thorough ? { thorough } : {}), ...(fast ? { fast } : {}) })}\n`);
        const code = await runMode('deep', { flags: { ...flags, out }, positionals: [repo] }, { ...io, stdout: (l) => first.push(l) }, { flags: { announce: (line) => io.stderr(line), reviewDriver: true } });
        const empty = readJson(path.join(out, 'findings.json'))?.checks?.some((c) => c.id === 'project' && c.status === 'not_run');
        if (empty) { for (const l of first) io.stdout(l); return code; }
      }

      const controller = new AbortController();
      const onSignal = () => { io.stderr('Stopping. The parts that are done are kept.'); controller.abort(); };
      process.once('SIGINT', onSignal);
      process.once('SIGTERM', onSignal);
      io.stderr(`${found.assistant.name} now does the review. This uses your own plan or credit and can take a while. You can stop with Ctrl+C and go on later with ${again('--resume')}.`);
      const terminal = process.stderr.isTTY === true && !io.reviewLimits && !flags.json;
      const board = createBoard({ write: terminal ? (text) => process.stderr.write(text) : null, print: (line) => io.stderr(cleanLine(line)), columns: () => process.stderr.columns || 100 });
      let res;
      try {
        res = await runReview({ repo, out, found, model, say: board.say, board, thorough, fast, signal: controller.signal, limits: io.reviewLimits, ask: flags['no-questions'] ? null : terminalAsker(io, { json: !!flags.json, signal: controller.signal }) });
      } finally {
        board.end();
        process.off('SIGINT', onSignal);
        process.off('SIGTERM', onSignal);
      }
      if (res.proofs.length) io.stderr(`${res.proofs.length} proof ${res.proofs.length === 1 ? 'test is' : 'tests are'} kept with the result, and not among your own files. Run ${proofCommand({ proofOut: flags.out ? out : null })} in the project folder to see the flaws, before and after a repair.`);

      const next = (said) => {
        const { stopped } = res;
        if (stopped?.kind === 'changed') return `The project changed while the review was running, so the review no longer fits it. What changed: ${stopped.reason.replace(/\.$/, '')}. Leave the files alone until it is done, and run this command again:\n  ${again('').trim()}`;
        const refusal = refusalWords(res.refusal);
        // why it stopped is told above, before what did not run
        if (refusal) return `${flags.json || !res.written ? `${refusal.said} ` : ''}${refusal.then}:\n${refusal.commands.map((c) => `  ${again(c)}`).join('\n')}`;
        if (stopped) return `${stopped.kind === 'cancelled' ? 'The review was stopped before it was done.' : `The review could not go on: ${stopped.reason.replace(/\.$/, '')}.`} ${stopped.kind === 'cancelled' ? 'To go on' : 'When that is solved'}, run this command:\n  ${again('--resume')}`;
        if (res.unfinished.length) return `${res.unfinished.length} ${res.unfinished.length === 1 ? 'part' : 'parts'} of the review did not finish (${res.unfinished.slice(0, 3).map((u) => u.title).join('; ')}${res.unfinished.length > 3 ? '; and more' : ''}). To do only those again, run this command:\n  ${again('--resume')}`;
        return said;
      };
      const told = withNext(io, next);
      if (!res.written) {
        const lines = first.length ? first : null;
        if (lines) { for (const l of lines) told.stdout(l); return 2; }
        // resumed, and still nothing: show the result as it stands
      }
      return await report.run({ flags: { out, ...(flags.json ? { json: true } : {}) }, positionals: [repo] }, told, { byReview: true, review: again('').trim() });
    } finally {
      release();
    }
  },
};
