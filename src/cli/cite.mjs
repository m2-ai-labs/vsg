import fs from 'node:fs';
import path from 'node:path';
import { makeCitation } from '../agent/cite.mjs';
import { UsageError } from '../core/errors.mjs';
import { OFFLINE_NO_EFFECT } from './parse.mjs';

// The range follows the LAST colon, so file names may contain colons.
function parseTarget(arg) {
  const at = arg.lastIndexOf(':');
  const m = at > 0 ? /^(\d+)(?:-(\d+))?$/.exec(arg.slice(at + 1)) : null;
  if (!m) throw new UsageError(`"${arg}" is not <file>:<start>[-<end>]. Run vsg cite --help.`);
  return { file: arg.slice(0, at), start: Number(m[1]), end: Number(m[2] ?? m[1]) };
}

// Cited lines are shown on a terminal: replace control characters (other than tab) so a file cannot drive it.
const printable = (line) => line.replace(/[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/g, '?');

export default {
  name: 'cite',
  summary: 'Make a citation token for lines of a project file',
  usage: '<file>:<start>[-<end>]...',
  maxPositionals: 100,
  purpose: 'Prints one citation token per argument, for use in a review file. A token names the file and lines and carries a hash of their content, so vsg report can tell whether the cited code is still there. It covers 1 to 200 lines of a regular file inside the project. The token goes to stdout and the cited lines, with line numbers, go to stderr. With --json, one argument prints one object and several print an array.',
  options: [
    { flag: '--repo', type: 'string', arg: 'dir', help: 'Project root that file names are relative to (default: the current directory)' },
    { flag: '--quiet', type: 'bool', help: 'Print only the tokens, one per line, in the order of the arguments; nothing else is shown' },
    OFFLINE_NO_EFFECT,
  ],
  examples: ['vsg cite "app/api/invoices/[id]/route.ts:12-19"', 'vsg cite src/auth.ts:7 src/db.ts:3-9 --repo ../my-app', 'vsg cite src/auth.ts:7 --json'],
  async run({ flags, positionals }, io) {
    if (!positionals.length) throw new UsageError('vsg cite needs <file>:<start>[-<end>]. Run vsg cite --help.');
    const repo = path.resolve(io.cwd, flags.repo ?? '.');
    let isDir = false;
    try { isDir = fs.statSync(repo).isDirectory(); } catch { /* reported below */ }
    if (!isDir) throw new UsageError(`Project folder ${repo} does not exist.`);
    // Make every citation before printing any, so a bad argument leaves no partial output to copy.
    const made = positionals.map((arg) => {
      const t = parseTarget(arg);
      try { return makeCitation(repo, t.file, t.start, t.end); } catch (e) { throw new UsageError(`Cannot cite ${printable(arg)}: ${e.message}.`); }
    });
    if (flags.json) {
      const shown = flags.quiet ? made.map(({ lines, ...c }) => c) : made;
      io.stdout(JSON.stringify(shown.length === 1 ? shown[0] : shown));
      return 0;
    }
    if (flags.quiet) {
      for (const c of made) io.stdout(c.token);
      return 0;
    }
    for (const c of made) {
      io.stdout(c.token);
      io.stderr(`${c.file}:${c.start}-${c.end}`);
      const width = String(c.end).length;
      c.lines.forEach((line, i) => io.stderr(`  ${String(c.start + i).padStart(width)} | ${printable(line)}`));
    }
    return 0;
  },
};
