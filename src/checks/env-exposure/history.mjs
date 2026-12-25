// Environment files that an earlier commit saved with secrets in them. Removing or emptying such a file does not take the old copy
// back, so a retest must not call it fixed. One bounded, read-only `git log`; values are classified and dropped.
import { git } from '../_lib/secrets.mjs';
import { isEnvLike, secretsOfFile } from './env.mjs';
import { historyFileFinding } from './findings.mjs';
import { parseEnvFile } from './uses.mjs';

const MAX_BYTES = 16 * 1024 * 1024;
const NAMES = ['**/.env', '**/.env.*', '**/.envrc', '**/*.env', '**/*.env.*', '**/env.*'];
const LOG_ARGS = [
  '-c', 'core.quotepath=false', 'log', '--all', '--max-count=2000', '-p', '--unified=0', '--no-color', '--no-renames', '--relative',
  '--src-prefix=a/', '--dst-prefix=b/', '--format=%x01%h', '--', ...NAMES.map((n) => `:(glob)${n}`), ':(exclude,glob)**/node_modules/**',
];

/**
 * { files: Map of path -> { finding } for environment files whose history holds a secret, failed: true when git could not be read }.
 * A file that is still committed as it was is judged from the working tree; this adds what only history still holds.
 */
export async function envHistory(ctx, tracked) {
  const log = await git(ctx, LOG_ARGS, { timeoutMs: 60_000, maxOutputBytes: MAX_BYTES });
  if (log.status !== 'ran' || log.exitCode !== 0 || log.truncated) return { files: new Map(), failed: true };
  const added = new Map(); // file -> { commit, lines }, newest commit first
  let commit = '';
  let file = '';
  let inHunk = false;
  for (const row of String(log.stdout ?? '').split('\n')) {
    if (inHunk && row.startsWith('+')) {
      if (!added.has(file)) added.set(file, { commit, lines: [] });
      added.get(file).lines.push(row.slice(1).replace(/\r$/, ''));
    } else if (row.startsWith('\u0001')) { commit = row.slice(1).trim(); inHunk = false; }
    else if (row.startsWith('diff --git ')) inHunk = false;
    else if (row.startsWith('@@')) inHunk = file !== '';
    else if (!inHunk && row.startsWith('+++ ')) {
      const name = row.slice(4).replace(/\t?\r?$/, '').replace(/^"(.*)"$/, '$1');
      file = name.startsWith('b/') && isEnvLike(name.slice(2)) ? name.slice(2) : '';
    }
  }
  const files = new Map();
  for (const [name, { commit: at, lines }] of [...added].sort(([a], [b]) => (a < b ? -1 : 1))) {
    // line by line: a value may have been added on its own, and the first line a name had is as good as any
    const { secrets } = secretsOfFile(name, lines.flatMap((line) => parseEnvFile(line)));
    const seen = new Set();
    const once = secrets.filter((s) => !seen.has(s.name) && seen.add(s.name)).map(({ name: n, kind }) => ({ name: n, kind }));
    if (once.length) files.set(name, { finding: historyFileFinding(name, at, once) });
  }
  return { files, failed: false };
}
