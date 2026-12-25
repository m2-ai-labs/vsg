// Added lines of the git history, read with one bounded `git log`. Read only: no repository-configured program can run
// (no fsmonitor, no external diff, no text conversion, no signature check).
import fs from 'node:fs';
import path from 'node:path';
import { git } from '../_lib/secrets.mjs';

export const MAX_COMMITS = 2000;
export const MAX_HISTORY_BYTES = 64 * 1024 * 1024;
const TIMEOUT_MS = 120_000;
const SKIPPED = ['**/node_modules/**', '**/package-lock.json', '**/npm-shrinkwrap.json', '**/pnpm-lock.yaml', '**/yarn.lock', '**/bun.lock', '**/*.min.js', '**/*.map'];
// files that are never text. Everything else is shown as text (--text), so that a UTF-16 file is not just "Binary files differ"
const BINARY_EXT = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'bmp', 'tif', 'tiff', 'psd', 'heic', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'm4a',
  'webm', 'mov', 'avi', 'wav', 'ogg', 'flac', 'pdf', 'zip', 'gz', 'tgz', 'br', 'bz2', 'xz', '7z', 'rar', 'jar', 'wasm', 'node', 'exe', 'dll', 'so', 'dylib', 'class',
  'pyc', 'sqlite', 'db', 'bin', 'glb', 'gltf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'];

const LOG_ARGS = [
  '-c', 'core.quotepath=false', 'log', '--all', `--max-count=${MAX_COMMITS}`, '-p', '--unified=0', '--no-ext-diff', '--no-textconv', '--text',
  '--no-color', '--no-show-signature', '--no-notes', '--find-renames', '--relative', '--src-prefix=a/', '--dst-prefix=b/', '--format=%x01%H',
  '--', '.', ...SKIPPED.map((g) => `:(exclude,glob)${g}`), ...BINARY_EXT.map((e) => `:(exclude,glob,icase)**/*.${e}`),
];

const hasGitFolder = (dir) => {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    if (fs.existsSync(path.join(d, '.git'))) return true;
    if (path.dirname(d) === d) return false;
  }
};

/**
 * { state: 'none', note } when there is no history to read (not a git repository);
 * { state: 'failed', note } when there is one and it could not be read;
 * { state: 'read', output, partial: '' or why it is incomplete }.
 */
export async function readHistory(ctx) {
  const inside = await git(ctx, ['rev-parse', '--is-inside-work-tree']);
  if (inside.status !== 'ran') return { state: 'failed', note: 'git could not be started' };
  if (inside.exitCode !== 0 || inside.stdout.trim() !== 'true') {
    return hasGitFolder(ctx.repo)
      ? { state: 'failed', note: 'git could not open this repository' }
      : { state: 'none', note: 'not applicable: this folder is not a git repository' };
  }
  const ignored = await git(ctx, ['check-ignore', '-q', '.']);
  if (ignored.exitCode === 0) return { state: 'none', note: 'not applicable: the surrounding git repository ignores this folder' };
  const head = await git(ctx, ['rev-parse', '--verify', '-q', 'HEAD']);
  if (head.status === 'ran' && head.exitCode !== 0) return { state: 'none', note: 'not applicable: the repository has no commits yet' };
  const shallow = await git(ctx, ['rev-parse', '--is-shallow-repository']);
  const log = await git(ctx, LOG_ARGS, { timeoutMs: TIMEOUT_MS, maxOutputBytes: MAX_HISTORY_BYTES });
  const complete = log.status === 'ran' && log.exitCode === 0 && !log.truncated;
  // a stopped run still returns what it had read: real keys in it count, and the result is marked incomplete
  if (!complete && !log.truncated && !log.stdout) return { state: 'failed', note: 'git log failed or took too long' };
  const partial = !complete ? 'the history is too large to read completely' : shallow.stdout.trim() === 'true' ? 'this is a shallow clone, which holds only part of the history' : '';
  return { state: 'read', output: log.stdout ?? '', partial };
}

/** Calls visit(commit, file, addedText) for every file of every commit in a `git log` output from readHistory. Newest commit first. */
export function eachAddition(output, visit) {
  let commit = '';
  let file = '';
  let inHunk = false;
  let added = [];
  const flush = () => {
    // the zero bytes of UTF-16 are dropped, which leaves the plain characters
    if (file && added.length) visit(commit, file, added.join('\n').replaceAll('\0', ''));
    added = [];
  };
  for (let at = 0; at < output.length;) {
    let end = output.indexOf('\n', at);
    if (end < 0) end = output.length;
    const first = output[at];
    if (inHunk && first === '+') added.push(output.slice(at + 1, end));
    else if (first === '\u0001') { flush(); commit = output.slice(at + 1, end).trim(); file = ''; inHunk = false; }
    else if (first === '@') inHunk = true;
    else if (first === 'd' && output.startsWith('diff --git ', at)) { flush(); file = ''; inHunk = false; }
    else if (!inHunk && first === '+' && output.startsWith('+++ ', at)) {
      const name = output.slice(at + 4, end).replace(/\t?\r?$/, '').replace(/^"(.*)"$/, '$1');
      file = name.startsWith('b/') ? name.slice(2) : '';
    }
    at = end + 1;
  }
  flush();
}
