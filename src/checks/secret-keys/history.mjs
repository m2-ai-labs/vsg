// Added lines of the git history, read with `git log` in parts, so that a large history is read in full. Read only: no repository-configured program can run
// (no fsmonitor, no external diff, no text conversion, no signature check).
import fs from 'node:fs';
import path from 'node:path';
import { gitProcess } from '../../core/git.mjs';
import { git } from '../_lib/secrets.mjs';

/** One part: how many commits, how much output and how long one `git log` may take; and how long all of them may take together. */
export const HISTORY_LIMITS = { commits: 500, bytes: 64 * 1024 * 1024, callMs: 120_000, totalMs: 360_000 };
const PATHS = (skipped, binary) => ['--', '.', ...skipped.map((g) => `:(exclude,glob)${g}`), ...binary.map((e) => `:(exclude,glob,icase)**/*.${e}`)];
const SKIPPED = ['**/node_modules/**', '**/package-lock.json', '**/npm-shrinkwrap.json', '**/pnpm-lock.yaml', '**/yarn.lock', '**/bun.lock', '**/*.min.js', '**/*.map'];
// files that are never text. Everything else is shown as text (--text), so that a UTF-16 file is not just "Binary files differ"
const BINARY_EXT = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'bmp', 'tif', 'tiff', 'psd', 'heic', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'm4a',
  'webm', 'mov', 'avi', 'wav', 'ogg', 'flac', 'pdf', 'zip', 'gz', 'tgz', 'br', 'bz2', 'xz', '7z', 'rar', 'jar', 'wasm', 'node', 'exe', 'dll', 'so', 'dylib', 'class',
  'pyc', 'sqlite', 'db', 'bin', 'glb', 'gltf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'];

const LOG_ARGS = [
  '-c', 'core.quotepath=false', 'log', '--no-walk=unsorted', '--stdin', '-p', '--unified=0', '--no-ext-diff', '--no-textconv', '--text',
  '--no-color', '--no-show-signature', '--no-notes', '--find-renames', '--relative', '--src-prefix=a/', '--dst-prefix=b/', '--format=%x01%H',
  ...PATHS(SKIPPED, BINARY_EXT),
];

const hasGitFolder = (dir) => {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    if (fs.existsSync(path.join(d, '.git'))) return true;
    if (path.dirname(d) === d) return false;
  }
};

const TOO_MUCH = 'To search the whole history another way, run vsg setup once and then add --extended';

/**
 * { state: 'none', note } when there is no history to read (not a git repository);
 * { state: 'failed', note } when there is one and it could not be read;
 * { state: 'read', commits, searched, partial: '' or what was not searched }. `visit(output)` gets the `git log` output of each part,
 * newest commits first.
 */
export async function readHistory(ctx, visit) {
  const limits = { ...HISTORY_LIMITS, ...ctx.historyLimits };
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
  const listed = await git(ctx, ['rev-list', '--all', '--', '.'], { timeoutMs: limits.callMs, maxOutputBytes: limits.bytes });
  if (listed.status !== 'ran' || listed.exitCode !== 0) return { state: 'failed', note: 'git could not list the commits, or took too long' };
  const ids = listed.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  const started = Date.now();
  const cut = []; // commits of which only the start, or nothing, could be read
  let at = 0;
  let size = limits.commits;
  while (at < ids.length && Date.now() - started < limits.totalMs) {
    const part = ids.slice(at, at + size);
    const log = await ctx.runProcess({ ...gitProcess(ctx.repo, LOG_ARGS, { timeoutMs: limits.callMs, maxOutputBytes: limits.bytes }), input: `${part.join('\n')}\n` });
    const complete = log.status === 'ran' && log.exitCode === 0 && !log.truncated;
    // too much for one part: the same commits again, half as many at a time
    if (!complete && part.length > 1) { size = Math.ceil(part.length / 2); continue; }
    if (!complete) cut.push(part[0].slice(0, 10));
    // what a stopped run had read still counts: real keys in it are reported
    if (log.stdout) visit(log.stdout);
    at += part.length;
    size = Math.min(limits.commits, size * 2);
  }
  const gaps = [
    ...(at < ids.length ? [`only the newest ${at} of ${ids.length} commits were searched, because the time VSG allows itself for this ran out`] : []),
    ...(cut.length ? [`${cut.length} of ${ids.length} commits ${cut.length === 1 ? 'is' : 'are'} too large to search in full (${cut.slice(0, 3).join(', ')}${cut.length > 3 ? ' and more' : ''}; look at one with "git show ${cut[0]}")`] : []),
    ...(shallow.stdout.trim() === 'true' ? ['this is a shallow clone, which holds only part of the history (run "git fetch --unshallow")'] : []),
  ];
  const partial = gaps.length ? `${gaps.join('; ')}${at < ids.length || cut.length ? `. ${TOO_MUCH}` : ''}` : '';
  return { state: 'read', commits: ids.length, searched: at - cut.length, partial };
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
