// The comparison base for acceptance review (accept.mjs) and dependency changes (checks/dep-change): one resolver, so a report never says
// "no base ref" while another check found the baseline. Reads git only, through git.mjs, so the repository's own git config cannot run code.
import fs from 'node:fs';
import path from 'node:path';
import { gitText } from './git.mjs';

/**
 * Remote branches tried, in order, when no base is given. actions/checkout never creates origin/HEAD, so a CI run only has origin/<branch>
 * (the pull request's base branch, or the default branch).
 */
export const DEFAULT_BASES = ['origin/HEAD', 'origin/main', 'origin/master'];

const git = (repo, args) => gitText(repo, args, { timeout: 20_000 });

const norm = (p) => path.resolve(p).replace(/\\/g, '/').toLowerCase();

/**
 * { sha, ref, how } of the comparison base, or { sha: null, why }. The base is, in order: the --base flag, vsg.config.json baseRef,
 * then the merge-base of HEAD with origin/HEAD, origin/main or origin/master. Needs a git repository rooted at the scanned directory.
 */
export function resolveBase(repo, { flag, config } = {}) {
  const top = git(repo, ['rev-parse', '--show-toplevel']);
  if (top === null || !top) return { sha: null, why: 'the directory is not a git repository' };
  let same = false;
  // The native form, on both sides: git answers with the long folder name, and only the native call turns a Windows short name
  // (RUNNER~1) into it.
  try { same = norm(fs.realpathSync.native(top)) === norm(fs.realpathSync.native(repo)); } catch { /* compared below */ }
  if (!same) return { sha: null, why: 'the scanned directory is not the root of its git repository' };
  const explicit = flag ?? config?.baseRef;
  if (explicit) {
    const sha = git(repo, ['rev-parse', '--verify', '--quiet', `${explicit}^{commit}`]);
    return sha ? { sha, ref: explicit, how: flag ? '--base' : 'vsg.config.json baseRef' } : { sha: null, why: `base ref "${explicit}" does not exist` };
  }
  for (const remote of DEFAULT_BASES) {
    const sha = git(repo, ['merge-base', 'HEAD', remote]);
    if (sha) return { sha, ref: remote, how: `merge-base with ${remote}` };
  }
  return { sha: null, why: 'no remote default branch (origin/HEAD, origin/main or origin/master) was found' };
}
