// File lists from git for checks that read the working tree: tracked files plus untracked files that .gitignore does not hide.
// Two things went wrong with one plain `git ls-files --cached --others` on a working copy that holds an installed project (a nested
// node_modules is untracked and rarely ignored): the 32 MB output cap of the process runner cut the sorted list short (every file after
// "sentry-local-agent-..." silently disappeared, including all of src/), and 200,000 dependency files were then stat-ed and read.
// So untracked files below directories that never hold the project's own code are left out of git's walk, and a list that still
// does not fit is reported as unusable instead of being used half-read.
import { gitProcess } from '../../core/git.mjs';
import { excludeNested } from '../../core/nested.mjs';
import { isSamePath, outputInside, primedScope, walkProject } from '../../core/scope.mjs';

/**
 * Directories that are never the project's own code. Only untracked files inside them are left out; tracked files are always listed.
 * Build output and "venv" are left out by the same rule as the directory walk (core/scope.mjs), worked out per project below.
 */
export const PRUNED_DIRS = ['node_modules', '.pnpm-store', '.venv', '__pycache__', '.vsg', '.next', '.expo', '.turbo', '.cache'];
export const MAX_LIST_BYTES = 256 * 1024 * 1024;

const nul = (s) => s.split('\0').filter(Boolean).map((p) => p.replace(/\\/g, '/'));
export const prunedSpecs = () => PRUNED_DIRS.map((d) => `:(exclude,glob)**/${d}/**`);

/** Pathspec tail for an untracked listing: the whole tree, minus nested checkouts and the pruned directories. */
export const untrackedSpecs = (nested) => {
  const n = excludeNested(nested);
  return [...(n.length ? n : ['--', '.']), ...prunedSpecs()];
};

/** The run's output folder and the build output the directory walk would leave out, so both ways of listing files agree. */
function leftOut(ctx) {
  const out = primedScope(ctx.repo)?.out ?? ctx.out;
  const skipped = walkProject(ctx.repo, { nested: ctx.nestedRepos ?? [], out }).skippedOutput;
  const outRel = outputInside(ctx.repo, out);
  return { dirs: outRel ? [...skipped, outRel] : skipped, outRel };
}

/**
 * { tracked: string[], untracked: string[] } (posix paths relative to ctx.repo), or null when git could not give a complete list
 * (not a repository, a failure, or output over MAX_LIST_BYTES). Callers then fall back to a directory walk.
 */
export async function gitFileLists(ctx) {
  const run = (args) => ctx.runProcess(gitProcess(ctx.repo, args, { timeoutMs: 120_000, maxOutputBytes: MAX_LIST_BYTES }));
  const { dirs, outRel } = leftOut(ctx);
  const [tracked, others] = await Promise.all([
    run(['ls-files', '-z']),
    run(['ls-files', '-z', '--others', '--exclude-standard', ...untrackedSpecs(ctx.nestedRepos), ...dirs.slice(0, 200).map((d) => `:(exclude,literal)${d}`)]),
  ]);
  const usable = (r) => r.status === 'ran' && r.exitCode === 0 && !r.truncated;
  if (!usable(tracked) || !usable(others)) return null;
  const under = (f, d) => isSamePath(f.slice(0, d.length + 1), `${d}/`);
  return {
    tracked: nul(tracked.stdout).filter((f) => !(outRel && under(f, outRel))), // VSG's own output is never read back
    untracked: nul(others.stdout).filter((f) => !dirs.some((d) => under(f, d))),
  };
}
