// OSV-Scanner exclusions shared by deps-vuln, licenses and sbom. These run with --no-ignore, so .gitignore cannot hide dependency folders or
// other checkouts: both are excluded explicitly. A plain value is an exact directory path relative to the working directory (verified on 2.6.0
// with --help and a worktree fixture; "r:" and "g:" prefixes switch to regex and glob matching, so a path is never given a prefix).
import { outputRel } from './targets.mjs';

const ALWAYS = ['node_modules', '.venv', 'venv', '.vsg'];

export const osvExcludeArgs = (ctx) => {
  const out = outputRel(ctx);
  return [...ALWAYS, ...(ctx.nestedRepos ?? []).map((n) => n.path), ...(out ? [out] : [])].flatMap((e) => ['--experimental-exclude', e]);
};
