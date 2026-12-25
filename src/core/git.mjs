// The one way VSG starts git. A project's own .git/config can name programs for git to run (a file system monitor, hooks, clean and
// smudge filters, text conversion for diffs), and some ordinary read commands rewrite .git/index. Scanning a project must do neither,
// so every git call goes through here: those settings are switched off, nothing is written to the repository, and only commands that
// read are used.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

// '/dev/null' is understood by git on Windows too. No hook can exist below it.
const FIXED_ARGS = [
  '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-c', 'core.pager=cat', '-c', 'log.showSignature=false',
  '-c', 'protocol.allow=never', '-c', 'diff.autoRefreshIndex=false', '--no-pager', '--no-optional-locks',
];
const FIXED_ENV = {
  GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_PAGER: 'cat', GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: 'none',
};
// Inherited variables that would add configuration or name a program to run, or point git at another repository than the project
// folder it is started in (a git hook sets GIT_DIR and friends for the repository it runs for).
const DROPPED_ENV = /^GIT_(?:EXTERNAL_DIFF|CONFIG_PARAMETERS|CONFIG_COUNT|CONFIG_KEY_\d+|CONFIG_VALUE_\d+|DIR|WORK_TREE|COMMON_DIR|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE|PREFIX|SHALLOW_FILE|GRAFT_FILE|REPLACE_REF_BASE|CONFIG)$/i;

/**
 * The full path of git, looked up on PATH only. Starting plain "git" with the project as the working directory would, on Windows, run a
 * git.exe that the project itself carries. Folders inside `repo` are never used.
 */
export function gitCommand(repo) {
  const inside = (dir) => { const rel = path.relative(path.resolve(repo ?? '.'), dir); return repo !== undefined && !rel.startsWith('..') && !path.isAbsolute(rel); };
  const name = process.platform === 'win32' ? 'git.exe' : 'git';
  for (const entry of String(process.env.PATH ?? process.env.Path ?? '').split(path.delimiter)) {
    const dir = entry.replace(/^"|"$/g, '');
    if (!dir || !path.isAbsolute(dir) || inside(dir)) continue;
    const file = path.join(dir, name);
    try { if (fs.statSync(file).isFile()) return file; } catch { /* not here */ }
  }
  // Not found: a path that does not exist, so the start fails cleanly and nothing from the project can run in its place.
  return path.join(path.parse(process.execPath).root, 'vsg-git-not-found', name);
}

const argsFor = (args) => {
  // diff, log and show can call an external diff program or a text converter named in the config
  const at = args.findIndex((a) => a === 'diff' || a === 'log' || a === 'show');
  const safe = at < 0 ? args : [...args.slice(0, at + 1), '--no-ext-diff', '--no-textconv', ...args.slice(at + 1)];
  return [...FIXED_ARGS, ...safe];
};

const baseEnv = () => {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!DROPPED_ENV.test(k)) env[k] = v;
  return { ...env, ...FIXED_ENV };
};

const spawnGit = (repo, args, env, options) => spawnSync(gitCommand(repo), args, { cwd: repo, windowsHide: true, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 120_000, ...options, env });

const cache = new Map(); // repo -> { stamp, env }
const stampOf = (repo) => {
  try { const s = fs.statSync(path.join(repo, '.git', 'config')); return `${s.mtimeMs}:${s.size}`; } catch { return 'none'; }
};

/**
 * Settings that switch off the programs whose setting names differ per project: clean, smudge and process filters (run by `git status`)
 * and diff drivers. Reading the configuration runs nothing.
 */
function overrides(repo) {
  const stamp = stampOf(repo);
  const known = cache.get(repo);
  if (known?.stamp === stamp) return known.env;
  const listed = spawnGit(repo, argsFor(['config', '--includes', '--list', '--name-only', '-z']), baseEnv());
  const pairs = [];
  const drivers = new Set();
  for (const key of String(listed.stdout ?? '').split('\0')) {
    const m = /^(filter|diff)\.(.*)\.(clean|smudge|process|required|command|textconv)$/s.exec(key);
    if (m) drivers.add(`${m[1]}\0${m[2]}`);
  }
  for (const driver of drivers) {
    const [section, name] = driver.split('\0');
    if (section === 'filter') pairs.push([`filter.${name}.clean`, ''], [`filter.${name}.smudge`, ''], [`filter.${name}.process`, ''], [`filter.${name}.required`, 'false']);
    else pairs.push([`diff.${name}.command`, ''], [`diff.${name}.textconv`, '']);
  }
  // passed through the environment, because a setting name may hold "=" which `-c name=value` cannot express
  const env = pairs.length ? { GIT_CONFIG_COUNT: String(pairs.length) } : {};
  pairs.forEach(([k, v], i) => { env[`GIT_CONFIG_KEY_${i}`] = k; env[`GIT_CONFIG_VALUE_${i}`] = v; });
  cache.set(repo, { stamp, env });
  return env;
}

/** Environment for a tool that starts git itself (for example a secret scanner reading history). */
export const gitSafeEnv = (repo) => ({ ...FIXED_ENV, ...overrides(path.resolve(repo)) });

/** Runs a read-only git command and waits. The result is what spawnSync returns. `options` may set input, maxBuffer and timeout. */
export function gitSync(repo, args, options = {}) {
  const root = path.resolve(repo);
  return spawnGit(root, argsFor(args), { ...baseEnv(), ...overrides(root) }, options);
}

/** Standard output, trimmed, or null when git is missing or the command failed. */
export function gitText(repo, args, options = {}) {
  const r = gitSync(repo, args, options);
  return r.error || r.status !== 0 ? null : r.stdout.trim();
}

/** The same command as options for runProcess (ctx.runProcess), for the checks. */
export function gitProcess(repo, args, options = {}) {
  const root = path.resolve(repo);
  return { command: gitCommand(root), args: argsFor(args), cwd: root, extraEnv: gitSafeEnv(root), ...options };
}
