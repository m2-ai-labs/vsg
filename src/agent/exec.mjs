// Runs a configured or agent-written command string without a shell: tokenize, resolve the executable, spawn through the safe runner.
// Windows package-manager shims (.cmd) are started through cmd.exe with each argument separate, as project-scripts does; arguments that
// cmd.exe would interpret are refused, and a file in the repository that would shadow the shim is refused.
import fs from 'node:fs';
import path from 'node:path';
import { findOnPath } from '../checks/project-scripts/index.mjs';
import { tokenize } from './tokenize.mjs';

const CMD_META = /[&|<>^%"\r\n]/;
const SHIM = /\.(cmd|bat)$/i;
const isFile = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };
const inside = (root, p) => { const r = path.relative(root, p); return r !== '' && !r.startsWith('..') && !path.isAbsolute(r); };

// VSG promises to run review commands without a shell, so anything that would read the line again is refused.
const SHELLS = new Set(['cmd', 'command', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'ash', 'wsl', 'busybox', 'env', 'xargs', 'nohup', 'start', 'sudo', 'runas', 'wscript', 'cscript', 'mshta']);
const SHELL_SCRIPT = /\.(cmd|bat|ps1|sh|vbs|wsf)$/i;
// Code typed on the command line instead of kept in a file: nothing to read, and a one-line echo of the proof line would "confirm".
const INLINE = { node: /^(-e|-p|-pe|--eval|--print)(=|$)|^data:|=data:/, nodejs: /^(-e|-p|-pe|--eval|--print)(=|$)|^data:|=data:/, bun: /^(-e|-p|--eval|--print)(=|$)/, deno: /^eval$/, python: /^-[A-Za-z]*c/, python3: /^-[A-Za-z]*c/, py: /^-[A-Za-z]*c/, ruby: /^-e/, perl: /^-[eE]/, php: /^-r/, npm: /^(-c|--call)(=|$)/, npx: /^(-c|--call)(=|$)/, pnpm: /^(-c|--shell-mode)$/ };
const programName = (p) => path.basename(String(p)).toLowerCase().replace(/[. ]+$/, '').replace(/\.(exe|com|cmd|bat)$/, '');

function refusal(name, args) {
  const program = programName(name);
  if (SHELLS.has(program)) return `"${program}" is a shell or runs another command line, and VSG runs review commands without a shell. Put the test in a script file and run it directly, for example with node`;
  if (/[\\/]/.test(name) && SHELL_SCRIPT.test(name)) return `"${path.basename(name)}" is a shell script, and VSG runs review commands without a shell. Write the test for node or another language instead`;
  const inline = INLINE[program];
  const end = args.indexOf('--');
  if (inline && (end < 0 ? args : args.slice(0, end)).some((a) => inline.test(a))) return `"${program}" was given code on the command line (inline code or a shell string). Put the code in a test file and run that file`;
  return null;
}

const DEFAULT_PATHEXT = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC';

/** cmd.exe looks in the current directory first and tries the bare name plus every PATHEXT extension, so a file with any of them shadows the command. */
function shadowedInRepo(repo, name, env) {
  const exts = (env.PATHEXT || env.Pathext || DEFAULT_PATHEXT).split(';').filter(Boolean);
  const all = new Set(['', ...DEFAULT_PATHEXT.split(';'), ...exts].flatMap((e) => [e, e.toLowerCase()])); // the default list always counts: a narrowed PATHEXT is no protection
  return [...all].some((e) => isFile(path.join(repo, name + e)));
}

/** Turns an argv into { command, args } for the runner, or { error }. */
export function resolveInvocation(argv, { repo, env = process.env, platform = process.platform }) {
  const [name, ...args] = argv;
  const refused = refusal(name, args);
  if (refused) return { error: refused };
  const win = platform === 'win32';
  const shim = (target) => {
    const bad = args.find((a) => CMD_META.test(a));
    if (bad !== undefined) return { error: `an argument contains characters that cmd.exe would interpret (${JSON.stringify(bad).slice(0, 60)}); put the logic in a script file instead` };
    return { command: env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', target, ...args] };
  };
  if (name === 'node') return { command: process.execPath, args };
  if (/[\\/]/.test(name)) {
    const abs = path.resolve(repo, name);
    if (!inside(repo, abs)) return { error: `"${name}" is outside the repository; use a command name on PATH or a path inside the repository` };
    const exts = win ? ['', '.exe', '.cmd', '.bat'] : [''];
    const found = exts.map((e) => abs + e).find(isFile);
    if (!found) return { error: `"${name}" does not exist in the repository` };
    if (SHELL_SCRIPT.test(found)) return { error: `"${path.basename(found)}" is a shell script, and VSG runs review commands without a shell` };
    if (win && SHIM.test(found)) {
      const rel = path.relative(repo, found);
      return /\s/.test(rel) ? { error: `"${rel}" contains a space and is a Windows shim` } : shim(rel);
    }
    return { command: found, args };
  }
  const resolved = findOnPath(name, env);
  if (!resolved) return { error: `"${name}" was not found on PATH` };
  if (win && SHIM.test(resolved)) {
    if (shadowedInRepo(repo, name, env)) return { error: `the repository contains a "${name}" file that would shadow the real command` };
    return shim(name);
  }
  return { command: resolved, args };
}

/**
 * Runs a command string in cwd. Resolves like the runner's result, plus notRunnable: true when vsg refused to run it
 * (shell operator, missing command). `runProcess` is the pipeline's safe runner.
 */
export async function runCommandString(runProcess, text, { repo, cwd = repo, timeoutMs, extraEnv, envNames = [], env, endAll = false }) {
  const t = tokenize(text);
  if (t.error) return { status: 'not_run', notRunnable: true, reason: `not run: ${t.error}`, stdout: '', stderr: '' };
  const inv = resolveInvocation(t.argv, { repo, env });
  if (inv.error) return { status: 'not_run', notRunnable: true, reason: `not run: ${inv.error}`, stdout: '', stderr: '' };
  return runProcess({ command: inv.command, args: inv.args, cwd, timeoutMs, extraEnv, envNames, endAll });
}
