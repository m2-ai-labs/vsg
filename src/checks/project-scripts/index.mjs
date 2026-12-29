// project-scripts: runs the project's own typecheck, lint, test and build scripts (and pytest) with CI=1 and records
// result, duration and the output tail. This check EXECUTES PROJECT CODE, so it runs only in deep and release (never scan), only
// when dependencies are already installed (it never installs anything), and with the runner's environment allowlist (no tokens or cloud keys).
// Release mode: a failing typecheck, test or build blocks (severity high, category "release"); a failing lint is only a warning.
// Deep mode: every failure is a warning (medium).
import fs from 'node:fs';
import path from 'node:path';
import { scrubText } from '../../core/findings.mjs';
import { decodeText } from '../../core/scope.mjs';

export const id = 'project-scripts';
export const title = 'Project typecheck, lint, test and build scripts';
export const modes = ['deep', 'release'];
export const requiredIn = ['release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
// Project scripts may create build output. Run this phase before the artifact scanners.
export const phase = 1;
export const SCRIPT_TIMEOUT_SEC = 20 * 60;
export const timeoutSec = 5 * SCRIPT_TIMEOUT_SEC + 300; // four scripts plus pytest, each with its own 20 minute limit
export const TAIL_LINES = 40;

// Script names are fixed constants chosen here, never taken from package.json, so every token passed to the package manager is ours.
const SCRIPTS = [
  { name: 'typecheck', candidates: ['typecheck', 'type-check', 'tsc'], blocksInRelease: true },
  { name: 'lint', candidates: ['lint'], blocksInRelease: false },
  { name: 'test', candidates: ['test'], blocksInRelease: true },
  { name: 'build', candidates: ['build'], blocksInRelease: true },
];
const MANAGER_ORDER = ['pnpm', 'yarn', 'bun', 'npm']; // lockfile-derived manager names from detect.mjs
const NOTICE = 'vsg executed the project\'s own scripts (project code ran) with CI=1 and an allowlisted environment: no tokens or cloud keys were passed, and nothing was installed.';

const exists = (p) => { try { return fs.statSync(p); } catch { return null; } };
const readJson = (p) => { try { return JSON.parse(decodeText(fs.readFileSync(p))); } catch { return null; } };
const read = (p) => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };

function hasPytest(repo) {
  if (exists(path.join(repo, 'pytest.ini')) || exists(path.join(repo, 'conftest.py'))) return true;
  if (exists(path.join(repo, 'tests'))?.isDirectory()) return true;
  return /\[pytest\]/.test(read(path.join(repo, 'tox.ini'))) || /\[tool:pytest\]/.test(read(path.join(repo, 'setup.cfg')))
    || /\[tool\.pytest/.test(read(path.join(repo, 'pyproject.toml')));
}

export function applies(ctx) {
  return exists(path.join(ctx.repo, 'package.json')) || hasPytest(ctx.repo)
    ? true
    : { applies: false, reason: 'no package.json and no pytest configuration or tests directory' };
}

/** Finds an executable on PATH (the current directory is never searched). Returns the full path or null. */
export function findOnPath(name, env = process.env) {
  const win = process.platform === 'win32';
  const exts = win ? (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : [''];
  const dirs = (env.PATH || env.Path || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const ext of exts) {
      const full = path.join(dir, `${name}${ext}`);
      if (exists(full)?.isFile()) return full;
    }
  }
  return null;
}

/**
 * Builds the spawn arguments for "<manager> run <script>" without a shell string.
 * Node 22 refuses to spawn .cmd files directly on Windows, and the package managers are .cmd shims there. The shim is started through
 * cmd.exe with every argument passed separately (cmd.exe /d /s /c <manager> run <script>): all tokens are fixed constants made of
 * letters and dashes, so nothing needs quoting and nothing from the repository reaches the command line. Elsewhere (and for bun.exe)
 * the resolved executable is spawned directly.
 */
export function packageManagerCommand(manager, script, resolved) {
  if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(resolved)) {
    return { command: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', manager, 'run', script] };
  }
  return { command: resolved, args: ['run', script] };
}

const ANSI = new RegExp(`${String.fromCharCode(27)}\\[[0-9;?]*[A-Za-z]`, 'g');
export function tailOf(stdout, stderr, lines = TAIL_LINES) {
  const all = `${stdout}\n${stderr}`.replace(ANSI, '').split(/\r?\n/).map((l) => l.trimEnd());
  while (all.length && !all[all.length - 1]) all.pop();
  return scrubText(all.slice(-lines).join('\n'));
}

function chooseManager(ctx) {
  const roots = (ctx.detection.lockfiles ?? []).filter((l) => !l.file.includes('/')).map((l) => l.manager);
  const found = MANAGER_ORDER.find((m) => roots.includes(m));
  return { manager: found ?? 'npm', fromLockfile: !!found };
}

async function execScript(ctx, { name, label, command, args, extraEnvNames = [] }) {
  const r = await ctx.runProcess({
    command, args, cwd: ctx.repo, timeoutMs: SCRIPT_TIMEOUT_SEC * 1000, maxOutputBytes: 8 * 1024 * 1024,
    envNames: ['PNPM_HOME', ...extraEnvNames], extraEnv: { CI: '1' },
  });
  const base = { name, command: label, durationMs: r.durationMs };
  if (r.status !== 'ran') return { ...base, status: /timed out/.test(r.reason ?? '') ? 'timed_out' : 'not_run', reason: r.reason, outputTail: tailOf(r.stdout ?? '', r.stderr ?? '') };
  return { ...base, status: r.exitCode === 0 ? 'passed' : 'failed', exitCode: r.exitCode, outputTail: tailOf(r.stdout, r.stderr) };
}

export async function run(ctx) {
  const results = {};
  const evidenceNote = { notice: NOTICE };
  const release = ctx.mode === 'release';
  const notRunReasons = [];
  // your project's own commands cannot be kept off the network
  if (ctx.offline) return { status: 'not_run', reason: 'Not run: this run is offline, and VSG cannot keep your project commands off the network. Run again without --offline. No project code was executed.' };

  // ---- package.json scripts ----
  const pkgPath = path.join(ctx.repo, 'package.json');
  if (exists(pkgPath)) {
    const scripts = readJson(pkgPath)?.scripts ?? {};
    const planned = SCRIPTS.map((s) => {
      const script = s.candidates.find((c) => typeof scripts[c] === 'string');
      if (!script) return { ...s, status: 'not_applicable', reason: `package.json has no ${s.candidates.join('/')} script` };
      if (s.name === 'test' && /no test specified/i.test(scripts[script])) return { ...s, status: 'not_applicable', reason: 'the test script is the npm init placeholder' };
      return { ...s, script };
    });
    const { manager, fromLockfile } = chooseManager(ctx);
    evidenceNote.packageManager = `${manager}${fromLockfile ? ' (from the lockfile)' : ' (no lockfile found: default)'}`;
    const toRun = planned.filter((p) => p.script);
    for (const p of planned.filter((x) => !x.script)) results[p.name] = { name: p.name, status: 'not_applicable', reason: p.reason };
    if (toRun.length) {
      const modules = exists(path.join(ctx.repo, 'node_modules'));
      const resolved = findOnPath(manager);
      let why = '';
      if (!modules?.isDirectory()) why = 'dependencies not installed';
      else if (!resolved) why = `${manager} was not found on PATH`;
      if (why) {
        for (const p of toRun) results[p.name] = { name: p.name, script: p.script, status: 'not_run', reason: why };
        notRunReasons.push(`${toRun.map((p) => p.name).join(', ')}: ${why}`);
      } else {
        for (const p of toRun) {
          const { command, args } = packageManagerCommand(manager, p.script, resolved);
          results[p.name] = { ...(await execScript(ctx, { name: p.name, label: `${manager} run ${p.script}`, command, args })), script: p.script, blocksInRelease: p.blocksInRelease };
          if (results[p.name].status === 'not_run') notRunReasons.push(`${p.name}: ${results[p.name].reason}`);
        }
      }
    }
  }

  // ---- pytest ----
  if (hasPytest(ctx.repo)) {
    const python = ['python', 'python3'].map((n) => findOnPath(n)).find(Boolean);
    if (!python) {
      results.pytest = { name: 'pytest', status: 'not_run', reason: 'python was not found on PATH' };
      notRunReasons.push('pytest: python was not found on PATH');
    } else {
      const r = await execScript(ctx, { name: 'pytest', label: 'python -m pytest -q', command: python, args: ['-m', 'pytest', '-q'], extraEnvNames: ['VIRTUAL_ENV', 'PYTHONPATH'] });
      if (r.status === 'failed' && /No module named '?pytest/.test(r.outputTail)) {
        results.pytest = { name: 'pytest', status: 'not_run', reason: 'pytest is not installed in this Python environment' };
        notRunReasons.push('pytest: pytest is not installed in this Python environment');
      } else if (r.status === 'failed' && r.exitCode === 5) {
        results.pytest = { ...r, status: 'not_applicable', reason: 'pytest collected no tests' };
      } else {
        results.pytest = { ...r, blocksInRelease: true };
        if (r.status === 'not_run') notRunReasons.push(`pytest: ${r.reason}`);
      }
    }
  }

  // ---- findings ----
  const findings = [];
  for (const r of Object.values(results)) {
    if (r.status !== 'failed' && r.status !== 'timed_out') continue;
    const blocks = release && r.blocksInRelease;
    const what = r.status === 'timed_out' ? `timed out after ${SCRIPT_TIMEOUT_SEC / 60} minutes` : `failed with exit code ${r.exitCode}`;
    findings.push({
      tool: 'project-scripts', ruleId: `script-${r.name}`, key: `script-${r.name}`, category: 'release',
      severity: blocks ? 'high' : 'medium', confidence: 'confirmed',
      title: `Project ${r.name} ${r.status === 'timed_out' ? 'timed out' : 'failed'}`,
      description: `\`${r.command}\` ${what} (${Math.round(r.durationMs / 100) / 10} s).${blocks ? '' : release ? ' A failing lint only warns.' : ' Deep mode reports script failures as warnings; release mode blocks on a failing typecheck, test or build.'}`,
      evidence: r.outputTail,
      fix: `Fix the ${r.name} failure and rerun vsg. The last ${TAIL_LINES} lines of output are in raw/project-scripts/${r.name}.txt.`,
      location: { file: r.name === 'pytest' ? 'pytest' : 'package.json' },
    });
  }

  const evidence = { 'summary.json': { ...evidenceNote, scripts: Object.fromEntries(Object.entries(results).map(([k, v]) => [k, { ...v, outputTail: undefined }])) } };
  for (const r of Object.values(results)) if (r.outputTail) evidence[`${r.name}.txt`] = `$ ${r.command} (exit ${r.exitCode ?? r.status}, ${r.durationMs} ms)\n${r.outputTail}\n`;

  const ranAny = Object.values(results).some((r) => ['passed', 'failed', 'timed_out'].includes(r.status));
  const executed = ranAny ? NOTICE : 'No project code was executed.';
  // Nothing verified: fail closed. If a release-blocking failure exists the verdict is BLOCKED anyway, so the findings are kept.
  if (notRunReasons.length && !findings.some((f) => f.severity === 'high')) {
    return { status: 'not_run', reason: `${notRunReasons.join('; ')}. ${executed}`, evidence };
  }
  const summary = Object.values(results).map((r) => `${r.name}: ${r.status}`).join(', ');
  return {
    status: 'ran', degraded: notRunReasons.length > 0, reason: notRunReasons.length ? `degraded: some scripts did not run (${notRunReasons.join('; ')})` : '', findings,
    dataVersions: { projectCode: executed, scripts: summary || 'none' },
    evidence,
  };
}

export default { id, title, modes, requiredIn, phase, timeoutSec, applies, run, extended };
