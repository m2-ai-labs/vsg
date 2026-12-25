// Safe process execution: argument arrays only, environment allowlist, timeout with process-tree kill.
import { spawn, spawnSync } from 'node:child_process';
import { scrubText } from './findings.mjs';

// Names every scanner may inherit. Anything else (tokens, cloud keys, proxies with credentials) must be named per tool.
const BASE_ENV = new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'HOMEDRIVE', 'HOMEPATH',
  'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432',
  'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS', 'LANG', 'LC_ALL', 'TERM', 'TZ', 'NO_COLOR', 'CI',
  'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
]);

export function buildEnv(envNames = [], extra = {}) {
  const allowed = new Set([...BASE_ENV, ...envNames.map((n) => n.toUpperCase())]);
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (allowed.has(k.toUpperCase())) env[k] = v;
  return { ...env, ...extra };
}

function killTree(child) {
  if (!child.pid) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
  } else {
    try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* already gone */ } }
  }
}

/**
 * Runs a command. Resolves { status: 'ran'|'not_run', exitCode, stdout, stderr, durationMs, reason }.
 * 'ran' means the process started and exited (the caller interprets exitCode). 'not_run' means it could not start, timed out, was
 * cancelled through `signal` (an AbortSignal; the whole process tree is killed), or wrote more than maxOutputBytes (the tree is
 * killed then too: an incomplete output is never read as a result).
 */
export function runProcess({ command, args = [], cwd, envNames = [], extraEnv = {}, timeoutMs = 600_000, maxOutputBytes = 32 * 1024 * 1024, input, log, signal }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const chunks = { out: [], err: [] };
    let size = 0;
    let truncated = false;
    let timedOut = false;
    let aborted = false;
    let settled = false;
    let child;
    let timer; // declared before finish() can run: spawn() may throw synchronously (seen in sandboxed agent shells)
    const onAbort = () => { aborted = true; if (child) killTree(child); };
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      const durationMs = Date.now() - started;
      const full = { stdout: Buffer.concat(chunks.out).toString('utf8'), stderr: Buffer.concat(chunks.err).toString('utf8'), durationMs, truncated, ...result };
      log?.(`$ ${[command, ...args].map((a) => scrubText(a)).join(' ')} -> ${full.status}${full.exitCode !== undefined ? ` exit ${full.exitCode}` : ''}${full.reason ? ` (${full.reason})` : ''} in ${durationMs}ms`);
      resolve(full);
    };
    if (signal?.aborted) { finish({ status: 'not_run', reason: 'cancelled before it started' }); return; }
    try {
      child = spawn(command, args, { cwd, env: buildEnv(envNames, extraEnv), shell: false, windowsHide: true, detached: process.platform !== 'win32', stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) {
      finish({ status: 'not_run', reason: `could not start ${command}: ${e.message}` });
      return;
    }
    signal?.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => { timedOut = true; killTree(child); }, timeoutMs);
    const collect = (key) => (d) => {
      size += d.length;
      if (size > maxOutputBytes) {
        if (!truncated) { truncated = true; killTree(child); }
        return;
      }
      chunks[key].push(d);
    };
    child.stdout.on('data', collect('out'));
    child.stderr.on('data', collect('err'));
    child.on('error', (e) => finish({ status: 'not_run', reason: `could not start ${command}: ${e.message}` }));
    child.on('close', (code, signalName) => {
      if (truncated) finish({ status: 'not_run', reason: `output exceeded ${Math.round((maxOutputBytes / 1048576) * 100) / 100} MB and the process was stopped` });
      else if (aborted) finish({ status: 'not_run', reason: 'cancelled and stopped' });
      else if (timedOut) finish({ status: 'not_run', reason: `timed out after ${timeoutMs / 1000}s and was stopped` });
      else finish({ status: 'ran', exitCode: code ?? -1, signal: signalName });
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}
