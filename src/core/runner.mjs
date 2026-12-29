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

/** Ends what a process left behind after it was gone itself: Windows keeps no group to end, so its children are looked up by their parent. */
function killLeftBehind(pid, from) {
  if (!pid) return;
  if (process.platform !== 'win32') { try { process.kill(-pid, 'SIGKILL'); } catch { /* nobody left */ } return; }
  const to = Date.now();
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `Get-CimInstance Win32_Process -Filter 'ParentProcessId=${pid}' | ForEach-Object { "$($_.ProcessId) $(([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds())" }`], { windowsHide: true, encoding: 'utf8', timeout: 15_000 });
  // a number can be given out again, so only what was started while our process lived counts
  for (const line of (r.stdout ?? '').split(/\r?\n/)) {
    const [child, at] = line.trim().split(' ').map(Number);
    if (child > 0 && at >= from - 1000 && at <= to) spawnSync('taskkill', ['/pid', String(child), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
  }
}
/** How long a program that has ended may keep its output open through something it started. */
const LINGER_MS = 5000;

/**
 * Runs a command. Resolves { status: 'ran'|'not_run', exitCode, stdout, stderr, durationMs, reason }.
 * 'ran' means the process started and exited (the caller interprets exitCode). 'not_run' means it could not start, timed out, was
 * cancelled through `signal` (an AbortSignal; the whole process tree is killed), or wrote more than maxOutputBytes (the tree is
 * killed then too: an incomplete output is never read as a result). With `onStdout`, standard output goes there piece by piece as it comes,
 * and is neither kept nor counted. With `onStdin`, the input stays open and is given to that function, which has to end it.
 * With `endAll`, what the program started and left running is ended as well, also when it no longer holds the output.
 * It always resolves soon after the time limit or the end of the program, also when something the program started lives on: that is ended too.
 */
export function runProcess({ command, args = [], cwd, envNames = [], extraEnv = {}, timeoutMs = 600_000, maxOutputBytes = 32 * 1024 * 1024, input, log, signal, onStdout = null, onStdin = null, endAll = false }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const chunks = { out: [], err: [] };
    let size = 0;
    let truncated = false;
    let timedOut = false;
    let aborted = false;
    let settled = false;
    let child;
    let linger;
    let timer; // declared before finish() can run: spawn() may throw synchronously (seen in sandboxed agent shells)
    // closing the pipes makes 'close' come, whoever still holds the other end
    const letGo = () => { for (const s of [child.stdout, child.stderr]) s.destroy(); };
    const stop = () => { killTree(child); linger ??= setTimeout(letGo, LINGER_MS); };
    const onAbort = () => { aborted = true; if (child) stop(); };
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(linger);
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
    timer = setTimeout(() => { timedOut = true; stop(); }, timeoutMs);
    const collect = (key) => (d) => {
      size += d.length;
      if (size > maxOutputBytes) {
        if (!truncated) { truncated = true; stop(); }
        return;
      }
      chunks[key].push(d);
    };
    child.stdout.on('data', onStdout ?? collect('out'));
    child.stderr.on('data', collect('err'));
    child.on('error', (e) => finish({ status: 'not_run', reason: `could not start ${command}: ${e.message}` }));
    child.on('exit', () => { clearTimeout(linger); linger = setTimeout(() => { killLeftBehind(child.pid, started); letGo(); }, LINGER_MS); });
    child.on('close', (code, signalName) => {
      if (endAll) killLeftBehind(child.pid, started);
      if (truncated) finish({ status: 'not_run', reason: `output exceeded ${Math.round((maxOutputBytes / 1048576) * 100) / 100} MB and the process was stopped` });
      else if (aborted) finish({ status: 'not_run', reason: 'cancelled and stopped' });
      else if (timedOut) finish({ status: 'not_run', reason: `timed out after ${timeoutMs / 1000}s and was stopped` });
      else finish({ status: 'ran', exitCode: code ?? -1, signal: signalName });
    });
    child.stdin.on('error', () => {});
    if (onStdin) onStdin(child.stdin); else child.stdin.end(input);
  });
}
