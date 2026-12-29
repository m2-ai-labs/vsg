// What VSG puts around the commands that run tests in a review (docs/review.md, "What a test may reach"): they reach only this computer,
// end when their time is up, and do not outlive the message or the run they belong to. The work inside a Node program is done by proof-guard.cjs, which
// NODE_OPTIONS loads before anything else.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const guardPath = fileURLToPath(new URL('./proof-guard.cjs', import.meta.url));

/** One command that runs tests has this long. The program ends itself a little later when nothing else ended it. */
export const COMMAND_LIMIT_MS = 90_000;
const SELF_END_MS = COMMAND_LIMIT_MS + 10_000;

/**
 * The environment for commands that run tests. `running` is a folder of its own for this part of the review: each Node program leaves its
 * number there. `assistant` is the assistant VSG starts with this environment ({ prefix }), whose own connection is left alone.
 */
export function guardEnv({ running, assistant = null }) {
  fs.mkdirSync(running, { recursive: true });
  return {
    NODE_OPTIONS: `--require "${guardPath.replaceAll('\\', '/')}"`, VSG_PROOF_RUNNING: running, VSG_PROOF_LIMIT_MS: String(SELF_END_MS),
    ...(assistant ? { VSG_PROOF_ASSISTANT: `${process.pid}|${assistant.prefix?.[0] ?? ''}` } : {}),
  };
}

const isAlive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
/** When each of these programs was started, in milliseconds. */
function startedAt(pids) {
  const out = new Map();
  if (process.platform === 'win32') {
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `Get-CimInstance Win32_Process -Filter '${pids.map((p) => `ProcessId=${p}`).join(' or ')}' | ForEach-Object { "$($_.ProcessId) $(([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds())" }`], { windowsHide: true, encoding: 'utf8', timeout: 15_000 });
    for (const line of (r.stdout ?? '').split(/\r?\n/)) { const [pid, at] = line.trim().split(' ').map(Number); if (pid) out.set(pid, at); }
  } else for (const pid of pids) {
    const at = Date.parse((spawnSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' }, timeout: 15_000 }).stdout ?? '').trim());
    if (Number.isFinite(at)) out.set(pid, at);
  }
  return out;
}

/**
 * Ends every program that left its number in `running` and is still there, with everything it started. A number the system gave to another
 * program in the meantime is recognised by the time it was started. Returns how many were ended.
 */
export function endLeftRunning(running) {
  let names = [];
  try { names = fs.readdirSync(running).filter((n) => /^\d+$/.test(n)); } catch { return 0; }
  const said = new Map();
  for (const n of names) { try { said.set(Number(n), Number(fs.readFileSync(path.join(running, n), 'utf8'))); } catch { /* it ended just now */ } }
  const alive = [...said.keys()].filter((pid) => pid !== process.pid && isAlive(pid));
  const started = alive.length ? startedAt(alive) : new Map();
  let ended = 0;
  for (const pid of alive) {
    if (!started.has(pid) || Math.abs(started.get(pid) - said.get(pid)) > 5000) continue;
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
    else try { process.kill(pid, 'SIGKILL'); } catch { continue; }
    ended++;
  }
  for (const n of names) fs.rmSync(path.join(running, n), { force: true });
  return ended;
}
