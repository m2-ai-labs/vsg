// What an assistant leaves on this computer for a session VSG started, although it was told to save no session: large outputs of its
// commands, notes on its helpers and small state files. They can hold pieces of the project's code, so VSG removes them when the program has
// ended, and only what carries the id of that one session. When VSG itself is killed, they stay (docs/review.md says where).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SESSION = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const names = (dir) => { try { return fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; } };
const folders = (dir) => names(dir).filter((e) => e.isDirectory()).map((e) => path.join(dir, e.name));

/**
 * Removes what Claude Code left for the session `id`. Returns { removed: [paths], left: [paths] }. A folder of the project that is empty
 * afterwards goes too, when the only thing in it was this session.
 */
export function removeLeftovers(id, { env = process.env, home = os.homedir(), temp = os.tmpdir() } = {}) {
  const res = { removed: [], left: [] };
  if (!SESSION.test(String(id ?? ''))) return res;
  const settings = env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : path.join(home, '.claude');
  const temps = [path.join(temp, 'claude'), ...(process.getuid ? [path.join(temp, `claude-${process.getuid()}`), `/tmp/claude-${process.getuid()}`] : [])];
  const drop = (file) => {
    if (!fs.existsSync(file)) return;
    try { fs.rmSync(file, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* said below */ }
    (fs.existsSync(file) ? res.left : res.removed).push(file);
  };
  const mine = (name) => name === id || name.startsWith(`${id}.`) || name.startsWith(`${id}-`) || name === `cache-break-state-${id}.json`;
  const sweep = (dir) => { for (const e of names(dir)) if (mine(e.name)) drop(path.join(dir, e.name)); };
  for (const dir of ['session-env', 'file-history', 'tasks', 'todos', 'debug']) sweep(path.join(settings, dir));
  for (const root of [path.join(settings, 'projects'), ...new Set(temps)]) {
    sweep(root);
    for (const project of folders(root)) {
      const before = res.removed.length;
      sweep(project);
      if (res.removed.length > before) try { fs.rmdirSync(project); } catch { /* it holds something else */ }
    }
  }
  return res;
}
