// What the parts of vsg review are doing right now, one line each. At a terminal the lines stay in place and change; anywhere else (a log,
// a pipe) each part says something about once a minute, so that nobody has to wonder whether it still runs.
import { cleanLine } from '../core/findings.mjs';

const EVERY_MS = 60_000;
const REDRAW_MS = 250;
const clock = (ms) => `${Math.floor(ms / 60_000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}`;

/** `write(text)` takes raw text (a terminal), `print(line)` a whole line. Returns { say, update(id, facts), close(id), end }. */
export function createBoard({ write = null, print, columns = () => 100, now = Date.now }) {
  const parts = new Map(); // id -> { title, doing, files, tests, problems, started, said }
  let drawn = 0;
  let last = 0;
  // the count of problems stands in front, because a narrow window cuts the end off
  const words = (p) => {
    const did = [p.files ? `${p.files} ${p.files === 1 ? 'file' : 'files'} opened` : '', p.tests ? `${p.tests} test ${p.tests === 1 ? 'run' : 'runs'}` : ''].filter(Boolean).join(', ');
    return cleanLine(`${p.title} ${clock(now() - p.started)}${p.problems ? `, ${p.problems} ${p.problems === 1 ? 'problem' : 'problems'} so far` : ''}: ${p.doing}${did ? ` (${did})` : ''}`);
  };
  const clear = () => { if (write && drawn) write(`\x1b[${drawn}A\x1b[0J`); drawn = 0; };
  const draw = () => {
    if (!write) return;
    clear();
    const width = Math.max(20, columns() - 1);
    for (const p of parts.values()) { write(`  ${words(p).slice(0, width - 2)}\n`); drawn++; }
    last = now();
  };
  let timer = null;
  const tick = () => {
    if (write) { draw(); return; }
    for (const p of parts.values()) if (now() - p.said >= EVERY_MS) { p.said = now(); print(`  ${words(p)}.`); }
  };
  return {
    say(line) { clear(); print(line); draw(); },
    update(id, facts) {
      const p = parts.get(id) ?? parts.set(id, { title: id, doing: 'starting', files: 0, tests: 0, problems: 0, started: now(), said: now() }).get(id);
      Object.assign(p, facts);
      if (write && now() - last >= REDRAW_MS) draw();
      if (!timer) { timer = setInterval(tick, 1000); timer.unref?.(); }
    },
    close(id) { parts.delete(id); if (write) draw(); if (!parts.size && timer) { clearInterval(timer); timer = null; } },
    end() { clear(); parts.clear(); if (timer) clearInterval(timer); timer = null; },
  };
}
