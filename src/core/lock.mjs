// Output-directory lock. A second concurrent run on the same directory exits 3.
import fs from 'node:fs';
import path from 'node:path';
import { LockError, UsageError } from './errors.mjs';
import { OUTPUT_ENTRIES } from './scope.mjs';

const STALE_MS = 6 * 60 * 60 * 1000;

const alive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
};

/** VSG writes this into every output folder it makes, so that a later run knows the folder is its own. */
export const MARKER = '.vsg-output';
const CHOOSE = 'Pass --out with a new or empty folder, or leave --out off to use the .vsg folder inside the project.';

/** What the marker says VSG wrote below raw/, or null when the folder has no list (a folder from an earlier version). */
export function readMarker(outDir) {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(outDir, MARKER), 'utf8')).raw;
    return Array.isArray(raw) ? raw.filter((f) => typeof f === 'string') : null;
  } catch { return null; }
}
export const writeMarker = (outDir, raw) => fs.writeFileSync(path.join(outDir, MARKER), `${JSON.stringify({ tool: 'vsg', note: 'VSG keeps its results in this folder.', ...(raw ? { raw } : {}) })}\n`);

/** A folder an earlier version of VSG made, before the marker: nothing in it but what VSG writes, and a sign that VSG wrote it. */
function madeByEarlierVersion(outDir, names) {
  if (!names.every((n) => OUTPUT_ENTRIES.test(n))) return false;
  try {
    if (names.includes('findings.json')) return fs.readFileSync(path.join(outDir, 'findings.json'), 'utf8').slice(0, 200).includes('"vsgVersion"');
    // a run that stopped before writing results leaves only these
    return names.every((n) => /^(?:\.gitignore|\.lock|\.staging-\d+)$/.test(n)) && (!names.includes('.gitignore') || fs.readFileSync(path.join(outDir, '.gitignore'), 'utf8') === '*\n');
  } catch { return false; }
}

const rawFiles = (root) => {
  try {
    return fs.readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory())
      .flatMap((d) => fs.readdirSync(path.join(root, d.name)).map((f) => `${d.name}/${f}`));
  } catch { return []; }
};

/**
 * Makes `outDir` VSG's output folder, or stops with a usage error. VSG writes only into a folder it made or an empty one, so a run can
 * never replace or delete a file of yours.
 */
export function claimOutput(outDir) {
  let names;
  try {
    fs.mkdirSync(outDir, { recursive: true });
    names = fs.readdirSync(outDir);
  } catch {
    throw new UsageError(`--out "${outDir}" is a file, or cannot be used as a folder. ${CHOOSE}`);
  }
  if (names.includes(MARKER)) return;
  if (names.length && !madeByEarlierVersion(outDir, names)) {
    throw new UsageError(`"${outDir}" already holds files that VSG did not write, so VSG will not put its results there (it could replace files that have the same names). Nothing was changed. ${CHOOSE}`);
  }
  // in a folder from an earlier version, what is under raw/ now is VSG's own
  writeMarker(outDir, names.includes('raw') ? rawFiles(path.join(outDir, 'raw')) : []);
}

/** Claims the output directory (self-ignored by a .gitignore containing *), takes the lock, returns { release }. */
export function acquireLock(outDir) {
  claimOutput(outDir);
  const ignore = path.join(outDir, '.gitignore');
  if (!fs.existsSync(ignore)) fs.writeFileSync(ignore, '*\n');
  const lock = path.join(outDir, '.lock');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.mkdirSync(lock);
      fs.writeFileSync(path.join(lock, 'pid'), String(process.pid));
      return { release: () => fs.rmSync(lock, { recursive: true, force: true }) };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      let pid = NaN;
      let age = 0;
      try {
        pid = Number(fs.readFileSync(path.join(lock, 'pid'), 'utf8'));
        age = Date.now() - fs.statSync(lock).mtimeMs;
      } catch { /* unreadable lock: treat as stale */ }
      if (Number.isFinite(pid) && pid > 0 && alive(pid) && age < STALE_MS) {
        throw new LockError(`Another vsg run holds the lock on ${outDir} (pid ${pid}). Wait for it to finish, or delete ${lock} if it crashed.`);
      }
      fs.rmSync(lock, { recursive: true, force: true }); // stale: owner is gone
    }
  }
  throw new LockError(`Could not take the lock on ${outDir}. Delete ${lock} and retry.`);
}
