// Where the proof tests of vsg review live. A test has to lie inside the project while it runs, because it imports the app's own code. The
// rest of the time it is kept in VSG's own output folder, <out>/proofs, under the same path, so that a review leaves nothing in the project.
// What lay in that folder before VSG used it is written down first, and is never moved or deleted. A kept test has one more ending on its
// name, because the project's own test runner may look into every folder and would start it there.
import fs from 'node:fs';
import path from 'node:path';

/** The name of the folder in the project that is VSG's own while a review runs. */
export const OWN_FOLDER = 'vsg-proofs';
const KEPT = '.kept';
export const storeDir = (out) => path.join(out, 'proofs');
const recordPath = (out) => path.join(out, 'agent', 'proof-record.json');
const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const posix = (p) => p.split(path.sep).join('/');

/** Every file under `dir`, relative to `root`, with forward slashes. A link is a file here: it is never followed. */
function filesUnder(root, dir = '') {
  let entries = [];
  try { entries = fs.readdirSync(path.join(root, dir), { withFileTypes: true }); } catch { return []; }
  return entries.flatMap((e) => { const rel = dir ? `${dir}/${e.name}` : e.name; return e.isDirectory() ? filesUnder(root, rel) : [rel]; });
}
/** The kept tests, by the path each has in the project. */
const storedFiles = (out) => filesUnder(storeDir(out)).filter((f) => f.endsWith(KEPT)).map((f) => f.slice(0, -KEPT.length));
const storedAt = (out, rel) => path.join(storeDir(out), `${rel}${KEPT}`);
/** `test/vsg-proofs` of `test/vsg-proofs/lead/a.test.mjs`, or null for a file that is not in a folder of that name. */
const ownFolderOf = (rel) => { const parts = posix(rel).split('/'); const n = parts.indexOf(OWN_FOLDER); return n < 0 || n === parts.length - 1 ? null : parts.slice(0, n + 1).join('/'); };
/** True for a file or folder that is VSG's own proof folder, or lies in it. */
export const isOwnPlace = (rel) => posix(String(rel)).split('/').includes(OWN_FOLDER);

/** A folder of the project VSG may write to: written plainly, and not through a link that leads somewhere else. */
function safeFolder(repo, folder) {
  if (!folder || path.isAbsolute(folder) || folder.split('/').some((p) => !p || p === '.' || p === '..') || folder.split('/').at(-1) !== OWN_FOLDER) return false;
  let at = repo;
  for (const part of folder.split('/')) {
    at = path.join(at, part);
    try { if (!fs.lstatSync(at).isDirectory()) return false; } catch { return true; }
  }
  return true;
}

function begin(repo, out, wanted) {
  const stored = storedFiles(out);
  const record = readJson(recordPath(out)) ?? {};
  const folders = record.folders && typeof record.folders === 'object' ? record.folders : {};
  for (const folder of new Set([...(wanted ? [wanted] : []), ...stored.map(ownFolderOf)])) {
    // what an interrupted run wrote down stays as it is: its files are still VSG's own
    if (!folder || folders[folder] || !safeFolder(repo, folder)) continue;
    const parts = folder.split('/');
    folders[folder] = { before: filesUnder(repo, folder), made: parts.map((_, n) => parts.slice(0, n + 1).join('/')).filter((d) => !fs.existsSync(path.join(repo, d))) };
  }
  if (!Object.keys(folders).length) return;
  fs.mkdirSync(path.dirname(recordPath(out)), { recursive: true });
  fs.writeFileSync(recordPath(out), `${JSON.stringify({ folders }, null, 1)}\n`);
  for (const rel of stored) {
    if (!folders[ownFolderOf(rel)] || fs.existsSync(path.join(repo, rel))) continue;
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.copyFileSync(storedAt(out, rel), path.join(repo, rel));
  }
}

function end(repo, out) {
  const folders = readJson(recordPath(out))?.folders ?? {};
  let left = false;
  for (const [folder, { before = [], made = [] }] of Object.entries(folders)) {
    if (!safeFolder(repo, folder)) continue;
    const keep = new Set(before);
    for (const rel of filesUnder(repo, folder)) {
      if (keep.has(rel)) continue;
      try {
        const to = storedAt(out, rel);
        fs.mkdirSync(path.dirname(to), { recursive: true });
        if (fs.lstatSync(path.join(repo, rel)).isFile()) fs.copyFileSync(path.join(repo, rel), to);
        fs.rmSync(path.join(repo, rel), { force: true });
      } catch { left = true; }
    }
    // the folders inside are VSG's own once nothing is left in them; the ones above only when VSG made them
    const emptied = (dir) => { let inner = []; try { inner = fs.readdirSync(path.join(repo, dir), { withFileTypes: true }).filter((e) => e.isDirectory()); } catch { return; } for (const e of inner) emptied(`${dir}/${e.name}`); if (dir !== folder && !before.some((b) => b.startsWith(`${dir}/`))) try { fs.rmdirSync(path.join(repo, dir)); } catch { /* it holds something */ } };
    emptied(folder);
    for (const dir of [...made].reverse()) try { fs.rmdirSync(path.join(repo, dir)); } catch { /* it holds something, or is gone */ }
  }
  // when a file could not be moved, the record stays, so that the next run tries again
  if (!left) fs.rmSync(recordPath(out), { force: true });
}

const open = new Map(); // output folder -> how many users inside this process have the tests in place
/**
 * Runs `work` with the proof tests in their place in the project, and takes everything VSG or the assistant wrote there out again afterwards,
 * also when it fails or is stopped. `folder` is the proof folder a new review writes to. It may be used inside itself.
 */
export async function withProofs({ repo, out, folder = null }, work) {
  repo = path.resolve(repo);
  const key = path.resolve(out);
  if (!open.get(key) || folder) begin(repo, out, folder);
  open.set(key, (open.get(key) ?? 0) + 1);
  try { return await work(); } finally {
    const n = open.get(key) - 1;
    if (n) open.set(key, n); else { open.delete(key); end(repo, out); }
  }
}

/** Takes over the tests an earlier run kept in its own output folder, so that they can be run again. Nothing is written over. */
export function takeOver(from, out) {
  if (!from || path.resolve(from) === path.resolve(out)) return;
  for (const rel of storedFiles(from)) {
    const to = storedAt(out, rel);
    if (!ownFolderOf(rel) || fs.existsSync(to)) continue;
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(storedAt(from, rel), to);
  }
}

/**
 * Forgets the kept tests nothing refers to any more: `texts` are the records that name the ones still needed. A file that is no test may be a
 * helper of one, so it goes only with its folder.
 */
export function prune(out, texts) {
  const all = texts.join('\n');
  const needed = new Set();
  const files = storedFiles(out);
  const entry = (rel) => { const folder = ownFolderOf(rel); return folder ? rel.split('/').slice(0, folder.split('/').length + 1).join('/') : null; };
  for (const rel of files) { const e = entry(rel); if (e && all.includes(e)) needed.add(e); }
  for (const rel of files) {
    const e = entry(rel);
    if (e && !needed.has(e) && (e !== rel || /\.test\.[cm]?[jt]sx?$/.test(rel))) fs.rmSync(storedAt(out, rel), { force: true });
  }
  const empty = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) if (e.isDirectory()) empty(path.join(dir, e.name)); try { fs.rmdirSync(dir); } catch { /* it holds tests */ } };
  if (fs.existsSync(storeDir(out))) empty(storeDir(out));
}
