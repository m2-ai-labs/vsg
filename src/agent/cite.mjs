// Citation tokens (docs/review-contract.md section 2): cite1:<start>-<end>:<hash>:<file> pins a claim in a review to exact lines of a
// project file. A token stops being valid as soon as the cited lines change or move.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const MAX_LINES = 200;
const MAX_PATH = 500;
const MAX_BYTES = 8 * 1024 * 1024;
const TOKEN = /^cite1:([1-9]\d*)-([1-9]\d*):([0-9a-f]{20}):(.+)$/;
const CONTROL = /[\u0000-\u001f\u007f]/;

// File names can hold line breaks on some systems; keep every message on one line.
const shown = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '?');

const inside = (root, p) => {
  const r = path.relative(root, p);
  return r !== '' && r !== '..' && !r.startsWith(`..${path.sep}`) && !path.isAbsolute(r);
};

const validRange = (start, end) => Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 1 && start <= end;

const missing = (file) => new Error(`${shown(file)} does not exist in the project`);

/** Finds a project file and reads it as lines. Throws an Error with a one-line reason. */
function readProjectFile(repo, file) {
  let realRoot;
  try { realRoot = fs.realpathSync(repo); } catch { throw new Error('the project folder does not exist'); }
  if (typeof file !== 'string' || !file || file.includes('\0')) throw new Error('the file name is empty or not valid');
  const root = path.resolve(repo);
  const abs = path.resolve(root, file);
  if (!inside(root, abs)) throw new Error(`${shown(file)} is outside the project`);
  const rel = path.relative(root, abs).split(path.sep).join('/');
  // On Windows a colon after the drive names a hidden data stream of a file, not a file of its own.
  if (process.platform === 'win32' && rel.includes(':')) throw new Error(`${shown(file)} is not a regular file`);
  let real;
  let stat;
  try { real = fs.realpathSync(abs); stat = fs.statSync(real); } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') throw missing(file);
    throw new Error(`${shown(file)} cannot be read`);
  }
  if (!inside(realRoot, real)) throw new Error(`${shown(file)} resolves through a link to outside the project`);
  if (!stat.isFile()) throw new Error(`${shown(file)} is not a regular file`);
  if (stat.size > MAX_BYTES) throw new Error(`${shown(file)} is larger than 8 MiB`);
  let bytes;
  try { bytes = fs.readFileSync(real); } catch { throw new Error(`${shown(file)} cannot be read`); }
  // latin1 keeps one character per byte, so the hash covers the exact bytes even when the file is not valid UTF-8.
  const lines = bytes.toString('latin1').split(/\r\n|\r|\n/);
  if (lines.at(-1) === '') lines.pop();
  return { root, rel, lines };
}

/** Spells each segment the way the folder lists it, so a token made on a case-insensitive disk also works on other systems. */
function listedName(root, rel) {
  let dir = root;
  return rel.split('/').map((part) => {
    let names;
    try { names = fs.readdirSync(dir); } catch { names = [part]; }
    const name = names.includes(part) ? part : names.find((n) => n.toLowerCase() === part.toLowerCase());
    if (name === undefined) throw missing(rel);
    dir = path.join(dir, name);
    return name;
  }).join('/');
}

function cut(all, file, start, end) {
  if (end > all.length) throw new Error(`lines ${start}-${end} are past the end of ${shown(file)} (${all.length} lines)`);
  return all.slice(start - 1, end);
}

const hashOf = (file, lines) => crypto.createHash('sha256')
  .update(file, 'utf8').update('\0').update(lines.join('\n'), 'latin1')
  .digest('hex').slice(0, 20);

/**
 * Whether the block a token cited is still in the code, wherever it now sits: true when the same lines are anywhere in that file (or,
 * if the file is gone, in one of `otherFiles`), false when they are not, null when VSG cannot tell.
 */
export function citationStands(repo, token, otherFiles = []) {
  const c = parseCitation(token);
  if (!c) return null;
  const length = c.end - c.start + 1;
  const holds = (lines) => {
    for (let i = 0; i + length <= lines.length; i++) if (hashOf(c.file, lines.slice(i, i + length)) === c.hash) return true;
    return false;
  };
  try {
    return holds(readProjectFile(repo, c.file).lines);
  } catch {
    if (fs.existsSync(path.join(repo, c.file))) return null;
  }
  let unread = false;
  for (const file of otherFiles) {
    try { if (holds(readProjectFile(repo, file).lines)) return true; } catch { unread = true; }
  }
  return unread ? null : false;
}

/** Returns { token, file, start, end, lines } for those lines of a project file. Throws when they cannot be cited. */
export function makeCitation(repo, file, start, end = start) {
  if (!validRange(start, end)) throw new Error('line numbers must be positive whole numbers with the start not after the end');
  if (end - start + 1 > MAX_LINES) throw new Error(`a citation covers at most ${MAX_LINES} lines`);
  const found = readProjectFile(repo, file);
  const rel = listedName(found.root, found.rel);
  if (rel.length > MAX_PATH || rel.includes('\\') || CONTROL.test(rel)) throw new Error(`${shown(rel.slice(0, 80))} has a name that cannot go in a citation token`);
  const raw = cut(found.lines, rel, start, end);
  return {
    token: `cite1:${start}-${end}:${hashOf(rel, raw)}:${rel}`,
    file: rel,
    start,
    end,
    lines: raw.map((l) => Buffer.from(l, 'latin1').toString('utf8')),
  };
}

/** Returns { file, start, end, hash } or null when the token is malformed. */
export function parseCitation(token) {
  const m = typeof token === 'string' ? TOKEN.exec(token) : null;
  if (!m) return null;
  const start = Number(m[1]);
  const end = Number(m[2]);
  const [, , , hash, file] = m;
  if (!validRange(start, end) || end - start + 1 > MAX_LINES) return null;
  if (file.length > MAX_PATH || CONTROL.test(file) || file.includes('\\')) return null;
  if (file.startsWith('/') || /^[A-Za-z]:(\/|$)/.test(file) || file.split('/').includes('..')) return null;
  return { file, start, end, hash };
}

/** Returns { ok: true, file, start, end } or { ok: false, reason }. */
export function checkCitation(repo, token) {
  const c = parseCitation(token);
  if (!c) return { ok: false, reason: typeof token === 'string' && /\s/.test(token.trim()) ? 'the citation token is malformed: there is other text after it (a token has no spaces or tabs)' : 'the citation token is malformed' };
  try {
    const raw = cut(readProjectFile(repo, c.file).lines, c.file, c.start, c.end);
    if (hashOf(c.file, raw) !== c.hash) return { ok: false, reason: 'the cited lines changed since the citation was made' };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  return { ok: true, file: c.file, start: c.start, end: c.end };
}
