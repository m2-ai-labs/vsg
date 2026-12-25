// Ownership proof (docs/live-contract.md, section 2): a secret per origin that stays in ~/.vsg/ownership.json, and a published line
// that is a hash of it, shown in a file on the site or in a DNS TXT record. Reading the published line is not enough to claim the
// site from another machine. This guards against testing the wrong site by mistake, not against someone who changes this tool.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from '../core/errors.mjs';

export const PROOF_PATH = '/.well-known/vsg-verify.txt';
export const MAX_PROOF_BYTES = 1024;
export const PROOF_DAYS = 90;
const DAY = 24 * 60 * 60 * 1000;
export const dnsName = (hostname) => `_vsg-verify.${hostname.replace(/\.$/, '')}`;
export const proofLine = (secret, origin) => `vsg-verify=${crypto.createHash('sha256').update(`${secret}\n${origin}`).digest('hex')}`;
const SECRET = /^[0-9a-f]{64}$/;

const storeFile = (home) => path.join(home, 'ownership.json');

function readStore(home) {
  let text;
  try { text = fs.readFileSync(storeFile(home), 'utf8'); } catch (e) {
    if (e.code === 'ENOENT') return { version: 2, origins: {} };
    throw new UsageError(`${storeFile(home)} could not be read (${e.code}).`);
  }
  let data;
  try { data = JSON.parse(text); } catch { data = null; }
  if (!data || typeof data.origins !== 'object' || !data.origins) throw new UsageError(`${storeFile(home)} is damaged. Delete it, run vsg verify again and replace the proof on your site.`);
  return data;
}

const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const LOCK_WAIT_MS = 10_000;
const LOCK_STALE_MS = 30_000;

/** Runs `change` while this process alone holds the store, so that two runs at once cannot lose each other's secrets. */
function locked(home, change) {
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const lock = `${storeFile(home)}.lock`;
  const until = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try { fs.closeSync(fs.openSync(lock, 'wx')); break; } catch (e) {
      // Windows answers EPERM while a lock is being removed
      if (!['EEXIST', 'EPERM', 'EACCES'].includes(e.code)) throw new UsageError(`${lock} could not be created (${e.code}).`);
      try { if (Date.now() - fs.statSync(lock).mtimeMs > LOCK_STALE_MS) { fs.rmSync(lock, { force: true }); continue; } } catch { /* gone: try again */ }
      if (Date.now() > until) throw new UsageError(`Another vsg verify is using ${storeFile(home)}. Wait and run again; if none is running, delete ${lock}.`);
      pause(20);
    }
  }
  try { return change(); } finally { fs.rmSync(lock, { force: true }); }
}

/** Replaces the store in one step. The temporary file holds secrets, so it never stays behind. */
function writeStore(home, store) {
  const tmp = `${storeFile(home)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(store, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    for (let attempt = 0; ; attempt++) {
      try { fs.renameSync(tmp, storeFile(home)); return; } catch (e) {
        // another program (a virus scanner, a reader) can hold the file for a moment
        if (attempt >= 20 || !['EPERM', 'EACCES', 'EBUSY'].includes(e.code)) throw e;
        pause(25);
      }
    }
  } catch (e) {
    throw new UsageError(`${storeFile(home)} could not be written (${e.code}). Check that the file is not read-only.`);
  } finally { fs.rmSync(tmp, { force: true }); }
}

const entryOf = (store, origin) => (Object.hasOwn(store.origins, origin) ? store.origins[origin] : null);

/** { secret } for a proof that is in date, { expired: true } for an old one, else {}. */
export function readProof(home, origin, now = Date.now()) {
  const entry = entryOf(readStore(home), origin);
  if (typeof entry?.secret !== 'string' || !SECRET.test(entry.secret)) return {};
  const made = Date.parse(entry.createdAt);
  if (!(now - made <= PROOF_DAYS * DAY && made <= now + DAY)) return { expired: true };
  return { secret: entry.secret };
}

/** The secret for this origin, created and saved when there is none in date. */
export function ensureProof(home, origin, now = Date.now()) {
  const existing = readProof(home, origin, now);
  if (existing.secret) return existing.secret;
  return locked(home, () => {
    const meanwhile = readProof(home, origin, now);
    if (meanwhile.secret) return meanwhile.secret;
    const store = readStore(home);
    const secret = crypto.randomBytes(32).toString('hex');
    store.version = 2;
    store.origins[origin] = { secret, createdAt: new Date(now).toISOString() };
    writeStore(home, store);
    return secret;
  });
}

/** Forgets the proof for this origin. True when there was one. */
export function withdrawProof(home, origin) {
  if (!entryOf(readStore(home), origin)) return false;
  return locked(home, () => {
    const store = readStore(home);
    if (!entryOf(store, origin)) return false;
    delete store.origins[origin];
    writeStore(home, store);
    return true;
  });
}

const digest = (s) => crypto.createHash('sha256').update(s).digest();
const same = (a, b) => crypto.timingSafeEqual(digest(a), digest(b));

/** True when one of the DNS values is exactly the proof line. */
export function recordsHoldProof(values, secret, origin) {
  const want = proofLine(secret, origin);
  let found = false;
  for (const v of values) found = same(v.trim(), want) || found;
  return found;
}

/** Why the proof file does not prove the origin, or null when it does: the body must be exactly the line, as plain text. */
export function proofFileProblem(buf, contentType, secret, origin) {
  if ((contentType ?? '').split(';')[0].trim().toLowerCase() !== 'text/plain') return 'the proof file is not served as plain text (content type text/plain)';
  let text;
  if (buf[0] === 0xff && buf[1] === 0xfe) text = buf.subarray(2).toString('utf16le');
  else if (buf[0] === 0xfe && buf[1] === 0xff) text = Buffer.from(buf.subarray(2, buf.length - (buf.length % 2))).swap16().toString('utf16le');
  else if (buf.includes(0)) return 'the proof file looks like UTF-16 text, which Windows PowerShell writes with ">". Save it as UTF-8 instead, for example: Set-Content -Encoding ascii public\\.well-known\\vsg-verify.txt "<the line>"';
  else text = buf.toString('utf8').replace(/^\uFEFF/, '');
  return same(text.replace(/\r?\n$/, ''), proofLine(secret, origin)) ? null : 'the proof file does not hold exactly the proof line for this origin, and nothing else';
}
