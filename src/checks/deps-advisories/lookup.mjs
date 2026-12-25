// The only network code of this check. It sends public package names and versions to OSV, reads advisory records back, and
// downloads the CISA list of exploited vulnerabilities. Nothing about the project is ever part of a request.
import fs from 'node:fs';
import path from 'node:path';
import { sha256 } from '../../core/findings.mjs';
import { vsgHome } from '../../core/paths.mjs';
import { ADVISORY_ID, cleanText, slimRecord } from './advisories.mjs';

export const OSV_URL = 'https://api.osv.dev';
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const LIMITS = { requestTimeoutMs: 10_000, totalTimeoutMs: 60_000, batchBytes: 8_000_000, recordBytes: 4_000_000, kevBytes: 32_000_000, batchSize: 1000 };
const DAY = 24 * 60 * 60 * 1000;
const MAX_PAGES = 20;
const MAX_ADVISORIES = 3000;
const CONCURRENCY = 8;
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/** kind says what went wrong: 'connect', 'status', 'unreadable', 'timeout' or 'other'. */
export class LookupError extends Error {
  constructor(message, kind = 'other') { super(message); this.kind = kind; }
}

/**
 * Where requests go. The only way to change it is flags.depsAdvisories, which exists for tests: flags are built in code (the command
 * line never fills this key, and no project file or environment variable is read into it), and only an address on this computer is
 * accepted, so it can never send anything to another machine. Limits can only be lowered.
 */
export function endpoints(flags) {
  const seam = flags?.depsAdvisories;
  const out = { osv: OSV_URL, kev: KEV_URL, ...LIMITS };
  if (!seam) return out;
  for (const [key, value] of [['osv', seam.osvUrl], ['kev', seam.kevUrl]]) {
    const u = new URL(String(value));
    if (!LOOPBACK.has(u.hostname) || u.username || u.password) throw new LookupError('a test address for the dependency lookup must be on this computer');
    out[key] = String(value).replace(/\/$/, '');
  }
  for (const key of Object.keys(LIMITS)) if (Number.isInteger(seam[key]) && seam[key] > 0) out[key] = Math.min(seam[key], LIMITS[key]);
  return out;
}

// ---- cache: one file per entry under the VSG home folder, never inside the project ----
export function cacheDir(repo) {
  const dir = path.resolve(vsgHome(), 'cache', 'deps-advisories');
  const rel = path.relative(path.resolve(repo), dir);
  return rel.startsWith('..') || path.isAbsolute(rel) ? dir : null; // a VSG home inside the project: do without a cache
}
const fileFor = (dir, key) => path.join(dir, `${sha256(JSON.stringify(key)).slice(0, 40)}.json`);
function cacheRead(dir, key, now) {
  if (!dir) return undefined;
  try {
    const e = JSON.parse(fs.readFileSync(fileFor(dir, key), 'utf8'));
    const age = now - e.fetchedAt;
    // the stored key must be exactly the one asked for, so an entry can never answer for another package or version
    return JSON.stringify(e.key) === JSON.stringify(key) && age >= 0 && age < DAY ? e.value : undefined;
  } catch { return undefined; }
}
function cacheWrite(dir, key, value, now) {
  if (!dir) return;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = fileFor(dir, key);
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ key, fetchedAt: now, value }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch { /* the cache only saves requests */ }
}

// No redirect is followed at all: the answer is handed back as a plain status, which counts as a failure.
const noRedirect = async (url, init) => {
  const res = await globalThis.fetch(url, init);
  if (res.status < 300 || res.status >= 400) return res;
  await res.body?.cancel().catch(() => {});
  return new Response(null, { status: res.status === 304 ? 502 : res.status });
};

// hosts that have answered in this process: a kept-open connection to one of them may be reused
const answered = new Set();

function client(ctx, config) {
  const deadline = Date.now() + config.totalTimeoutMs;
  return async function request(url, { body, maxBytes }, again = true) {
    const { host, hostname } = new URL(url);
    const left = deadline - Date.now();
    if (left <= 0) throw new LookupError(`the lookups timed out: they took longer than ${Math.round(config.totalTimeoutMs / 1000)} seconds`, 'timeout');
    let res;
    try {
      res = await ctx.fetch(url, {
        method: body ? 'POST' : 'GET',
        headers: { 'User-Agent': `vsg/${ctx.vsgVersion}`, Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
        ...(body ? { body } : {}),
        timeoutMs: Math.min(config.requestTimeoutMs, left), retries: 0, allowHosts: [host], strictHosts: true, maxBytes, fetchImpl: noRedirect,
      });
    } catch (e) {
      if (/exceeds/.test(e.message)) throw new LookupError(`${hostname} sent more data than expected, so the answer could not be read`, 'unreadable');
      if (/abort|timeout/i.test(e.message)) throw new LookupError(`${hostname} did not answer in time (the lookup timed out)`, 'timeout');
      if (/terminated/i.test(e.message)) throw new LookupError(`the answer from ${hostname} was cut off and could not be read`, 'unreadable');
      // A kept-open connection can be closed by the server while this process is busy, and fails on reuse. These requests only read, so
      // one more try is safe. A host that never answered is not tried again.
      if (again && answered.has(host)) return request(url, { body, maxBytes }, false);
      throw new LookupError(`VSG could not connect to ${hostname}`, 'connect');
    }
    answered.add(host);
    if (res.status >= 300 && res.status < 400) throw new LookupError(`${hostname} tried to redirect the request, which VSG refuses`, 'status');
    if (res.status !== 200) throw new LookupError(`${hostname} answered with an error (status ${res.status})`, 'status');
    try { return JSON.parse(res.body.toString('utf8')); } catch { throw new LookupError(`${hostname} sent an answer that could not be read (it is not valid JSON)`, 'unreadable'); }
  };
}

const badShape = () => new LookupError('the advisory database sent an answer that could not be read (it is in an unexpected shape)', 'unreadable');
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

async function pool(items, fn) {
  const queue = [...items];
  let failed = null;
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, async () => {
    while (queue.length && !failed) { try { await fn(queue.shift()); } catch (e) { failed = e; } }
  }));
  if (failed) throw failed;
}

/** Advisory ids for each package: [{ name, version, ecosystem }] in, Map index -> [id] out. */
async function advisoryIds(request, config, dir, packages, now, store) {
  const keyFor = (p) => ['query', config.osv, p.ecosystem, p.name, p.version];
  const ids = new Map();
  let pending = [];
  packages.forEach((p, i) => {
    const hit = cacheRead(dir, keyFor(p), now);
    if (Array.isArray(hit) && hit.every((x) => ADVISORY_ID.test(x))) ids.set(i, hit);
    else pending.push({ i, token: null });
  });
  const found = new Map(pending.map(({ i }) => [i, new Set()]));
  for (let page = 0; pending.length; page++) {
    if (page >= MAX_PAGES) throw new LookupError('the advisory database sent too many pages of results');
    const next = [];
    for (let at = 0; at < pending.length; at += config.batchSize) {
      const batch = pending.slice(at, at + config.batchSize);
      const queries = batch.map(({ i, token }) => ({ package: { name: packages[i].name, ecosystem: packages[i].ecosystem }, version: packages[i].version, ...(token ? { page_token: token } : {}) }));
      const answer = await request(`${config.osv}/v1/querybatch`, { body: JSON.stringify({ queries }), maxBytes: config.batchBytes });
      if (!isObject(answer) || !Array.isArray(answer.results) || answer.results.length !== batch.length) throw badShape();
      answer.results.forEach((r, n) => {
        if (!isObject(r) || (r.vulns !== undefined && !Array.isArray(r.vulns))) throw badShape();
        for (const v of r.vulns ?? []) {
          if (typeof v?.id !== 'string' || !ADVISORY_ID.test(v.id)) throw badShape();
          found.get(batch[n].i).add(v.id);
        }
        if (r.next_page_token !== undefined) {
          if (typeof r.next_page_token !== 'string' || !/^[A-Za-z0-9+/=_.:-]{1,2000}$/.test(r.next_page_token)) throw badShape();
          next.push({ i: batch[n].i, token: r.next_page_token });
        }
      });
    }
    pending = next;
  }
  for (const [i, set] of found) {
    const list = [...set].sort();
    ids.set(i, list);
    store(keyFor(packages[i]), list);
  }
  return ids;
}

async function records(request, config, dir, ids, now, store) {
  if (ids.length > MAX_ADVISORIES) throw new LookupError('there are more advisories than VSG can read in one run');
  const out = new Map();
  await pool(ids, async (id) => {
    const key = ['advisory', config.osv, id];
    let record = cacheRead(dir, key, now);
    if (record?.id !== id || !Array.isArray(record.affected)) {
      const answer = await request(`${config.osv}/v1/vulns/${encodeURIComponent(id)}`, { maxBytes: config.recordBytes });
      if (!isObject(answer) || answer.id !== id) throw badShape();
      record = slimRecord(answer);
      store(key, record);
    }
    out.set(id, record);
  });
  return out;
}

async function exploitedList(request, config, dir, now, store) {
  const key = ['kev', config.kev];
  const hit = cacheRead(dir, key, now);
  if (Array.isArray(hit?.cves)) return hit;
  const answer = await request(config.kev, { maxBytes: config.kevBytes });
  if (!isObject(answer) || !Array.isArray(answer.vulnerabilities) || !answer.vulnerabilities.length) throw new LookupError('the CISA exploited list came back in an unexpected shape');
  const value = {
    version: cleanText(answer.catalogVersion ?? 'unknown', 40),
    cves: answer.vulnerabilities.map((v) => v?.cveID).filter((c) => typeof c === 'string' && /^CVE-\d{4}-\d{4,}$/.test(c)).sort(),
  };
  store(key, value);
  return value;
}

/**
 * Looks up the given public packages. Returns { byPackage: [[record]] (same order as packages), kev: { version, cves: Set } | null }.
 * Throws LookupError with a plain reason when anything cannot be read completely.
 */
export async function lookup(ctx, packages, now = Date.now()) {
  if (!packages.length) return { byPackage: [], kev: null };
  const config = endpoints(ctx.flags);
  const dir = cacheDir(ctx.repo);
  const request = client(ctx, config);
  // Writing thousands of cache files blocks this process for seconds. Between two requests that lets the server close the idle
  // connection (the next request then fails) and eats the total time limit, so everything is written after the last request.
  const writes = [];
  const store = (key, value) => writes.push([key, value]);
  try {
    const ids = await advisoryIds(request, config, dir, packages, now, store);
    const unique = [...new Set([...ids.values()].flat())].sort();
    const byId = await records(request, config, dir, unique, now, store);
    const byPackage = packages.map((_p, i) => ids.get(i).map((id) => byId.get(id)));
    if (!byPackage.some((list) => list.some((r) => !r.withdrawn))) return { byPackage, kev: null };
    const kev = await exploitedList(request, config, dir, now, store);
    return { byPackage, kev: { version: kev.version, cves: new Set(kev.cves) } };
  } finally {
    for (const [key, value] of writes) cacheWrite(dir, key, value, now);
  }
}
