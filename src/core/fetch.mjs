// Fetch wrapper: host allowlist, timeout, retries for GET, redirect checks, and an on-disk cache with age reporting.
import fs from 'node:fs';
import path from 'node:path';
import { FetchError } from './errors.mjs';
import { sha256 } from './findings.mjs';
import { vsgHome } from './paths.mjs';

/** The services VSG is documented to contact. Product origins and other hosts are passed in explicitly. */
export const DOCUMENTED_HOSTS = [
  'api.osv.dev', 'osv-vulnerabilities.storage.googleapis.com',
  'www.cisa.gov', 'api.first.org',
  'registry.npmjs.org', 'api.npmjs.org', 'pypi.org', 'files.pythonhosted.org',
  'api.github.com', 'github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com', 'raw.githubusercontent.com',
  'api.supabase.com', 'ghcr.io', 'registry-1.docker.io',
];
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const isLocalHost = (h) => LOCAL_HOSTS.has(h) || h.endsWith('.localhost');
const DAY = 24 * 60 * 60 * 1000;

function checkAllowed(url, allowHosts, strictHosts = false) {
  let u;
  try { u = new URL(url); } catch { throw new FetchError(`Invalid URL "${url}".`); }
  const host = u.hostname.toLowerCase();
  // strictHosts: only the caller's hosts (a live session's one registered origin), never the documented endpoints
  const allowed = new Set([...(strictHosts ? [] : DOCUMENTED_HOSTS), ...allowHosts.map((h) => h.toLowerCase())]);
  // an allowHosts entry may be a bare host or host:port; a registered origin passes host:port so other ports stay refused
  if (!allowed.has(host) && !allowed.has(u.host.toLowerCase())) throw new FetchError(`Host "${host}" is not an allowed endpoint. Register it as a target or use a documented endpoint.`);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLocalHost(host))) {
    throw new FetchError(`Refusing non-HTTPS request to "${host}". Only local targets may use HTTP.`);
  }
  return u;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Reads at most `cap` bytes of a response body, then cancels the stream. Returns { buf, truncated }. */
export async function readCapped(res, cap) {
  if (!res.body) return { buf: Buffer.alloc(0), truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let n = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    n += value.length;
    if (n > cap) { truncated = true; await reader.cancel().catch(() => {}); break; }
  }
  const all = Buffer.concat(chunks);
  return { buf: truncated ? all.subarray(0, cap) : all, truncated };
}

// Credentials belong to the host they were meant for. Like fetch's own redirect handling, drop them when a redirect changes origin.
const CREDENTIAL_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization', 'apikey', 'x-api-key']);
const withoutCredentials = (headers) => Object.fromEntries(Object.entries(headers ?? {}).filter(([k]) => !CREDENTIAL_HEADERS.has(k.toLowerCase())));

/**
 * Returns { ok, status, headers, body: Buffer }. Never throws for HTTP error statuses; throws FetchError for
 * disallowed hosts and for network failure after retries. Only GET is retried (write probes are never retried).
 * strictHosts: only allowHosts are allowed (no documented endpoints), and a redirect is followed only within the origin first asked
 * for. Any other redirect is not followed: the 3xx response is returned as it is.
 */
export async function vfetch(url, {
  method = 'GET', headers = {}, body, timeoutMs = 30_000, retries = 2, retryDelayMs = 500, allowHosts = [], strictHosts = false, maxBytes = 1_000_000_000,
  fetchImpl = globalThis.fetch,
} = {}) {
  checkAllowed(url, allowHosts, strictHosts);
  const attempts = method === 'GET' ? retries + 1 : 1;
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt > 0) await sleep(retryDelayMs * 2 ** (attempt - 1));
    let failure = null; // per attempt: an earlier attempt's failure must not mask this one
    try {
      let current = url;
      let sent = headers;
      let done = false;
      for (let hop = 0; hop <= 5 && !done; hop++) {
        checkAllowed(current, allowHosts, strictHosts); // every redirect target is checked too
        const res = await fetchImpl(current, { method, headers: sent, body, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
        const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
        if (location) {
          const next = new URL(location, current);
          let follow = true;
          // strictHosts: the whole origin of every hop (scheme, host and port) must be the one first asked for
          if (strictHosts) follow = next.origin === new URL(url).origin;
          if (follow) {
            if (next.origin !== new URL(current).origin) sent = withoutCredentials(sent);
            current = next.href;
            continue;
          }
        }
        const { buf, truncated } = await readCapped(res, maxBytes);
        if (truncated) throw new FetchError(`Response from ${new URL(current).hostname} exceeds ${maxBytes} bytes.`);
        if ((res.status >= 500 || res.status === 429) && attempt < attempts - 1) { failure = new FetchError(`HTTP ${res.status}`); done = true; continue; }
        return { ok: res.ok, status: res.status, headers: res.headers, body: buf };
      }
      if (!failure) throw new FetchError('Too many redirects.');
    } catch (e) {
      if (e instanceof FetchError && /not an allowed|non-HTTPS|exceeds|Invalid URL|Too many/.test(e.message)) throw e;
      failure = e;
    }
    lastError = failure;
  }
  throw new FetchError(`Request to ${new URL(url).hostname} failed: ${lastError?.message ?? 'unknown error'}.`);
}

const cacheFile = (url) => path.join(vsgHome(), 'cache', `${sha256(url).slice(0, 32)}.json`);

/**
 * GET with a disk cache. Fresh cache (age <= ttlMs) is used without a request. If the network fails, a cache no older
 * than maxStaleMs is returned with degraded: true; otherwise this throws (the calling check becomes not_run).
 * Returns { body, source: 'cache'|'network'|'stale-cache', ageMs, degraded }.
 */
export async function cachedGet(url, { ttlMs = DAY, maxStaleMs = 7 * DAY, now = Date.now, ...opts } = {}) {
  const file = cacheFile(url);
  let entry = null;
  try { entry = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* no usable cache */ }
  const age = entry ? now() - entry.fetchedAt : Infinity;
  if (entry && age <= ttlMs) return { body: Buffer.from(entry.body, 'base64'), source: 'cache', ageMs: age, degraded: false };
  let failure;
  try {
    const res = await vfetch(url, opts);
    if (res.ok) {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ url, fetchedAt: now(), body: res.body.toString('base64') }), { mode: 0o600 });
      fs.renameSync(tmp, file);
      return { body: res.body, source: 'network', ageMs: 0, degraded: false };
    }
    failure = `HTTP ${res.status}`;
  } catch (e) {
    if (/not an allowed|non-HTTPS/.test(e.message)) throw e;
    failure = e.message;
  }
  if (entry && age <= maxStaleMs) return { body: Buffer.from(entry.body, 'base64'), source: 'stale-cache', ageMs: age, degraded: true };
  const why = entry ? `cached copy is ${Math.floor(age / DAY)} days old (limit ${Math.floor(maxStaleMs / DAY)})` : 'no cached copy';
  throw new FetchError(`Feed ${new URL(url).hostname} is unreachable (${failure}) and ${why}.`);
}
