// Target registration: VSG must never send requests to a site its user did not name. A live check runs only for an origin listed in ~/.vsg/targets.json (honoring VSG_HOME)
// or in the product's vsg.config.json "urls". Authorization happens before any request is made.
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from '../core/errors.mjs';
import { useHideKey, writeUrl } from './resources.mjs';

const ENVIRONMENTS = ['local', 'staging', 'production'];

/** Parses a target URL. Only http(s), no embedded credentials. */
export function parseTargetUrl(text) {
  let u;
  // the text is not quoted back: it may hold a token, and it cannot be read well enough to hide one
  try { u = new URL(String(text)); } catch { throw new UsageError('That is not a valid URL. Pass a full URL such as https://staging.example.com.'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new UsageError(`"${u.protocol}" URLs are not supported. Use http or https.`);
  if (u.username || u.password) throw new UsageError('Target URLs must not contain a username or password.');
  return u;
}

const originOf = (text, where) => {
  try { return parseTargetUrl(text).origin; } catch (e) { throw new UsageError(`${where}: ${e.message}`); }
};

/** Database hosts the builder vouches for, beyond <project>.supabase.co: a bare host, with a port only when it is not 443. */
function hostsOf(value, where, key = 'supabaseHosts', example = 'db.example.com') {
  if (value === undefined) return [];
  const bad = () => new UsageError(`${where}: "${key}" must be a list of host names such as "${example}".`);
  if (!Array.isArray(value)) throw bad();
  return value.map((h) => {
    let u;
    try { u = new URL(`https://${h}`); } catch { throw bad(); }
    if (typeof h !== 'string' || (u.host !== h.toLowerCase() && `${u.host}:443` !== h.toLowerCase())) throw bad();
    return u.host;
  });
}

/** Loads the machine-level targets file. Returns { file, entries: [{ product, origins, environment }], notes }. A missing file means no targets. */
export function loadTargets(home) {
  const file = path.join(home, 'targets.json');
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch { return { file, entries: [], notes: [] }; }
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new UsageError(`${file} is not valid JSON (${e.message}). Fix it and rerun.`); }
  const list = Array.isArray(data) ? data : data?.targets;
  if (!Array.isArray(list)) throw new UsageError(`${file} must be an array or { "targets": [] } of { product, origins, environment }.`);
  const notes = [];
  if (data && !Array.isArray(data) && 'active' in data) notes.push(`${file}: the "active" field is ignored. Nothing in this file turns on active tests: use --active and vsg verify.`);
  const entries = list.map((t, i) => {
    const where = `${file} entry ${i + 1}`;
    if (!t || typeof t !== 'object') throw new UsageError(`${where} must be an object.`);
    if (typeof t.product !== 'string' || !t.product.trim()) throw new UsageError(`${where} needs a "product" name.`);
    if (!Array.isArray(t.origins) || !t.origins.length) throw new UsageError(`${where} needs a non-empty "origins" array.`);
    if (!ENVIRONMENTS.includes(t.environment)) throw new UsageError(`${where} needs "environment" set to local, staging or production.`);
    if ('active' in t) notes.push(`${where} ("${t.product}"): the "active" field is ignored. Nothing in this file turns on active tests: use --active and vsg verify.`);
    return { product: t.product, origins: t.origins.map((o) => originOf(o, where)), environment: t.environment, supabaseHosts: hostsOf(t.supabaseHosts, where), signInHosts: hostsOf(t.signInHosts, where, 'signInHosts', 'login.example.com') };
  });
  return { file, entries, notes };
}

export const isLoopback = (hostname) => hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '[::1]';

/**
 * Finds the entry that authorizes `urlText`, or throws a UsageError (exit 3) without touching the network.
 * Returns { url, displayUrl, origin, hostname, host, environment, entry, description, notes }.
 */
export function authorize(urlText, { home, repoConfig = null, repoPath = null }) {
  const url = parseTargetUrl(urlText);
  useHideKey(home); // before anything is written about any address
  const { file, entries, notes } = loadTargets(home);
  const hit = entries.find((e) => e.origins.includes(url.origin));
  // what is written about the address: the same hiding as for the addresses on the list, and no fragment
  const base = { url: url.href, displayUrl: writeUrl(url.href), origin: url.origin, hostname: url.hostname, host: url.host, notes };
  if (hit) {
    return { ...base, environment: hit.environment, supabaseHosts: hit.supabaseHosts, signInHosts: hit.signInHosts, entry: { source: file, product: hit.product },
      description: `${file}: product "${hit.product}", origin ${url.origin}, environment ${hit.environment}` };
  }
  const cfgHit = (repoConfig?.urls ?? []).some((u) => { try { return new URL(u).origin === url.origin; } catch { return false; } });
  if (cfgHit) {
    const where = repoPath ? path.join(repoPath, 'vsg.config.json') : 'vsg.config.json';
    return { ...base, supabaseHosts: [], signInHosts: [], environment: isLoopback(url.hostname) ? 'local' : 'staging', entry: { source: where, product: null },
      description: `${where}: urls entry for ${url.origin}` };
  }
  throw new UsageError(`${url.origin} is not a registered target, so no request was made. Add its origin to ${file} (the project owner approves this) or to "urls" in the product's vsg.config.json.`);
}

export const MAX_RPS = 2;
export const MAX_LOCAL_RPS = 100;

/** Requests per second: 2 by default. Only a targets.json entry with environment "local" on a loopback host may go faster. */
export function resolveRate(rateFlag, auth) {
  if (rateFlag === undefined) return MAX_RPS;
  const n = Number(rateFlag);
  if (!Number.isFinite(n) || n <= 0) throw new UsageError('--rate must be a positive number of requests per second.');
  const localEntry = auth.environment === 'local' && isLoopback(auth.hostname) && path.basename(auth.entry.source) === 'targets.json';
  if (n > MAX_RPS && !localEntry) throw new UsageError(`--rate above ${MAX_RPS} requests per second is allowed only for a loopback origin registered as local in targets.json.`);
  return Math.min(n, MAX_LOCAL_RPS);
}
