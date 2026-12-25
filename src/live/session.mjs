// A live session: the only way live checks touch the network. Every request is a GET, passes one shared rate limiter and
// one shared request budget (retries and redirects included) and has a timeout.
//
// Passive requests (get, page, scripts) go to the one registered origin, which must not resolve to a private or loopback address
// unless it is this machine (and then it must resolve to nothing else). Active requests (session.active, docs/live-contract.md) are
// refused until the ownership proof has succeeded in this session, carry the test-account credentials only to that origin, may also
// ask one declared Supabase project for row counts, never follow a redirect, and hand back a summary of a response, never its body.
// Every rail of section 3 lives in this file (with net.mjs for where a connection may go).
import { FetchError } from '../core/errors.mjs';
import { readCapped, vfetch } from '../core/fetch.mjs';
import { scrubText, scrubUrl, sha256 } from '../core/findings.mjs';
import { assertAddresses, bare, guardedFetch } from './net.mjs';
import { dnsName, MAX_PROOF_BYTES, PROOF_PATH, proofFileProblem, recordsHoldProof } from './proof.mjs';
import { headerText, recordOf } from './record.mjs';
import { looksLikeItChangesSomething } from './resources.mjs';
import { isPublicKey, isPublishableKey } from './supabase-key.mjs';
import { isLoopback } from './targets.mjs';
import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';

const TIMEOUT_MS = 20_000;
export const MAX_SCRIPT_FILES = 200;
export const MAX_SCRIPT_BYTES = 50 * 1024 * 1024;
const MAX_ONE_SCRIPT = 15 * 1024 * 1024;
export const MAX_REQUESTS = 500;
export const MAX_REDIRECTS = 5; // followed for one active request
export const MAX_ACTIVE_BYTES = 1024 * 1024;
export const MAX_ACTIVE_MS = 10 * 60 * 1000;
export const MAX_ACTIVE_RPS = 2;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const NO_BODY = new Set([101, 204, 205, 304]);

/** An active request that was not sent ('cap', 'time') or got no usable answer ('failed'). The message never quotes anything sent or received. */
export class ActiveError extends FetchError {
  constructor(kind, message) { super(message); this.kind = kind; }
}

const SCRIPT_TAG = /<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)/gi;
const LINK_JS = /<link\b[^>]*?\bhref\s*=\s*["']?([^"'\s>]+?\.m?js(?:\?[^"'\s>]*)?)["']?/gi;
const NEXT_STATIC = /_next\/static\/[A-Za-z0-9_\-./%[\]~@]+?\.js/g;

/** Candidate script URLs in a document, as absolute same-origin URLs. */
export function scriptUrlsIn(text, baseUrl, origin) {
  const found = new Set();
  const add = (raw) => {
    try {
      const u = new URL(raw.replace(/&amp;/g, '&'), baseUrl);
      if (u.origin !== origin || !/^https?:$/.test(u.protocol)) return;
      u.hash = '';
      found.add(u.href);
    } catch { /* not a URL */ }
  };
  for (const re of [SCRIPT_TAG, LINK_JS]) for (const m of text.matchAll(re)) add(m[1]);
  for (const m of text.matchAll(NEXT_STATIC)) add(`/${m[0]}`);
  return [...found];
}

// A response's content type and field names come from the server, which could echo a credential back through them. Only known media
// types are named, and a field name is shown only when it looks like a field name and shares nothing with a credential.
export const MEDIA_TYPES = new Set(['application/json', 'application/problem+json', 'application/ld+json', 'application/pdf', 'application/xml', 'application/zip', 'application/octet-stream',
  'application/javascript', 'text/html', 'text/plain', 'text/csv', 'text/xml', 'text/css', 'text/javascript', 'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/svg+xml']);
// A field name is shown only when every word in it is an everyday word of database columns and APIs. A name of a person, a city, an
// illness or an id cannot be told from a field name by its shape, so anything else is numbered instead.
const FIELD = /^_?[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const WORDS = new Set(('access account accounts active actor address admin age alias amount amounts api archived at attachment attachments author avatar balance bank bic billing bio birth body brand budget by cancelled card cart category channel city code color comment comments company completed config contact content context count country coupon created currency current cursor customer customers data date day days default deleted delivery department desc description detail details device digits direction discount display dob document documents domain done download draft due duration email emails enabled end ends entries entry error errors event events expires expiry external fax featured fee field fields file files filter first flag folder from full gender group groups has hash height hidden history home host href iban icon id ids image images in index info initials input internal invite invoice invoices is item items job key kind label labels language last lat level limit line lines link links list lng locale location locked log login logo max members message messages meta metadata method middle min mime mobile mode model modified month name names nickname next note notes notification number object of off offset ok old on open option options order orders org organization origin output owner page pages paid parent password path payment payments pdf pending per percent permission permissions phone photo plan plans points position postal post posts prefix preferences prev price primary priority private product products profile project projects provider public published quantity query rate rating ratio read reason received record records ref reference region release remaining reply report request required reset resource result results role roles row rows salary score search secret section seen sent sequence session settings severity shared shipping short sign signed size slug snapshot sort source ssn stage start started starts state stats status step stock street sub subject subscription subtotal success suffix summary support tag tags target tax team teams tenant text theme thumbnail tier time timezone title to token total totals tracking transaction transactions trial type types unit unread until updated upload uri url usage used user username users uuid valid value values verified version view viewer views visibility visible week weight width workspace year zip').split(' '));
const isFieldName = (name) => FIELD.test(name) && name.split(/[-_]+|(?<=[a-z0-9])(?=[A-Z])/).filter(Boolean)
  .every((w) => WORDS.has(w.toLowerCase()) || /^[a-z]\d{0,2}$/i.test(w) || /^\d{1,2}$/.test(w));
const MAX_FIELDS = 30;
// Where a sign-in redirect goes: a sign-in or sign-up page (by the shape of its path, in several languages), the home page, or a hosted
// sign-in service. A same-site path in another language is recognized by the form on the page (the cross-account check looks).
const SIGN_IN = /(?:^|\/)(?:log[-_]?in|sign[-_]?in|sign[-_]?up|register|registration|sso|authorize|authenticate|auth|inloggen|aanmelden|anmelden|einloggen|connexion|se-connecter|inscription|iniciar-sesion|acceder|entrar|accedi|logowanie|zaloguj|giris|logga-in)(?:\/|\.[a-z]+$|$)/i;
// Hosted sign-in services, by registered domain, never by the first label of a name: anyone can register "login.example-files.com".
// [host, path]: a host that starts with "." stands for any name under that domain; the path must start as given. https only.
export const SIGN_IN_PROVIDERS = [
  ['accounts.google.com', '/'], ['login.microsoftonline.com', '/'], ['github.com', '/login'],
  ['.auth0.com', '/'], ['.okta.com', '/'], ['.clerk.accounts.dev', '/'], ['.supabase.co', '/auth/v1/'], ['.amazoncognito.com', '/'],
  ['.b2clogin.com', '/'], ['.authkit.app', '/'], ['api.workos.com', '/sso/'], ['api.workos.com', '/user_management/authorize'],
  ['api.stytch.com', '/v1/public/'], ['test.stytch.com', '/v1/public/'],
];

/** True for a redirect to a sign-in service on the list above, or to a host the builder listed in "signInHosts". */
export function isSignInService(url, listed = []) {
  if (url.protocol !== 'https:') return false;
  if (listed.includes(url.host.toLowerCase())) return true;
  return !url.port && SIGN_IN_PROVIDERS.some(([host, path]) => (host.startsWith('.') ? url.hostname.endsWith(host) : url.hostname === host) && url.pathname.startsWith(path));
}
// a page that asks for a password, or a form that posts to a sign-in address
const SIGN_IN_FORM = /<input\b[^>]*\btype\s*=\s*["']?password\b|<form\b[^>]*\baction\s*=\s*["'][^"']*(?:login|signin|sign-in|sign_in)/i;
// a bot check shown instead of the page: its wording, not the widgets that also sit on ordinary forms
const CHALLENGE = /checking (?:your|the) browser|verify(?:ing)? (?:that )?you(?:'re| are) (?:a )?human|<title>\s*just a moment|attention required! \| cloudflare|cf_chl_opt|cf-challenge/i;

/** Why this address may not be asked for rows, or null. `supabaseHosts` come from the builder's own targets.json, never from a project. */
export function databaseHostProblem(address, { loopback = false, supabaseHosts = [] } = {}) {
  let u;
  try { u = new URL(address); } catch { return 'the Supabase address is not a URL'; }
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return 'the Supabase address must be only the project address, with no path, query or password';
  const local = isLoopback(u.hostname);
  if (local && !loopback) return 'the Supabase address points at this machine, but the site under test does not';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) return 'the Supabase address must use https';
  if (!local && !/^[a-z0-9]{20}\.supabase\.co$/.test(u.host) && !supabaseHosts.includes(u.host.toLowerCase())) {
    return `the Supabase address is not a <project>.supabase.co address. If it is really yours, add "supabaseHosts": ["${u.host}"] to your site's entry in ~/.vsg/targets.json`;
  }
  return null;
}

/**
 * opts: { origin, url, environment, rps, fetchImpl, resolver, clock, maxRequests, active }.
 * get(pathOrUrl, { headers, maxBytes, method }) returns { status, headers, body, truncated, url } or throws FetchError.
 * active (absent unless this is an active run): { version, accounts, anonKey, resources, secrets, supabaseHosts, maxDurationMs }.
 * maxRequests, maxDurationMs and rps can only tighten the limits of an active run. proofSecret is the stored ownership secret.
 */
export function createSession({ origin, url, displayUrl = scrubUrl(url), environment = 'staging', rps = 2, fetchImpl, resolver = null, clock = null, maxRequests = MAX_REQUESTS, active = null, proofSecret = null, version }) {
  const originUrl = new URL(origin);
  const local = isLoopback(originUrl.hostname);
  const lookup = resolver?.lookup ? (name) => resolver.lookup(name) : undefined;
  // for a site that is not this machine, the address rule is applied to the connection itself
  const passiveFetch = fetchImpl ?? (local ? globalThis.fetch
    : (u, init) => guardedFetch(u, { ...init, headers: { 'accept-encoding': 'gzip, br', ...init.headers }, rule: 'public', decompress: true }));
  if (active) rps = Math.min(rps, MAX_ACTIVE_RPS);
  const interval = 1000 / rps;
  const now = clock?.now ?? (() => Date.now());
  const wait = clock?.sleep ?? sleep;
  const cap = Math.min(maxRequests, MAX_REQUESTS);
  let nextSlot = 0;
  let used = 0;
  let capHit = false;
  const requests = [];
  const offOrigin = new Set(); // origins the site redirected to; none of them was followed

  /** Counts one request against the run's budget, before it is sent. */
  function take() {
    if (used >= cap) { capHit = true; throw new ActiveError('cap', `Too many requests: this run reached its limit of ${cap}, so this one was not sent.`); }
    used++;
  }

  async function slot() {
    const t = now();
    const at = Math.max(t, nextSlot);
    nextSlot = at + interval; // reserved synchronously, so concurrent callers queue behind each other
    if (at > t) await wait(at - t);
  }

  async function get(target, { headers = {}, maxBytes = 2 * 1024 * 1024, method = 'GET' } = {}) {
    if (method !== 'GET') throw new FetchError(`Live checks only send GET, not ${method}.`);
    const u = new URL(target, url);
    if (u.origin !== origin) throw new FetchError(`Refusing ${u.origin}: outside the registered origin ${origin}.`);
    try { await assertAddresses(originUrl.hostname, local ? 'loopback' : 'public', lookup); } catch (e) { throw new FetchError(`Refusing to connect: ${e.message}.`); }
    let truncated = false;
    let finalUrl = u.href;
    const limited = async (reqUrl, init) => {
      const stop = session.signal?.(); // the running check's time limit (set by the pipeline)
      stop?.throwIfAborted();
      take();
      await slot();
      stop?.throwIfAborted();
      finalUrl = reqUrl;
      const res = await passiveFetch(reqUrl, stop ? { ...init, signal: AbortSignal.any([init.signal, stop]) } : init);
      requests.push({ method: init.method, path: new URL(reqUrl).pathname, status: res.status });
      const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
      if (location) { try { const to = new URL(location, reqUrl).origin; if (to !== origin) offOrigin.add(to); } catch { /* not a URL */ } }
      const { buf, truncated: t } = await readCapped(res, maxBytes);
      if (t) truncated = true;
      return new Response(NO_BODY.has(res.status) ? null : buf, { status: res.status, statusText: res.statusText, headers: res.headers });
    };
    const res = await vfetch(u.href, { method, headers: { 'user-agent': 'vsg-passive-check', accept: '*/*', ...headers }, timeoutMs: TIMEOUT_MS, allowHosts: [originUrl.host], strictHosts: true, fetchImpl: limited });
    return { status: res.status, headers: res.headers, body: res.body, truncated, url: u.href, finalUrl };
  }

  let pagePromise;
  /** The entry page, fetched once. Throws FetchError when it cannot be read. */
  const page = () => (pagePromise ??= get(url, { maxBytes: 5 * 1024 * 1024 }).then((r) => ({ ...r, text: r.body.toString('utf8') })));

  let scriptsPromise;
  /** Same-origin scripts found in the entry page and, for Next.js chunks, inside other scripts. Capped at 200 files and 50 MB. */
  const scripts = () => (scriptsPromise ??= (async () => {
    const p = await page();
    const queue = scriptUrlsIn(p.text, p.finalUrl ?? p.url, origin); // relative addresses start where a redirect ended
    const seen = new Set(queue);
    const items = [];
    const failed = [];
    let bytes = 0;
    let capped = false;
    let notScanned = 0;
    while (queue.length) {
      const next = queue.shift();
      if (items.length >= MAX_SCRIPT_FILES || bytes >= MAX_SCRIPT_BYTES) { capped = true; notScanned = queue.length + 1; break; }
      let r;
      try { r = await get(next, { maxBytes: Math.min(MAX_ONE_SCRIPT, MAX_SCRIPT_BYTES - bytes) }); } catch (e) { failed.push({ url: next, reason: e.message }); continue; }
      if (r.status !== 200) { failed.push({ url: next, reason: `HTTP ${r.status}` }); continue; }
      bytes += r.body.length;
      items.push({ url: next, body: r.body, headers: r.headers, truncated: r.truncated });
      for (const more of scriptUrlsIn(r.body.toString('latin1'), next, origin)) if (!seen.has(more)) { seen.add(more); queue.push(more); }
    }
    return { items, failed, bytes, capped, notScanned };
  })());

  const session = { origin, url, displayUrl, host: originUrl.host, hostname: originUrl.hostname, environment, rps, resolver, requests, offOrigin, get, page, scripts,
    get used() { return used; }, get capHit() { return capHit; } };
  if (active) session.active = createActive(active);
  // may VSG ask for files it guesses (/.env and the like)? Only on this machine, or where ownership is proven (contract, section 1)
  let proven;
  session.ownershipProven = () => (proven ??= (async () => {
    if (local || session.active?.unlocked) return true;
    if (!proofSecret) return false;
    return (await createActive({ version }).checkProof(proofSecret)).ok;
  })());
  return session;

  function createActive(settings) {
    const { version = '0.0.0', accounts = {}, anonKey = null, resources = null, secrets = [], supabaseHosts = [], signInHosts = [], maxDurationMs = MAX_ACTIVE_MS } = settings;
    const userAgent = `vsg/${version} (+active check)`;
    const loopback = local;
    const limitMs = Math.min(maxDurationMs, MAX_ACTIVE_MS);
    let unlocked = false;
    let deadline = null;
    let database = null;
    const scrub = (text) => scrubText(text, secrets);

    const has = (who) => Boolean(accounts[who]?.cookie || accounts[who]?.authorization);
    const credentialsOf = (who) => (who === 'anon' ? {} : {
      ...(accounts[who].cookie ? { cookie: accounts[who].cookie } : {}),
      ...(accounts[who].authorization ? { authorization: accounts[who].authorization } : {}),
    });

    /** The one place an active request leaves from. Private: callers reach it only through the functions below. */
    async function send(target, { method, headers = {}, rule, maxBytes, timed }) {
      if (method !== 'GET') throw new ActiveError('failed', 'Live checks only send GET.');
      if (timed) deadline ??= now() + limitMs;
      const remaining = () => (timed ? deadline - now() : Infinity);
      const outOfTime = () => new ActiveError('time', 'the active tests reached their time limit, so this request was not sent');
      const stop = session.signal?.();
      if (remaining() <= 0 || stop?.aborted) throw outOfTime();
      try { await assertAddresses(new URL(target).hostname, rule, lookup); } catch (e) { throw new ActiveError('failed', e.message); }
      take();
      await slot();
      if (remaining() <= 0 || stop?.aborted) throw outOfTime();
      const timeout = AbortSignal.timeout(Math.max(1, Math.min(TIMEOUT_MS, Math.ceil(remaining()))));
      const init = { method, headers: { 'user-agent': userAgent, accept: '*/*', 'accept-encoding': 'identity', ...headers }, redirect: 'manual',
        signal: stop ? AbortSignal.any([timeout, stop]) : timeout, rule };
      try {
        const res = await (fetchImpl ?? guardedFetch)(target, init);
        requests.push({ method, path: new URL(target).pathname, status: res.status });
        const { buf, truncated } = await readCapped(res, maxBytes);
        return { status: res.status, headers: res.headers, buf, truncated };
      } catch (e) {
        // the underlying message can quote a header value, so only a plain error code is passed on
        const code = e?.cause?.code ?? e?.code ?? e?.name;
        throw new ActiveError('failed', `the request got no usable answer${typeof code === 'string' && /^[A-Za-z_]{2,40}$/.test(code) ? ` (${code})` : ''}`);
      }
    }

    /** A URL on the verified origin, built so that a path can never name another host. */
    function onOrigin(path) {
      const u = typeof path === 'string' && path.startsWith('/') ? new URL(origin + path) : null;
      if (!u || u.origin !== origin) throw new ActiveError('failed', 'refusing an address outside the verified origin');
      u.hash = '';
      return u.href;
    }

    function fieldsOf(buf) {
      let value;
      try { value = JSON.parse(buf.toString('utf8')); } catch { return null; }
      if (Array.isArray(value)) return { list: true, names: [], withheld: 0 };
      if (!value || typeof value !== 'object') return null;
      const all = Object.keys(value);
      let hidden = 0;
      const names = all.slice(0, MAX_FIELDS).map((k) => (isFieldName(k) && scrub(k) === k
        && !secrets.some((s) => (s.includes(k) && k.length >= 6) || (s.length >= 4 && k.includes(s))) ? k : `[hidden-field-${++hidden}]`));
      return { list: false, names, withheld: all.length - names.length };
    }

    /** Where a redirect leads: { url, signIn } to follow it, or { why, signIn, hosted } when it is not followed. */
    function nextHop(location, from, seen, hops) {
      let next;
      try { next = new URL(location || '', from); } catch { next = null; }
      if (!location || !next) return { why: 'a redirect that names no usable address', signIn: false };
      next.hash = '';
      if (next.origin !== origin) {
        const hosted = next.hostname !== originUrl.hostname && isSignInService(next, signInHosts);
        return { why: 'a redirect to another site', signIn: hosted, hosted };
      }
      const signIn = SIGN_IN.test(next.pathname) || next.pathname === '/';
      // judged whole, like a listed address: no page, the home page and a sign-in page included, may carry such a word in its query
      if (looksLikeItChangesSomething(`${next.pathname}${next.search}`)) return { why: 'redirected to an address VSG will not request', signIn };
      if (seen.has(next.href)) return { why: 'a redirect that goes round in a loop', signIn };
      if (hops >= MAX_REDIRECTS) return { why: `more than ${MAX_REDIRECTS} redirects in a row`, signIn };
      return { url: next.href, signIn };
    }

    /** What VSG keeps of one response. `hash` and `record` are for comparing in memory during the run and must not be written anywhere. */
    function summarize(res, target, address) {
      const media = (res.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
      return {
        status: res.status, type: !media ? 'no content type' : MEDIA_TYPES.has(media) ? media : 'other content type', length: res.buf.length, truncated: res.truncated,
        hash: sha256(res.buf), record: recordOf(res.buf, address, headerText(res.headers)), fields: /json/.test(media) && !res.truncated ? fieldsOf(res.buf) : null,
        signInForm: SIGN_IN_FORM.test(res.buf.toString('utf8')),
        challenge: /html/.test(media) && CHALLENGE.test(res.buf.toString('utf8')),
      };
    }

    function requireDatabaseKey(key) {
      if (!database) throw new ActiveError('failed', 'no Supabase project has been declared');
      if (!isPublicKey(key)) throw new ActiveError('failed', 'refusing to send a key that is not a public (anon or publishable) key');
    }
    // a publishable key is not a token and must not be sent as one
    const keyHeaders = (key) => ({ apikey: key, ...(isPublishableKey(key) ? {} : { authorization: `Bearer ${key}` }) });
    const toDatabase = () => ({ rule: isLoopback(new URL(database).hostname) ? 'loopback' : 'public', timed: true });

    function requireUnlocked() {
      if (!unlocked) throw new ActiveError('failed', 'the ownership proof has not succeeded, so no active request is sent');
    }

    return {
      resources,
      anonKey,
      loopback,
      scrub,
      hasAccount: has,
      get sameAccounts() { return has('A') && has('B') && accounts.A.cookie === accounts.B.cookie && accounts.A.authorization === accounts.B.authorization; },
      get unlocked() { return unlocked; },

      /** Tests the proof for this origin now. Changes nothing and does not unlock. { ok, method } or { ok: false, reason }. */
      async checkProof(secret) {
        const why = [];
        const name = bare(originUrl.hostname);
        if (!loopback && originUrl.protocol !== 'https:') return { ok: false, reason: 'active tests need https, so that test-account sign-ins never travel unencrypted' };
        if (!net.isIP(name)) {
          try {
            const records = await (resolver?.resolveTxt ? resolver.resolveTxt(dnsName(name)) : dns.promises.resolveTxt(dnsName(name)));
            if (recordsHoldProof(records.map((chunks) => [].concat(chunks).join('')), secret, origin)) return { ok: true, method: 'DNS record' };
            why.push('the DNS record holds a different value');
          } catch { why.push('no DNS record was found'); }
        }
        try {
          const res = await send(onOrigin(PROOF_PATH), { method: 'GET', rule: loopback ? 'loopback' : 'public', maxBytes: MAX_PROOF_BYTES, timed: false });
          if (res.status !== 200) why.push(`the proof file answered HTTP ${res.status}${res.status >= 300 && res.status < 400 ? ' (redirects are not followed)' : ''}`);
          else if (res.truncated) why.push('the proof file is larger than 1 KiB');
          else {
            const problem = proofFileProblem(res.buf, res.headers.get('content-type'), secret, origin);
            if (!problem) return { ok: true, method: 'file' };
            why.push(problem);
          }
        } catch (e) { why.push(`the proof file could not be read: ${e.message}`); }
        return { ok: false, reason: why.join('; ') };
      },

      /** The gate to every other active request. A loopback origin needs no token; any other origin needs a proof that succeeds now. */
      async unlock(secret) {
        if (loopback) {
          try { await assertAddresses(originUrl.hostname, 'loopback', lookup); } catch (e) { return { ok: false, reason: e.message }; }
          unlocked = true;
          return { ok: true, method: 'loopback' };
        }
        if (!secret) return { ok: false, reason: 'no proof that is in date has been set up for this origin on this machine' };
        const result = await this.checkProof(secret);
        unlocked = result.ok;
        return result;
      },

      /**
       * GET one path on the verified origin as 'A', 'B' or 'anon'. A redirect is not an answer: one that stays on this origin is
       * followed (GET, the same sign-in, at most MAX_REDIRECTS hops, each counted and paced like any request) and the summary is of the
       * final answer. `earlier` holds what the redirects themselves carried, to be searched too. `unfollowed` says why there is no
       * final answer: the redirect left the origin, looped, was too long or led to an address VSG will not open.
       */
      async request({ who, path }) {
        requireUnlocked();
        if (who !== 'anon' && !(Object.hasOwn(accounts, who) && has(who))) throw new ActiveError('failed', 'that test account was not provided');
        let target = onOrigin(path);
        const seen = new Set([target]);
        const earlier = [];
        let signIn = false; // whether the last redirect was to a sign-in page
        for (let hops = 0; ; hops++) {
          const res = await send(target, { method: 'GET', headers: credentialsOf(who), rule: loopback ? 'loopback' : 'public', maxBytes: MAX_ACTIVE_BYTES, timed: true });
          const summary = summarize(res, target, path);
          // a redirect that ends on a page asking for a password ended on a sign-in page, whatever its address says
          const done = (more) => ({ ...summary, signIn: signIn || (hops > 0 && summary.signInForm), hops, earlier, ...more });
          if (res.status < 300 || res.status >= 400) return done();
          const step = nextHop(res.headers.get('location'), target, seen, hops);
          signIn = step.signIn;
          // a hosted sign-in service is a sign-in page wherever it is: a refusal, and not followed
          if (step.why) return done(step.hosted ? {} : { unfollowed: step.why });
          earlier.push(summary.record);
          target = step.url;
          seen.add(target);
        }
      },

      /** True when the builder named this database host for the site in targets.json ("supabaseHosts"). */
      confirmsDatabase(address) {
        try { return supabaseHosts.includes(new URL(address).host.toLowerCase()); } catch { return false; }
      },

      /** Names the one Supabase project this run may ask. Throws an Error with a plain reason when the host is not acceptable. */
      declareDatabase(address) {
        requireUnlocked();
        const problem = databaseHostProblem(address, { loopback, supabaseHosts });
        if (problem) throw new Error(problem);
        const { origin: asked } = new URL(address);
        if (database && database !== asked) throw new Error('only one Supabase project can be tested in a run');
        database = asked;
        return database;
      },

      /** One GET of the project's public sign-in settings: 200 means the key and the address are live. The body is dropped. */
      async checkKey(key) {
        requireUnlocked();
        requireDatabaseKey(key);
        const res = await send(`${database}/auth/v1/settings`, { ...toDatabase(), method: 'GET', headers: keyHeaders(key), maxBytes: MAX_ACTIVE_BYTES });
        return { status: res.status };
      },

      /**
       * Asks, as a visitor who is not signed in, how many rows of a table (or of one column of it) can be read. A GET with limit=0, so
       * no row is asked for, and count=estimated, so a large table is not counted row by row. Returns { status, count, code }: count is
       * null when none was reported; code is the database's error code. The body is dropped.
       */
      async askTable(schema, table, column, key) {
        requireUnlocked();
        requireDatabaseKey(key);
        const NAME = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
        if (!NAME.test(schema) || !NAME.test(table) || (column !== null && !NAME.test(column))) throw new ActiveError('failed', 'the table name is not one VSG can ask for safely');
        const headers = { ...keyHeaders(key), prefer: 'count=estimated', ...(schema === 'public' ? {} : { 'accept-profile': schema }) };
        const res = await send(`${database}/rest/v1/${table}?select=${column ?? '*'}&limit=0`, { ...toDatabase(), method: 'GET', headers, maxBytes: 65_536 });
        const m = /^(?:\d+-\d+|\*)\/(\d{1,15})$/.exec(res.headers.get('content-range') ?? '');
        let count = m ? Number(m[1]) : null;
        let code = null;
        try {
          const body = JSON.parse(res.buf.toString('utf8'));
          // rows that came back although none were asked for are still rows a visitor can read
          if (Array.isArray(body) && body.length) count = Math.max(count ?? 0, body.length);
          else if (typeof body?.code === 'string' && /^[A-Z0-9]{3,10}$/.test(body.code)) code = body.code;
        } catch { /* no JSON body */ }
        return { status: res.status, count, code };
      },
    };
  }
}
