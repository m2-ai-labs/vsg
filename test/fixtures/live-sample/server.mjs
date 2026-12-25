// A local test deployment for the active live checks (QA-005): a small app with two accounts told apart by cookie (or bearer token),
// and a stand-in for the Supabase REST endpoint. Both bind 127.0.0.1 on a random port. Importing this file starts nothing.
//
//   vulnerable: invoices have no owner check, the report summary needs no sign-in, a visitor can count the rows of "profiles".
//   fixed:      all three closed.
// Every credential and every private value in a body is random, so a test can search the outputs for them.
import crypto from 'node:crypto';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const mark = (label) => `${label}${crypto.randomBytes(12).toString('hex')}`;

async function listen(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, port, origin: `http://127.0.0.1:${port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

const record = (hits, req) => hits.push({ method: req.method, url: req.url, headers: { ...req.headers }, t: Date.now() });

/**
 * options: { mode: 'vulnerable' | 'fixed', routes: { path: (req, res, who) => void } } (routes override the built-in ones).
 * Returns { origin, url, port, hits, secrets, setMode(mode), setProof(text), close }.
 */
export async function startSampleApp({ mode = 'vulnerable', routes = {} } = {}) {
  let current = mode;
  let proof = null;
  const hits = [];
  const secrets = {
    sessionA: mark('cookA'), sessionB: mark('cookB'), tokenA: mark('tokA'), tokenB: mark('tokB'),
    invoice1: mark('body1'), invoice2: mark('body2'), invoiceB: mark('body3'), summary: mark('bodyS'), summaryNote: mark('bodyN'), statement: mark('bodyT'), meA: mark('bodyMA'), meB: mark('bodyMB'),
  };
  const who = (req) => {
    const cookie = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
    if (cookie === secrets.sessionA || bearer === secrets.tokenA) return 'A';
    if (cookie === secrets.sessionB || bearer === secrets.tokenB) return 'B';
    return null;
  };
  const send = (res, status, body, type = 'application/json', headers = {}) => { res.writeHead(status, { 'content-type': type, ...headers }); res.end(body); };
  const json = (res, status, value) => send(res, status, JSON.stringify(value));
  const page = (title) => `<!doctype html><html><head><title>${title}</title></head><body><div id="root">${title}</div></body></html>`;

  const app = await listen((req, res) => {
    record(hits, req);
    const path = req.url.split('?')[0];
    const user = who(req);
    const broken = current === 'vulnerable';
    if (Object.hasOwn(routes, path)) return routes[path](req, res, user);
    if (path === '/.well-known/vsg-verify.txt') return proof === null ? send(res, 404, 'not found', 'text/plain') : send(res, 200, proof, 'text/plain');
    if (path === '/') return send(res, 200, page('Sample app'), 'text/html');
    if (path === '/public') return send(res, 200, page('Public prices'), 'text/html');
    // account B's own invoice: the proof that B can read something ("own" in vsg.live.json)
    if (path === '/api/invoices/inv_b1') {
      if (!user) return json(res, 401, { error: 'sign in' });
      if (user !== 'B' && !broken) return json(res, 404, { error: 'not found' });
      return json(res, 200, { id: 'inv_b1', customer: secrets.invoiceB, total: 30 });
    }
    const invoice = /^\/api\/invoices\/(inv_a[12])$/.exec(path)?.[1];
    if (invoice) {
      if (!user) return json(res, 401, { error: 'sign in' });
      if (user !== 'A' && !broken) return json(res, 404, { error: 'not found' });
      const customer = invoice === 'inv_a1' ? secrets.invoice1 : secrets.invoice2;
      return json(res, 200, { id: invoice, customer, email: `${customer}@example.test`, total: 12 });
    }
    if (path === '/api/reports/summary') {
      if (!broken && !user) return json(res, 401, { error: 'sign in' });
      if (!broken && user !== 'A') return json(res, 403, { error: 'no' });
      const figures = { revenue: secrets.summary, contact: `${secrets.summary}@example.test` };
      // the owner also sees a private note; the unprotected code sends everyone else the figures without it
      return json(res, 200, user === 'A' ? { ...figures, note: secrets.summaryNote } : figures);
    }
    if (path === '/account/statement') {
      if (!user) return send(res, 302, '', 'text/plain', { location: '/login?next=%2Faccount' });
      if (user !== 'A') return send(res, 403, 'no', 'text/plain');
      return send(res, 200, `<html>statement ${secrets.statement}</html>`, 'text/html');
    }
    // each account sees its own record here, so B gets a successful but different answer
    if (path === '/api/me') return user ? json(res, 200, { name: user === 'A' ? secrets.meA : secrets.meB }) : json(res, 401, {});
    if (path.startsWith('/api/')) return json(res, 404, { error: 'not found' });
    // everything else is the same single-page shell, as in many client-rendered apps
    return send(res, 200, page('Loading'), 'text/html');
  });

  return { ...app, url: `${app.origin}/`, hits, secrets, setMode: (m) => { current = m; }, setProof: (text) => { proof = text; } };
}

/**
 * Stand-in for <project>.supabase.co: GET /auth/v1/settings says whether a key is live, GET /rest/v1/<table> gives a Content-Range count
 * or, for a refusal, the error code a real project sends.
 * options: { mode, answer: (table) => ({ status, count }) | null, settings: status of the settings request }.
 */
export async function startSampleSupabase({ mode = 'vulnerable', answer = null, settings = 200 } = {}) {
  let current = mode;
  const hits = [];
  const app = await listen((req, res) => {
    record(hits, req);
    if (req.url === '/auth/v1/settings') { res.writeHead(req.headers.apikey ? settings : 401, { 'content-type': 'application/json' }); return res.end('{"external":{}}'); }
    const table = /^\/rest\/v1\/([^?]+)/.exec(req.url)?.[1];
    if (!table || !req.headers.apikey) { res.writeHead(401); return res.end(); }
    const given = answer?.(table) ?? (table === 'profiles' ? (current === 'vulnerable' ? { status: 200, count: 3 } : { status: 401, count: null }) : { status: 200, count: 0 });
    const range = given.count === null || given.count === undefined ? {} : { 'content-range': `*/${given.count}` };
    const code = given.code ?? { 401: '42501', 403: '42501', 404: 'PGRST205' }[given.status];
    res.writeHead(given.status, { 'content-type': 'application/json', ...range });
    return res.end(code ? JSON.stringify({ code, message: 'no' }) : '[]');
  });
  return { ...app, url: app.origin, hits, setMode: (m) => { current = m; } };
}

export const stopSample = (...servers) => Promise.all(servers.filter(Boolean).map((s) => s.close()));

// Run directly: node server.mjs [vulnerable|fixed]
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const mode = process.argv[2] === 'fixed' ? 'fixed' : 'vulnerable';
  const app = await startSampleApp({ mode });
  const db = await startSampleSupabase({ mode });
  process.stdout.write(`app ${app.origin}\ndatabase ${db.url}\naccount A cookie: session=${app.secrets.sessionA}\naccount B cookie: session=${app.secrets.sessionB}\n`);
}
