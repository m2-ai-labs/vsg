// Local fixture web app for the passive live checks. Two modes:
//   weak:     missing security headers, an unflagged cookie, CORS that echoes Origin with credentials, a readable /.env and /.git/HEAD,
//             a script with a served source map, a chunk holding a generated fake key, and a Supabase service_role JWT.
//   hardened: every one of those fixed (it still serves a public Supabase anon key, which must not be reported).
// All secret-looking values are generated at start-up, never committed. Binds 127.0.0.1 on a random port.
import crypto from 'node:crypto';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const rand = (n, alphabet) => Array.from(crypto.randomBytes(n), (b) => alphabet[b % alphabet.length]).join('');
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** A fake Supabase-style JWT (random signature) for the given role. */
export const makeJwt = (role, ref) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref, role, iat: 1700000000, exp: 2000000000 })}.${crypto.randomBytes(32).toString('base64url')}`;

export function makeAppSecrets() {
  const ref = rand(20, 'abcdefghijklmnopqrstuvwxyz0123456789');
  return {
    chunkKey: `ghp${'_'}${rand(36, ALNUM)}`,
    envValues: { DATABASE_URL: `postgres://app:${rand(20, ALNUM)}@db.internal:5432/app`, STRIPE_SECRET: rand(32, ALNUM), SESSION_SECRET: rand(32, ALNUM) },
    ref, anon: makeJwt('anon', ref), serviceRole: makeJwt('service_role', ref),
    sessionId: rand(24, ALNUM),
  };
}

/**
 * options: { mode: 'weak' | 'hardened', secrets, soft404: false | { body, type } }
 * Returns { url, origin, port, hits: [{ method, url, t, origin }], secrets, close }.
 */
export async function startLiveApp({ mode = 'weak', secrets = makeAppSecrets(), soft404 = false } = {}) {
  const weak = mode === 'weak';
  const hits = [];
  const env = Object.entries(secrets.envValues).map(([k, v]) => `${k}=${v}`).join('\n');
  const html = `<!doctype html><html><head><title>Fixture app</title>
<script src="/static/app.js"></script><script src="/static/config.js"></script>
<script src="/_next/static/chunks/main-1a2b3c.js" defer></script></head><body><h1>Fixture app</h1></body></html>`;
  const config = `window.__CONFIG__ = { supabaseUrl: "https://${secrets.ref}.supabase.co", anonKey: "${secrets.anon}"${weak ? `, adminKey: "${secrets.serviceRole}"` : ''} };\n`;

  const server = http.createServer((req, res) => {
    const url = req.url.split('?')[0];
    hits.push({ method: req.method, url: req.url, t: Date.now(), origin: req.headers.origin });
    const send = (status, body, type = 'text/plain; charset=utf-8', extra = {}) => { res.writeHead(status, { 'content-type': type, ...extra }); res.end(body); };

    const headers = {};
    if (!weak) {
      Object.assign(headers, {
        'strict-transport-security': 'max-age=63072000; includeSubDomains',
        'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=(), geolocation=()',
      });
    }
    if (weak && req.headers.origin) {
      headers['access-control-allow-origin'] = req.headers.origin;
      headers['access-control-allow-credentials'] = 'true';
    }
    const cookie = weak ? `session=${secrets.sessionId}; Path=/` : `session=${secrets.sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax`;

    if (url === '/') return send(200, html, 'text/html; charset=utf-8', { ...headers, 'set-cookie': cookie });
    if (url === '/static/app.js') return send(200, `console.log("app");\n${weak ? '//# sourceMappingURL=app.js.map\n' : ''}`, 'application/javascript', headers);
    if (url === '/static/config.js') return send(200, config, 'application/javascript', headers);
    if (url === '/_next/static/chunks/main-1a2b3c.js') return send(200, `(self.webpackChunk=self.webpackChunk||[]).push([[1],{1:function(){${weak ? `var apiToken="${secrets.chunkKey}";` : 'var ok=true;'}}}]);\n`, 'application/javascript', headers);
    if (weak && url === '/static/app.js.map') return send(200, JSON.stringify({ version: 3, file: 'app.js', sources: ['webpack://app/src/index.js'], mappings: 'AAAA' }), 'application/json');
    if (weak && url === '/.env') return send(200, `${env}\n`);
    if (weak && url === '/.git/HEAD') return send(200, 'ref: refs/heads/main\n');
    if (soft404) return send(200, soft404.body ?? '<html><body>Welcome</body></html>', soft404.type ?? 'text/html; charset=utf-8');
    return send(404, 'not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/`, origin: `http://127.0.0.1:${port}`, port, hits, secrets,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}

// Run directly: node server.mjs [weak|hardened]
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const app = await startLiveApp({ mode: process.argv[2] === 'hardened' ? 'hardened' : 'weak' });
  process.stdout.write(`${app.origin}\n`);
}
