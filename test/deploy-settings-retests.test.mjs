// cors-credentials, turnstile-server and public-cache-private: retests and the shapes an independent review found wrong.
// A change that repairs nothing must never compare as "fixed", and the repair a finding recommends must.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as cors from '../src/checks/cors-credentials/index.mjs';
import * as cache from '../src/checks/public-cache-private/index.mjs';
import * as captcha from '../src/checks/turnstile-server/index.mjs';
import { compareRuns } from '../src/core/compare.mjs';
import { makeFinding } from '../src/core/findings.mjs';

function write(repo, files) {
  for (const entry of fs.readdirSync(repo)) fs.rmSync(path.join(repo, entry), { recursive: true, force: true });
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
}
async function withTemp(use) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-retest-'));
  try {
    return await use(repo);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const context = (repo, files) => ({ repo, detection: { nextjs: !!files['package.json']?.includes('"next"'), stripe: false, packageJsons: [] }, config: {} });
const run = (check, files) => withTemp((repo) => { write(repo, files); return check.run(context(repo, files)); });
const states = async (check, files) => (await run(check, files)).subjects.map((s) => `${s.state} ${s.id}`);
const only = async (check, files) => (await run(check, files)).subjects.map((s) => s.state).join();

const document = (check, r) => ({
  vsgVersion: '2.0.0', mode: 'scan', runtimeSnapshot: { end: { checksDigest: 'd' } }, findings: r.findings.map((raw) => makeFinding(raw, check.id)),
  coverage: [{ id: check.id, status: r.status, reason: r.reason, subjects: r.subjects }],
});
/** Scans before, changes the files, scans again in the same folder and says what became of the first finding. */
const retest = (check, before, after) => withTemp(async (repo) => {
  write(repo, before);
  const earlier = document(check, await check.run(context(repo, before)));
  assert.ok(earlier.findings.length, 'the first scan has a finding');
  write(repo, after);
  const latest = document(check, await check.run(context(repo, after)));
  return compareRuns(earlier, latest, { repo, scopedFiles: new Set(Object.keys(after)) }).items[0].state;
});
async function notFixed(check, before, changes) {
  for (const [name, after] of Object.entries(changes)) assert.notEqual(await retest(check, before, after), 'fixed', name);
}
async function isFixed(check, before, changes) {
  for (const [name, after] of Object.entries(changes)) assert.equal(await retest(check, before, after), 'fixed', name);
}

const pkg = (dependencies) => JSON.stringify({ name: 'app', dependencies });
const NEXT = pkg({ next: '16.0.0', react: '19.0.0' });
const ACAO = 'Access-Control-Allow-Origin';
const ACAC = 'Access-Control-Allow-Credentials';

// ---- cors-credentials ----

const server = (body) => ({ 'package.json': pkg({ express: '5.0.0', cors: '2.8.5' }), 'server.js': `const express = require('express');\nconst cors = require('cors');\nconst app = express();\n${body}\napp.get('/api/me', (req, res) => res.json({ sid: req.headers.cookie }));\n` });
const echo = `res.setHeader('${ACAO}', req.headers.origin);`;
const creds = `res.setHeader('${ACAC}', 'true');`;
const MANUAL = server(`app.use((req, res, next) => { ${echo} ${creds} next(); });`);
const guarded = (test_, head = '') => server(`${head}\napp.use((req, res, next) => { const origin = req.headers.origin || ''; if (${test_}) { res.setHeader('${ACAO}', origin); ${creds} } next(); });`);
const LIBRARY = server('app.use(cors({ origin: true, credentials: true }));');
const library = (options, head = '') => server(`${head}\napp.use(cors(${options}));`);

test('cors: changes that repair nothing are not "fixed"', async () => {
  await notFixed(cors, MANUAL, {
    split: server(`app.use((req, res, next) => { ${echo} next(); });\napp.use((req, res, next) => { ${creds} next(); });`),
    'split, credentials first': server(`app.use((req, res, next) => { ${creds} next(); });\napp.use((req, res, next) => { ${echo} next(); });`),
    'renamed parameter': server(`function applyCors(res, site) { res.setHeader('${ACAO}', site); ${creds} }\napp.use((req, res, next) => { applyCors(res, req.headers.origin); next(); });`),
    'credentials in another file': { ...server(`app.use(require('./credentials'));\napp.use((req, res, next) => { ${echo} next(); });`), 'credentials.js': `module.exports = (req, res, next) => { ${creds} next(); };\n` },
    'null in the list': guarded('allowed.includes(origin)', "const allowed = ['https://app.example.com', 'null'];"),
    'shared preview domain': guarded("origin === 'https://app.example.com' || origin.endsWith('.csb.app')"),
  });
  await notFixed(cors, LIBRARY, {
    'callback with another name': library('{ origin: (origin, allow) => { allow(null, true); }, credentials: true }'),
    'flag that is true': library("{ origin: isDev ? true : ['https://app.example.com'], credentials: true }", 'const isDev = true;'),
    'preview pattern anyone can match': library('{ origin: /^https:\\/\\/my-app-[a-z0-9-]+\\.vercel\\.app$/, credentials: true }'),
    fastify: { 'package.json': pkg({ fastify: '5.0.0', '@fastify/cors': '10.0.1' }), 'server.js': "const fastify = require('fastify')();\nfastify.register(require('@fastify/cors'), { origin: true, credentials: true });\n" },
  });
});

test('cors: the recommended repair is "fixed"', async () => {
  const list = "const allowed = ['https://app.example.com'];";
  await isFixed(cors, MANUAL, {
    'exact list': guarded('allowed.includes(origin)', list),
    'library list': library("{ origin: ['https://app.example.com'], credentials: true }"),
    'credentials removed': server(`app.use((req, res, next) => { ${echo} next(); });`),
  });
  const before = { 'package.json': NEXT, 'app/api/me/route.ts': `export async function GET(request) {\n  return new Response('', { headers: { '${ACAO}': request.headers.get('origin'), '${ACAC}': 'true' } });\n}\n` };
  await isFixed(cors, before, {
    'helper after an exact check': {
      'package.json': NEXT,
      'lib/cors.ts': `export function corsHeaders(origin) { return { '${ACAO}': origin, '${ACAC}': 'true' }; }\n`,
      'app/api/me/route.ts': `import { corsHeaders } from '../../../lib/cors';\n${list}\nexport async function GET(request) {\n  const origin = request.headers.get('origin');\n  if (!origin || !allowed.includes(origin)) return new Response('', { status: 403 });\n  return new Response('', { headers: corsHeaders(origin) });\n}\n`,
    },
  });
});

test('cors: a helper is judged where it is called', async () => {
  const files = (guard) => ({
    'lib/cors.ts': `export function corsHeaders(origin) { return { '${ACAO}': origin, '${ACAC}': 'true' }; }\n`,
    'app/api/a/route.ts': `import { corsHeaders } from '../../../lib/cors';\nconst allowed = new Set(['https://a.example.com']);\nexport async function GET(request) { const origin = request.headers.get('origin'); ${guard} return new Response('', { headers: corsHeaders(origin) }); }\n`,
    'app/api/b/route.ts': `import { corsHeaders } from '../../../lib/cors';\nexport async function GET(request) { return new Response('', { headers: corsHeaders(request.headers.get('origin')) }); }\n`,
  });
  const { findings } = await run(cors, files("if (!allowed.has(origin)) return new Response('', { status: 403 });"));
  assert.equal(findings.length, 1);
  assert.doesNotMatch(findings[0].description, /without checking it against a list/);
  assert.match(findings[0].description, /at least one way/);
  const orphan = { 'lib/cors.ts': files('')['lib/cors.ts'] };
  assert.equal(await only(cors, orphan), 'unverified');
});

test('cors: allow-lists written in other ways', async () => {
  const is = async (state, test_, head) => assert.equal(await only(cors, guarded(test_, head)), state, `${head} ${test_}`);
  const map = "const ALLOWED = { 'https://a.example.com': true };";
  await is('safe', 'ALLOWED[origin] === true', map);
  await is('safe', 'ALLOWED[origin]', map);
  await is('safe', 'origin in ALLOWED', map);
  await is('safe', 'Object.hasOwn(ALLOWED, origin)', map);
  await is('safe', '_.includes(allowed, origin)', "const _ = require('lodash');\nconst allowed = ['https://a.example.com'];");
  await is('safe', 'allowed.includes(origin)', 'const allowed = [process.env.APP_URL, process.env.ADMIN_URL].filter(Boolean);');
  await is('vulnerable', 'ALLOWED[origin]', "const ALLOWED = { null: true };");
  for (const suffix of ['.deno.dev', '.csb.app', '.vercel.app', '.netlify.app', '.pages.dev', '.github.io', '.herokuapp.com']) await is('vulnerable', `origin.endsWith('${suffix}')`, '');
  const switched = server(`app.use((req, res, next) => { const origin = req.headers.origin; switch (origin) { case 'https://a.example.com': case 'https://b.example.com': res.setHeader('${ACAO}', origin); ${creds} break; default: break; } next(); });`);
  assert.equal(await only(cors, switched), 'safe');
  const named = library("{ credentials: true, origin: (origin, allow) => { if (list.includes(origin)) return allow(null, true); return allow(new Error('no')); } }", "const list = ['https://a.example.com'];");
  assert.equal(await only(cors, named), 'safe');
});

test('cors: other ways to set it up', async () => {
  const one = async (code, dependencies = {}) => assert.equal(await only(cors, { 'package.json': pkg(dependencies), 'server.js': code }), 'vulnerable', code);
  const open = '{ origin: true, credentials: true }';
  await one(`const io = require('socket.io')(server, { cors: ${open} });\n`);
  await one(`import * as socketio from 'socket.io';\nconst io = new socketio.Server(server, { cors: ${open} });\n`);
  await one(`fastify.register(require('@fastify/cors'), ${open});\n`);
  await one(`await fastify.register(import('@fastify/cors'), ${open});\n`);
  await one(`const cors = require('@koa/cors');\napp.use(cors({ origin: (ctx) => ctx.get('Origin'), credentials: true }));\n`);
  await one(`app.use((ctx) => { ctx.set('${ACAO}', ctx.request.header.origin); ctx.set('${ACAC}', 'true'); });\n`);
  await one(`export default defineEventHandler((event) => { setHeader(event, '${ACAO}', getRequestHeader(event, 'origin')); setHeader(event, '${ACAC}', 'true'); });\n`);
  const options = { 'config/cors.js': 'module.exports = { origin: function (origin, callback) { callback(null, origin); }, credentials: true };\n', 'app.js': "const cors = require('cors');\nconst options = require('./config/cors');\napp.use(cors(options));\n" };
  assert.equal(await only(cors, options), 'vulnerable');
});

test('cors: "*" on an API that reads login tokens is a note that never blocks', async () => {
  const api = (options) => server(`app.use(cors(${options}));\napp.get('/api/x', (req, res) => res.json(req.headers.authorization));`);
  for (const options of ["{ origin: '*' }", '']) {
    const { findings } = await run(cors, api(options));
    assert.deepEqual(findings.map((f) => `${f.severity} ${f.ruleId} ${f.unverified}`), ['medium cors-unverified true'], options);
    assert.match(findings[0].description, /not the cookie attack/);
  }
  assert.equal(await only(cors, api("{ origin: 'https://a.example.com' }")), 'safe');
  assert.equal(await only(cors, server("app.use(cors({ origin: '*' }));")), 'safe');
});

test('cors: a server in a test folder is named in the result', async () => {
  const files = { 'e2e/server.js': `app.use(cors({ origin: true, credentials: true }));\n` };
  const applies = await withTemp((repo) => { write(repo, files); return cors.applies(context(repo, files)); });
  assert.equal(applies.applies, false);
  assert.match(applies.reason, /e2e\/server\.js/);
  const mixed = await run(cors, { ...files, 'server.js': "app.use(cors({ origin: 'https://a.example.com', credentials: true }));\n" });
  assert.match(mixed.reason, /e2e\/server\.js/);
  assert.doesNotMatch(mixed.reason, /^degraded/);
});

// ---- turnstile-server ----

const URL_ = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const FORM = "'use client';\nimport { Turnstile } from '@marsidev/react-turnstile';\nexport default function Page() { return <form onSubmit={() => fetch('/api/signup', { method: 'POST', body: turnstileToken })}><Turnstile /></form>; }\n";
const ask = `const res = await fetch('${URL_}', { method: 'POST', body: turnstileToken });\nconst data = await res.json();`;
const refuse = "return new Response('no', { status: 400 });";
const signup = (body, extra = {}, head = '') => ({
  'package.json': NEXT, 'app/signup/page.tsx': FORM,
  'app/api/signup/route.ts': `${head}\nexport async function POST(request) {\nconst { email, turnstileToken } = await request.json();\n${body}\nreturn Response.json({ ok: true });\n}\n`, ...extra,
});
const save = 'await db.user.create({ data: { email } });';
const UNCHECKED = signup(save);
const checked = `${ask}\nif (!data.success) ${refuse}\n${save}`;

test('turnstile: changes that repair nothing are not "fixed"', async () => {
  const helper = `async function assertHuman(t) { const r = await fetch('${URL_}', { method: 'POST', body: t }); const d = await r.json(); if (!d.success) throw new Error('bot'); }`;
  await notFixed(captcha, UNCHECKED, {
    'truthy object': signup(`${ask.replace('const data', 'const result')}\nif (!result) ${refuse}\n${save}`),
    'separate verify route': signup(save, { 'app/api/verify-turnstile/route.ts': `export async function POST(request) { const { turnstileToken } = await request.json(); ${ask} if (!data.success) ${refuse} return Response.json({ success: true }); }\n` }),
    'only when a token is sent': signup(`if (turnstileToken) { ${ask}\nif (!data.success) ${refuse} }\n${save}`),
    'after the account is made': signup(`${save}\n${ask}\nif (!data.success) ${refuse}`),
    'flag nobody reads': signup(`${ask}\nlet suspicious = false;\nif (!data.success) { suspicious = true; }\n${save}`),
    'error swallowed': signup(`try { await assertHuman(turnstileToken); } catch (error) { console.error(error); }\n${save}`, {}, helper),
    'in a comment': signup(save, { 'app/login/page.tsx': "'use client';\nexport default function L() { supabase.auth.signUp({ email, password /* , options: { captchaToken } */ }); return null; }\n" }),
    'skipped without the secret': signup(`if (!(await human(turnstileToken))) ${refuse}\n${save}`, {}, `async function human(t) { if (!process.env.TURNSTILE_SECRET_KEY) return true; const r = await fetch('${URL_}', { method: 'POST', body: t }); const d = await r.json(); return d.success; }`),
  });
});

test('turnstile: the recommended repair is "fixed"', async () => {
  await isFixed(captcha, UNCHECKED, {
    'in the handler': signup(checked),
    'a helper that returns the verdict': signup(`if (!(await human(turnstileToken))) ${refuse}\n${save}`, {}, `async function human(t) { const r = await fetch('${URL_}', { method: 'POST', body: t }); const d = await r.json(); return d.success; }`),
    'a missing token refused first': signup(`if (!turnstileToken) ${refuse}\n${checked}`),
  });
  const page = "import { Turnstile } from '@marsidev/react-turnstile';\nimport { useState } from 'react';\nimport { Form } from '@remix-run/react';\nexport default function Contact() { const [t, setT] = useState(''); return <Form method=\"post\"><Turnstile onSuccess={setT} /></Form>; }\n";
  const remix = (body) => ({ 'package.json': pkg({ '@remix-run/react': '2.0.0' }), 'app/routes/contact.tsx': `${page}export async function action({ request }) { const turnstileToken = (await request.formData()).get('cf-turnstile-response'); ${body} return null; }\n` });
  await isFixed(captcha, remix('await sendMail();'), { 'Remix action': remix(`${ask} if (!data.success) ${refuse} await sendMail();`) });
  assert.equal(await only(captcha, remix(`${ask} if (!data.success) ${refuse} await sendMail();`)), 'safe');
});

test('turnstile: each shape is judged by what stops the request', async () => {
  const is = async (state, body, head) => assert.equal(await only(captcha, signup(body, {}, head)), state, `${head ?? ''} ${body}`);
  await is('vulnerable', `${ask}\nif (!data.success) console.warn('bot'); else {}\n${save}`);
  await is('safe', `${ask}\nif (data.success) { ${save} }`);
  await is('safe', `${ask}\nif (data.success === false) ${refuse}\n${save}`);
  await is('safe', `if (request.method === 'POST') { ${ask}\nif (!data.success) ${refuse}\n${save} }`);
  await is('unverified', `if (process.env.ENABLE_TURNSTILE === 'true') { ${ask}\nif (!data.success) ${refuse} }\n${save}`);
  await is('unverified', `${ask}\nif (data.error) ${refuse}\n${save}`);
  const express = (guard) => ({ 'public/i.html': '<div class="cf-turnstile"></div>', 'server/app.js': `async function human(req, res, next) { const r = await fetch('${URL_}', { method: 'POST', body: req.body.token }); const d = await r.json(); ${guard} next(); }\napp.post('/s', human, save);\n` });
  assert.equal(await only(captcha, express('if (!d.success) { req.captchaFailed = true; }')), 'vulnerable');
  assert.equal(await only(captcha, express('if (!d.success) return res.sendStatus(403);')), 'safe');
});

test('turnstile: the secret claim, templates and sign-in services', async () => {
  const browser = (body) => ({ 'src/F.tsx': `import { Turnstile } from '@marsidev/react-turnstile';\nimport { useState } from 'react';\nexport default function F() { const [t] = useState(); async function go() { const r = await fetch('${URL_}', ${body}); const d = await r.json(); if (!d.success) return; } return <Turnstile />; }\n` });
  assert.match((await run(captcha, browser("{ method: 'POST', body: new URLSearchParams({ secret: import.meta.env.VITE_SECRET, response: t }) }"))).findings[0].description, /sent to every visitor/);
  assert.doesNotMatch((await run(captcha, browser("{ method: 'POST', body: t }"))).findings[0].description, /secret/);
  for (const [file, text] of [['views/a.ejs', '<div class="cf-turnstile"></div>'], ['views/a.pug', 'form\n  .g-recaptcha(data-sitekey=key)\n'], ['content/a.mdx', "import { Turnstile } from '@marsidev/react-turnstile';\n\n<Turnstile />\n"], ['src/w.tsx', 'export const W = () => <div className={cn("cf-turnstile", x)} />;\n'], ['src/s.ts', "export const SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';\n"]]) {
    assert.equal(await only(captcha, { [file]: text }), 'vulnerable', file);
  }
  const clerk = { 'package.json': pkg({ '@clerk/nextjs': '6.0.0', next: '16.0.0' }), 'app/sign-up/page.tsx': "'use client';\nimport { useSignUp } from '@clerk/nextjs';\nimport { Turnstile } from '@marsidev/react-turnstile';\nexport default () => <Turnstile />;\n" };
  const { findings } = await run(captcha, clerk);
  assert.equal(findings[0].unverified, true);
  assert.match(findings[0].description, /Clerk or Auth0/);
});

// ---- public-cache-private ----

const PUBLIC = "'public, s-maxage=300'";
const api = (body, extra = {}, head = "import { auth } from '@/auth';") => ({ 'package.json': NEXT, 'auth.ts': 'export async function auth() {}\n', 'app/api/me/route.ts': `${head}\nexport async function GET(request) {\n${body}\n}\n`, ...extra });
const who = 'const session = await auth();';
const sent = (headers) => `${who}\nreturn Response.json(session, { headers: ${headers} });`;
const HANDLER = api(sent(`{ 'Cache-Control': ${PUBLIC} }`));
const config = (body) => `module.exports = { async headers() { return ${body}; } };\n`;
const RULES = { 'package.json': NEXT, 'auth.ts': 'export async function auth() {}\n', 'app/api/me/route.ts': api(`${who}\nreturn Response.json(session);`)['app/api/me/route.ts'], 'next.config.js': config(`[{ source: '/api/:path*', headers: [{ key: 'Cache-Control', value: ${PUBLIC} }] }]`) };

test('cache: changes that repair nothing are not "fixed"', async () => {
  await notFixed(cache, HANDLER, {
    'header name in a constant': api(`const CACHE = 'Cache-Control';\n${who}\nconst res = Response.json(session);\nres.headers.set(CACHE, ${PUBLIC});\nreturn res;`),
    'computed key from a file': api(sent(`{ [HEADERS.cache]: ${PUBLIC} }`), { 'lib/h.ts': "export const HEADERS = { cache: 'Cache-Control' } as const;\n" }, "import { auth } from '@/auth';\nimport { HEADERS } from '../../../lib/h';"),
    'identity from a middleware header': api(`const id = request.headers.get('x-user-id');\nreturn Response.json(await load(id), { headers: { 'Cache-Control': ${PUBLIC} } });`),
    'moved into a config rule': { ...api(`${who}\nreturn Response.json(session);`), 'next.config.js': config(`[{ source: '/api/me', headers: [{ key: 'Cache-Control', value: ${PUBLIC} }] }]`) },
    'CDN header beside a private one': api(sent("{ 'Cache-Control': 'private', 'CDN-Cache-Control': 'max-age=300' }")),
    'Surrogate-Control': api(sent("{ 'Surrogate-Control': 'max-age=300' }")),
    'max-age only': api(sent("{ 'Cache-Control': 'max-age=300' }")),
  });
  await notFixed(cache, RULES, {
    'rule rebuilt with map': { ...RULES, 'next.config.js': config(`[{ source: '/api/:path*', headers: Object.entries({ 'Cache-Control': ${PUBLIC} }).map(([key, value]) => ({ key, value })) }]`) },
    'all rules built with map': { ...RULES, 'next.config.js': `const paths = ['/api/:path*'];\n${config(`paths.map((source) => ({ source, headers: [{ key: 'Cache-Control', value: ${PUBLIC} }] }))`)}` },
  });
});

test('cache: the recommended repair is "fixed"', async () => {
  await isFixed(cache, HANDLER, { 'private, no-store': api(sent("{ 'Cache-Control': 'private, no-store' }")) });
  const revalidating = (extra) => api(`${who}\nreturn Response.json(session);`, {}, `import { auth } from '@/auth';\n${extra}`);
  await isFixed(cache, revalidating('export const revalidate = 60;'), {
    'revalidate removed': revalidating(''),
    'force-dynamic added': revalidating("export const revalidate = 60;\nexport const dynamic = 'force-dynamic';"),
  });
  await isFixed(cache, RULES, { 'a later private rule': { ...RULES, 'next.config.js': config(`[{ source: '/api/:path*', headers: [{ key: 'Cache-Control', value: ${PUBLIC} }] }, { source: '/api/:path*', headers: [{ key: 'Cache-Control', value: 'private, no-store' }] }]`) } });
  await isFixed(cache, RULES, { 'public removed from the rule': { ...RULES, 'next.config.js': config("[{ source: '/api/:path*', headers: [{ key: 'Cache-Control', value: 'private, no-store' }] }]") } });
  const worker = (test_) => ({ 'wrangler.toml': 'name = "w"\n', 'src/index.js': `export default { async fetch(request, env) { const cookie = request.headers.get('Cookie') || '';\n${test_}\nconst res = await fetch(request); if (anonymous) await caches.default.put(request, res.clone()); return res; } };\n` });
  const open = worker('const anonymous = true;');
  await isFixed(cache, open, {
    'signed-in flag': worker("const signedIn = cookie.includes('session=');\nconst anonymous = !signedIn;"),
    'inline header test': worker("const anonymous = !request.headers.get('Authorization');"),
  });
});

test('cache: production values, named guest flags, Netlify splats and Stack Auth', async () => {
  const value = "const CACHE = process.env.NODE_ENV === 'production' ? 'public, s-maxage=60' : 'no-store';";
  assert.equal(await only(cache, api(sent("{ 'Cache-Control': CACHE }"), {}, `import { auth } from '@/auth';\n${value}`)), 'vulnerable');
  const guest = `${who}\nconst isGuest = !session;\nif (isGuest) return Response.json(1, { headers: { 'Cache-Control': ${PUBLIC} } });\nreturn Response.json(session);`;
  assert.equal(await only(cache, api(guest)), 'safe');
  assert.equal(await only(cache, api(`const user = await stackServerApp.getUser();\nreturn Response.json(user, { headers: { 'Cache-Control': ${PUBLIC} } });`, {}, "import { stackServerApp } from '@/stack';")), 'vulnerable');
  const netlify = { 'netlify.toml': '[[headers]]\n  for = "/*"\n  [headers.values]\n    Cache-Control = "public, max-age=300"\n[[headers]]\n  for = "/dashboard/*"\n  [headers.values]\n    Cache-Control = "private, no-store"\n', 'package.json': NEXT, 'app/dashboard/page.tsx': 'export default () => null;\n' };
  assert.deepEqual((await run(cache, netlify)).findings, []);
});

test('cache: a framework that is not read is said so, never a silent clean run', async () => {
  const cases = [
    [{ '@remix-run/node': '2.0.0' }, 'app/routes/me.tsx'], [{ '@sveltejs/kit': '2.0.0' }, 'src/routes/+page.server.ts'],
    [{ astro: '5.0.0' }, 'src/pages/api/me.ts'], [{ nuxt: '4.0.0' }, 'server/api/me.get.ts'],
  ];
  for (const [dependencies, file] of cases) {
    const files = { 'package.json': pkg(dependencies), 'vercel.json': '{}', [file]: "export const h = { 'Cache-Control': 'public, s-maxage=60' };\n" };
    assert.match((await run(cache, files)).reason, /^degraded: could not verify /, file);
    assert.match((await run(cache, { ...files, [file]: 'export const x = 1;\n' })).reason, /does not read/, file);
  }
});
