// Unit cases for turnstile-server that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/turnstile-server/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const NEXTJS = { nextjs: true, stripe: false, packageJsons: [] };
async function withRepo(files, use, detection = NEXTJS) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-deploy-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await use({ repo, detection: { ...NEXTJS, ...detection }, config: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const scan = (module, files, detection) => withRepo(files, (ctx) => module.run(ctx), detection);
/** Every finding has its five parts, survives the finding model unchanged in meaning, and stays on one line. */
function findingsAreClean(findings) {
  for (const raw of findings) {
    for (const part of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
      assert.ok(raw[part], part);
      assert.doesNotMatch(raw[part], /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u2014]/, part);
    }
    const made = makeFinding(raw, 'x');
    assert.doesNotMatch([made.title, made.description, made.fix, made.verify].join(' '), /\[redacted/);
  }
}

const URL_ = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

const widget = { 'components/f.tsx': "'use client';\nimport { Turnstile } from '@marsidev/react-turnstile';\nexport const F = () => <form onSubmit={() => fetch('/api/c', { method: 'POST', body: token })}><Turnstile /></form>;\n" };
const ROUTE = 'app/api/c/route.ts';
const route = (body, head = '') => ({ ...widget, [ROUTE]: `${head}\nexport async function POST(request) {\nconst { token } = await request.json();\n${body}\nreturn Response.json({ ok: true });\n}\n` });
const ask = `const res = await fetch('${URL_}', { method: 'POST', body: token });`;
const run = (files) => scan(check, files);
const state = async (files) => (await run(files)).subjects.map((s) => s.state).join();
const is = async (want, body, head) => assert.equal(await state(route(body, head)), want, `${head ?? ''} ${body}`);

test('applies only when a widget is shown', async () => {
  const applies = (files) => withRepo(files, (ctx) => check.applies(ctx));
  assert.equal(await applies(widget), true);
  assert.equal((await applies({ 'a.ts': `fetch('${URL_}')` })).applies, false);
  assert.equal((await applies({ 'next.config.js': "const csp = 'script-src https://challenges.cloudflare.com';" })).applies, false);
  assert.equal(await applies({ 'index.html': '<div class="h-captcha" data-sitekey="x"></div>' }), true);
  assert.equal(await applies({ 'app/layout.tsx': '<Script src="https://challenges.cloudflare.com/turnstile/v0/api.js" />' }), true);
});

test('the answer must be acted on', async () => {
  await is('safe', `${ask}\nconst data = await res.json();\nif (!data.success) return new Response('no', { status: 400 });`);
  await is('safe', `const { success } = await (await fetch('${URL_}')).json();\nif (!success) throw new Error('no');`);
  await is('safe', `const ok = await fetch('${URL_}').then((r) => r.json()).then((d) => d.success);\nif (!ok) return new Response('no');`);
  await is('safe', `await fetch('${URL_}').then((r) => r.json()).then((d) => { if (!d.success) throw new Error('no'); });`);
  await is('safe', `${ask}\nconst data = await res.json();\nif (data.success) { await save(); }`);
  await is('vulnerable', `await fetch('${URL_}', { method: 'POST', body: token });`);
  await is('vulnerable', `${ask}\nif (!res.ok) return new Response('no');`);
  await is('vulnerable', `${ask}\nconst data = await res.json();\nif (!data.success) console.warn('bot');`);
  await is('unverified', `${ask}\nreturn Response.json(await res.json());`);
  await is('unverified', `${ask}\nconst data = await res.json();\nawait db.log.create({ data: { passed: data.success } });`);
});

test('helpers, constants and callers', async () => {
  const helper = (tail) => ({ 'lib/v.ts': `import { VERIFY } from './c';\nexport async function human(t) { const r = await fetch(VERIFY, { method: 'POST', body: t }); const d = await r.json(); ${tail} }\n`, 'lib/c.ts': `export const VERIFY = '${URL_}';\n` });
  const head = "import { human } from '../../../lib/v';";
  assert.equal(await state({ ...route("if (!(await human(token))) return new Response('no');", head), ...helper('return d.success;') }), 'safe');
  assert.equal(await state({ ...route('await human(token);', head), ...helper('return d.success;') }), 'vulnerable');
  assert.equal(await state({ ...route('await human(token);', head), ...helper("if (!d.success) throw new Error('bot');") }), 'safe');
  assert.equal(await state({ ...route(''), ...helper("if (!d.success) throw new Error('bot');") }), 'unverified');
  await is('safe', "const r = await validateTurnstileToken({ token });\nif (!r.success) return new Response('no');", "import { validateTurnstileToken } from 'next-turnstile';");
  await is('vulnerable', 'await validateTurnstileToken({ token });', "import { validateTurnstileToken } from 'next-turnstile';");
});

test('middleware style and Workers', async () => {
  const guard = `export async function human(req, res, next) { const r = await fetch('${URL_}', { method: 'POST', body: req.body.token }); const d = await r.json(); if (!d.success) return res.sendStatus(403); next(); }\n`;
  const page = { 'public/i.html': '<div class="cf-turnstile"></div>', 'server/human.js': guard };
  assert.equal(await state({ ...page, 'server/app.js': "import { human } from './human.js';\napp.post('/s', human, save);\n" }), 'safe');
  assert.equal(await state(page), 'unverified');
  assert.equal(await state({ 'public/i.html': '<div class="cf-turnstile"></div>', 'src/index.ts': `export default { async fetch(request, env) { const r = await fetch('${URL_}', { method: 'POST' }); const d = await r.json(); if (!d.success) return new Response('no', { status: 403 }); return new Response('ok'); } };\n` }), 'safe');
});

test('other verifiers and places', async () => {
  const express = { 'public/i.html': '<div class="g-recaptcha"></div>', 'server.js': "app.post('/s', async (req, res) => { const { data } = await axios.post('https://www.google.com/recaptcha/api/siteverify', req.body); if (!data.success) return res.sendStatus(400); res.sendStatus(200); });\n" };
  assert.equal(await state(express), 'safe');
  const edge = { 'src/F.tsx': "import { Turnstile } from '@marsidev/react-turnstile';\nexport const F = () => <Turnstile onSuccess={(token) => supabase.functions.invoke('send', { body: { token } })} />;\n" };
  assert.equal(await state(edge), 'unverified');
  assert.equal(await state({ ...edge, 'supabase/functions/send/index.ts': `Deno.serve(async (req) => { const { token } = await req.json(); const r = await fetch('${URL_}', { method: 'POST', body: token }); const d = await r.json(); if (!d.success) return new Response('no', { status: 400 }); return new Response('ok'); });\n` }), 'safe');
  // a form that posts straight into the database is not protected
  assert.equal(await state({ 'src/F.tsx': "import { Turnstile } from '@marsidev/react-turnstile';\nexport const F = () => <Turnstile onSuccess={(token) => supabase.from('messages').insert({ token })} />;\n" }), 'vulnerable');
  assert.equal(await state({ 'contact.html': '<form data-netlify="true"><div class="g-recaptcha"></div></form>' }), 'safe');
});

test('Netlify Forms verifies reCAPTCHA only', async () => {
  const form = (name) => ({ 'contact.html': `<form data-netlify="true"><div class="${name}"></div></form>` });
  for (const name of ['cf-turnstile', 'h-captcha']) {
    const result = await run(form(name));
    assert.deepEqual(result.findings.map((f) => `${f.ruleId} ${f.unverified}`), ['captcha-unverified true']);
    assert.match(result.findings[0].description, /Netlify/);
    findingsAreClean(result.findings);
  }
  assert.equal(await state(form('g-recaptcha')), 'safe');
  const own = { 'netlify/functions/send.js': `exports.handler = async (event) => { const r = await fetch('${URL_}', { method: 'POST', body: event.body }); const d = await r.json(); if (!d.success) return { statusCode: 400 }; return { statusCode: 200 }; };\n` };
  assert.equal(await state({ ...form('cf-turnstile'), ...own }), 'safe');
});

test('one finding per provider, stable keys, clean text and degraded input', async () => {
  const both = await run({ ...route(''), 'g.html': '<div class="h-captcha"></div>' });
  assert.deepEqual(both.findings.map((f) => f.key), ['captcha-not-verified-on-server:captcha:hcaptcha', 'captcha-not-verified-on-server:captcha:turnstile']);
  const moved = await run({ 'ui/other.tsx': widget['components/f.tsx'], 'app/api/c/route.ts': 'export async function POST() {}' });
  assert.equal(moved.findings[0].key, 'captcha-not-verified-on-server:captcha:turnstile');
  findingsAreClean(both.findings);
  const large = await run({ ...widget, [ROUTE]: `export async function POST() {}\n//${'x'.repeat(1100 * 1024)}\n` });
  assert.match(large.reason, /^degraded: /);
  assert.deepEqual(large.findings.map((f) => f.ruleId), ['captcha-unverified']);
});
