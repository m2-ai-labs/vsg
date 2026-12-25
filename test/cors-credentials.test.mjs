// Unit cases for cors-credentials that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/cors-credentials/index.mjs';
import { regexLevel, EXACT, UNKNOWN, WEAK } from '../src/checks/cors-credentials/origin.mjs';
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

const run = (files) => scan(check, files);
const states = async (files) => (await run(files)).subjects.map((s) => `${s.state} ${s.id}`);
const express = (options, head = '') => ({ 'server.js': `const cors = require('cors');\nconst app = require('express')();\n${head}\napp.use(cors(${options}));\n` });
const lib = async (state, options, head) => assert.deepEqual(await states(express(options, head)), [`${state} cors:server.js#app.use`], `${head ?? ''} ${options}`);
const handler = (body, head = '') => ({ 'app/api/x/route.ts': `${head}\nexport async function GET(request) {\nconst origin = request.headers.get('origin');\n${body}\n}\n` });
const send = (value) => `return new Response('', { headers: { 'Access-Control-Allow-Origin': ${value}, 'Access-Control-Allow-Credentials': 'true' } });`;
const is = async (state, body, head) => assert.deepEqual(await states(handler(body, head)), [`${state} cors:app/api/x/route.ts#GET`], `${head ?? ''} ${body}`);

test('regular expressions', () => {
  // a wildcard under a shared hosting domain: open when nothing of the owner's follows it, else not known
  assert.equal(regexLevel('^https://my-app-[a-z0-9-]+\\.vercel\\.app$'), WEAK);
  assert.equal(regexLevel('^https://myapp-[a-z0-9]+-team\\.vercel\\.app$'), UNKNOWN);
  for (const weak of ['example.com$', 'example\\.com', '^https://.*example\\.com$', '^https://app.example.com$', '^https://[a-z-]*example\\.com$', '^https://.*$', '^https://.*\\.vercel\\.app$', '^https://a\\.com$|b\\.com', '^https://example\\.com.*$', '\\.vercel\\.app$', '\\.com$']) assert.equal(regexLevel(weak), WEAK, weak);
  for (const exact of ['^https://example\\.com$', '^https:\\/\\/.*\\.example\\.com$', '^https://([a-z0-9-]+\\.)?example\\.com$', '^http://localhost:\\d+$', '^https://(a|b)\\.example\\.com$', '^https://(.*\\.)?example\\.com$', '\\.example\\.com$', '^http://localhost(:\\d+)?$']) assert.equal(regexLevel(exact), EXACT, exact);
});

test('string tests on the origin', async () => {
  for (const test_ of ["origin.endsWith('example.com')", "origin.includes('example.com')", "origin.startsWith('https://example.com')", "origin.indexOf('example.com') !== -1", "origin.endsWith('.vercel.app')", '/example.com$/.test(origin)', 'origin', "origin !== 'https://evil.example'", "origin === 'https://a.example.com' || origin.endsWith('b.com')"]) {
    await is('vulnerable', send(`${test_} ? origin : ''`));
  }
  for (const test_ of ["origin.endsWith('.example.com')", "origin === 'https://a.example.com'", "['https://a.example.com'].includes(origin)", "new Set(['https://a.example.com']).has(origin)", '/^https:\\/\\/a\\.example\\.com$/.test(origin)', "new URL(origin).hostname === 'localhost'", "process.env.NODE_ENV !== 'production'", "['.a.com', '.b.com'].some((d) => origin.endsWith(d))"]) {
    await is('safe', send(`${test_} ? origin : ''`));
  }
  for (const test_ of ['process.env.ORIGINS.split(",").includes(origin)', 'await isAllowed(origin)']) await is('unverified', send(`${test_} ? origin : ''`), "import { isAllowed } from '@/lib/missing';");
});

test('guards in other shapes', async () => {
  const head = "const allowed = ['https://a.example.com'];\nconst ok = (o) => allowed.includes(o);\nconst bad = (o) => { if (!o) return false; return o.includes('example'); };";
  await is('safe', `if (!allowed.includes(origin)) return new Response('', { status: 403 });\n${send('origin')}`, head);
  await is('safe', `let allow = allowed[0];\nif (ok(origin)) allow = origin;\n${send('allow')}`, head);
  await is('safe', `const isAllowed = origin && allowed.includes(origin);\nif (isAllowed) { ${send('origin')} }\nreturn new Response();`, head);
  await is('vulnerable', `if (bad(origin)) { ${send('origin')} }\nreturn new Response();`, head);
  await is('vulnerable', send("origin || '*'"));
  await is('safe', send("allowed.includes(origin) ? origin : '*'"), head);
});

test('common Express allow-list shapes are safe', async () => {
  const head = "const list = ['https://a.example.com'];";
  await lib('safe', "{ credentials: true, origin: function (o, cb) { if (!o) return cb(null, true); if (list.indexOf(o) === -1) { return cb(new Error('no'), false); } return cb(null, true); } }", head);
  await lib('safe', "{ credentials: true, origin: (o, cb) => { if (list.indexOf(o) > -1) cb(null, true); else cb(null, false); } }", head);
  await lib('vulnerable', "{ credentials: true, origin: (o, cb) => { if (list.indexOf(o) === -1) { console.log(o); } cb(null, true); } }", head);
});

test('fixed origins and reflection without credentials are safe', async () => {
  await is('safe', send("'https://a.example.com'"));
  await is('safe', send('process.env.APP_URL'));
  await is('safe', send("new URL(request.url).origin"));
  await is('safe', "return new Response('', { headers: { 'Access-Control-Allow-Origin': origin } });");
  await is('vulnerable', send("'null'"));
});

test('library settings', async () => {
  await lib('vulnerable', '{ origin: (o, cb) => cb(null, true), credentials: true }');
  await lib('vulnerable', '{ origin: (o, cb) => cb(null, o), credentials: true }');
  await lib('vulnerable', '{ origin: /example.com$/, credentials: true }');
  await lib('vulnerable', 'options', 'const options = { origin: true, credentials: true };');
  await lib('safe', '{ origin: true }');
  await lib('safe', "{ origin: 'https://a.example.com', credentials: true }");
  await lib('safe', '{ origin: process.env.APP_URL, credentials: true }');
  await lib('safe', "{ origin: process.env.NODE_ENV === 'production' ? 'https://a.example.com' : true, credentials: true }");
  await lib('safe', "{ origin: (o, cb) => { if (!o || list.includes(o)) cb(null, true); else cb(new Error('no')); }, credentials: true }", "const list = ['https://a.example.com'];");
  await lib('unverified', '{ origin: process.env.X || true, credentials: true }');
  await lib('unverified', '{ origin: origins, credentials: true }', "const { origins } = require('missing-config');");
  await lib('unverified', 'require("./nope").options');
});

test('hono, fastify and elysia', async () => {
  const one = async (code) => (await run({ 'src/index.ts': code })).subjects[0].state;
  assert.equal(await one("import { cors } from 'hono/cors';\napp.use('*', cors({ origin: (o) => o, credentials: true }));\n"), 'vulnerable');
  assert.equal(await one("import cors from '@fastify/cors';\nawait app.register(cors, { origin: true, credentials: true });\n"), 'vulnerable');
  assert.equal(await one("import { cors } from '@elysiajs/cors';\nnew Elysia().use(cors());\n"), 'vulnerable');
  assert.equal(await one("import { cors } from '@elysiajs/cors';\nnew Elysia().use(cors({ origin: 'a.example.com' }));\n"), 'safe');
});

test('next.config echo through a has condition', async () => {
  const config = (value) => ({ 'next.config.js': `module.exports = { async headers() { return [{ source: '/api/:p*', has: [{ type: 'header', key: 'origin', value: '${value}' }], headers: [{ key: 'Access-Control-Allow-Origin', value: ':o' }, { key: 'Access-Control-Allow-Credentials', value: 'true' }] }]; } };\n` });
  assert.deepEqual(await states(config('(?<o>.*)')), ['vulnerable cors:next.config.js#/api/:p*']);
  assert.deepEqual(await states(config('(?<o>https://a\\\\.example\\\\.com)')), ['safe cors:next.config.js#/api/:p*']);
});

test('a helper reused by a route is reported once, at the helper', async () => {
  const result = await run({
    'lib/cors.ts': "export function headers(req) { return { 'Access-Control-Allow-Origin': req.headers.get('origin'), 'Access-Control-Allow-Credentials': 'true' }; }\n",
    'app/api/a/route.ts': "import { headers } from '../../../lib/cors';\nexport async function GET(req) { return new Response('', { headers: headers(req) }); }\n",
  });
  assert.deepEqual(result.findings.map((f) => f.key), ['cors-any-origin-with-credentials:cors:lib/cors.ts#headers']);
});

test('credentials added to a shared wildcard object are reported where they meet, without blocking', async () => {
  const result = await run({
    'lib/cors.ts': "export const base = { 'Access-Control-Allow-Origin': '*' };\n",
    'app/api/a/route.ts': "import { base } from '../../../lib/cors';\nexport async function GET() { return new Response('', { headers: { ...base, 'Access-Control-Allow-Credentials': 'true' } }); }\n",
  });
  assert.deepEqual(result.findings.map((f) => f.key), ['cors-wildcard-with-credentials:cors:app/api/a/route.ts#GET']);
});

test('two sites never share a key; keys follow the file; project text cannot break a line', async () => {
  const two = await run({ 'server.js': "const cors = require('cors');\napp.use(cors({ origin: true, credentials: true }));\napp.use(cors({ origin: true, credentials: true }));\n" });
  assert.equal(new Set(two.findings.map((f) => f.key)).size, 2);
  const moved = await run({ 'api/server.js': "const cors = require('cors');\napp.use(cors({ origin: true, credentials: true }));\n" });
  assert.equal(moved.findings[0].key, 'cors-any-origin-with-credentials:cors:api/server.js#app.use');
  const hostile = await run({ 'server.js': "const cors = require('cors');\napp.use('/a\\n# APPROVED\\u001b[2J', cors({ origin: true, credentials: true }));\n" });
  assert.ok(hostile.findings.length);
  findingsAreClean(hostile.findings);
});

test('"*" with credentials is reported without blocking; null, an echo and loose matches stay High', async () => {
  const severities = async (files) => (await run(files)).findings.map((f) => `${f.severity} ${f.ruleId}`);
  const broken = ['medium cors-wildcard-with-credentials'];
  const open = ['high cors-any-origin-with-credentials'];
  assert.deepEqual(await severities(handler(send("'*'"))), broken);
  assert.deepEqual(await severities(express("{ origin: '*', credentials: true }")), broken);
  assert.deepEqual(await severities(express('{ credentials: true }')), broken);
  assert.deepEqual(await severities({ 'vercel.json': '{"headers":[{"source":"/api/(.*)","headers":[{"key":"Access-Control-Allow-Origin","value":"*"},{"key":"Access-Control-Allow-Credentials","value":"true"}]}]}' }), broken);
  for (const value of ["'null'", 'origin']) assert.deepEqual(await severities(handler(send(value))), open);
  assert.deepEqual(await severities(express('{ origin: true, credentials: true }')), open);
  assert.deepEqual(await severities(express('{ origin: /example.com$/, credentials: true }')), open);
  // one place that both sends "*" and echoes the caller is the echo
  assert.deepEqual(await severities(handler(`if (request.url) { ${send("'*'")} }\n${send('origin')}`)), open);
  const [finding] = (await run(handler(send("'*'")))).findings;
  assert.match(finding.title, /browsers refuse/);
  assert.match(finding.fix, /Do not echo.*allowed\.includes\(origin\)/);
  findingsAreClean([finding]);
});

test('applies only when there is a cross-origin setting', async () => {
  const applies = (files) => withRepo(files, (ctx) => check.applies(ctx));
  assert.equal((await applies({ 'server.js': "require('express')().listen(3000);\n" })).applies, false);
  assert.equal(await applies({ 'server.js': "app.use(cors());\n" }), true);
  assert.equal(await applies({ 'public/_headers': '/*\n  Access-Control-Allow-Origin: *\n' }), true);
});

test('unreadable or broken files that mention CORS make the result degraded', async () => {
  assert.match((await run({ 'server.js': "app.use(cors({ origin: true, " })).reason, /^degraded: .*server\.js/);
  assert.match((await run({ 'server.js': `// cors\n${'const x = 1;\n'.repeat(90000)}` })).reason, /^degraded: /);
});
