// Unit cases for ai-key-browser that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/ai-key-browser/index.mjs';
import { synthetic } from './helpers/synthetic-keys.mjs';

async function project(files, deps, use) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-aik-'));
  try {
    const all = { 'package.json': JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1'])) }), ...files };
    for (const [rel, text] of Object.entries(all)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await use({ repo, config: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const scan = (files, deps = ['next', 'react', 'openai']) => project(files, deps, (ctx) => check.run(ctx));
const applies = (files, deps = []) => project(files, deps, (ctx) => check.applies(ctx));
const states = async (files, deps) => (await scan(files, deps)).subjects.map((s) => `${s.state} ${s.file}`);

const head = "'use client';\nimport OpenAI from 'openai';\n";
const component = (body) => ({ 'components/C.tsx': `${head}${body}\n` });
const one = async (expected, body, deps) => assert.deepEqual(await states(component(body), deps), [`${expected} components/C.tsx`], body);
const post = (headers, url = "'https://api.openai.com/v1/models'") => `export const go = (apiKey) => fetch(${url}, { headers: ${headers} });`;

test('applies to AI libraries and to direct provider calls, and to nothing else', async () => {
  assert.equal(await applies({}, ['@ai-sdk/openai']), true);
  assert.equal(await applies({ 'src/a.ts': "fetch('https://api.groq.com/openai/v1/models');\n" }), true);
  assert.equal((await applies({ 'src/a.ts': "fetch('https://api.example.com/x');\n" }, ['react'])).applies, false);
});

test('where the key comes from', async () => {
  await one('vulnerable', "export const c = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_KEY });");
  await one('vulnerable', "const getKey = () => process.env.NEXT_PUBLIC_KEY;\nexport const c = new OpenAI({ apiKey: getKey() });");
  await one('vulnerable', "const config = { apiKey: process.env.NEXT_PUBLIC_KEY, dangerouslyAllowBrowser: true };\nexport const c = new OpenAI(config);");
  await one('unverified', "export const make = (k) => new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });");
  await one('vulnerable', "export const c = new OpenAI({ dangerouslyAllowBrowser: true });");
  await one('vulnerable', "export const c = (userKey) => new OpenAI({ apiKey: userKey || process.env.NEXT_PUBLIC_KEY });");
  await one('unverified', "export const c = new OpenAI();");
  await one('unverified', "export async function f() { const { token } = await (await fetch('/api/token')).json(); return new OpenAI({ apiKey: token }); }");
  await one('safe', "export const c = () => new OpenAI({ apiKey: localStorage.getItem('openai') ?? '', dangerouslyAllowBrowser: true });");
  await one('safe', "export const c = (form) => new OpenAI({ apiKey: form.apiKey, dangerouslyAllowBrowser: true });");
  await one('unverified', "export const c = new OpenAI({ baseURL: process.env.NEXT_PUBLIC_URL, apiKey: 'x', dangerouslyAllowBrowser: true });");
  await one('vulnerable', "export const c = new OpenAI({ baseURL: 'https://openrouter.ai/api/v1', apiKey: process.env.NEXT_PUBLIC_KEY });");
});

test('requests to provider hosts', async () => {
  await one('vulnerable', post("{ Authorization: 'Bearer ' + process.env.NEXT_PUBLIC_KEY }"));
  await one('vulnerable', "const headers = new Headers();\nheaders.set('Authorization', `Bearer ${process.env.NEXT_PUBLIC_KEY}`);\nexport const go = () => fetch('https://api.openai.com/v1/models', { headers });");
  await one('unverified', post('{ Authorization: `Bearer ${apiKey}` }'));
  await one('vulnerable', "const xhr = new XMLHttpRequest();\nxhr.open('GET', 'https://api.mistral.ai/v1/models');\nxhr.setRequestHeader('Authorization', 'Bearer ' + process.env.NEXT_PUBLIC_KEY);");
  await one('vulnerable', "import axios from 'axios';\nconst api = axios.create({ baseURL: 'https://api.deepseek.com', headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_KEY}` } });\nexport const go = () => api.post('/chat/completions', {});");
  assert.deepEqual(await states(component("export const go = () => fetch('https://api.openai.com/status');")), []);
  assert.deepEqual(await states(component(post('{ Authorization: apiKey }', "'https://api.openai.com.evil.example/x'"))), []);
  assert.deepEqual(await states({
    'lib/url.ts': "export const URL_ = 'https://api.x.ai/v1/models';\n",
    'components/C.tsx': "'use client';\nimport { URL_ } from '../lib/url';\nexport const go = () => fetch(URL_, { headers: { Authorization: process.env.NEXT_PUBLIC_KEY } });\n",
  }), ['vulnerable components/C.tsx']);
});

test('LangChain, Cohere, Replicate and the old Google library', async () => {
  const body = (pkg, line) => ({ 'components/C.tsx': `'use client';\n${pkg}\nexport const c = ${line};\n` });
  for (const [imported, line] of [
    ["import { ChatOpenAI } from '@langchain/openai';", 'new ChatOpenAI({ openAIApiKey: process.env.NEXT_PUBLIC_K })'],
    ["import { CohereClient } from 'cohere-ai';", 'new CohereClient({ token: process.env.NEXT_PUBLIC_K })'],
    ["import Replicate from 'replicate';", 'new Replicate({ auth: process.env.NEXT_PUBLIC_K })'],
    ["import { GoogleGenAI } from '@google/genai';", 'new GoogleGenAI({ apiKey: process.env.NEXT_PUBLIC_K })'],
  ]) assert.deepEqual(await states(body(imported, line)), ['vulnerable components/C.tsx'], line);
});

test('one finding per file, with subject, stable key and the five parts', async () => {
  const code = "export const a = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_KEY });\nexport const b = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_KEY });";
  const before = await scan(component(code));
  const after = await scan(component(`\n\n${code}`));
  assert.equal(before.findings.length, 1);
  const [finding] = before.findings;
  assert.equal(finding.key, 'ai-key-in-browser:file:components/C.tsx');
  assert.equal(after.findings[0].key, finding.key);
  for (const part of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) assert.ok(finding[part], part);
  assert.doesNotMatch(JSON.stringify(before), /\u2014/);
  const two = await scan({ ...component(code), 'components/D.tsx': `${head}${code}\n` });
  assert.equal(new Set(two.findings.map((f) => f.key)).size, 2);
});

test('a file that now calls the app own endpoint is listed safe, which proves the fix', async () => {
  assert.deepEqual(await states({ 'components/C.tsx': "'use client';\nexport const go = () => fetch('/api/chat', { method: 'POST' });\n" }), ['safe components/C.tsx']);
});

test('no key value is ever printed', async () => {
  const key = synthetic('OPENAI_PROJ_1');
  const result = await scan(component(`export const c = new OpenAI({ apiKey: '${key.value}' });\nexport const d = () => fetch('https://generativelanguage.googleapis.com/x?key=${key.value}');`));
  assert.equal(result.findings.length, 1);
  for (const part of [key.value, ...key.secret, key.value.slice(8, 20)]) assert.ok(!JSON.stringify(result).includes(part));
});

test('files that cannot be read or parsed make the run degraded', async () => {
  const big = await scan({ 'components/Big.tsx': `'use client';\n${'const a = 1;\n'.repeat(100_000)}` });
  assert.match(big.reason, /^degraded: .*components\/Big\.tsx/);
  const broken = await scan(component('new OpenAI({ apiKey: ( {{{'));
  assert.match(broken.reason, /^degraded: .*components\/C\.tsx/);
  const importer = await scan({ 'lib/o.ts': "import OpenAI from 'openai';\nexport const o = new OpenAI({ apiKey: process.env.K });\n", 'lib/b.ts': "import { o } from './o';\nfunction ( {{{\n" });
  assert.deepEqual(importer.findings.map((f) => f.ruleId), ['ai-key-browser-unverified']);
});
