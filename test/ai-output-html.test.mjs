// Unit cases for the ai-output-html check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/ai-output-html/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const BAD = 'ai-output-raw-html';
const MAYBE = 'ai-output-html-unverified';

async function withRepo(files, use, deps = { ai: '1', react: '1' }) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-ai-'));
  try {
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: deps }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    return await use({ repo, detection: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const scan = (files) => withRepo(files, (ctx) => check.run(ctx));
const rules = async (files) => (await scan(files)).findings.map((f) => `${f.ruleId}:${f.severity}`);
const chat = (body, head = '') => ({ 'src/C.tsx': `import { useChat } from 'ai/react';\n${head}\nexport function C() {\n const { messages } = useChat();\n ${body}\n}` });
const bubbles = (value) => `return messages.map((m) => <div key={m.id} dangerouslySetInnerHTML={{ __html: ${value} }} />);`;
const HIGH = [`${BAD}:high`];

test('applies to AI libraries and to direct calls to a provider', async () => {
  const applies = (files, deps) => withRepo(files, async (ctx) => check.applies(ctx) === true, deps);
  assert.equal(await applies({}, { replicate: '1' }), true);
  assert.equal(await applies({ 'src/a.js': "fetch('https://api.openai.com/v1/chat/completions');" }, { react: '1' }), true);
  assert.equal(await applies({ 'src/a.js': "fetch('/api/x');" }, { react: '1' }), false);
});

test('model output is followed through hooks, provider replies, endpoints, state and server actions', async () => {
  for (const files of [
    chat(bubbles('marked(m.content)'), "import { marked } from 'marked';"),
    chat(bubbles('md.render(m.content)'), "import MarkdownIt from 'markdown-it';\nconst md = new MarkdownIt({ html: true });"),
    chat(bubbles('format(m.content)'), "const format = (s) => s.replace(/\\n/g, '<br>');"),
    chat('return messages.map((m) => m.parts.map((p, i) => <div key={i} dangerouslySetInnerHTML={{ __html: p.text }} />));'),
    { 'src/x.ts': "import Anthropic from '@anthropic-ai/sdk';\nconst anthropic = new Anthropic();\nexport async function f(el) { const msg = await anthropic.messages.create({}); el.innerHTML = msg.content[0].text; }" },
    { 'src/x.ts': "export async function f(el, model) { const r = await model.generateContent('x'); el.innerHTML = r.response.text(); }" },
    { 'src/x.ts': "export async function f(el) { const { data } = await axios.post('/api/summarize', {}); el.insertAdjacentHTML('beforeend', data.summary); }" },
    { 'src/x.ts': "export function S() { const [out, setOut] = useState('');\n async function go() { const res = await fetch('/api/chat'); const reader = res.body.getReader(); const dec = new TextDecoder();\n"
      + ' const { value } = await reader.read(); const chunk = dec.decode(value); setOut((p) => p + chunk); }\n el.innerHTML = out; }' },
    { 'src/x.tsx': "import { write } from './actions';\nexport default async function P() { const out = await write('x'); return <div dangerouslySetInnerHTML={{ __html: out }} />; }",
      'src/actions.ts': "'use server';\nimport { generateText } from 'ai';\nexport async function write(p) { const { text } = await generateText({ prompt: p }); return text; }" },
  ]) assert.deepEqual(await rules(files), HIGH, JSON.stringify(files));
});

test('a component property is model output when the file that renders it passes model output', async () => {
  assert.deepEqual(await rules({
    'src/App.vue': "<script setup>\nimport { useChat } from '@ai-sdk/vue';\nimport Bubble from './Bubble.vue';\nconst { messages } = useChat();\n</script>\n"
      + '<template><Bubble v-for="m in messages" :key="m.id" :body="m.content" /></template>',
    'src/Bubble.vue': "<script setup>\ndefineProps(['body']);\n</script>\n<template><div v-html=\"body\" /></template>",
  }), HIGH);
});

test('addresses written by a model need a scheme test', async () => {
  const links = (value, head) => chat(`return messages.map((m) => m.parts.map((p) => <a key={p.url} href={${value}}>s</a>));`, head);
  assert.deepEqual(await rules(links('p.url')), [`${BAD}:medium`]);
  assert.deepEqual(await rules(links("p.url.startsWith('https://') ? p.url : '#'")), []);
  assert.deepEqual(await rules(links('sanitizeUrl(p.url)', "import { sanitizeUrl } from '@braintree/sanitize-url';")), []);
  assert.deepEqual(await rules(links('`https://example.com/?q=${p.url}`')), []);
});

test('a URL sanitizer does not clean HTML, and other data in an AI project is not model output', async () => {
  assert.deepEqual(await rules(chat(bubbles('sanitizeUrl(m.content)'), "import { sanitizeUrl } from '@braintree/sanitize-url';")), HIGH);
  assert.deepEqual(await rules({ 'src/x.ts': "export async function f(el) { const r = await fetch('/api/email-footer'); const d = await r.json(); el.innerHTML = d.content[0].text; }" }), []);
  assert.deepEqual(await rules({ 'app/h/page.tsx': "import { db } from '@/lib/db';\nexport default async function H() { const rows = await db.message.findMany(); return rows.map((r) => <div key={r.id} dangerouslySetInnerHTML={{ __html: r.content }} />); }" }), []);
});

test('two sinks never share a key, a moved file keeps its identity, and the text survives redaction', async () => {
  const body = 'return <><div dangerouslySetInnerHTML={{ __html: messages[0].content }} /><div dangerouslySetInnerHTML={{ __html: messages[1].content }} /><a href={messages[0].content}>x</a></>;';
  const first = await scan(chat(body));
  assert.equal(new Set(first.findings.map((f) => f.key)).size, 3);
  const moved = await scan({ 'src/other/D.tsx': chat(body)['src/C.tsx'] });
  const identity = (r) => r.findings.map((f) => makeFinding(f, check.id).identity).sort();
  assert.deepEqual(identity(moved), identity(first));
  const unsure = await scan(chat(bubbles('render(m.content)'), "import render from 'a\\n## b';"));
  assert.deepEqual(unsure.findings.map((f) => f.ruleId), [MAYBE]);
  for (const raw of [...first.findings, ...unsure.findings]) {
    const made = makeFinding(raw, check.id);
    for (const field of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
      assert.ok(made[field], field);
      assert.doesNotMatch(raw[field], /[\u0000-\u001f\u2028\u2014]/, field);
      assert.doesNotMatch(made[field], /\[redacted/, field);
    }
  }
});

test('switching a markdown sanitizer off does not count as cleaning', async () => {
  assert.deepEqual(await rules(chat(bubbles('String(remark().use(html, { sanitize: false }).processSync(m.content))'), "import { remark } from 'remark';\nimport html from 'remark-html';")), HIGH);
  assert.deepEqual(await rules(chat(bubbles('String(unified().use(clean).processSync(m.content))'), "import { unified } from 'unified';\nimport clean from 'rehype-sanitize';")), []);
});

test('markdown settings, script JSON, escaping and link tests apply to model output too', async () => {
  const md = (options) => chat(bubbles('md.render(m.content)'), `import MarkdownIt from 'markdown-it';\nconst md = new MarkdownIt(${options});`);
  assert.deepEqual(await rules(md('')), []);
  assert.deepEqual(await rules(md('{ html: true }')), HIGH);
  assert.deepEqual(await rules(md('config')), [`${MAYBE}:medium`]);
  const script = (value) => chat(`return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: ${value} }} />;`);
  assert.deepEqual(await rules(script('JSON.stringify(messages)')), HIGH);
  assert.match((await scan(script('JSON.stringify(messages)'))).findings[0].fix, /u003c/);
  assert.deepEqual(await rules(script("JSON.stringify(messages).replace(/</g, '\\\\u003c')")), []);
  const lt = "const esc = (s) => s.replace(/</g, '&lt;');";
  assert.deepEqual(await rules(chat(bubbles('`<p>${esc(m.content)}</p>`'), lt)), []);
  assert.deepEqual(await rules(chat(bubbles('`<p title="${esc(m.content)}">x</p>`'), lt)), HIGH);
  assert.deepEqual(await rules(chat(bubbles('`${process.env.OPEN}${esc(m.content)}`'), lt)), [`${MAYBE}:medium`]);
  const link = (body) => chat(`return messages.map((m) => { const u = m.content; ${body} });`);
  assert.deepEqual(await rules(link("if (!u.startsWith('https://')) return null; return <a href={u}>s</a>;")), []);
  assert.deepEqual(await rules(link("if (!u.startsWith('https://')) { log(); } return <a href={u}>s</a>;")), [`${BAD}:medium`]);
});

test('the shared tracing follows an escaping function imported through $lib', async () => {
  const svelte = {
    'src/lib/escape.js': "const E = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' };\nexport const escapeHtml = (v) => String(v).replace(/[&<>\"']/g, (c) => E[c]);\n",
    'src/routes/+page.svelte': "<script>\nimport { Chat } from '@ai-sdk/svelte';\nimport { escapeHtml } from '$lib/escape';\nconst chat = new Chat({});\n</script>\n{#each chat.messages as m}<p>{@html escapeHtml(m.content)}</p>{/each}\n",
  };
  assert.deepEqual(await rules(svelte), []);
});
