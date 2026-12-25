// Retest and ownership cases for unsafe-html and ai-output-html: changes that repair nothing must never read as fixed, the advised
// repairs must, and every sink belongs to one of the two checks.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as ai from '../src/checks/ai-output-html/index.mjs';
import * as unsafe from '../src/checks/unsafe-html/index.mjs';
import { detect } from '../src/core/detect.mjs';

const WEB = { next: '15', react: '19', dompurify: '3', marked: '12' };

async function run(files, deps = WEB) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-retest-'));
  try {
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: deps }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    const ctx = { repo, detection: detect(repo) };
    const out = {};
    for (const check of [unsafe, ai]) out[check.id] = check.applies(ctx) === true ? await check.run(ctx) : { findings: [], subjects: [], reason: 'not applicable' };
    return out;
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const all = (result) => Object.values(result).flatMap((r) => r.findings);
const brief = async (files, deps) => all(await run(files, deps)).map((f) => `${f.ruleId}:${f.severity}`);

/** What a comparison would say about each earlier finding, by the contract's subject rule. */
async function retest(before, after, deps, depsAfter = deps) {
  const a = await run(before, deps);
  const b = await run(after, depsAfter);
  const states = [];
  for (const [id, result] of Object.entries(a)) {
    for (const f of result.findings) {
      const again = b[id].findings.find((x) => x.subject === f.subject);
      if (again) states.push(again.unverified ? 'cannot' : 'still');
      else states.push(b[id].subjects.some((s) => s.id === f.subject && s.state === 'safe') ? 'fixed' : 'cannot');
    }
  }
  assert.ok(states.length, 'the first run found something');
  return states.join();
}

const PAGE = 'app/w/page.tsx';
const page = (body, head = '') => ({
  [PAGE]: `'use client';\nimport { useSearchParams } from 'next/navigation';\n${head}\nexport default function W() {\n  const msg = useSearchParams().get('msg') ?? '';\n${body}\n}\n`,
});
const sink = (value) => `  return <div dangerouslySetInnerHTML={{ __html: ${value} }} />;`;
const RAW = page(sink('msg'));
const PURIFY = "import DOMPurify from 'dompurify';";
const MARKED = `${PURIFY}\nimport { marked } from 'marked';`;

test('the advised repairs read as fixed', async () => {
  for (const [name, after] of [
    ['show as text', page('  return <div>{msg}</div>;')],
    ['DOMPurify at the sink', page(sink('DOMPurify.sanitize(msg)'), PURIFY)],
    ['DOMPurify around marked', page(sink('DOMPurify.sanitize(marked.parse(msg))'), MARKED)],
    ['line breaks after escaping', page(sink("escape(msg).replace(/\\n/g, '<br>')"), "import escape from 'escape-html';")],
  ]) assert.equal(await retest(RAW, after), 'fixed', name);
  const show = (member) => ({ 'src/show.ts': `export function show(el) { el.${member} = new URLSearchParams(location.search).get('m') ?? ''; }\n` });
  assert.equal(await retest(show('innerHTML'), show('textContent')), 'fixed');
});

test('the advised link test reads as fixed and does not let a backslash address through', async () => {
  const login = (body) => ({ [PAGE]: `export default async function P({ searchParams }) {\n  const value = searchParams.next;\n${body}\n}` });
  const before = login('  return <a href={value}>go</a>;');
  const [finding] = (await run(before))['unsafe-html'].findings;
  const advised = /const safe = (.*?)\. For other sites/.exec(finding.fix)[1];
  assert.equal(await retest(before, login(`  const safe = ${advised};\n  return <a href={safe}>go</a>;`)), 'fixed');
  const safeFor = new Function('value', `return ${advised};`);
  for (const bad of ['//evil.example', '/\\evil.example', '/\t/evil.example', '/\n/evil.example', 'https://evil.example']) assert.equal(safeFor(bad), '/', JSON.stringify(bad));
  assert.equal(safeFor('/account?tab=1'), '/account?tab=1');
});

test('changes that repair nothing never read as fixed', async () => {
  const lodash = "import _ from 'lodash';";
  for (const [name, after] of [
    ['replace after sanitizing', page(sink("DOMPurify.sanitize('<b>{x}</b>').replace('{x}', msg)"), PURIFY)],
    ['markdown after sanitizing', page(sink('marked.parse(DOMPurify.sanitize(msg))'), MARKED)],
    ['unescape', page(sink('_.unescape(msg)'), lodash)],
    ['a name with escape in it', page(sink('_.escapeRegExp(msg)'), lodash)],
    ['decode after sanitizing', page(sink('he.decode(DOMPurify.sanitize(msg))'), `${PURIFY}\nimport he from 'he';`)],
    ['translation', page(sink("t('hello', { name: msg })"), "import { t } from 'i18next';")],
    ['lazy state', page(`  const [html] = useState(() => msg);\n${sink('html')}`, "import { useState } from 'react';")],
    ['setter handed on', page(`  const [html, setHtml] = useState('');\n  useEffect(() => { fill(msg, setHtml); }, [msg]);\n${sink('html')}`, "import { useEffect, useState } from 'react';\nimport { fill } from 'somewhere';")],
    ['store selector', page(`  const html = useStore((s) => s.html);\n${sink('html')}`, "import { create } from 'zustand';\nconst useStore = create(() => ({ html: '' }));")],
    ['caught error', page(`  let html = '';\n  try { JSON.parse(msg); } catch (e) { html = e.message; }\n${sink('html')}`)],
    ['the text moved to a child', { ...page('  return <><p>{msg}</p><Box html={msg} /></>;', "import Box from './Box';"), 'app/w/Box.tsx': 'export default function Box({ html }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }' }],
    ['a sink VSG does not know', page('  useEffect(() => { document.body.append(new DOMParser().parseFromString(msg, "text/html").body); }, [msg]);\n  return <div>{msg}</div>;', "import { useEffect } from 'react';")],
  ]) assert.notEqual(await retest(RAW, after), 'fixed', name);
});

test('decoded paths and URL-encoding inside a script string are not safe', async () => {
  const el = (value) => ({ 'src/a.ts': `export function f(el) { const q = new URLSearchParams(location.search).get('q'); el.innerHTML = ${value}; }` });
  for (const value of [
    'decodeURIComponent(location.pathname)',
    "'<button onclick=\"go(\\'' + encodeURIComponent(q) + '\\')\">x</button>'",
    "'<script>var a = \\'' + encodeURIComponent(q) + '\\'</script>'",
    "'<a title=\\'' + encodeURIComponent(q) + '\\'>x</a>'",
  ]) assert.deepEqual(await brief(el(value)), ['unsafe-html-sink:high'], value);
  for (const value of ['location.pathname', 'encodeURIComponent(q)', "'<a href=\"/s?q=' + encodeURIComponent(q) + '\">x</a>'"]) assert.deepEqual(await brief(el(value)), [], value);
});

test('the lazy, referenced and store forms of the AI reply stay unfixed', async () => {
  const deps = { ai: '4', react: '19', dompurify: '3', marked: '12' };
  const chat = (body, head = '') => ({ 'src/C.tsx': `import { useChat } from 'ai/react';\n${head}\nexport function C() {\n const { messages } = useChat();\n ${body}\n}` });
  const bubbles = (value) => `return messages.map((m) => <div key={m.id} dangerouslySetInnerHTML={{ __html: ${value} }} />);`;
  const before = chat(bubbles('marked.parse(m.content)'), MARKED);
  assert.equal(await retest(before, chat(bubbles('marked.parse(DOMPurify.sanitize(m.content))'), MARKED), deps), 'still');
  assert.equal(await retest(before, chat(bubbles('DOMPurify.sanitize(marked.parse(m.content))'), MARKED), deps), 'fixed');
  assert.equal(await retest(before, chat('return messages.map((m) => <div key={m.id}>{m.content}</div>);'), deps), 'fixed');
  assert.equal(await retest(before, chat("return messages.map((m) => <ReactMarkdown key={m.id}>{m.content}</ReactMarkdown>);", "import ReactMarkdown from 'react-markdown';"), deps), 'fixed');
});

const PRISMA = "import { PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();\n";
const shows = { 'app/c/page.tsx': `${PRISMA}export default async function P() { const c = await prisma.comment.findFirst(); return <div dangerouslySetInnerHTML={{ __html: c.body }} />; }` };
const saves = (value, head = '') => ({ 'app/api/c/route.ts': `${PRISMA}${head}\nexport async function POST(req) { const { body } = await req.json(); await prisma.comment.create({ data: { body: ${value} } }); return new Response('ok'); }` });

test('stored text blocks when the app is seen writing it uncleaned, and is could-not-verify otherwise', async () => {
  const written = all(await run({ ...shows, ...saves('body') }));
  assert.deepEqual(written.map((f) => [f.ruleId, f.severity, f.confidence]), [['unsafe-html-sink', 'high', 'high']]);
  assert.match(written[0].description, /app\/api\/c\/route\.ts:/);
  for (const files of [shows, { ...shows, ...saves("'fixed text'") }, { ...shows, ...saves('DOMPurify.sanitize(body)', PURIFY) }]) {
    assert.deepEqual(await brief(files), ['unsafe-html-unverified:medium']);
  }
});

test('a sink fed by model output belongs to unsafe-html when no AI library is recognised', async () => {
  const files = { 'src/C.tsx': "import { useChat } from 'some-chat-kit';\nexport function C() { const { messages } = useChat(); return messages.map((m) => <div dangerouslySetInnerHTML={{ __html: m.content }} />); }" };
  const result = await run(files, { react: '19' });
  assert.deepEqual(result['unsafe-html'].findings.map((f) => `${f.ruleId}:${f.severity}`), ['unsafe-html-sink:high']);
  assert.ok(result['unsafe-html'].subjects.every((s) => s.state !== 'safe'));
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-retest-'));
  try { assert.match(ai.applies({ repo, detection: {} }).reason, /no AI library VSG recognises/); } finally { fs.rmSync(repo, { recursive: true, force: true }); }
});

test('more AI libraries, and an endpoint constant from another file, are recognised', async () => {
  const chat = (imp) => ({ 'src/C.tsx': `${imp}\nexport function C() { const { messages } = useChat(); return messages.map((m) => <div dangerouslySetInnerHTML={{ __html: m.content }} />); }` });
  assert.deepEqual(await brief(chat("import { useChat } from '@tanstack/ai-react';"), { react: '19', '@tanstack/ai-react': '1' }), ['ai-output-raw-html:high']);
  const call = (imp, body) => ({ 'src/x.ts': `${imp}\nexport async function f(el) { ${body} }` });
  for (const [dep, imp, body] of [
    ['ollama', "import ollama from 'ollama';", "const r = await ollama.chat({ model: 'm' }); el.innerHTML = r.message.content;"],
    ['@huggingface/inference', "import { InferenceClient } from '@huggingface/inference';\nconst hf = new InferenceClient();", 'const r = await hf.chatCompletion({}); el.innerHTML = r.choices[0].message.content;'],
    ['@aws-sdk/client-bedrock-runtime', "import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime';\nconst c = new BedrockRuntimeClient({});", 'const r = await c.send(new ConverseCommand({})); el.innerHTML = r.output.message.content[0].text;'],
    ['@azure/openai', "import { OpenAIClient } from '@azure/openai';\nconst c = new OpenAIClient();", 'const r = await c.getChatCompletions(); el.innerHTML = r.choices[0].message.content;'],
  ]) assert.deepEqual(await brief(call(imp, body), { react: '19', [dep]: '1' }), ['ai-output-raw-html:high'], dep);
  const viaConstant = { ...call("import { URL_ } from './u';", 'const r = await fetch(URL_); const d = await r.json(); el.innerHTML = d.text;'), 'src/u.ts': "export const URL_ = '/api/chat';" };
  assert.deepEqual(await brief(viaConstant, { ai: '4', react: '19' }), ['ai-output-raw-html:high']);
});

test('Vue render functions, Vue JSX, a renamed document and a Pug template are not passed over', async () => {
  const deps = { vue: '3' };
  const q = "const q = new URLSearchParams(location.search).get('q');";
  for (const [file, text] of [
    ['src/a.ts', `import { h } from 'vue';\n${q}\nexport default () => h('div', { innerHTML: q });`],
    ['src/b.tsx', `${q}\nexport default () => <div v-html={q} />;`],
    ['src/c.ts', `${q}\nconst d = document;\nd.write(q);`],
  ]) assert.deepEqual(await brief({ [file]: text }, deps), ['unsafe-html-sink:high'], file);
  const pug = await run({ 'src/N.vue': '<template lang="pug">\ndiv(v-html="msg")\n</template>\n<script setup>const msg = location.hash;</script>' }, deps);
  assert.match(pug['unsafe-html'].reason, /^degraded: .*src\/N\.vue/);
});

test('address-derived values from Angular and React Router are untrusted', async () => {
  const ng = (body) => ({ 'src/a.component.ts': `export class A { constructor(private route, private s) {} ngOnInit() { ${body} } }` });
  for (const body of [
    "this.s.bypassSecurityTrustHtml(this.route.snapshot.params['q']);",
    "this.route.params.subscribe((p) => this.s.bypassSecurityTrustHtml(p['q']));",
  ]) assert.deepEqual(await brief(ng(body), { '@angular/core': '18' }), ['angular-sanitizer-bypass:high'], body);
  const rr = (body) => ({ 'src/C.jsx': `import { useLocation } from 'react-router-dom';\nexport function C() { ${body} return <div dangerouslySetInnerHTML={{ __html: v }} />; }` });
  const deps = { react: '18', 'react-router-dom': '6' };
  for (const body of ['const loc = useLocation(); const v = loc.search;', 'const { hash: v } = useLocation();', 'const { pathname } = useLocation(); const v = decodeURIComponent(pathname);']) {
    assert.deepEqual(await brief(rr(body), deps), ['unsafe-html-sink:high'], body);
  }
  assert.deepEqual(await brief(rr('const v = useLocation().state.html;'), deps), ['unsafe-html-unverified:medium']);
  const loader = { 'app/routes/a.jsx': "import { useLoaderData } from 'react-router';\nexport function loader({ params }) { return { a: params.a }; }\nexport default function C() { const d = useLoaderData(); return <div dangerouslySetInnerHTML={{ __html: d.a }} />; }" };
  assert.deepEqual(await brief(loader, { react: '18', 'react-router': '7' }), ['unsafe-html-sink:high']);
});

test('correct code is not blocked: a logged or wrapped origin test, and a value limited before it enters HTML', async () => {
  const hear = (body) => ({ 'src/e.ts': `export function f(el) { window.addEventListener('message', (e) => { ${body} }); }` });
  assert.deepEqual(await brief(hear("console.log(e.data); if (e.origin !== 'https://a.example') return; el.innerHTML = e.data;")), []);
  assert.deepEqual(await brief(hear("try { if (e.origin !== 'https://a.example') return; el.innerHTML = e.data; } catch {}")), []);
  const sort = (test) => ({ 'src/s.ts': `const ALLOWED = ['new', 'top'];\nexport function f(el) { const s = new URLSearchParams(location.search).get('s'); if (!${test}) return; el.innerHTML = '<b>' + s + '</b>'; }` });
  for (const test of ['ALLOWED.includes(s)', '/^[a-z0-9-]+$/.test(s)']) assert.deepEqual(await brief(sort(test)), [], test);
  for (const test of ["s.startsWith('/')", '/^.+$/.test(s)', '/[a-z]+/.test(s)']) assert.deepEqual(await brief(sort(test)), ['unsafe-html-sink:high'], test);
});

test('files are skipped by the shared test rule, and a skipped story is named', async () => {
  const bad = 'export default function P({ searchParams }) { return <div dangerouslySetInnerHTML={{ __html: searchParams.q }} />; }';
  for (const file of ['app/tests/page.tsx', 'app/build/page.tsx']) assert.deepEqual(await brief({ [file]: bad }), ['unsafe-html-sink:high'], file);
  const skipped = await run({ 'tests/P.tsx': bad, 'src/A.stories.tsx': bad });
  assert.equal(skipped['unsafe-html'].findings.length, 0);
  assert.match(skipped['unsafe-html'].reason, /1 minified, vendored or Storybook file/);
});

test('a template that shows the text confirms the repair, and one that hands it on does not', async () => {
  const vue = (markup, extra = '') => ({ 'src/N.vue': `<template>${markup}</template>\n<script setup>\nconst msg = location.hash;\n${extra}</script>` });
  const deps = { vue: '3' };
  const before = vue('<div v-html="msg"></div>');
  assert.equal(await retest(before, vue('<div>{{ msg }}</div>'), deps), 'fixed');
  assert.equal(await retest(before, vue('<p>{{ msg }}</p><Box :html="msg" />'), deps), 'cannot');
  assert.equal(await retest(before, vue('<p>{{ msg }}</p>', 'send(msg);\n'), deps), 'cannot');
  const copied = page('  const copy = msg;\n  return <><p>{msg}</p><Box html={copy} /></>;', "import Box from './Box';");
  assert.equal(await retest(RAW, copied), 'cannot');
});
