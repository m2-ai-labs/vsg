// Unit cases for the unsafe-html check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as ai from '../src/checks/ai-output-html/index.mjs';
import * as check from '../src/checks/unsafe-html/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const BAD = 'unsafe-html-sink';
const MAYBE = 'unsafe-html-unverified';
const PAGE = 'app/p/page.tsx';

async function scan(files, deps = { next: '1', react: '1' }) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-html-'));
  try {
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: deps }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    return await check.run({ repo, detection: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const page = (body, head = '') => ({ [PAGE]: `${head}\nexport default async function Page({ params, searchParams }) {\n${body}\n}` });
const html = (value) => `return <div dangerouslySetInnerHTML={{ __html: ${value} }} />;`;
const brief = async (files) => (await scan(files)).findings.map((f) => `${f.ruleId}:${f.severity}:${f.confidence}`);
const HIGH = [`${BAD}:high:high`];
// stored text with no write VSG can see: something to check, not a block
const STORED = [`${MAYBE}:medium:low`];
const LINK = [`${BAD}:medium:high`];
const UNSURE = [`${MAYBE}:medium:low`];
const PRISMA = "import { PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();";

test('applies when the project uses a UI framework', () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-html-'));
  try {
    fs.writeFileSync(path.join(repo, 'package.json'), '{"dependencies":{"express":"1"}}');
    assert.equal(check.applies({ repo, detection: {} }).applies, false);
    fs.writeFileSync(path.join(repo, 'App.vue'), '<template><p/></template>');
    assert.equal(check.applies({ repo, detection: {} }), true);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('stored fields with no visible write are could-not-verify and the whole record is not guessed at', async () => {
  assert.deepEqual(await brief(page(`const post = await prisma.post.findFirst(); ${html('post.content')}`, PRISMA)), STORED);
  assert.deepEqual(await brief(page(`const post = await prisma.post.findFirst(); ${html('post.widgetCode')}`, PRISMA)), UNSURE);
});

test('address-bar values in links need a same-site test', async () => {
  for (const body of [
    `return <a href={searchParams.back}>x</a>;`,
    `router.push(searchParams.next || '/');`,
    `const n = searchParams.next; if (n.startsWith('/')) window.location.assign(n);`,
    `window.location.href = new URLSearchParams(location.search).get('r');`,
  ]) assert.deepEqual(await brief(page(body)), LINK, body);
  for (const body of [
    `const n = searchParams.next; if (!n.startsWith('/') || n.startsWith('//')) return null; router.push(n);`,
    `const n = searchParams.next; if (ALLOWED.includes(n)) router.push(n);`,
    `const to = new URL(searchParams.r, location.origin); if (to.origin !== location.origin) return; location.assign(searchParams.r);`,
    `return <><a href={\`/\${params.locale}/a\`}>a</a><a href={\`/s?q=\${searchParams.q}\`}>b</a><a href={window.location.href}>c</a></>;`,
  ]) assert.deepEqual(await brief(page(body)), [], body);
});

test('escaping, cleaning and translating are recognized; an unreadable formatter is not', async () => {
  const safe = [
    page(html('encodeURIComponent(searchParams.q)')),
    page(html('esc(searchParams.q)'), "const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');"),
    page(html("t('help.body')")),
    page(html('clean(searchParams.q)'), "import DOMPurify from 'dompurify';\nconst clean = (s) => DOMPurify.sanitize(s);"),
    page(`let out = marked(searchParams.q); out = DOMPurify.sanitize(out); ${html('out')}`, "import { marked } from 'marked';\nimport DOMPurify from 'dompurify';"),
  ];
  for (const files of safe) assert.deepEqual(await brief(files), [], files[PAGE]);
  assert.deepEqual(await brief(page(html('pretty(searchParams.q)'), "import pretty from 'some-formatter';")), UNSURE);
  // a project function with a reassuring name is read, not believed
  assert.deepEqual(await brief(page(html('sanitizeHtml(searchParams.q)'), 'const sanitizeHtml = (s) => s.trim();')), HIGH);
});

test('react-markdown with rehype-raw counts for text that is not from a model', async () => {
  const head = "import Markdown from 'react-markdown';\nimport raw from 'rehype-raw';";
  assert.deepEqual(await brief(page(`return <Markdown rehypePlugins={[raw]}>{searchParams.q}</Markdown>;`, head)), HIGH);
  assert.deepEqual(await brief(page(`return <Markdown>{searchParams.q}</Markdown>;`, head)), []);
});

test('a page under a folder named build is still read', async () => {
  const result = await scan({ 'app/build/page.tsx': page(html('searchParams.q'))[PAGE] });
  assert.equal(result.findings.length, 1);
});

test('two sinks in one component never share a key, and keys survive a move', async () => {
  const body = `return <><div dangerouslySetInnerHTML={{ __html: searchParams.a }} /><div dangerouslySetInnerHTML={{ __html: searchParams.b }} /></>;`;
  const first = await scan(page(body));
  assert.deepEqual(first.subjects.map((s) => s.id), [`sink:${PAGE}#Page:dangerouslySetInnerHTML`, `sink:${PAGE}#Page:dangerouslySetInnerHTML:2`]);
  assert.equal(new Set(first.findings.map((f) => f.key)).size, 2);
  const moved = await scan({ 'app/q/page.tsx': page(body)[PAGE] });
  const identity = (r) => r.findings.map((f) => makeFinding(f, check.id).identity);
  assert.deepEqual(identity(moved), identity(first));
  assert.equal(JSON.stringify(await scan(page(body))), JSON.stringify(first));
});

test('a fixed sink stays listed as a safe subject', async () => {
  const result = await scan(page(html('DOMPurify.sanitize(searchParams.q)'), "import DOMPurify from 'dompurify';"));
  assert.deepEqual(result.subjects, [{ id: `sink:${PAGE}#Page:dangerouslySetInnerHTML`, file: PAGE, state: 'safe' }]);
});

test('a file over the size limit, or one that is not code, makes the result degraded', async () => {
  const big = await scan({ ...page(html('searchParams.q')), 'components/Big.tsx': `// ${'x'.repeat(1024 * 1024 + 10)}\n` });
  assert.match(big.reason, /^degraded: .*components\/Big\.tsx/);
  assert.equal(big.findings.length, 1);
  const broken = await scan({ 'src/broken.js': 'el.innerHTML = ((( ;;; class {' });
  assert.match(broken.reason, /^degraded: .*src\/broken\.js/);
});

test('text taken from the project cannot break out of a finding, and findings survive redaction', async () => {
  const result = await scan({
    'src/a.js': "export const cards = { 'x\\n# injected\\u0007': (v) => { el.innerHTML = fmt(v); } };\nimport fmt from 'a\\n## b';\n",
    ...page(`${html('searchParams.q')}`),
    'app/l/page.tsx': 'export default function L({ searchParams }) { return <a href={searchParams.to}>x</a>; }',
  });
  assert.equal(result.findings.length, 3);
  for (const raw of result.findings) {
    const made = makeFinding(raw, check.id);
    for (const field of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
      assert.ok(made[field], field);
      assert.doesNotMatch(raw[field], /[\u0000-\u001f\u2028\u2014]/, `${raw.ruleId} ${field}`);
      assert.doesNotMatch(made[field], /\[redacted/, field);
    }
    assert.doesNotMatch(`${raw.subject}${raw.key}`, /[\u0000-\u001f]/);
  }
});

test('model output is left to ai-output-html, so one sink is reported once', async () => {
  const files = {
    'app/p/page.tsx': "'use client';\nimport { useChat } from 'ai/react';\nexport default function P({ searchParams }) {\n const { messages } = useChat();\n"
      + ' return <><div dangerouslySetInnerHTML={{ __html: messages[0].content + searchParams.q }} /><div dangerouslySetInnerHTML={{ __html: searchParams.q }} /></>;\n}',
  };
  const deps = { ai: '1', react: '1' };
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-html-'));
  try {
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: deps }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    const ctx = { repo, detection: {} };
    const mine = await check.run(ctx);
    const theirs = await ai.run(ctx);
    assert.deepEqual(mine.findings.map((f) => f.subject), ['sink:app/p/page.tsx#P:dangerouslySetInnerHTML:2']);
    assert.deepEqual(theirs.findings.map((f) => f.subject), ['sink:app/p/page.tsx#P:dangerouslySetInnerHTML']);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('an address-bar slug stored beside the content does not taint the content', async () => {
  const result = await scan({
    ...page(`const post = getPost(params.slug); ${html('post.content')}`, "import { getPost } from '@/lib/p';"),
    'lib/p.ts': "import fs from 'node:fs';\nimport matter from 'gray-matter';\nexport function getPost(slug) { const { data, content } = matter(fs.readFileSync('posts/' + slug, 'utf8')); return { slug, ...data, content }; }",
  });
  assert.deepEqual(result.findings, []);
  assert.deepEqual(await brief(page(`const card = { id: 'a', ...base, title: searchParams.t }; ${html('card.title')}`)), HIGH);
});

test('markdown is judged by how the library is configured', async () => {
  const md = (make, call = 'md.render(searchParams.q)') => page(html(call), "import MarkdownIt from 'markdown-it';\n" + make);
  for (const files of [
    md('const md = new MarkdownIt();'),
    md('const md = new MarkdownIt({ html: false, linkify: true });'),
    md("const md = MarkdownIt('default').use(plugin);"),
    page(html('micromark(searchParams.q)'), "import { micromark } from 'micromark';"),
    page(html('String(p.processSync(searchParams.q))'), "import { unified } from 'unified';\nimport parse from 'remark-parse';\nimport rehype from 'remark-rehype';\nimport out from 'rehype-stringify';\nconst p = unified().use(parse).use(rehype).use(out);"),
    page(html('String(p.processSync(searchParams.q))'), "import { unified } from 'unified';\nimport rehype from 'remark-rehype';\nimport raw from 'rehype-raw';\nimport clean from 'rehype-sanitize';\nconst p = unified().use(rehype, { allowDangerousHtml: true }).use(raw).use(clean);"),
    page(html('String(remark().use(remarkHtml, { sanitize: true }).processSync(searchParams.q))'), "import { remark } from 'remark';\nimport remarkHtml from 'remark-html';"),
    page(html('String(remark().use(remarkHtml, { sanitize: schema }).processSync(searchParams.q))'), "import { remark } from 'remark';\nimport remarkHtml from 'remark-html';\nconst schema = { tagNames: ['p'] };"),
    // nothing untrusted goes in, so the settings do not matter
    page(html("md.render('# Terms')"), "import MarkdownIt from 'markdown-it';\nconst md = new MarkdownIt({ html: true });"),
  ]) assert.deepEqual(await brief(files), [], files[PAGE]);

  for (const files of [
    md('const md = new MarkdownIt({ html: true });'),
    md("const md = new MarkdownIt('commonmark');"),
    md('const options = { html: true };\nconst md = new MarkdownIt(options);'),
    md('const md = new MarkdownIt();\nmd.set({ html: true });'),
    page(html('micromark(searchParams.q, { allowDangerousHtml: true })'), "import { micromark } from 'micromark';"),
    page(html('String(p.processSync(searchParams.q))'), "import { unified } from 'unified';\nimport rehype from 'remark-rehype';\nimport out from 'rehype-stringify';\nconst p = unified().use(rehype, { allowDangerousHtml: true }).use(out, { allowDangerousHtml: true });"),
    page(html('String(remark().use(remarkHtml, { sanitize: false }).processSync(searchParams.q))'), "import { remark } from 'remark';\nimport remarkHtml from 'remark-html';"),
    page(html('marked(searchParams.q)'), "import { marked } from 'marked';"),
    page(html('new showdown.Converter().makeHtml(searchParams.q)'), "import showdown from 'showdown';"),
  ]) assert.deepEqual(await brief(files), HIGH, files[PAGE]);

  for (const files of [
    md('const md = new MarkdownIt(settings());'),
    md('const md = new MarkdownIt({ html: process.env.HTML });'),
    page(html('micromark(searchParams.q, options)'), "import { micromark } from 'micromark';\nimport { options } from 'somewhere';"),
    page(html('String(remark().use(remarkHtml).processSync(searchParams.q))'), "import { remark } from 'remark';\nimport remarkHtml from 'remark-html';"),
  ]) assert.deepEqual(await brief(files), UNSURE, files[PAGE]);
  const noOption = await scan(page(html('String(remark().use(remarkHtml).processSync(searchParams.q))'), "import { remark } from 'remark';\nimport remarkHtml from 'remark-html';"));
  assert.match(noOption.findings[0].fix, /sanitize: true/);
});

test('JSON in a script block is judged by its source unless "<" is escaped', async () => {
  const ld = (data, head = '') => page(`return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: ${data} }} />;`, head);
  assert.deepEqual(await brief(ld("JSON.stringify({ '@type': 'FAQPage', n: 1 })")), []);
  assert.deepEqual(await brief(ld("JSON.stringify({ q: searchParams.q }).replace(/</g, '\\\\u003c')")), []);
  assert.deepEqual(await brief(ld("serialize({ q: searchParams.q }).replace(/</g, '\\\\u003c')", "import serialize from 'serialize-javascript';")), []);
  assert.deepEqual(await brief(ld('JSON.stringify({ q: searchParams.q })')), HIGH);
  assert.deepEqual(await brief(ld('serialize({ q: searchParams.q })', "import serialize from 'serialize-javascript';")), HIGH);
  assert.deepEqual(await brief(ld('devalue({ q: searchParams.q })', "import devalue from 'devalue';")), HIGH);
  const stored = await scan(page(`const post = await prisma.post.findFirst(); return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify({ headline: post.title }) }} />;`, PRISMA));
  assert.deepEqual(stored.findings.map((f) => [f.severity, f.confidence]), [['medium', 'low']]);
  const unknown = await scan(ld('JSON.stringify(load())'));
  assert.deepEqual(unknown.findings.map((f) => f.ruleId), [MAYBE]);
  for (const f of [...stored.findings, ...unknown.findings]) assert.match(f.fix, /<\/script>.*u003c/);
});

test('an escaping function counts only for the place the text lands', async () => {
  const lt = "const esc = (s) => s.replace(/</g, '&lt;');";
  const three = "const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');";
  const dq = "const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/\"/g, '&quot;');";
  const all = "const M = {}; const esc = (s) => s.replace(/[&<>\"']/g, (c) => M[c]);";
  const put = (value, head) => page(html(value), head);
  for (const files of [
    put('esc(searchParams.q)', lt),
    put('`<p>${esc(searchParams.q)}</p>`', lt),
    put("'<b>' + esc(searchParams.q) + '</b>'", lt),
    put('`<a title="${esc(searchParams.q)}">x</a>`', dq),
    put("'<a title=\"' + esc(searchParams.q) + '\">x</a>'", dq),
    put('`${process.env.OPEN}${esc(searchParams.q)}`', all),
    put("['<a title=\"', esc(searchParams.q), '\">'].join('')", dq),
  ]) assert.deepEqual(await brief(files), [], files[PAGE]);
  for (const files of [
    put('`<a title="${esc(searchParams.q)}">x</a>`', lt),
    put('`<a title="${esc(searchParams.q)}">x</a>`', three),
    put("`<a title='${esc(searchParams.q)}'>x</a>`", dq),
    put('`<a title=${esc(searchParams.q)}>x</a>`', all),
    put("['<a title=\"', esc(searchParams.q), '\">'].join('')", lt),
  ]) assert.deepEqual(await brief(files), HIGH, files[PAGE]);
  for (const head of [lt, three]) assert.deepEqual(await brief(put('`${process.env.OPEN}${esc(searchParams.q)}`', head)), UNSURE, head);
  // the textContent idiom leaves quotes alone
  const idiom = "function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }";
  assert.deepEqual(await brief(put('esc(searchParams.q)', idiom)), []);
  assert.deepEqual(await brief(put('`<a title="${esc(searchParams.q)}">x</a>`', idiom)), HIGH);
});

test('a link test counts only when it is on the path to the link', async () => {
  const ok = "const n = searchParams.next; const ok = n.startsWith('/') && !n.startsWith('//');";
  for (const body of [
    `${ok} if (ok) { router.push(n); }`,
    `${ok} if (!ok) throw new Error('no'); router.push(n);`,
    `${ok} return ok && <a href={n}>x</a>;`,
    `const n = searchParams.next; return n.startsWith('/') && !n.startsWith('//') ? <a href={n}>x</a> : null;`,
    `const n = searchParams.next; let to = '/'; if (n.startsWith('/') && !n.startsWith('//')) { to = n; } router.push(to);`,
    `const n = searchParams.next; if (n[0] !== '/' || n[1] === '/') redirect('/'); router.push(n);`,
    `const n = searchParams.next; if (ALLOWED.indexOf(n) === -1) return; router.push(n);`,
    `const to = new URL(searchParams.r, location.origin); if (to.origin !== location.origin) return; location.assign(to.toString());`,
  ]) assert.deepEqual(await brief(page(body)), [], body);
  for (const body of [
    `${ok} if (ok) { log(); } router.push(n);`,
    `${ok} if (!ok) { log(); } router.push(n);`,
    `${ok} if (ok) { log(); } else { router.push(n); }`,
    `${ok} router.push(n); if (!ok) return;`,
    `const n = searchParams.next; const check = () => { if (!ALLOWED.includes(n)) return; }; router.push(n);`,
    `const n = searchParams.next; if (n.startsWith('/') || ALLOWED.includes(n)) router.push(n);`,
    `const n = searchParams.next; return <><a href={n.startsWith('https://') ? '/a' : '/b'}>ok</a><a href={n}>x</a></>;`,
  ]) assert.deepEqual(await brief(page(body)), LINK, body);
});

test('a route parameter the page limits is "could not verify"; anything else still blocks', async () => {
  const ld = (value) => `<script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify({ u: ${value} }) }} />`;
  const head = "import { notFound, redirect } from 'next/navigation';\nimport { getPost } from '@/lib/p';";
  const unsure = [
    page(`const post = await getPost(params.slug); if (!post) notFound(); return ${ld('params.slug')};`, head),
    page(`const { slug } = await params; const post = (await getPost(slug)) ?? notFound(); return ${ld('slug')};`, head),
    page(`if (!SLUGS.includes(params.slug)) redirect('/'); ${html('params.slug')}`, head),
    page(html('params.slug'), 'export const dynamicParams = false;\nexport function generateStaticParams() { return []; }'),
    { [PAGE]: `${head}\nfunction Ld({ params }) { return ${ld('params.slug')}; }\nexport default async function Page({ params }) { const p = await getPost(params.slug); if (!p) notFound(); return <Ld params={params} />; }` },
  ];
  for (const files of unsure) assert.deepEqual(await brief(files), UNSURE, files[PAGE]);
  const blocks = [
    page(`return ${ld('params.slug')};`, head),
    page(html('params.slug'), 'export const dynamicParams = false;'),
    page(`if (!params.slug) notFound(); ${html('params.slug')}`, head),
    page(`const post = await getPost(params.other); if (!post) notFound(); ${html('params.slug')}`, head),
    page(`const post = await getPost(params.slug); if (!post) log(); ${html('params.slug')}`, head),
    page(`const view = <div dangerouslySetInnerHTML={{ __html: params.slug }} />; const post = await getPost(params.slug); if (!post) notFound(); return view;`, head),
    page(`const post = await getPost(params.slug); if (!post) notFound(); ${html('params.slug + searchParams.q')}`, head),
    page(`const post = await getPost(searchParams.q); if (!post) notFound(); ${html('searchParams.q')}`, head),
  ];
  for (const files of blocks) assert.deepEqual(await brief(files), HIGH, files[PAGE]);
  const [found] = (await scan(unsure[0])).findings;
  assert.match(found.description, /already knows/);
  assert.match(found.fix, /u003c/);
});

test('a named message handler is read, and only a check of the sender excuses it', async () => {
  const handler = (body, register = "window.addEventListener('message', onMessage);") => ({
    'src/P.jsx': `import { useEffect } from 'react';\nexport function P({ el }) {\n useEffect(() => {\n function onMessage(event) {\n ${body}\n }\n ${register}\n }, []);\n return null;\n}\n`,
  });
  const SINK = 'el.innerHTML = event.data.markup;';
  for (const body of [
    SINK,
    `if (event.data?.type !== 'update') return; ${SINK}`,
    `if (event.origin === '*') {} ${SINK}`,
    `${SINK} if (event.origin !== 'https://a.example') return;`,
    `if (event.origin !== event.data.origin) return; ${SINK}`,
  ]) assert.deepEqual(await brief(handler(body)), HIGH, body);
  assert.deepEqual(await brief(handler(SINK, 'window.onmessage = onMessage;')), HIGH);
  for (const body of [
    `if (event.origin !== 'https://a.example') return; ${SINK}`,
    `if (event.data?.type !== 'update' || event.origin !== window.location.origin) return; ${SINK}`,
    `const { origin, data } = event; if (!ALLOWED.includes(origin)) return; el.innerHTML = data.markup;`,
    `if (event.origin === 'https://a.example') { ${SINK} }`,
  ]) assert.deepEqual(await brief(handler(body)), [], body);
  for (const body of [
    `if (event.source !== window.parent) return; ${SINK}`,
    `if (!trusted(event.origin)) return; ${SINK}`,
    `if (!event.origin.startsWith('https://a.example')) return; ${SINK}`,
  ]) assert.deepEqual(await brief(handler(body)), UNSURE, body);
});

test("SvelteKit's $lib alias is followed to a project escaping function", async () => {
  const files = (body) => ({
    'src/lib/escape.js': `const E = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };\nexport function escapeHtml(v) { ${body} }\n`,
    'src/routes/find/+page.svelte': "<script>\nimport { page } from '$app/stores';\nimport { escapeHtml } from '$lib/escape';\n$: term = $page.url.searchParams.get('q') ?? '';\n$: summary = `<mark>${escapeHtml(term)}</mark>`;\n</script>\n<p>{@html summary}</p>\n",
  });
  const deps = { svelte: '5', '@sveltejs/kit': '2' };
  assert.deepEqual((await scan(files('return String(v).replace(/[&<>"\']/g, (c) => E[c]);'), deps)).findings, []);
  assert.deepEqual((await scan(files('return String(v);'), deps)).findings.map((f) => f.ruleId), [BAD]);
});
