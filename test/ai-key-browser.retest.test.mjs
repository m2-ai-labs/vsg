// Stage 3 review of ai-key-browser: what may not count as a repair, what must, and what was missed or wrongly blocked.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as check from '../src/checks/ai-key-browser/index.mjs';
import { retest, scanFiles } from './helpers/retest-browser.mjs';

const pkg = (...deps) => JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1'])) });
const viteWith = (...deps) => ({ 'package.json': pkg('vite', ...deps), 'index.html': '<div id="root"></div><script type="module" src="/src/main.tsx"></script>', 'src/main.tsx': "import App from './App';\nexport default App;\n" });
const vite = viteWith('react', 'openai');
const KEY = 'import.meta.env.VITE_OPENAI_API_KEY';
const sdk = (setup) => ({ ...vite, 'src/App.tsx': `import OpenAI from 'openai';\n${setup}\nexport default () => null;\n` });
const client = (options) => `new OpenAI({ ${options}, dangerouslyAllowBrowser: true })`;
const before = sdk(`export const ai = ${client(`apiKey: ${KEY}`)};`);
const URL_ = "'https://api.openai.com/v1/chat/completions'";
const app = (body) => ({ ...vite, 'src/App.tsx': `${body}\nexport default () => null;\n` });
const direct = app(`export const ask = () => fetch(${URL_}, { headers: { Authorization: 'Bearer ' + ${KEY} } });`);
const helper = `const headers = () => ({ Authorization: 'Bearer ' + ${KEY} });`;

const outcome = async (files) => {
  const { findings } = await scanFiles(check, files);
  return findings.some((f) => !f.unverified) ? 'blocked' : findings.length ? 'unverified' : 'clean';
};
const each = async (cases) => {
  for (const [name, expected, files] of cases) assert.equal(await outcome(files), expected, name);
};

test('retest: a change that leaves the key in the browser is never "fixed"', async () => {
  const sdkChanges = {
    'renamed variable': sdk(`export const ai = ${client('apiKey: import.meta.env.VITE_OPENAI_KEY')};`),
    'state filled from the setting': sdk(`import { useState, useEffect } from 'react';\nexport function L() { const [k, setK] = useState(''); useEffect(() => { setK(${KEY}); }, []); return ${client('apiKey: k')}; }`),
    'seeded into local storage': sdk(`localStorage.setItem('k', ${KEY});\nexport const ai = ${client("apiKey: localStorage.getItem('k')")};`),
    'object called form': sdk(`const form = { apiKey: ${KEY} };\nexport const ai = ${client('apiKey: form.apiKey')};`),
    'base address with a localhost fallback': sdk(`export const ai = ${client(`baseURL: import.meta.env.VITE_BASE || 'http://localhost:11434/v1', apiKey: ${KEY}`)};`),
    'function parameter': sdk(`const make = (k) => ${client('apiKey: k')};\nexport const ai = make(${KEY});`),
    'relay address': sdk(`export const ai = ${client(`baseURL: 'https://relay.example.net/v1', apiKey: ${KEY}`)};`),
    'class field': sdk(`class A { k = ${KEY}; make() { return ${client('apiKey: this.k')}; } }\nexport const ai = new A().make();`),
    'web worker': { ...vite, 'src/workers/ai.ts': `import OpenAI from 'openai';\nconst ai = ${client(`apiKey: ${KEY}`)};\nself.onmessage = () => ai;\n`, 'src/App.tsx': "export default () => { fetch('/api/usage'); return new Worker(new URL('./workers/ai.ts', import.meta.url)); };\n" },
    'library from a script host': { ...before, 'package.json': pkg('vite', 'react'), 'src/App.tsx': before['src/App.tsx'].replace("from 'openai'", "from 'https://cdn.jsdelivr.net/npm/openai@4/+esm'") },
  };
  for (const [name, after] of Object.entries(sdkChanges)) {
    const { first, states } = await retest(check, before, after);
    assert.equal(first.length, 1, name);
    assert.ok(!states.includes('fixed'), `${name}: ${states}`);
  }
  const fetchChanges = {
    'headers helper': app(`${helper}\nexport const ask = () => fetch(${URL_}, { headers: headers() });`),
    'headers helper and a call to the own api': app(`${helper}\nexport const ask = () => { fetch('/api/usage'); return fetch(${URL_}, { headers: headers() }); };`),
    'fetchEventSource': app(`import { fetchEventSource } from '@microsoft/fetch-event-source';\nexport const ask = () => { fetch('/api/usage'); return fetchEventSource(${URL_}, { headers: { Authorization: ${KEY} } }); };`),
    'own request helper': app(`import { post } from './lib';\nexport const ask = () => { fetch('/api/usage'); return post(${URL_}, ${KEY}); };`),
  };
  for (const [name, after] of Object.entries(fetchChanges)) {
    const { first, states } = await retest(check, direct, after);
    assert.equal(first.length, 1, name);
    assert.ok(!states.includes('fixed'), `${name}: ${states}`);
  }
});

test('retest: each repair the finding recommends is "fixed"', async () => {
  const next = { 'package.json': pkg('next', 'react', 'openai') };
  const server = "import OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n";
  const page = (body, head = '') => ({ 'app/page.tsx': `'use client';\n${head}export default function P() { return <button onClick={() => ${body}}>x</button>; }\n` });
  const first = { ...next, ...page('ai', `import OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_K, dangerouslyAllowBrowser: true });\n`) };
  const repairs = {
    'route handler': { ...next, ...page("fetch('/api/chat')"), 'app/api/chat/route.ts': `${server}export async function POST() { return ai; }\n` },
    'server action': { ...next, ...page('ask()', "import { ask } from './act';\n"), 'app/act.ts': `'use server';\n${server}export async function ask() { return String(ai); }\n` },
  };
  for (const [name, after] of Object.entries(repairs)) assert.deepEqual((await retest(check, first, after)).states, ['fixed'], name);
  const backend = { ...vite, 'server/index.ts': `${server}import { createServer } from 'node:http';\ncreateServer(() => ai).listen(1);\n`, 'src/App.tsx': "export default () => fetch(import.meta.env.VITE_API_URL + '/chat');\n" };
  assert.deepEqual((await retest(check, before, backend)).states, ['fixed']);
});

test('a provider request whose headers cannot be read is "could not verify", never nothing', async () => {
  const instance = `import axios from 'axios';\nexport const api = axios.create({ baseURL: 'https://api.groq.com', headers: { Authorization: 'Bearer ' + ${KEY} } });\n`;
  const uses = "import { api } from './lib/api';\nexport default () => api.post('/openai/v1/chat/completions', {});\n";
  await each([
    ['a helper builds the headers', 'blocked', app(`${helper}\nexport const ask = () => fetch(${URL_}, { headers: headers() });`)],
    ['options spread into the call', 'blocked', app(`const base = { headers: { Authorization: ${KEY} } };\nexport const ask = () => fetch(${URL_}, { ...base, method: 'POST' });`)],
    ['an exported axios instance', 'blocked', { ...vite, 'src/lib/api.ts': instance, 'src/App.tsx': uses }],
    ['axios defaults', 'blocked', app(`import axios from 'axios';\naxios.defaults.headers.common.Authorization = ${KEY};\nexport const ask = () => axios.post(${URL_}, {});`)],
    ['searchParams', 'blocked', app("const u = new URL('https://generativelanguage.googleapis.com/x');\nu.searchParams.set('key', import.meta.env.VITE_G);\nexport const ask = () => fetch(u);")],
    ['headers from a library', 'unverified', app(`import { headers } from 'somewhere';\nexport const ask = () => fetch(${URL_}, { headers: headers() });`)],
    ['an instance with unreadable headers', 'unverified', { ...vite, 'src/lib/api.ts': "import axios from 'axios';\nimport { h } from 'somewhere';\nexport const api = axios.create({ baseURL: 'https://api.groq.com', headers: h });\n", 'src/App.tsx': uses }],
    ['a shared client of the project', 'unverified', app("import { make } from 'somewhere';\nconst c = make({ prefixUrl: 'https://api.openai.com/v1' });\nexport const ask = () => c.post('chat');")],
    ['a public request', 'clean', app("export const ask = () => fetch('https://api.openai.com/status');")],
    ['a link', 'clean', app('export const Docs = () => <a href="https://api.openai.com/v1">docs</a>;')],
  ]);
});

test('a key the app puts into local storage is the app key', async () => {
  await each([
    ['written in the code', 'blocked', sdk(`localStorage.setItem('k', 'abcdefgh-not-a-real-key');\nexport const ai = ${client("apiKey: localStorage.getItem('k')")};`)],
    ['typed by the visitor', 'clean', sdk(`export const save = (e) => localStorage.setItem('k', e.target.value);\nexport const ai = ${client("apiKey: localStorage.getItem('k')")};`)],
    ['an object called values', 'blocked', sdk(`const values = { apiKey: ${KEY} };\nexport const ai = ${client('apiKey: values.apiKey')};`)],
    ['typed into state', 'clean', sdk(`import { useState } from 'react';\nexport function C() { const [s, setS] = useState({ apiKey: '' }); const ai = () => ${client('apiKey: s.apiKey')}; return <input onChange={(e) => setS({ ...s, apiKey: e.target.value })} />; }`)],
  ]);
});

test('plain Vite, Angular and web workers are browser code', async () => {
  const made = `import OpenAI from 'openai';\nexport const ai = ${client(`apiKey: ${KEY}`)};\n`;
  await each([
    ['plain Vite', 'blocked', { ...viteWith('openai'), 'src/main.tsx': made }],
    ['Angular', 'blocked', { 'package.json': pkg('@angular/core', 'openai'), 'src/app/ai.service.ts': made }],
    ['a web worker', 'blocked', { ...vite, 'src/workers/ai.worker.ts': made }],
    ['a script served from public', 'blocked', { 'package.json': pkg('express', 'openai'), 'public/app.js': made }],
  ]);
});

test('a page under app/tests or app/build is a page', async () => {
  const next = { 'package.json': pkg('next', 'react', 'openai') };
  for (const file of ['app/tests/[id]/page.tsx', 'app/build/page.tsx', 'app/coverage/page.tsx']) {
    assert.equal(await outcome({ ...next, [file]: "'use client';\nimport OpenAI from 'openai';\nexport const ai = new OpenAI({ apiKey: process.env.K });\n" }), 'blocked', file);
  }
});

test('server code that used to be blocked', async () => {
  const lib = "import OpenAI from 'openai';\nexport const ai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n";
  const quiet = { ...vite, 'src/App.tsx': "export default () => fetch('/api/chat');\n" };
  await each([
    ['a Vercel function and its library', 'clean', { ...quiet, 'lib/openai.ts': lib, 'api/chat.ts': "import { ai } from '../lib/openai';\nexport default () => ai;\n" }],
    ['a Convex action', 'clean', { ...quiet, 'convex/ai.ts': lib }],
    ['a script at the root', 'clean', { ...quiet, 'generate-embeddings.ts': lib }],
    ['a helper only getServerSideProps calls', 'clean', { 'package.json': pkg('next', 'react', 'openai'), 'pages/tip.tsx': "import OpenAI from 'openai';\nfunction tip() { return new OpenAI({ apiKey: process.env.K }); }\nexport async function getServerSideProps() { return { props: { t: String(tip()) } }; }\nexport default function T() { return null; }\n" }],
  ]);
});

test('the advice names only what the finding has', async () => {
  const [fetched] = (await scanFiles(check, direct)).findings;
  assert.doesNotMatch(fetched.fix, /dangerouslyAllowBrowser/);
  assert.match(fetched.fix, /api\.openai\.com/);
  const [made] = (await scanFiles(check, before)).findings;
  assert.match(made.fix, /dangerouslyAllowBrowser/);
});
