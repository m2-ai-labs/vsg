// Stage 3 review of service-role-browser: what may not count as a repair, what must, and what was missed or wrongly blocked.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as check from '../src/checks/service-role-browser/index.mjs';
import { retest, scanFiles } from './helpers/retest-browser.mjs';
import { makeJwt } from './helpers/synthetic-keys.mjs';

const pkg = (...deps) => JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1'])) });
const next = { 'package.json': pkg('next', 'react', '@supabase/supabase-js') };
const viteDeps = pkg('react', 'react-dom', 'vite', '@supabase/supabase-js');
const vite = { 'package.json': viteDeps, 'index.html': '<div id="root"></div><script type="module" src="/src/main.tsx"></script>', 'src/main.tsx': "import App from './App';\nexport default App;\n" };
const IMPORT = "import { createClient } from '@supabase/supabase-js';\n";
const SERVICE = 'process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY';
const ANON = 'process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY';
const PAGE = 'app/admin/page.tsx';
const page = (key, before = '', options = '') => `'use client';\n${IMPORT}${before}\nconst supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, ${key}${options});\nexport default function A() { return <button onClick={() => supabase.from('a')}>x</button>; }\n`;
const bare = { ...next, [PAGE]: page(SERVICE) };
const admin = `${IMPORT}export const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n`;
const secretKey = `sb_secret_${'Ab1x'.repeat(8)}`;
const serviceJwt = () => makeJwt({ iss: 'supabase', role: 'service_role' }, 'retest');

const outcome = async (files) => {
  const { findings } = await scanFiles(check, files);
  return findings.some((f) => !f.unverified) ? 'blocked' : findings.length ? 'unverified' : 'clean';
};
const each = async (cases) => {
  for (const [name, expected, files] of cases) assert.equal(await outcome(files), expected, name);
};

test('retest: a change that leaves the key in the browser is never "fixed"', async () => {
  const cases = {
    'renamed variable': { ...next, [PAGE]: page('process.env.NEXT_PUBLIC_SUPABASE_ADMIN_KEY') },
    'pass-through helper': { ...next, [PAGE]: page('k', `const must = (v, m) => { if (!v) throw new Error(m); return v; };\nconst k = must(${SERVICE}, 'missing');`) },
    'nested settings object': { ...next, 'lib/config.ts': `export const config = { supabase: { key: ${SERVICE} } };\n`, [PAGE]: page('config.supabase.key', "import { config } from '../../lib/config';") },
    'factory parameter': { ...next, [PAGE]: page(ANON, `export const make = (key) => createClient('u', key);\nmake(${SERVICE});`) },
    'written in the file': { ...next, [PAGE]: page('KEY', `const KEY = '${serviceJwt()}';`) },
    'moved to another file': { ...next, 'lib/db.ts': admin, [PAGE]: "'use client';\nimport { admin } from '../../lib/db';\nexport default function A() { fetch('/api/x'); admin.from('a'); return null; }\n" },
    'raw REST calls instead': { ...next, [PAGE]: `'use client';\nconst KEY = ${SERVICE};\nexport default function A() { fetch('/api/log'); fetch(process.env.NEXT_PUBLIC_SUPABASE_URL + '/rest/v1/a', { headers: { apikey: KEY } }); return null; }\n` },
    'typeof window': { ...next, [PAGE]: page(ANON, `export let a;\nif (typeof window !== 'undefined') a = createClient('u', ${SERVICE});`) },
    'library from a script host': { 'package.json': pkg('next', 'react'), [PAGE]: page(SERVICE).replace("'@supabase/supabase-js'", "'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm'") },
  };
  for (const [name, after] of Object.entries(cases)) {
    const { first, states } = await retest(check, bare, after);
    assert.equal(first.length, 1, name);
    assert.ok(!states.includes('fixed'), `${name}: ${states}`);
  }
});

test('retest: a longer import chain or a "use server" line in a Vite app is not a repair', async () => {
  const chain = (n) => {
    const files = { ...next, 'components/C.tsx': "'use client';\nimport { x } from '../lib/m1';\nexport const C = () => x.from('a');\n", [`lib/m${n}.ts`]: admin.replace('admin', 'x') };
    for (let i = 1; i < n; i++) files[`lib/m${i}.ts`] = `export { x } from './m${i + 1}';\n`;
    return files;
  };
  assert.deepEqual((await retest(check, chain(3), { ...chain(4), 'lib/m3.ts': "export { x } from './m4';\n" })).states, ['cannot_verify']);
  assert.equal(await outcome(chain(6)), 'blocked');
  const app = (body) => ({ ...vite, 'src/App.tsx': `${IMPORT}${body}\n` });
  const made = "createClient(import.meta.env.VITE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)";
  const { states } = await retest(check, app(`const a = ${made};\nexport default () => a;`), app(`async function del() { 'use server'; return ${made}; }\nexport default () => del;`));
  assert.deepEqual(states, ['still_present']);
});

test('retest: each repair the finding recommends is "fixed"', async () => {
  const route = `import { createClient } from '@supabase/supabase-js';\nexport async function GET() { const a = createClient('u', process.env.SUPABASE_SERVICE_ROLE_KEY); return Response.json(await a.from('a').select()); }\n`;
  const repairs = {
    'anon key and a route handler': { ...next, [PAGE]: page(ANON), 'app/api/a/route.ts': route },
    'server-only module and a server action': {
      ...next, 'lib/admin.ts': `import 'server-only';\n${admin}`, 'app/act.ts': "'use server';\nimport { admin } from '../lib/admin';\nexport async function list() { return admin.from('a'); }\n",
      [PAGE]: "'use client';\nimport { list } from '../../act';\nexport default function A() { return <button onClick={() => list()}>x</button>; }\n".replace('../../act', '../act'),
    },
    'the page only asks its own route': { ...next, [PAGE]: "'use client';\nexport default function A() { fetch('/api/a'); return null; }\n", 'app/api/a/route.ts': route },
  };
  for (const [name, after] of Object.entries(repairs)) assert.deepEqual((await retest(check, bare, after)).states, ['fixed'], name);
});

test('a key the check cannot trace is "could not verify"; a key it knows to be public is safe', async () => {
  const at = (key, before, options) => ({ ...next, [PAGE]: page(key, before, options) });
  await each([
    ['a prop', 'unverified', { ...next, [PAGE]: `'use client';\n${IMPORT}export default function A({ k }) { createClient('u', k); return null; }\n` }],
    ['fetched at run time', 'unverified', at('k', "const k = await (await fetch('/api/key')).text();")],
    ['a name that says neither', 'unverified', at('process.env.NEXT_PUBLIC_SUPABASE_KEY')],
    ['unreadable options', 'unverified', at(ANON, "import { options } from 'some-package';", ', options')],
    ['unreadable header', 'unverified', at(ANON, '', ', { global: { headers: { apikey: window.thing } } }')],
    ['the anon key', 'clean', at(ANON)],
    ['a publishable key in the code', 'clean', at("'sb_publishable_abc123'")],
    ['the visitor token in a header', 'clean', at(ANON, 'const session = window.session;', ', { global: { headers: { Authorization: `Bearer ${session.access_token}` } } }')],
  ]);
});

test('other names and places for the master key', async () => {
  const at = (key, before, options) => ({ ...next, [PAGE]: page(key, before, options) });
  await each([
    ...['NEXT_PUBLIC_SUPABASE_SECRET_KEY', 'SUPABASE_SECRET_KEY', 'NEXT_PUBLIC_SUPABASE_ADMIN_KEY', 'NEXT_PUBLIC_SUPABASE_SERVICE_TOKEN'].map((n) => [n, 'blocked', at(`process.env.${n}`)]),
    ['an sb_secret_ key in the code', 'blocked', at(`'${secretKey}'`)],
    ['a service token in the code', 'blocked', at(`'${serviceJwt()}'`)],
    ['the master key in a header', 'blocked', at(ANON, '', `, { global: { headers: { Authorization: \`Bearer \${${SERVICE}}\` } } }`)],
    ['quotes stripped', 'blocked', at(`${SERVICE}.replace(/"/g, '')`)],
  ]);
});

test('browser code of Nuxt, SvelteKit, TanStack Start and Astro', async () => {
  const key = "createClient('u', process.env.SUPABASE_SERVICE_ROLE_KEY)";
  const of = (dep, file, text) => ({ 'package.json': pkg(dep, '@supabase/supabase-js'), [file]: `${IMPORT}${text}\n` });
  await each([
    ['Nuxt composable', 'blocked', of('nuxt', 'composables/useAdmin.ts', `export const useAdmin = () => ${key};`)],
    ['Nuxt plugin', 'blocked', of('nuxt', 'plugins/db.ts', `export default () => ${key};`)],
    ['Nuxt server folder', 'clean', of('nuxt', 'server/utils/db.ts', `export const db = ${key};`)],
    ['SvelteKit universal load', 'blocked', of('@sveltejs/kit', 'src/routes/admin/+page.ts', `export const load = () => ${key};`)],
    ['SvelteKit server load', 'clean', of('@sveltejs/kit', 'src/routes/admin/+page.server.ts', `export const load = () => ${key};`)],
    ['TanStack Start route', 'blocked', of('@tanstack/react-start', 'src/routes/admin.tsx', `import { createFileRoute } from '@tanstack/react-router';\nconst db = ${key};\nexport const Route = createFileRoute('/admin')({ component: () => db });`)],
    ['TanStack Start server function', 'clean', of('@tanstack/react-start', 'src/routes/admin.tsx', `import { createFileRoute } from '@tanstack/react-router';\nimport { createServerFn } from '@tanstack/react-start';\nconst list = createServerFn().handler(async () => ${key});\nexport const Route = createFileRoute('/admin')({ component: () => list });`)],
    ['Astro island', 'blocked', of('astro', 'src/components/Admin.tsx', `const db = ${key};\nexport default () => <button onClick={() => db.from('a')}>x</button>;`)],
    ['a use server file in Remix', 'blocked', { ...of('@remix-run/react', 'app/utils/admin.ts', `export const admin = ${key};`), 'app/utils/admin.ts': `'use server';\n${IMPORT}export const admin = ${key};\n`, 'app/routes/a.tsx': "import { admin } from '../utils/admin';\nexport default function A() { return admin; }\n" }],
  ]);
});

test('a folder called tests, build or out under app/ holds pages; a stories file is not skipped', async () => {
  for (const file of ['app/tests/[id]/page.tsx', 'app/build/page.tsx', 'app/(shop)/out/page.tsx', 'app/coverage/page.tsx', 'components/Feed.stories.tsx']) {
    assert.equal(await outcome({ ...next, [file]: page(SERVICE) }), 'blocked', file);
  }
  assert.equal(await outcome({ ...next, 'tests/admin.tsx': page(SERVICE) }), 'clean');
});

test('server code that used to be called browser code', async () => {
  const lib = { 'lib/admin.ts': admin };
  const app = { ...vite, 'src/App.tsx': 'export default () => null;\n' };
  await each([
    ['a seed script', 'clean', { ...app, 'supabase/seed.ts': admin }],
    ['a Playwright setup', 'clean', { ...app, 'playwright/global-setup.ts': admin }],
    ['a Vercel function and its library', 'clean', { ...app, ...lib, 'api/del.ts': "import { admin } from '../lib/admin';\nexport default () => admin;\n" }],
    ['gatsby-node', 'clean', { 'package.json': pkg('react', 'gatsby', '@supabase/supabase-js'), 'gatsby-node.js': admin }],
    ['a Next helper only getServerSideProps calls', 'clean', { ...next, 'pages/d.tsx': `${IMPORT}function db() { return createClient('u', process.env.SUPABASE_SERVICE_ROLE_KEY); }\nexport async function getServerSideProps() { return { props: { n: db() } }; }\nexport default function D() { return null; }\n` }],
    ['a Remix helper only loader and action call', 'clean', { 'package.json': pkg('@remix-run/react', 'react', '@supabase/supabase-js'), 'app/routes/m.tsx': `${IMPORT}function db() { return createClient('u', process.env.SUPABASE_SERVICE_ROLE_KEY); }\nexport async function loader() { return db(); }\nexport async function action() { return db(); }\nexport default function M() { return null; }\n` }],
    ['the same library once the app imports it', 'blocked', { ...vite, ...lib, 'src/App.tsx': "import { admin } from '../lib/admin';\nexport default () => admin;\n" }],
    ['a Next pages file with no hooks', 'blocked', { ...next, 'pages/users.tsx': `${IMPORT}const db = createClient('u', process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport default function U() { return <p>{String(db)}</p>; }\n` }],
  ]);
});

test('the verify step searches for something that is really in a build', async () => {
  const [finding] = (await scanFiles(check, bare)).findings;
  assert.match(finding.verify, /last 12 characters/);
  assert.doesNotMatch(finding.verify, /for "service_role"/);
});
