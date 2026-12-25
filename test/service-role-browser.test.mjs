// Unit cases for service-role-browser that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/service-role-browser/index.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeJwt } from './helpers/synthetic-keys.mjs';

async function scan(files, deps = ['next', 'react', '@supabase/supabase-js']) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-srb-'));
  try {
    const all = { 'package.json': JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1'])) }), ...files };
    for (const [rel, text] of Object.entries(all)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await check.run({ repo, detection: detect(repo), config: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const states = async (files, deps) => (await scan(files, deps)).subjects.map((s) => `${s.state} ${s.file}`);

const IMPORT = "import { createClient } from '@supabase/supabase-js';\n";
const ADMIN = `${IMPORT}export const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n`;
const uses = (from, head = "'use client';\n") => `${head}import { admin } from '${from}';\nexport function C() { admin.from('a'); return null; }\n`;

test('applies only when the project uses Supabase', () => {
  assert.equal(check.applies({ detection: { supabase: true } }), true);
  assert.equal(check.applies({ detection: { supabase: false } }).applies, false);
});

test('the finding has the five parts, a subject and a stable key', async () => {
  const before = await scan({ 'lib/admin.ts': ADMIN, 'components/C.tsx': uses('../lib/admin') });
  const after = await scan({ 'lib/admin.ts': `\n\n// moved down\n${ADMIN}`, 'components/C.tsx': uses('../lib/admin') });
  const [finding] = before.findings;
  for (const part of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) assert.ok(finding[part], part);
  assert.equal(finding.key, 'supabase-service-role-in-browser:file:lib/admin.ts');
  assert.equal(after.findings[0].key, finding.key);
  assert.notEqual(after.findings[0].location.line, finding.location.line);
  assert.match(finding.description, /components\/C\.tsx/);
  assert.doesNotMatch(JSON.stringify(before), /\u2014/);
  // a moved file is a new subject, and two files never share a key
  const two = await scan({ 'src/db/a.ts': ADMIN, 'src/db/b.ts': ADMIN, 'components/C.tsx': `${uses('../src/db/a')}import '../src/db/b';\n` });
  assert.deepEqual(two.findings.map((f) => f.key), ['supabase-service-role-in-browser:file:src/db/a.ts', 'supabase-service-role-in-browser:file:src/db/b.ts']);
});

test('no key value is ever printed', async () => {
  const token = makeJwt({ iss: 'supabase', role: 'service_role' }, 'srb');
  const result = await scan({ 'components/C.tsx': `'use client';\n${IMPORT}const c = createClient('https://x.supabase.co', process.env.SUPABASE_SERVICE_ROLE_KEY || '${token}');\n` });
  assert.equal(result.findings.length, 1);
  for (const part of token.split('.')) assert.ok(!JSON.stringify(result).includes(part));
});

test('import levels, barrels and server action boundaries', async () => {
  const chain = (n) => {
    const files = { 'components/C.tsx': "'use client';\nimport { x } from '../lib/m1';\nexport const C = () => x.from('a');\n", [`lib/m${n}.ts`]: ADMIN.replace('admin', 'x') };
    for (let i = 1; i < n; i++) files[`lib/m${i}.ts`] = `export { x } from './m${i + 1}';\n`;
    return states(files);
  };
  assert.deepEqual(await chain(3), ['vulnerable lib/m3.ts']);
  assert.deepEqual(await chain(4), ['vulnerable lib/m4.ts']);
  assert.deepEqual(await chain(9), ['vulnerable lib/m9.ts']);
  const barrel = { 'lib/admin.ts': ADMIN, 'lib/util.ts': 'export const cn = () => 1;\n', 'lib/index.ts': "export * from './admin';\nexport * from './util';\n" };
  assert.deepEqual(await states({ ...barrel, 'components/C.tsx': "'use client';\nimport { cn } from '@/lib';\nexport const C = () => cn();\n" }), ['safe lib/admin.ts']);
  assert.deepEqual(await states({ ...barrel, 'components/C.tsx': uses('@/lib') }), ['vulnerable lib/admin.ts']);
  assert.deepEqual(await states({ 'lib/admin.ts': ADMIN, 'app/act.ts': "'use server';\nimport { admin } from '../lib/admin';\nexport async function go() { await admin.from('a'); }\n", 'components/C.tsx': "'use client';\nimport { go } from '../app/act';\nexport const C = () => go();\n" }), ['safe lib/admin.ts']);
});

test('dynamic import, require, factories, settings objects and the ssr package', async () => {
  assert.deepEqual(await states({ 'lib/admin.ts': ADMIN, 'components/C.tsx': "'use client';\nexport const C = () => import('../lib/admin');\n" }), ['vulnerable lib/admin.ts']);
  assert.deepEqual(await states({ 'src/a.js': "const { createClient } = require('@supabase/supabase-js');\nmodule.exports = createClient(process.env.URL, process.env.REACT_APP_SERVICE_KEY);\n" }, ['react', 'react-dom', '@supabase/supabase-js']), ['vulnerable src/a.js']);
  assert.deepEqual(await states({
    'env.ts': 'export const env = { key: process.env.SUPABASE_SERVICE_ROLE_KEY! };\n',
    'components/C.tsx': "'use client';\nimport { createBrowserClient } from '@supabase/ssr';\nimport { env } from '../env';\nexport const c = () => createBrowserClient('u', env.key);\n",
  }), ['vulnerable components/C.tsx']);
});

test('Vue single file components are browser code and keep their line numbers', async () => {
  const result = await scan({ 'src/App.vue': `<template><p/></template>\n<script setup lang="ts">\n${IMPORT}const c = createClient('u', import.meta.env.VITE_SERVICE_ROLE_KEY);\n</script>\n` }, ['vue', 'vite', '@supabase/supabase-js']);
  assert.equal(result.findings[0].location.line, 4);
});

test('server frameworks, workers and other workspace packages are not browser code', async () => {
  const remix = { 'app/utils/db.server.ts': ADMIN, 'app/routes/home.tsx': "import { useState } from 'react';\nimport { admin } from '../utils/db.server';\nexport async function loader() { return admin.from('a'); }\nexport default function H() { useState(0); return null; }\n" };
  assert.deepEqual(await states(remix, ['react', 'react-dom', '@remix-run/react', '@supabase/supabase-js']), ['safe app/utils/db.server.ts']);
  assert.deepEqual(await states({ 'worker/index.ts': ADMIN, 'src/index.ts': `${ADMIN}export default { async fetch(request, env) { return new Response(); } };\n` }, ['react', 'vite', '@supabase/supabase-js']), ['safe src/index.ts', 'safe worker/index.ts']);
  assert.deepEqual(await states({ 'apps/web/package.json': '{"dependencies":{"react":"1","vite":"1"}}', 'apps/jobs/package.json': '{"dependencies":{"zod":"1"}}', 'apps/jobs/src/run.ts': ADMIN }), ['safe apps/jobs/src/run.ts']);
});

test('files that cannot be read or parsed make the run degraded', async () => {
  const big = await scan({ 'components/Big.tsx': `'use client';\n${'const a = 1;\n'.repeat(100_000)}`, 'lib/admin.ts': ADMIN });
  assert.match(big.reason, /^degraded: .*components\/Big\.tsx/);
  const broken = await scan({ 'lib/admin.ts': `${IMPORT}const c = createClient(process.env.SERVICE_KEY, ( {{{` });
  assert.match(broken.reason, /^degraded: .*lib\/admin\.ts/);
});
