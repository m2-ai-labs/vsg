import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { dropLocalAuthWrites } from '../src/checks/code/index.mjs';
import { discoverAuthHelpers, parseDeclarations, parseImports, rpcPrimitive } from '../src/checks/code/auth-helpers.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { resolveTool, resolveVerifiedArchive } from '../src/core/installer.mjs';
import { loadRegistry } from '../src/core/registry.mjs';

const registry = loadRegistry(defaultRegistryDir);
const LIVE = process.env.VSG_LIVE === '1'
  && !!(process.platform === 'win32' ? resolveTool(registry.get('opengrep'), 'linux-x64') : resolveTool(registry.get('opengrep')))
  && !!(process.platform === 'win32' ? resolveVerifiedArchive(registry.get('semgrep-rules')) : resolveTool(registry.get('semgrep-rules')));
const liveSkip = !LIVE && (process.env.VSG_LIVE === '1' ? 'run vsg setup first' : 'set VSG_LIVE=1 to run');

const makeRepo = (files) => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-review-auth-'));
  for (const [name, text] of Object.entries(files)) {
    const full = path.join(repo, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, text);
  }
  return repo;
};

const finding = (file, line) => ({
  ruleId: 'vsg-nextjs-action-write-no-auth',
  location: { file, line },
});

const failClosedGuard = (name) => [
  `export async function ${name}() {`,
  '  const { data: { user } } = await supabase.auth.getUser();',
  '  if (!user) throw new Error("unauthorized");',
  '  return user;',
  '}',
].join('\n');

test('review auth issue 3: string-only and dead text never become helpers', () => {
  const declarations = parseDeclarations(`export function stringOnly() { return "supabase.auth.getUser()"; }
export function commented() { /* supabase.auth.getUser() */ return true; }
export function real() { return supabase.auth.getUser(); }
`);
  assert.equal(declarations.get('stringOnly').primitive, false);
  assert.equal(declarations.get('commented').primitive, false);
  assert.equal(declarations.get('real').primitive, true);

  const rpc = rpcPrimitive(['get_session_context']);
  const rpcText = parseDeclarations('export function rpcDecoy() { return `supabase.rpc("get_session_context")`; }\n', { extraPrimitives: [rpc] });
  assert.equal(rpcText.get('rpcDecoy').primitive, false, 'an RPC name in a template literal is not evidence');
  const rpcComment = parseDeclarations('export function rpcComment() { /* supabase.rpc("get_session_context") */ return true; }\n', { extraPrimitives: [rpc] });
  assert.equal(rpcComment.get('rpcComment').primitive, false, 'a commented RPC is not evidence');
  assert.equal(parseImports('const text = `\nimport { requireAuth } from "@/fake";\n`;').size, 0, 'imports inside template text are ignored');
});

test('review auth issue 3: automatic suppression follows the actual imported definition and aliases', () => {
  const repo = makeRepo({
    'src/lib/real.ts': failClosedGuard('requireAuth'),
    'src/lib/unrelated.ts': 'export function requireAuth() { return true; }\n',
    'src/app/real.ts': [
      'import { requireAuth as guard } from "@/lib/real";',
      'export async function saveReal() {',
      '  await guard();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
    'src/app/unrelated.ts': [
      'import { requireAuth } from "@/lib/unrelated";',
      'export async function saveUnrelated() {',
      '  await requireAuth();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  try {
    const discovered = discoverAuthHelpers(repo);
    assert.ok(discovered.helpers.some((h) => h.name === 'requireAuth' && h.file === 'src/lib/real.ts'));
    assert.ok(!discovered.helpers.some((h) => h.name === 'requireAuth' && h.file === 'src/lib/unrelated.ts'));

    const results = dropLocalAuthWrites([
      finding('src/app/real.ts', 4),
      finding('src/app/unrelated.ts', 4),
    ], repo, [], discovered.helpers);
    assert.deepEqual(results.dropped, [{ file: 'src/app/real.ts', line: 4, helper: 'guard' }]);
    assert.deepEqual(results.findings.map((f) => f.location.file), ['src/app/unrelated.ts']);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('review auth issue 3: a local helper still suppresses its guarded write, while a string call does not', () => {
  const repo = makeRepo({
    'src/app/actions.ts': [
      failClosedGuard('localGuard'),
      'async function stringGuard() { return "supabase.auth.getUser()"; }',
      'export async function guarded() {',
      '  await localGuard();',
      '  await db.from("items").insert({});',
      '}',
      'export async function unguarded() {',
      '  await stringGuard();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  try {
    const results = dropLocalAuthWrites([
      finding('src/app/actions.ts', 9),
      finding('src/app/actions.ts', 13),
    ], repo);
    assert.deepEqual(results.dropped, [{ file: 'src/app/actions.ts', line: 9, helper: 'localGuard' }]);
    assert.deepEqual(results.findings.map((f) => f.location.line), [13]);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('review auth issue 3: a same-name local function declaration is not an auth primitive', () => {
  const repo = makeRepo({
    'src/app/actions.ts': [
      'function auth() { return true; }',
      'export async function unguarded() {',
      '  await auth();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  try {
    const results = dropLocalAuthWrites([finding('src/app/actions.ts', 4)], repo);
    assert.deepEqual(results.dropped, []);
    assert.equal(results.findings.length, 1);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('review auth issue 3: ignored raw auth results stay flagged for imported aliases and local helpers', () => {
  const repo = makeRepo({
    'src/lib/raw.ts': 'export async function readCaller() { return supabase.auth.getUser(); }\n',
    'src/app/imported.ts': [
      'import { readCaller as guard } from "@/lib/raw";',
      'export async function save() {',
      '  await guard();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
    'src/app/local.ts': [
      'async function readCaller() { return supabase.auth.getUser(); }',
      'export async function save() {',
      '  await readCaller();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  try {
    const discovered = discoverAuthHelpers(repo);
    const helper = discovered.helpers.find((entry) => entry.file === 'src/lib/raw.ts');
    assert.ok(helper, 'raw auth reads remain discoverable identity evidence');
    assert.equal(helper.failsClosed, false);
    const results = dropLocalAuthWrites([
      finding('src/app/imported.ts', 4),
      finding('src/app/local.ts', 4),
    ], repo, [], discovered.helpers);
    assert.deepEqual(results.dropped, []);
    assert.deepEqual(results.findings.map((entry) => entry.location.file), ['src/app/imported.ts', 'src/app/local.ts']);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('review auth issue 3: a commented import cannot override a real unrelated binding', () => {
  const repo = makeRepo({
    'src/lib/auth.ts': failClosedGuard('loadRecord'),
    'src/lib/unrelated.ts': 'export async function loadRecord() { return true; }\n',
    'src/app/actions.ts': [
      'import { loadRecord } from "../lib/unrelated";',
      '/*',
      'import { loadRecord } from "../lib/auth";',
      '*/',
      'export async function save() {',
      '  await loadRecord();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  try {
    const imports = parseImports(fs.readFileSync(path.join(repo, 'src/app/actions.ts'), 'utf8'));
    assert.equal(imports.get('loadRecord').source, '../lib/unrelated');
    const discovered = discoverAuthHelpers(repo);
    const results = dropLocalAuthWrites([finding('src/app/actions.ts', 7)], repo, [], discovered.helpers);
    assert.deepEqual(results.dropped, []);
    assert.equal(results.findings.length, 1);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('review auth: redirect and cache proof requires exact unshadowed framework bindings', () => {
  const identity = '  const { data: { user } } = await supabase.auth.getUser();';
  const cases = [
    ['resolved framework aliases', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', identity + '\n  if (!user) leave("/join");\n  return user;', 'memo', true],
    ['unresolved redirect', 'import { cache as memo } from "react";', '', identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['unrelated redirect import', 'import { redirect as leave } from "./unrelated";\nimport { cache as memo } from "react";', '', identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['shadowed redirect parameter', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', 'leave', identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['shadowed redirect variable', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', '  const leave = () => {};\n' + identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['multiline destructured redirect shadow', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', '  const {\n    leave\n  } = other;\n' + identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['conditional denial', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', identity + '\n  if (enabled) if (!user) leave("/join");', 'memo', false],
    ['compound denial', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', identity + '\n  if (!user) enabled && leave("/join");', 'memo', false],
    ['swallowed denial', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', '  try {\n' + identity + '\n  if (!user) leave("/join");\n  } catch {}', 'memo', false],
    ['early bypass', 'import { redirect as leave } from "next/navigation";\nimport { cache as memo } from "react";', '', '  if (bypass) return true;\n' + identity + '\n  if (!user) leave("/join");', 'memo', false],
    ['unrelated cache import', 'import { cache as memo } from "./unrelated";', '', identity + '\n  if (!user) throw new Error("no");', 'memo', false],
    ['unknown wrapper', '', '', identity + '\n  if (!user) throw new Error("no");', 'memo', false],
    ['raw result cached', 'import { cache as memo } from "react";', '', '  return supabase.auth.getUser();', 'memo', false],
  ];
  for (const [label, imports, params, body, wrapper, expected] of cases) {
    const source = `${imports}\nasync function freshOwner(${params}) {\n${body}\n}\nexport const cachedOwner = ${wrapper}(freshOwner);\n`;
    const file = 'src/app/actions.ts';
    const action = 'import { cachedOwner } from "../lib/owner";\nexport async function save() {\n  await cachedOwner();\n  await db.from("items").insert({});\n}\n';
    const repo = makeRepo({ 'src/lib/owner.ts': source, [file]: action });
    try {
      const found = discoverAuthHelpers(repo);
      assert.equal(found.helpers.find((h) => h.name === 'cachedOwner')?.failsClosed, expected, label);
      const results = dropLocalAuthWrites([finding(file, 4)], repo, found.authRpcs, found.helpers);
      assert.equal(results.findings.length, expected ? 0 : 1, label);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  }
});

test('LIVE review auth issue 3: real Opengrep keeps string-only and unrelated imported helpers flagged', { skip: liveSkip, timeout: 300_000 }, async () => {
  const repo = makeRepo({
    'src/lib/real.ts': failClosedGuard('loadRecord'),
    'src/lib/raw.ts': 'export async function loadRecord() { return supabase.auth.getUser(); }\n',
    'src/lib/unrelated.ts': 'export async function loadRecord() { return true; }\n',
    'src/app/real/actions.ts': [
      '"use server";',
      'import { loadRecord } from "@/lib/real";',
      'export async function saveReal() {',
      '  await loadRecord();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
    'src/app/unrelated/actions.ts': [
      '"use server";',
      'import { loadRecord } from "@/lib/unrelated";',
      'export async function saveUnrelated() {',
      '  await loadRecord();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
    'src/app/raw/actions.ts': [
      '"use server";',
      'import { loadRecord } from "@/lib/raw";',
      'export async function saveRaw() {',
      '  await loadRecord();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
    'src/app/string/actions.ts': [
      '"use server";',
      'async function loadRecord() { return "supabase.auth.getUser()"; }',
      'export async function saveString() {',
      '  await loadRecord();',
      '  await db.from("items").insert({});',
      '}',
    ].join('\n'),
  });
  const out = `${repo}-out`;
  try {
    const checks = (await discoverChecks()).filter((check) => check.id === 'code');
    const result = await runPipeline({ mode: 'scan', repo, out, checks, registry });
    const codeCoverage = result.coverage.find((coverage) => coverage.id === 'code');
    assert.equal(codeCoverage.status, 'ran', codeCoverage.reason);
    const files = result.findings
      .filter((finding) => finding.sources[0].ruleId === 'vsg-nextjs-action-write-no-auth')
      .map((finding) => finding.location.file.replaceAll('\\', '/'))
      .sort();
    assert.deepEqual(files, ['src/app/raw/actions.ts', 'src/app/string/actions.ts', 'src/app/unrelated/actions.ts']);
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
