// Unit cases for the cookie-httponly check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/cookie-httponly/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const ACTIONS = 'app/actions.ts';

async function scan(body) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-cookie-'));
  try {
    fs.mkdirSync(path.join(repo, 'app'));
    fs.writeFileSync(path.join(repo, ACTIONS), `'use server';\nimport { cookies } from 'next/headers';\nexport async function signIn(token) {\n${body}\n}`);
    return await check.run({ repo, detection: { nextjs: true } });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

test('applies only to Next.js projects', () => {
  assert.equal(check.applies({ detection: { nextjs: true } }), true);
  assert.equal(check.applies({ detection: { nextjs: false } }).applies, false);
});

test('httpOnly written after a spread is safe, before a spread is not proven', async () => {
  const after = await scan(`(await cookies()).set('session', token, { ...base, httpOnly: true });`);
  assert.deepEqual(after.subjects.map((s) => s.state), ['safe']);
  const before = await scan(`(await cookies()).set('session', token, { httpOnly: true, ...base });`);
  assert.deepEqual(before.subjects.map((s) => s.state), ['unverified']);
});

test('a second cookie with the same name gets its own subject', async () => {
  const { subjects } = await scan(`const store = await cookies(); store.set('sid', token, { httpOnly: true }); store.set('sid', token);`);
  assert.deepEqual(subjects, [
    { id: `cookie:${ACTIONS}#sid`, file: ACTIONS, state: 'safe' },
    { id: `cookie:${ACTIONS}#sid:2`, file: ACTIONS, state: 'vulnerable' },
  ]);
});

test('findings are valid and their text survives redaction', async () => {
  const { findings } = await scan(`(await cookies()).set('access_token', token);`);
  const made = makeFinding(findings[0], check.id);
  for (const field of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
    assert.ok(made[field], field);
    assert.doesNotMatch(made[field], /\[redacted|\u2014/, field);
  }
});
