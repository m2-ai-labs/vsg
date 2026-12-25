// Synthetic keys for the secret-keys and wrangler-secrets tests. No key-shaped string is ever committed: fixture files hold markers
// such as @@STRIPE_LIVE_1@@, and this helper writes a copy of the fixture with generated values (fixed seed, so runs repeat).
// A fixture file named _gitignore is written as .gitignore: a real one would keep the fixture's own files out of this repository.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runCheckOnFixture } from './check-fixtures.mjs';

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const ALNUM = UPPER + LOWER + DIGITS;
const BASE64 = `${ALNUM}+/`;
const PLACEHOLDERISH = /example|placeholder|your|xxxx|changeme|dummy|fake|test|redacted/i;

/** Deterministic characters: a SHA-256 stream over the seed. */
function source(seed) {
  let block = 0;
  let bytes = [];
  return (alphabet) => {
    if (!bytes.length) bytes = [...crypto.createHash('sha256').update(`vsg-synthetic:${seed}:${block++}`).digest()];
    return alphabet[bytes.pop() % alphabet.length];
  };
}
const draw = (seed, n, alphabet = ALNUM) => {
  for (let salt = 0; ; salt++) {
    const next = source(`${seed}:${salt}`);
    let out = '';
    while (out.length < n) out += next(alphabet);
    if (!PLACEHOLDERISH.test(out)) return out;
  }
};
const b64url = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
export const makeJwt = (claims, seed = 'jwt') => [b64url({ alg: 'HS256', typ: 'JWT' }), b64url(claims), draw(`${seed}:sig`, 43, `${ALNUM}-_`)].join('.');
const claims = (role, seed, iss = 'supabase') => ({ iss, ref: draw(`${seed}:ref`, 20, LOWER), role, iat: 1700000000, exp: 2000000000 });

const pemLines = (seed) => Array.from({ length: 12 }, (_, i) => draw(`${seed}:${i}`, 64, BASE64));
const pemBlock = (lines, br) => ['-----BEGIN ' + 'PRIVATE KEY-----', ...lines, '-----END ' + 'PRIVATE KEY-----'].join(br);
const padding = (seed) => {
  const parts = [];
  let size = 0;
  for (let i = 0; size < 150_000; i++) {
    const part = `var v${i}="${draw(`${seed}:${i % 50}`, 12, LOWER)}",f${i}=function(a){return a+v${i}};`;
    parts.push(part);
    size += part.length;
  }
  return parts.join('');
};

/** kind -> (seed) => { value, secret: [the parts that must never appear in any output] } */
const secret = (prefix, variable) => ({ value: prefix + variable, secret: [variable] });
const plain = (value) => ({ value, secret: [] });
const jwtSecret = (token) => ({ value: token, secret: token.split('.').slice(1) });
export const KINDS = {
  STRIPE_LIVE: (s) => secret('sk' + '_live_', draw(s, 40)),
  STRIPE_RK: (s) => secret('rk' + '_live_', draw(s, 40)),
  WHSEC: (s) => secret('wh' + 'sec_', draw(s, 40)),
  STRIPE_TEST: (s) => plain('sk' + '_test_' + draw(s, 40)),
  STRIPE_PK: (s) => plain('pk' + '_live_' + draw(s, 40)),
  STRIPE_SHORT: (s) => plain('sk' + '_live_' + draw(s, 12)),
  STRIPE_PLACEHOLDER: () => plain('sk' + '_live_' + 'x'.repeat(32)),
  OPENAI_PROJ: (s) => secret('sk' + '-proj-', draw(s, 80, `${ALNUM}_-`)),
  OPENAI_LEGACY: (s) => { const a = draw(`${s}:a`, 20); const b = draw(`${s}:b`, 20); return { value: 'sk' + '-' + a + 'T3Blbk' + 'FJ' + b, secret: [a, b] }; },
  OPENAI_PLACEHOLDER: () => plain('sk' + '-proj-' + 'your_key_here_'.repeat(4)),
  ANTHROPIC: (s) => secret('sk' + '-ant-', `api03-${draw(s, 90, `${ALNUM}_-`)}`),
  AWS_ID: (s) => secret('AK' + 'IA', draw(s, 16, UPPER + DIGITS)),
  AWS_TEMP_ID: (s) => secret('AS' + 'IA', draw(s, 16, UPPER + DIGITS)),
  AWS_SECRET: (s) => secret('', draw(s, 38, BASE64) + 'a7'),
  AWS_EXAMPLE: () => plain('AK' + 'IAIOSFODNN7' + 'EXAMPLE'),
  GITHUB_PAT: (s) => secret('gh' + 'p_', draw(s, 36)),
  GITHUB_FINE: (s) => secret('github' + '_pat_', draw(s, 82, `${ALNUM}_`)),
  GITHUB_SHORT: (s) => plain('gh' + 'p_' + draw(s, 30)),
  PRIVATE_KEY: (s) => { const lines = pemLines(s); return { value: pemBlock(lines, '\n'), secret: lines }; },
  PRIVATE_KEY_ESCAPED: (s) => { const lines = pemLines(s); return { value: pemBlock(lines, '\\n'), secret: lines }; },
  PRIVATE_KEY_STUB: () => plain(pemBlock(['...'], '\n')),
  SERVICE_ROLE_JWT: (s) => jwtSecret(makeJwt(claims('service_role', s), s)),
  ANON_JWT: (s) => plain(makeJwt(claims('anon', s), s)),
  DEMO_JWT: (s) => plain(makeJwt(claims('service_role', s, 'supabase-demo'), s)),
  SB_SECRET: (s) => secret('sb' + '_secret_', draw(s, 32)),
  OPAQUE: (s) => secret('', draw(s, 40)),
  URL_PASSWORD: (s) => { const pw = draw(s, 24); return { value: `postgres://app:${pw}@db.internal-host.net:5432/app`, secret: [pw] }; },
  PADDING: (s) => plain(padding(s)),
};

const MARKER = /@@([A-Z_]+?)_(\d+)@@/g;

/** The generated value of a marker name such as "STRIPE_LIVE_1". */
export function synthetic(name) {
  const m = /^([A-Z_]+?)_(\d+)$/.exec(name);
  if (!m || !KINDS[m[1]]) throw new Error(`unknown marker ${name}`);
  return KINDS[m[1]](name);
}
export const fill = (text, seen) => text.replace(MARKER, (_all, kind, n) => {
  const made = synthetic(`${kind}_${n}`);
  seen?.set(`${kind}_${n}`, made);
  return made.value;
});

/** Copies the fixture project at `from` to `to` with markers replaced. Records each generated value in `seen`. */
export function materialize(from, to, seen = new Map()) {
  fs.mkdirSync(to, { recursive: true });
  for (const e of fs.readdirSync(from, { withFileTypes: true })) {
    const name = e.name === '_gitignore' ? '.gitignore' : e.name;
    if (e.isDirectory()) materialize(path.join(from, e.name), path.join(to, name), seen);
    else fs.writeFileSync(path.join(to, name), fill(fs.readFileSync(path.join(from, e.name), 'utf8'), seen));
  }
  return seen;
}

/** checkFixtureSet (./check-fixtures.mjs) for a set whose cases are materialized first. Same rules, same expected.json. */
export async function checkMaterializedSet(setDir) {
  const expected = JSON.parse(fs.readFileSync(path.join(setDir, 'expected.json'), 'utf8'));
  const owned = new Set(expected.rules);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-synth-'));
  const problems = [];
  const key = (f) => `${f.ruleId} | ${f.file ?? '(no file)'} | ${f.unverified ? 'could not verify' : 'finding'}`;
  try {
    for (const [name, spec] of Object.entries(expected.cases)) {
      materialize(path.join(setDir, name), path.join(work, name));
      const got = await runCheckOnFixture(expected.check, path.join(work, name));
      if (got.status !== 'ran' || got.reason) problems.push(`${name}: status ${got.status} (${got.reason})`);
      const want = spec.expect.map((e) => ({ ruleId: e.ruleId, file: e.file ?? null, unverified: e.unverified === true }));
      const gotKeys = got.findings.map(key).sort();
      const wantKeys = want.map(key).sort();
      if (JSON.stringify(gotKeys) !== JSON.stringify(wantKeys)) problems.push(`${name} (${spec.kind}): expected [${wantKeys.join('; ')}] but got [${gotKeys.join('; ')}]`);
      for (const f of got.findings) {
        if (!owned.has(f.ruleId)) problems.push(`${name}: rule ${f.ruleId} is not listed in "rules"`);
        if (f.unverified && f.blocking) problems.push(`${name}: a "could not verify" item blocks (${key(f)})`);
        if (!f.unverified && !f.blocking) problems.push(`${name}: a finding does not block (${key(f)})`);
      }
    }
    for (const kind of ['vulnerable', 'safe', 'ambiguous']) assert.ok(Object.values(expected.cases).filter((c) => c.kind === kind).length >= 2, `needs two ${kind} cases`);
    return { expected, problems };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
