import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { extractVerifiedRules } from '../src/checks/code/opengrep-runner.mjs';
import { runOpengrepContainer } from '../src/checks/code/opengrep-container.mjs';
import { makeTarGz, rm, tmp } from './helpers/index.mjs';

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

test('Linux runner verifies archive hash, complete manifest, extraction, and root', () => {
  const work = tmp('vsg-opengrep-runner-');
  try {
    const archive = makeTarGz([
      { name: 'rules-root/README.md', data: 'rules' },
      { name: 'rules-root/python/lang/security/rule.yml', data: 'rules: []\n' },
    ]);
    const archivePath = path.join(work, 'rules.tar.gz');
    fs.writeFileSync(archivePath, archive);
    const manifest = {
      'rules-root/README.md': sha256(Buffer.from('rules')),
      'rules-root/python/lang/security/rule.yml': sha256(Buffer.from('rules: []\n')),
    };
    const extract = path.join(work, 'extract');
    const root = extractVerifiedRules({ archivePath, expectedSha256: sha256(archive), expectedManifest: manifest, rulesRoot: 'rules-root', workDir: extract });
    assert.equal(fs.readFileSync(path.join(root, 'README.md'), 'utf8'), 'rules');
    assert.throws(() => extractVerifiedRules({ archivePath, expectedSha256: sha256(archive), expectedManifest: { ...manifest, 'rules-root/README.md': '0'.repeat(64) }, rulesRoot: 'rules-root', workDir: path.join(work, 'bad') }), /manifest mismatch/);
    assert.throws(() => extractVerifiedRules({ archivePath, expectedSha256: '0'.repeat(64), expectedManifest: manifest, rulesRoot: 'rules-root', workDir: path.join(work, 'bad-hash') }), /checksum mismatch/);
    assert.throws(() => extractVerifiedRules({ archivePath, expectedSha256: sha256(archive), expectedManifest: { 'rules-root/README.md': manifest['rules-root/README.md'] }, rulesRoot: 'rules-root', workDir: path.join(work, 'missing-entry') }), /manifest mismatch/);
    fs.writeFileSync(path.join(extract, 'rules', 'unexpected.txt'), 'unverified');
    assert.throws(() => extractVerifiedRules({ archivePath, expectedSha256: sha256(archive), expectedManifest: manifest, rulesRoot: 'rules-root', workDir: extract }), /extracted rules manifest mismatch/);
    assert.throws(() => extractVerifiedRules({ archivePath, expectedSha256: sha256(archive), expectedManifest: manifest, rulesRoot: '../outside', workDir: path.join(work, 'bad-root') }), /escape|unsafe/i);
  } finally {
    rm(work);
  }
});

test('Windows host wrapper uses the pinned networkless read-only runner and forwards verified identities', async () => {
  const calls = [];
  const ctx = {
    repo: 'C:\\product',
    registry: new Map([['yara-runner', { image: `node:22-bookworm-slim@sha256:${'a'.repeat(64)}` }]]),
    runProcess: async (request) => {
      calls.push(request);
      if (calls.length === 1) return { status: 'ran', exitCode: 0, stdout: '29.0.0', stderr: '' };
      return { status: 'ran', exitCode: 0, stdout: `${JSON.stringify({ ok: true, result: { status: 'ran', exitCode: 0, stdout: '{"runs":[]}', stderr: '', truncated: false } })}\n`, stderr: '' };
    },
  };
  const result = await runOpengrepContainer(ctx, {
    args: ['scan', '.'],
    opengrep: { path: 'C:\\tools\\opengrep', sha256: 'b'.repeat(64) },
    rulesArchive: { path: 'C:\\tools\\rules.tar.gz', sha256: 'c'.repeat(64), files: { 'root/README.md': 'd'.repeat(64) } },
    rulesRoot: 'root', vsgRulesDir: 'C:\\vsg\\rules', timeoutMs: 1000,
  });
  assert.equal(result.status, 'ran');
  const args = calls[1].args;
  for (const flag of ['--pull', 'never', '--rm', '--init', '--network', 'none', '--read-only', '--cap-drop', 'ALL']) assert.ok(args.includes(flag), flag);
  assert.ok(args.includes('C:\\product:/scan:ro'));
  const input = JSON.parse(calls[1].input);
  assert.equal(input.opengrepSha256, 'b'.repeat(64));
  assert.deepEqual(input.rulesManifest, { 'root/README.md': 'd'.repeat(64) });
});

test('missing runner or Docker refuses execution before starting a scan', async () => {
  const calls = [];
  const runProcess = async (request) => {
    calls.push(request);
    return { status: 'not_run', reason: 'Docker unavailable' };
  };
  const missing = await runOpengrepContainer({ registry: new Map(), runProcess }, {});
  assert.equal(missing.status, 'not_run');
  assert.equal(calls.length, 0);
  const docker = await runOpengrepContainer({ registry: new Map([['yara-runner', { image: 'pinned-image' }]]), runProcess }, {});
  assert.equal(docker.status, 'not_run');
  assert.match(docker.reason, /Docker is not available/);
  assert.equal(calls.length, 1);
});

for (const [label, stdout, reason] of [
  ['invalid output', 'not JSON', /produced no result/],
  ['child integrity failure', JSON.stringify({ ok: false, error: 'Opengrep checksum mismatch' }), /checksum mismatch/],
]) {
  test(`host wrapper fails closed on ${label}`, async () => {
    let calls = 0;
    const ctx = {
      repo: 'C:\\product',
      registry: new Map([['yara-runner', { image: 'pinned-image' }]]),
      runProcess: async () => ++calls === 1
        ? { status: 'ran', exitCode: 0 }
        : { status: 'ran', exitCode: 0, stdout },
    };
    const result = await runOpengrepContainer(ctx, {
      args: [], opengrep: { path: 'o', sha256: 'b'.repeat(64) },
      rulesArchive: { path: 'r', sha256: 'c'.repeat(64), files: {} },
      rulesRoot: 'root', vsgRulesDir: 'v', timeoutMs: 1,
    });
    assert.equal(result.status, 'not_run');
    assert.match(result.reason, reason);
  });
}

test('host wrapper removes a named container after interruption', async () => {
  const calls = [];
  const ctx = {
    repo: 'C:\\product',
    registry: new Map([['yara-runner', { image: `node:22-bookworm-slim@sha256:${'a'.repeat(64)}` }]]),
    runProcess: async (request) => {
      calls.push(request);
      if (calls.length === 1) return { status: 'ran', exitCode: 0, stdout: '29.0.0', stderr: '' };
      if (calls.length === 2) return { status: 'not_run', reason: 'timed out and stopped', stdout: '', stderr: '' };
      return { status: 'ran', exitCode: 0, stdout: '', stderr: '' };
    },
  };
  const result = await runOpengrepContainer(ctx, {
    args: [], opengrep: { path: 'o', sha256: 'b'.repeat(64) },
    rulesArchive: { path: 'r', sha256: 'c'.repeat(64), files: {} },
    rulesRoot: 'root', vsgRulesDir: 'v', timeoutMs: 1,
  });
  assert.equal(result.status, 'not_run');
  assert.deepEqual(calls[2].args.slice(0, 2), ['rm', '-f']);
  assert.match(calls[2].args[2], /^vsg-opengrep-/);
});

for (const transport of [
  { exitCode: 125, truncated: false, reason: /exited with code 125/ },
  { exitCode: 0, truncated: true, reason: /truncated output/ },
]) {
  test(`host wrapper rejects an apparently valid child result when Docker transport is ${transport.truncated ? 'truncated' : 'nonzero'}`, async () => {
    const calls = [];
    const ctx = {
      repo: 'C:\\product',
      registry: new Map([['yara-runner', { image: `node:22-bookworm-slim@sha256:${'a'.repeat(64)}` }]]),
      runProcess: async (request) => {
        calls.push(request);
        if (calls.length === 1) return { status: 'ran', exitCode: 0, stdout: '29.0.0', stderr: '' };
        if (calls.length === 2) return {
          status: 'ran', exitCode: transport.exitCode, truncated: transport.truncated,
          stdout: `${JSON.stringify({ ok: true, result: { status: 'ran', exitCode: 0, stdout: '{"runs":[]}', stderr: '' } })}\n`, stderr: '',
        };
        return { status: 'ran', exitCode: 0, stdout: '', stderr: '' };
      },
    };
    const result = await runOpengrepContainer(ctx, {
      args: [], opengrep: { path: 'o', sha256: 'b'.repeat(64) },
      rulesArchive: { path: 'r', sha256: 'c'.repeat(64), files: {} },
      rulesRoot: 'root', vsgRulesDir: 'v', timeoutMs: 1,
    });
    assert.equal(result.status, 'not_run');
    assert.match(result.reason, transport.reason);
    assert.deepEqual(calls[2].args.slice(0, 2), ['rm', '-f']);
  });
}
