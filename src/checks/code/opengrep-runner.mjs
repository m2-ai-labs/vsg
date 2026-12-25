// Linux-only Opengrep runner. On Windows the host mounts verified compressed
// rules and the pinned Linux binary read-only; all extraction stays in /tmp.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { extractArchive, listTarGz, safeJoin } from '../../core/archive.mjs';

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
const sameManifest = (a, b) => {
  const ak = Object.keys(a).sort();
  const bk = Object.keys(b).sort();
  return ak.length === bk.length && ak.every((k, i) => k === bk[i] && a[k] === b[k]);
};

const treeManifest = (root) => {
  const files = {};
  const walk = (dir, rel = '') => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(file, child);
      else if (entry.isFile()) files[child] = sha256(fs.readFileSync(file));
      else throw new Error(`rules contain unsupported entry ${child}`);
    }
  };
  walk(root);
  return Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
};

export function extractVerifiedRules({ archivePath, expectedSha256, expectedManifest, rulesRoot, workDir }) {
  const archive = fs.readFileSync(archivePath);
  if (sha256(archive) !== expectedSha256) throw new Error('rules archive checksum mismatch inside Linux runner');
  const archiveFiles = {};
  for (const entry of listTarGz(archive)) {
    if (!entry.dir) archiveFiles[entry.name.replaceAll('\\', '/')] = sha256(entry.data());
  }
  const normalized = Object.fromEntries(Object.entries(archiveFiles).sort(([a], [b]) => a.localeCompare(b)));
  if (!sameManifest(normalized, expectedManifest)) throw new Error('rules archive manifest mismatch inside Linux runner');
  const output = path.join(workDir, 'rules');
  extractArchive(archive, 'tar.gz', output);
  if (!sameManifest(treeManifest(output), expectedManifest)) throw new Error('extracted rules manifest mismatch inside Linux runner');
  const root = safeJoin(output, rulesRoot);
  if (!fs.statSync(root).isDirectory()) throw new Error('rules root is not a directory');
  return root;
}

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}

function main() {
  const work = arg('work') ?? '/tmp/vsg-opengrep';
  try {
    const input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
    fs.rmSync(work, { recursive: true, force: true });
    fs.mkdirSync(work, { recursive: true });
    extractVerifiedRules({
      archivePath: arg('rules'),
      expectedSha256: input.rulesSha256,
      expectedManifest: input.rulesManifest,
      rulesRoot: input.rulesRoot,
      workDir: work,
    });
    const sourceBinary = fs.readFileSync(arg('opengrep'));
    if (sha256(sourceBinary) !== input.opengrepSha256) throw new Error('Opengrep checksum mismatch inside Linux runner');
    const opengrep = path.join(work, 'opengrep');
    fs.writeFileSync(opengrep, sourceBinary, { mode: 0o755 });
    const result = spawnSync(opengrep, input.args, {
      cwd: arg('root'), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: input.timeoutMs,
      env: { PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', HOME: '/tmp', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8', PYTHONUTF8: '1' },
    });
    const response = result.error
      ? { ok: false, error: `Opengrep could not complete: ${result.error.message}` }
      : { ok: true, result: { status: 'ran', exitCode: result.status ?? -1, stdout: result.stdout ?? '', stderr: result.stderr ?? '', truncated: false } };
    fs.rmSync(work, { recursive: true, force: true });
    process.stdout.write(`${JSON.stringify(response)}\n`);
  } catch (error) {
    fs.rmSync(work, { recursive: true, force: true });
    process.stdout.write(`${JSON.stringify({ ok: false, error: error.message })}\n`);
  }
}

import { fileURLToPath } from 'node:url';
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main();
