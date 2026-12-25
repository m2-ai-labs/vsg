#!/usr/bin/env node
// Maintainer script: pin a tool. Downloads each asset, computes SHA-256, cross-checks the upstream checksums file
// (aborting on any mismatch), and writes tools/registry/<tool>.json.
//
// vsg-pin-tool --name osv-scanner --version 2.6.0 --license Apache-2.0 \
//   --homepage https://github.com/google/osv-scanner --release-url https://github.com/google/osv-scanner/releases/tag/v2.6.0 \
//   --checksums-url https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_SHA256SUMS \
//   --asset platform=win32-x64,url=https://.../osv-scanner_windows_amd64.exe,archive=none,bin=osv-scanner.exe \
//   --verify-args "--version" --verify-expect 2.6.0 --timeout 300
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateTool } from '../src/core/registry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

function parse(argv) {
  const opts = { assets: [], verifyArgs: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { if (argv[i + 1] === undefined) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--asset') opts.assets.push(next());
    else if (a === '--verify-args') opts.verifyArgs = next().split(/\s+/).filter(Boolean); // one string, e.g. "--version"
    else if (a.startsWith('--')) opts[a.slice(2).replace(/-(\w)/g, (_m, c) => c.toUpperCase())] = next();
    else throw new Error(`Unexpected argument "${a}"`);
  }
  return opts;
}

/** Parses "<hex>  <filename>" lines (sha256sum format, optional * before the name). */
export function parseChecksums(text) {
  const map = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = /^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$/.exec(line);
    if (m) map.set(path.posix.basename(m[2]), m[1].toLowerCase());
  }
  return map;
}

const download = async (url) => {
  const res = await fetch(url, { signal: AbortSignal.timeout(600_000) });
  if (!res.ok) throw new Error(`Download of ${url} failed with HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
};

export async function pinTool(opts) {
  for (const k of ['name', 'version', 'license', 'homepage', 'releaseUrl']) if (!opts[k]) throw new Error(`--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} is required`);
  if (!opts.assets.length) throw new Error('At least one --asset is required');
  const upstream = opts.checksumsUrl ? parseChecksums((await download(opts.checksumsUrl)).toString('utf8')) : null;
  const platforms = {};
  for (const spec of opts.assets) {
    const a = Object.fromEntries(spec.split(',').map((kv) => [kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1)]));
    if (!a.platform || !a.url || !a.archive || !a.bin) throw new Error(`--asset needs platform, url, archive and bin: "${spec}"`);
    const sha256 = crypto.createHash('sha256').update(await download(a.url)).digest('hex');
    if (upstream) {
      const file = path.posix.basename(new URL(a.url).pathname);
      const expected = upstream.get(file);
      if (!expected) throw new Error(`Upstream checksums file has no entry for ${file}. Nothing was written.`);
      if (expected !== sha256) throw new Error(`Checksum mismatch for ${file}: upstream ${expected}, downloaded ${sha256}. Nothing was written.`);
    }
    platforms[a.platform] = { url: a.url, sha256, archive: a.archive, bin: a.bin };
  }
  const tool = {
    name: opts.name, version: opts.version, license: opts.license, homepage: opts.homepage, releaseUrl: opts.releaseUrl,
    ...(opts.checksumsUrl ? { checksumsUrl: opts.checksumsUrl } : {}),
    platforms,
    ...(opts.verifyArgs.length || opts.verifyExpect ? { verify: { args: opts.verifyArgs, expect: opts.verifyExpect ?? opts.version } } : {}),
    ...(opts.timeout ? { timeoutSec: Number(opts.timeout) } : {}),
  };
  const errors = validateTool(tool);
  if (errors.length) throw new Error(`Registry entry is invalid: ${errors.join('; ')}`);
  const dir = path.resolve(opts.outDir ?? path.join(HERE, '..', 'tools', 'registry'));
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${tool.name}.json`);
  fs.writeFileSync(file, `${JSON.stringify(tool, null, 2)}\n`);
  return { file, tool, crossChecked: !!upstream };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try {
    const { file, crossChecked } = await pinTool(parse(process.argv.slice(2)));
    console.log(`Wrote ${file}${crossChecked ? ' (cross-checked against the upstream checksums file)' : ' (no upstream checksums file given: checksum computed from the download only)'}`);
  } catch (e) {
    console.error(e.message);
    process.exitCode = 3;
  }
}
