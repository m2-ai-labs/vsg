// Archive extraction with Node built-ins only (zip and tar.gz). Every entry path is validated before anything is written.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { InstallError } from './errors.mjs';

const MAX_TOTAL = 4 * 1024 ** 3;

/** Resolves an archive entry name inside root, or throws if it would escape (absolute, drive letter, "..", NUL). */
export function safeJoin(root, name) {
  const n = String(name).replace(/\\/g, '/');
  if (!n || n.includes('\0') || n.startsWith('/') || /^[A-Za-z]:/.test(n) || n.split('/').includes('..')) {
    throw new InstallError(`Archive entry "${name}" would escape the install directory. Nothing was extracted.`);
  }
  const resolved = path.resolve(root, n);
  if (resolved !== path.resolve(root) && !resolved.startsWith(path.resolve(root) + path.sep)) {
    throw new InstallError(`Archive entry "${name}" would escape the install directory. Nothing was extracted.`);
  }
  return resolved;
}

/** Returns [{ name, dir, mode, data() }]. */
export function listZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new InstallError('Not a valid zip archive.');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || p === 0xffffffff) throw new InstallError('Zip64 archives are not supported.');
  const entries = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new InstallError('Corrupt zip directory.');
    const madeBy = buf.readUInt16LE(p + 4);
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const ext = buf.readUInt32LE(p + 38);
    const local = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;
    if (flags & 1) throw new InstallError('Encrypted zip entries are not supported.');
    const unixType = madeBy >> 8 === 3 ? (ext >>> 16) & 0xf000 : 0;
    if (unixType === 0xa000) throw new InstallError(`Archive entry "${name}" is a symbolic link, which is not allowed.`);
    entries.push({
      name,
      dir: name.endsWith('/') || name.endsWith('\\'),
      mode: unixType ? (ext >>> 16) & 0o777 : 0,
      data() {
        if (buf.readUInt32LE(local) !== 0x04034b50) throw new InstallError('Corrupt zip entry.');
        const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
        const raw = buf.subarray(start, start + compSize);
        const out = method === 0 ? raw : method === 8 ? zlib.inflateRawSync(raw, { maxOutputLength: Math.max(size, 1) }) : null;
        if (!out) throw new InstallError(`Unsupported zip compression method ${method}.`);
        if (out.length !== size) throw new InstallError(`Zip entry "${name}" has the wrong size.`);
        return out;
      },
      size,
    });
  }
  return entries;
}

const octal = (b) => parseInt(b.toString('latin1').replace(/\0.*$/s, '').trim() || '0', 8);
const cstr = (b) => b.toString('utf8').replace(/\0.*$/s, '');

export function listTarGz(gz) {
  const buf = zlib.gunzipSync(gz, { maxOutputLength: MAX_TOTAL });
  const entries = [];
  let pendingName = null;
  for (let i = 0; i + 512 <= buf.length;) {
    const h = buf.subarray(i, i + 512);
    if (h.every((b) => b === 0)) break;
    let name = cstr(h.subarray(0, 100));
    if (cstr(h.subarray(257, 262)) === 'ustar' && cstr(h.subarray(345, 500))) name = `${cstr(h.subarray(345, 500))}/${name}`;
    const size = octal(h.subarray(124, 136));
    const type = String.fromCharCode(h[156] || 48);
    const body = buf.subarray(i + 512, i + 512 + size);
    i += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') {
      for (const m of body.toString('utf8').matchAll(/\d+ path=([^\n]*)\n/g)) pendingName = m[1];
    } else if (type === 'g') {
      continue;
    } else if (type === 'L') {
      pendingName = cstr(body);
    } else if (type === '0' || type === '5') {
      entries.push({ name: pendingName ?? name, dir: type === '5', mode: octal(h.subarray(100, 108)) & 0o777, data: () => body, size });
      pendingName = null;
    } else {
      throw new InstallError(`Archive entry "${name}" has unsupported type "${type}" (links and devices are not allowed).`);
    }
  }
  return entries;
}

/** Extracts into targetDir (created). All entry names are validated before the first write. */
export function extractArchive(buf, kind, targetDir) {
  const entries = kind === 'zip' ? listZip(buf) : kind === 'tar.gz' ? listTarGz(buf) : null;
  if (!entries) throw new InstallError(`Unknown archive type "${kind}".`);
  const total = entries.reduce((n, e) => n + (e.size ?? 0), 0);
  if (total > MAX_TOTAL) throw new InstallError('Archive expands to more than 4 GB.');
  const planned = entries.map((e) => ({ e, dest: safeJoin(targetDir, e.name) }));
  fs.mkdirSync(targetDir, { recursive: true });
  for (const { e, dest } of planned) {
    if (e.dir) { fs.mkdirSync(dest, { recursive: true }); continue; }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, e.data(), { mode: e.mode & 0o111 ? 0o755 : 0o644 });
  }
}
