// Verified installer: download, check SHA-256 BEFORE extracting, extract to a staging directory, then move into the tools cache.
// Never touches PATH or system settings.
import { loadRegistry } from './registry.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { extractArchive, listTarGz, listZip, safeJoin } from './archive.mjs';
import { InstallError } from './errors.mjs';
import { vfetch } from './fetch.mjs';
import { sha256 } from './findings.mjs';
import { platformKey, toolsDir } from './paths.mjs';
import { runProcess } from './runner.mjs';

const MARKER = '.vsg-installed.json';
const MARKER_VERSION = 2;
const ARCHIVE = '.vsg-verified-archive';
const ARCHIVE_MARKER = '.vsg-archive-only.json';
export const installDir = (tool, platform) => {
  const hostPlatform = platformFor(tool);
  return platform && platform !== hostPlatform
    ? path.join(toolsDir(), '_platforms', platform, tool.name, tool.version)
    : path.join(toolsDir(), tool.name, tool.version);
};

/** Hash every file in an installed tree. The marker itself is excluded. */
function contentManifest(root) {
  const files = {};
  const walk = (dir, rel = '') => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const child = path.join(dir, entry.name);
      const childRel = rel ? path.join(rel, entry.name) : entry.name;
      if (childRel === MARKER || childRel === ARCHIVE) continue;
      if (entry.isDirectory()) walk(child, childRel);
      else if (entry.isFile()) files[childRel.split(path.sep).join('/')] = sha256(fs.readFileSync(child));
      else throw new Error(`installed tool contains unsupported entry "${childRel}"`);
    }
  };
  walk(root);
  return Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
}

const sameManifest = (a, b) => {
  const ak = Object.keys(a).sort();
  const bk = Object.keys(b).sort();
  return ak.length === bk.length && ak.every((k, i) => k === bk[i] && a[k] === b[k]);
};

const archiveManifest = (buf, kind) => {
  const entries = kind === 'zip' ? listZip(buf) : kind === 'tar.gz' ? listTarGz(buf) : null;
  if (!entries) throw new Error(`unsupported archive type "${kind}"`);
  const files = {};
  for (const entry of entries) {
    if (entry.dir) continue;
    let name;
    try {
      const root = path.resolve('__vsg_archive_manifest_root__');
      const absolute = safeJoin(root, entry.name);
      name = path.relative(root, absolute).split(path.sep).join('/');
      if (!name) throw new Error('empty path');
    } catch {
      throw new Error(`unsafe archive entry "${entry.name}"`);
    }
    if (name === MARKER || name === ARCHIVE) throw new Error(`unsafe archive entry "${entry.name}"`);
    if (files[name] !== undefined) throw new Error(`duplicate archive entry "${name}"`);
    files[name] = sha256(entry.data());
  }
  return Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
};

/**
 * The platform whose build is installed for a tool on this host: the host's own, else the tool's containerPlatform
 * (a build that runs in a Linux container, for example YARA-X on Windows, where the native binary is not used).
 */
export function platformFor(tool) {
  const host = platformKey();
  return tool.platforms?.[host] ? host : (tool.containerPlatform ?? host);
}

/** Returns { path, dir, platform } for an installed tool on this host, or null. */
export function resolveTool(tool, platform = platformFor(tool)) {
  const entry = tool.platforms?.[platform];
  if (!entry) return null;
  const dir = installDir(tool, platform);
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(dir, MARKER), 'utf8'));
    const bin = safeJoin(dir, entry.bin);
    if (marker.schemaVersion !== MARKER_VERSION || marker.name !== tool.name || marker.version !== tool.version || marker.archiveSha256 !== entry.sha256 || !marker.files) return null;
    if (marker.platform && marker.platform !== platform) return null;
    if (platform !== platformFor(tool) && marker.platform !== platform) return null;
    const expected = entry.archive === 'none'
      ? { [entry.bin.replace(/\\/g, '/')]: entry.sha256 }
      : (() => {
        const archive = fs.readFileSync(path.join(dir, ARCHIVE));
        if (sha256(archive) !== entry.sha256) throw new Error('verified archive changed');
        return archiveManifest(archive, entry.archive);
      })();
    if (!sameManifest(marker.files, expected) || !sameManifest(marker.files, contentManifest(dir))) return null;
    if (!Object.prototype.hasOwnProperty.call(marker.files, entry.bin.replace(/\\/g, '/')) || !fs.lstatSync(bin).isFile()) return null;
    return { path: bin, dir, platform };
  } catch {
    return null;
  }
}

/**
 * Returns a checksum-bound compressed archive and its complete file manifest.
 * This intentionally does not trust or require extracted files: Windows can
 * keep a rules package compressed and let a pinned Linux runner extract it.
 */
export function resolveVerifiedArchive(tool, platform = platformFor(tool)) {
  const entry = tool.platforms?.[platform];
  if (!entry || entry.archive === 'none') return null;
  const dir = installDir(tool, platform);
  try {
    const archive = path.join(dir, ARCHIVE);
    const bytes = fs.readFileSync(archive);
    if (sha256(bytes) !== entry.sha256) return null;
    const archiveOnly = fs.existsSync(path.join(dir, ARCHIVE_MARKER));
    const markerPath = archiveOnly ? path.join(dir, ARCHIVE_MARKER) : path.join(dir, MARKER);
    const marker = JSON.parse(fs.readFileSync(markerPath, 'utf8'));
    if (marker.schemaVersion !== (archiveOnly ? 1 : MARKER_VERSION) || marker.name !== tool.name || marker.version !== tool.version || marker.archiveSha256 !== entry.sha256 || !marker.files) return null;
    if (marker.platform && marker.platform !== platform) return null;
    if (platform !== platformFor(tool) && marker.platform !== platform) return null;
    const expected = archiveManifest(bytes, entry.archive);
    if (!sameManifest(marker.files, expected)) return null;
    return { path: archive, dir, platform, archive: entry.archive, sha256: entry.sha256, files: expected };
  } catch {
    return null;
  }
}

/** Runs the registry's verify command and checks its output. Returns { ok, output }. */
export async function verifyTool(tool, resolved) {
  if (!resolved) return { ok: false, output: 'installation contents are missing or changed; run vsg setup --repair' };
  if (!tool.verify) return { ok: true, output: '' };
  // a build for another platform (a container build on this host) cannot run here: it is verified by its checksum only
  if (resolved.platform && resolved.platform !== platformKey()) return { ok: true, output: 'checksum verified; runs in a container on this host' };
  const r = await runProcess({ command: resolved.path, args: tool.verify.args, timeoutMs: 30_000 });
  const output = `${r.stdout}\n${r.stderr}`.trim();
  return { ok: r.status === 'ran' && output.includes(tool.verify.expect), output: output.split('\n')[0] ?? '' };
}

/**
 * Installs one binary-distributed tool. Returns { status: 'installed'|'already', path }.
 * Throws InstallError on a missing platform build, checksum mismatch, unsafe archive or failed verification.
 */
export async function installTool(tool, { force = false, log = () => {}, fetchOpts = {}, platform } = {}) {
  const key = platform ?? platformFor(tool);
  const entry = tool.platforms?.[key];
  if (!entry) throw new InstallError(`${tool.name} has no build for ${key}. Add one to its registry file.`);
  if (!force) {
    const existing = resolveTool(tool, key);
    if (existing) return { status: 'already', path: existing.path };
    const markerPath = path.join(installDir(tool, key), MARKER);
    if (fs.existsSync(markerPath)) throw new InstallError(`${tool.name} has a legacy or unverified installation. Run vsg setup --repair to replace it.`);
  }
  const host = new URL(entry.url).hostname;
  log(`Downloading ${tool.name} ${tool.version} from ${host}`);
  const res = await vfetch(entry.url, { timeoutMs: 600_000, allowHosts: [host], ...fetchOpts });
  if (!res.ok) throw new InstallError(`Download of ${tool.name} failed with HTTP ${res.status}. Retry later.`);
  const actual = sha256(res.body);
  if (actual !== entry.sha256) {
    throw new InstallError(`Checksum mismatch for ${tool.name} ${tool.version}: expected ${entry.sha256}, got ${actual}. The download was refused and nothing was extracted.`);
  }
  const dir = installDir(tool, key);
  const staging = `${dir}.partial-${process.pid}`;
  const aside = `${dir}.old-${process.pid}`; // the previous install waits here until the new one is in place and verified
  fs.rmSync(staging, { recursive: true, force: true });
  fs.rmSync(aside, { recursive: true, force: true });
  let movedAside = false;
  const restoreOld = () => {
    if (!movedAside) return;
    fs.rmSync(dir, { recursive: true, force: true });
    fs.renameSync(aside, dir);
    movedAside = false;
  };
  try {
    if (entry.archive === 'none') {
      const bin = safeJoin(staging, entry.bin);
      fs.mkdirSync(path.dirname(bin), { recursive: true });
      fs.writeFileSync(bin, res.body);
    } else {
      extractArchive(res.body, entry.archive, staging);
    }
    const bin = safeJoin(staging, entry.bin);
    if (!fs.existsSync(bin)) throw new InstallError(`${tool.name}: expected binary "${entry.bin}" was not found in the download.`);
    if (process.platform !== 'win32' && key.startsWith(process.platform)) fs.chmodSync(bin, 0o755);
    if (entry.archive !== 'none') fs.writeFileSync(path.join(staging, ARCHIVE), res.body);
    const files = contentManifest(staging);
    fs.writeFileSync(path.join(staging, MARKER), JSON.stringify({ schemaVersion: MARKER_VERSION, name: tool.name, version: tool.version, platform: key, archiveSha256: entry.sha256, sha256: entry.sha256, files, installedAt: new Date().toISOString() }));
    fs.mkdirSync(path.dirname(dir), { recursive: true });
    if (fs.existsSync(dir)) { fs.renameSync(dir, aside); movedAside = true; }
    fs.renameSync(staging, dir);
  } catch (e) {
    fs.rmSync(staging, { recursive: true, force: true });
    try { restoreOld(); } catch { /* the old install stays in ${dir}.old-<pid> */ }
    throw e;
  }
  const resolved = resolveTool(tool, key);
  if (!resolved) {
    const hadOld = movedAside;
    if (hadOld) restoreOld();
    else fs.rmSync(dir, { recursive: true, force: true });
    throw new InstallError(`${tool.name} was installed but its extracted contents did not match the verified archive. Run vsg setup --repair.`);
  }
  const check = await verifyTool(tool, resolved);
  if (!check.ok) {
    const hadOld = movedAside;
    if (hadOld) restoreOld();
    else fs.rmSync(dir, { recursive: true, force: true });
    throw new InstallError(`${tool.name} was installed but its version check failed (wanted "${tool.verify.expect}", got "${check.output}"). It was removed${hadOld ? ' and the previous install was restored' : ''}.`);
  }
  fs.rmSync(aside, { recursive: true, force: true });
  return { status: 'installed', path: resolved.path };
}

/** Downloads and verifies an archive without extracting it onto the host. */
export async function installVerifiedArchive(tool, { force = false, log = () => {}, fetchOpts = {}, platform } = {}) {
  const key = platform ?? platformFor(tool);
  const entry = tool.platforms?.[key];
  if (!entry || entry.archive === 'none') throw new InstallError(`${tool.name} has no archive for ${key}.`);
  if (!force) {
    const existing = resolveVerifiedArchive(tool, key);
    if (existing) return { status: 'already', path: existing.path };
  }
  const host = new URL(entry.url).hostname;
  log(`Downloading ${tool.name} ${tool.version} from ${host}`);
  const res = await vfetch(entry.url, { timeoutMs: 600_000, allowHosts: [host], ...fetchOpts });
  if (!res.ok) throw new InstallError(`Download of ${tool.name} failed with HTTP ${res.status}. Retry later.`);
  const actual = sha256(res.body);
  if (actual !== entry.sha256) throw new InstallError(`Checksum mismatch for ${tool.name} ${tool.version}: expected ${entry.sha256}, got ${actual}. The download was refused and nothing was stored.`);
  const files = archiveManifest(res.body, entry.archive);
  const dir = installDir(tool, key);
  const staging = `${dir}.partial-${process.pid}`;
  const aside = `${dir}.old-${process.pid}`;
  fs.rmSync(staging, { recursive: true, force: true });
  fs.rmSync(aside, { recursive: true, force: true });
  let movedAside = false;
  try {
    fs.mkdirSync(staging, { recursive: true });
    fs.writeFileSync(path.join(staging, ARCHIVE), res.body);
    fs.writeFileSync(path.join(staging, ARCHIVE_MARKER), JSON.stringify({ schemaVersion: 1, name: tool.name, version: tool.version, platform: key, archiveSha256: entry.sha256, files, installedAt: new Date().toISOString() }));
    fs.mkdirSync(path.dirname(dir), { recursive: true });
    if (fs.existsSync(dir)) { fs.renameSync(dir, aside); movedAside = true; }
    fs.renameSync(staging, dir);
    if (!resolveVerifiedArchive(tool, key)) throw new InstallError(`${tool.name} archive failed its post-install integrity check.`);
    fs.rmSync(aside, { recursive: true, force: true });
    return { status: 'installed', path: path.join(dir, ARCHIVE) };
  } catch (e) {
    fs.rmSync(staging, { recursive: true, force: true });
    if (movedAside) {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.renameSync(aside, dir);
    }
    throw e;
  }
}

/** True when every downloadable tool of this platform has been installed (a quick look, not the checksum proof resolveTool does). */
export function toolsInstalled(registry) {
  try {
    const tools = [...(registry ?? loadRegistry()).values()].filter((t) => t.platforms?.[platformFor(t)]);
    return tools.length > 0 && tools.every((t) => fs.existsSync(path.join(installDir(t, platformFor(t)), MARKER)) || fs.existsSync(path.join(installDir(t, platformFor(t)), ARCHIVE_MARKER)));
  } catch { return false; }
}
