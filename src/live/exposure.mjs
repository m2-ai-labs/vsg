// Sensitive-file probes for live-basic: a fixed list of at most 15 well-known paths, read with ordinary GETs.
// A hit needs a content signature (an HTML error page is never a hit) and must differ from a random-path baseline,
// so sites that answer every path with 200 (soft 404) are not flagged. Evidence never contains file content beyond key names.
import crypto from 'node:crypto';
import { sha256 } from '../core/findings.mjs';
import { MEDIA_TYPES } from './session.mjs';

const text = (b) => b.toString('utf8');
const looksHtml = (b, ct) => /html/i.test(ct ?? '') || /^\s*(<!doctype|<html|<head|<body)/i.test(text(b.subarray(0, 512)));
const ENV_LINE = /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=/;

function envKeys(b) {
  const lines = text(b).split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  const keys = lines.filter((l) => ENV_LINE.test(l)).map((l) => l.split('=')[0].replace(/^\s*export\s+/, '').trim());
  return lines.length && keys.length / lines.length >= 0.6 ? keys : null;
}

const envCheck = (b, ct) => { const k = looksHtml(b, ct) ? null : envKeys(b); return k && `${k.length} variable name(s): ${k.slice(0, 8).join(', ')}${k.length > 8 ? ', ...' : ''} (values not recorded)`; };
const zipCheck = (b) => b.length > 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4 && 'ZIP archive';
const sqlCheck = (b, ct) => !looksHtml(b, ct) && /(CREATE TABLE|INSERT INTO|DROP TABLE|-- MySQL dump|-- PostgreSQL database dump)/i.test(text(b)) && 'SQL dump statements';

/** The reviewed list. `check(buf, contentType)` returns a short description when the content has the file's signature. */
export const SENSITIVE_FILES = [
  { path: '/.env', kind: 'env', severity: 'high', what: 'environment file', check: envCheck },
  { path: '/.env.local', kind: 'env', severity: 'high', what: 'environment file', check: envCheck },
  { path: '/.env.production', kind: 'env', severity: 'high', what: 'environment file', check: envCheck },
  { path: '/.git/HEAD', kind: 'vcs', severity: 'high', what: 'Git repository metadata', check: (b) => /^(ref:\s*refs\/\S+|[0-9a-f]{40})\s*$/.test(text(b.subarray(0, 200))) && 'Git HEAD pointer' },
  { path: '/.git/config', kind: 'vcs', severity: 'high', what: 'Git repository configuration', check: (b, ct) => !looksHtml(b, ct) && /\[core\]/.test(text(b)) && /repositoryformatversion|\[remote |\[branch /.test(text(b)) && 'Git config sections' },
  { path: '/.svn/entries', kind: 'vcs', severity: 'high', what: 'Subversion metadata', check: (b) => /^\d+\r?\n(\r?\n)?(dir|file|svn:)/.test(text(b.subarray(0, 100))) && 'Subversion entries file' },
  { path: '/.DS_Store', kind: 'metadata', severity: 'medium', what: 'macOS folder metadata (lists file names)', check: (b) => b.length > 8 && b.readUInt32BE(0) === 1 && text(b.subarray(4, 8)) === 'Bud1' && 'DS_Store header' },
  { path: '/backup.zip', kind: 'backup', severity: 'high', what: 'backup archive', check: zipCheck },
  { path: '/backup.tar.gz', kind: 'backup', severity: 'high', what: 'backup archive', check: (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b && 'gzip archive' },
  { path: '/site.zip', kind: 'backup', severity: 'high', what: 'site archive', check: zipCheck },
  { path: '/www.zip', kind: 'backup', severity: 'high', what: 'site archive', check: zipCheck },
  { path: '/backup.sql', kind: 'backup', severity: 'high', what: 'database dump', check: sqlCheck },
  { path: '/db.sql', kind: 'backup', severity: 'high', what: 'database dump', check: sqlCheck },
  { path: '/dump.sql', kind: 'backup', severity: 'high', what: 'database dump', check: sqlCheck },
  { path: '/.htpasswd', kind: 'credentials', severity: 'high', what: 'password file', check: (b, ct) => !looksHtml(b, ct) && /^[^\s:]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$5\$|\$6\$)/m.test(text(b)) && 'password hash entries' },
];

const FIX = {
  env: 'Remove the file from the web root and the deployment, then rotate every value it held. Keep environment files out of anything the web server can serve.',
  vcs: 'Remove the repository metadata from the deployed site (deploy build output only) and block dot-directories at the web server. Assume the source and history were copied; rotate any secret that was ever committed.',
  metadata: 'Delete the file from the deployment and add it to .gitignore.',
  backup: 'Remove the file from the web root. Treat its contents as exposed and rotate any credential or review any data it held.',
  credentials: 'Remove the file from the web root and change every password it lists.',
};

/** Returns { findings, probed, baseline } using session.get. Baseline is a random path that cannot exist. */
export async function probeSensitiveFiles(session) {
  const randomPath = `/vsg-${crypto.randomBytes(8).toString('hex')}`;
  let baselineHash = null;
  let baselineStatus = null;
  try {
    const base = await session.get(randomPath, { maxBytes: 65_536 });
    baselineStatus = base.status;
    baselineHash = sha256(base.body);
  } catch { /* an unreadable baseline only removes the extra comparison; content signatures still apply */ }
  const findings = [];
  const probed = [];
  for (const f of SENSITIVE_FILES) {
    let res;
    try { res = await session.get(f.path, { maxBytes: 65_536 }); } catch (e) { probed.push({ path: f.path, error: e.message }); continue; }
    probed.push({ path: f.path, status: res.status });
    if (res.status !== 200 && res.status !== 206) continue;
    if (baselineHash && sha256(res.body) === baselineHash) continue; // same page as a random path: soft 404
    const ct = res.headers.get('content-type') ?? '';
    const sig = f.check(res.body, ct);
    if (!sig) continue;
    const media = ct.split(';')[0].trim().toLowerCase();
    const type = !media ? 'no content type' : MEDIA_TYPES.has(media) ? media : 'another content type';
    const url = new URL(f.path, session.origin).href;
    findings.push({
      category: 'live', tool: 'vsg-live', ruleId: `exposed-${f.kind}`, key: `exposed:${f.path}`, severity: f.severity, confidence: 'confirmed',
      title: `${f.what[0].toUpperCase()}${f.what.slice(1)} is publicly readable: ${f.path}`, location: { url },
      description: `${url} served its content (${f.what}) to an anonymous request. Anyone can download it.`,
      evidence: `HTTP ${res.status}, ${type}, ${res.truncated ? 'over 64 KB' : `${res.body.length} bytes`}; ${sig}.${baselineStatus ? ` A random path returned HTTP ${baselineStatus}.` : ''}`,
      fix: FIX[f.kind], refs: [], cwe: [538, 540],
    });
  }
  return { findings, probed, baselineStatus };
}
