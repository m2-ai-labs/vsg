// Tool registry: one JSON file per pinned tool in tools/registry/. Declared as data, validated on load.
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from './errors.mjs';
import { defaultRegistryDir } from './paths.mjs';

const HEX64 = /^[0-9a-f]{64}$/;
const IMAGE = /^[a-z0-9][a-z0-9._\/-]*(:[\w.-]+)?@sha256:[0-9a-f]{64}$/;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function httpsUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === 'https:' || (u.protocol === 'http:' && LOCAL_HOSTS.has(u.hostname));
  } catch {
    return false;
  }
}

function safeRelative(p) {
  if (typeof p !== 'string' || !p || path.isAbsolute(p) || /^[A-Za-z]:/.test(p) || p.includes('\0')) return false;
  return !p.replace(/\\/g, '/').split('/').includes('..');
}

export function validateTool(t) {
  const errors = [];
  const need = (cond, msg) => { if (!cond) errors.push(msg); };
  if (!t || typeof t !== 'object') return ['not a JSON object'];
  need(typeof t.name === 'string' && /^[a-z0-9][a-z0-9-]*$/.test(t.name), 'name must be lowercase letters, digits and dashes');
  need(typeof t.version === 'string' && t.version.length > 0, 'version is required');
  need(typeof t.license === 'string' && t.license.length > 0, 'license is required');
  need(httpsUrl(t.homepage), 'homepage must be an https URL');
  need(httpsUrl(t.releaseUrl), 'releaseUrl must be an https URL');
  need(t.checksumsUrl === undefined || httpsUrl(t.checksumsUrl), 'checksumsUrl must be an https URL');
  need(t.timeoutSec === undefined || (Number.isFinite(t.timeoutSec) && t.timeoutSec > 0), 'timeoutSec must be a positive number');
  need(t.env === undefined || (Array.isArray(t.env) && t.env.every((n) => typeof n === 'string')), 'env must be an array of variable names');
  need(!!t.platforms !== !!t.image, 'exactly one of platforms or image is required');
  need(t.containerPlatform === undefined || (typeof t.containerPlatform === 'string' && !!t.platforms?.[t.containerPlatform]), 'containerPlatform must name one of the platforms');
  if (t.image !== undefined) need(typeof t.image === 'string' && IMAGE.test(t.image), 'image must be <name>@sha256:<64 hex>');
  if (t.platforms !== undefined) {
    need(t.platforms && typeof t.platforms === 'object' && Object.keys(t.platforms).length > 0, 'platforms must not be empty');
    for (const [key, p] of Object.entries(t.platforms ?? {})) {
      need(/^[a-z0-9]+-[a-z0-9]+$/.test(key), `platform key "${key}" must look like win32-x64`);
      need(httpsUrl(p?.url), `${key}: url must be an https URL`);
      need(HEX64.test(p?.sha256 ?? ''), `${key}: sha256 must be 64 lowercase hex characters`);
      need(['none', 'zip', 'tar.gz'].includes(p?.archive), `${key}: archive must be none, zip or tar.gz`);
      need(safeRelative(p?.bin), `${key}: bin must be a relative path without ..`);
    }
  }
  if (t.verify !== undefined) {
    need(Array.isArray(t.verify?.args) && t.verify.args.every((a) => typeof a === 'string'), 'verify.args must be an array of strings');
    need(typeof t.verify?.expect === 'string', 'verify.expect must be a string');
  }
  return errors;
}

/** Loads and validates every registry file. Throws UsageError listing all problems (configuration error). */
export function loadRegistry(dir = defaultRegistryDir) {
  const tools = new Map();
  const problems = [];
  let files = [];
  try {
    // <tool>-exclusions.json files are data for a check (for example the YARA Forge exclusion list), not tools
    files = fs.readdirSync(dir).filter((f) => f.endsWith('.json') && !f.endsWith('-exclusions.json')).sort();
  } catch { /* no registry directory: empty registry */ }
  for (const file of files) {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    } catch (e) {
      problems.push(`${file}: invalid JSON (${e.message})`);
      continue;
    }
    const errors = validateTool(data);
    if (data?.name && file !== `${data.name}.json`) errors.push(`file name must be ${data.name}.json`);
    if (errors.length) problems.push(`${file}: ${errors.join('; ')}`);
    else tools.set(data.name, data);
  }
  if (problems.length) throw new UsageError(`Invalid tool registry: ${problems.join(' | ')}. Fix the registry file.`);
  return tools;
}
