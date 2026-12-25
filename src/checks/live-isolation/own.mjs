// The optional "own" addresses of the two test accounts, from the same file as the resource list:
// { "own": { "B": "/api/invoices/inv_of_b" } }. An address that only that account can read and that holds its own data. It is the proof
// that account B can read something at all, without which a refusal elsewhere means nothing (docs/live-contract.md, section 5).
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from '../../core/errors.mjs';
import { createHider, looksLikeItChangesSomething, RESOURCE_FILE } from '../../live/resources.mjs';

/** { A?: { path, subject, label }, B?: { path, subject, label }, hidden }. Call after loadResources, which has already checked that the file can be read. */
export function loadOwn({ repo, flag, cwd, origin, secrets = [] }) {
  const file = flag ? path.resolve(cwd, flag) : repo ? path.join(repo, RESOURCE_FILE) : null;
  if (!file) return {};
  const name = flag ? '--resources file' : RESOURCE_FILE;
  let own;
  try { own = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))?.own; } catch { return {}; }
  if (own === undefined) return {};
  if (!own || typeof own !== 'object' || Array.isArray(own)) throw new UsageError(`"own" in the ${name} must be { "A": "/api/...", "B": "/api/..." }.`);
  const hider = createHider(secrets);
  const out = {};
  for (const who of ['A', 'B']) {
    const text = own[who];
    if (text === undefined) continue;
    if (typeof text === 'string' && /\[hidden-k[0-9a-f]{8}\]/.test(text)) throw new UsageError(`"own.${who}" in the ${name} still holds a [hidden-...] mark: put the real value back in its place.`);
    let u = null;
    if (typeof text === 'string' && text.startsWith('/')) { try { u = new URL(text, origin); } catch { u = null; } }
    if (!u || u.origin !== origin) throw new UsageError(`"own.${who}" in the ${name} is not a path on ${origin}. Use a path such as /api/invoices/inv_456.`);
    if (looksLikeItChangesSomething(`${u.pathname}${u.search}`)) throw new UsageError(`"own.${who}" in the ${name} looks like an address that changes something. Use one that only shows information.`);
    out[who] = { path: `${u.pathname}${u.search}`, ...hider.write(u) };
  }
  out.hidden = hider.hidden();
  return out;
}
