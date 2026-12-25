// JWT and Supabase inspection for live-js-secrets. Tokens are decoded in memory only; results carry redactions and a short hash.
import { redact, sha256 } from '../core/findings.mjs';

const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const SUPABASE_URL = /https?:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)\b/gi;

const decode = (part) => { try { return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')); } catch { return null; } };

/**
 * Finds JWT-looking strings and decodes them. Returns [{ hash, redacted, role, ref, iss, token }]; `token` is for hashing and
 * matching only and must not be written anywhere. Strings that do not decode to a JSON header and payload are ignored.
 */
export function inspectJwts(text) {
  const seen = new Set();
  const out = [];
  for (const [token] of String(text).matchAll(JWT)) {
    if (seen.has(token)) continue;
    seen.add(token);
    const [h, p] = token.split('.');
    const header = decode(h);
    const payload = decode(p);
    if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') continue;
    out.push({ token, hash: sha256(token).slice(0, 12), redacted: redact(token), role: typeof payload.role === 'string' ? payload.role : null, ref: typeof payload.ref === 'string' ? payload.ref : null, iss: typeof payload.iss === 'string' ? payload.iss : null });
  }
  return out;
}

/** Supabase project URLs (as project refs) found in a document. */
export function supabaseRefs(text) {
  return [...new Set([...String(text).matchAll(SUPABASE_URL)].map((m) => m[1].toLowerCase()))];
}
