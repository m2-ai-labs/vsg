// The only Supabase keys VSG will ever send are the public ones: a "publishable" key (sb_publishable_...), or a token whose own payload
// says it is the anonymous key. Decided locally, before any request. A secret key (sb_secret_) or a service_role token is refused.
const decode = (part) => { try { return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')); } catch { return null; } };

/** { role, ref, exp } of a JWT-shaped key, or null. */
export function keyClaims(key) {
  if (typeof key !== 'string' || key.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(key)) return null;
  const [h, p] = key.split('.');
  const header = decode(h);
  const payload = decode(p);
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') return null;
  return { role: payload.role, ref: typeof payload.ref === 'string' ? payload.ref : null, exp: Number.isFinite(payload.exp) ? payload.exp : null };
}

export const isPublishableKey = (key) => typeof key === 'string' && /^sb_publishable_[A-Za-z0-9_-]{8,200}$/.test(key);
export const isPublicKey = (key) => isPublishableKey(key) || keyClaims(key)?.role === 'anon';
