// Pure analyzers for live-basic: security headers, cookie flags and CORS. Each returns raw findings (category "live").
// Evidence never carries a cookie value or any response body, and every value taken from the site goes through siteText.
import { siteText } from './site-text.mjs';

export const UNTRUSTED_ORIGIN = 'https://untrusted.example';

const live = (f) => ({ category: 'live', confidence: 'high', tool: 'vsg-live', refs: [], ...f });

const HEADER_FIXES = {
  'strict-transport-security': 'Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response.',
  'content-security-policy': "Send a Content-Security-Policy that limits script sources, for example `default-src 'self'`, and avoid 'unsafe-inline' for scripts (use nonces or hashes).",
  'x-content-type-options': 'Send `X-Content-Type-Options: nosniff`.',
  'frame-protection': "Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: SAMEORIGIN`).",
  'referrer-policy': 'Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).',
  'permissions-policy': 'Send a Permissions-Policy that turns off features the site does not use, for example `camera=(), microphone=(), geolocation=()`.',
};

function missingHeader(key, title, severity, url, why) {
  return live({ ruleId: `header-${key}`, key: `header:${key}`, severity, title, location: { url }, description: why, evidence: `Response from ${url} did not include this header.`, fix: HEADER_FIXES[key], cwe: [693] });
}

/** headers: a Headers object from the entry page. */
export function analyzeHeaders(headers, url) {
  const out = [];
  const https = new URL(url).protocol === 'https:';
  const get = (n) => headers.get(n);
  if (https) {
    const hsts = get('strict-transport-security');
    if (!hsts) out.push(missingHeader('strict-transport-security', 'HSTS header missing', 'medium', url, 'Without Strict-Transport-Security a browser can be downgraded to plain HTTP by a network attacker.'));
    else {
      const age = Number(/max-age\s*=\s*(\d+)/i.exec(hsts)?.[1] ?? 0);
      if (age < 15_552_000) out.push(live({ ruleId: 'header-hsts-short', key: 'header:hsts-short', severity: 'low', title: 'HSTS max-age is under 180 days', location: { url }, description: 'A short HSTS lifetime leaves returning visitors unprotected once it expires.', evidence: `Strict-Transport-Security: ${siteText(hsts)}`, fix: HEADER_FIXES['strict-transport-security'], cwe: [319] }));
    }
  }
  const csp = get('content-security-policy');
  if (!csp) {
    out.push(missingHeader('content-security-policy', 'Content-Security-Policy header missing', 'medium', url, 'A Content-Security-Policy limits what an injected script can do. Without one, any cross-site scripting flaw has full reach.'));
  } else {
    const directives = new Map(csp.split(';').map((d) => d.trim()).filter(Boolean).map((d) => { const [name, ...v] = d.split(/\s+/); return [name.toLowerCase(), v]; }));
    const scripts = directives.get('script-src') ?? directives.get('default-src') ?? [];
    if (scripts.includes("'unsafe-inline'") && !scripts.some((v) => /^'(nonce-|sha(256|384|512)-)/.test(v) || v === "'strict-dynamic'")) {
      out.push(live({ ruleId: 'header-csp-unsafe-inline', key: 'header:csp-unsafe-inline', severity: 'low', title: "Content-Security-Policy allows 'unsafe-inline' scripts", location: { url }, description: "'unsafe-inline' lets injected inline scripts run, which removes most of the protection of the policy.", evidence: `script-src: ${siteText(scripts.join(' '))}`, fix: HEADER_FIXES['content-security-policy'], cwe: [693] }));
    }
  }
  const frameAncestors = csp && /(^|;)\s*frame-ancestors\b/i.test(csp);
  if (!get('x-frame-options') && !frameAncestors) out.push(missingHeader('frame-protection', 'No clickjacking protection (X-Frame-Options or frame-ancestors)', 'low', url, 'Another site can embed this page in a frame and trick visitors into clicking hidden controls.'));
  if (!/nosniff/i.test(get('x-content-type-options') ?? '')) out.push(missingHeader('x-content-type-options', 'X-Content-Type-Options header missing', 'low', url, 'Browsers may guess content types and run uploaded files as scripts.'));
  if (!get('referrer-policy')) out.push(missingHeader('referrer-policy', 'Referrer-Policy header missing', 'low', url, 'Full URLs, including private paths and query strings, can leak to other sites through the Referer header.'));
  if (!get('permissions-policy')) out.push(missingHeader('permissions-policy', 'Permissions-Policy header missing', 'low', url, 'Browser features such as camera, microphone and geolocation are not restricted for this page or embedded content.'));
  return out;
}

const ATTRIBUTES = new Set(['secure', 'httponly', 'samesite', 'path', 'domain', 'expires', 'max-age', 'partitioned', 'priority']);
const SESSION_LIKE = /(sess|sid\b|token|auth|jwt|login|sb-|csrf|xsrf|connect\.sid)/i;

/** setCookies: array of Set-Cookie header strings. Reports flags per cookie; the value is never read into a finding. */
export function analyzeCookies(setCookies, url) {
  const out = [];
  for (const raw of setCookies) {
    const [pair, ...attrs] = raw.split(';').map((s) => s.trim());
    const name = pair.split('=')[0];
    const flags = new Set(attrs.map((a) => a.split('=')[0].toLowerCase()));
    const sameSite = attrs.find((a) => /^samesite=/i.test(a))?.split('=')[1]?.toLowerCase();
    const shownName = siteText(name, 60);
    const shownSameSite = sameSite === undefined ? 'not set' : ['lax', 'strict', 'none'].includes(sameSite) ? sameSite : 'an unknown value';
    const sessionLike = SESSION_LIKE.test(name);
    const missing = [];
    if (!flags.has('secure')) missing.push('Secure');
    if (sessionLike && !flags.has('httponly')) missing.push('HttpOnly');
    if (!sameSite) missing.push('SameSite');
    else if (sameSite === 'none' && !flags.has('secure')) missing.push('Secure (required with SameSite=None)');
    if (!missing.length) continue;
    out.push(live({
      ruleId: 'cookie-flags', key: `cookie:${name}`, severity: sessionLike && (missing.includes('Secure') || missing.includes('HttpOnly')) ? 'medium' : 'low',
      title: `Cookie "${shownName}" is missing ${missing.join(', ')}`, location: { url },
      description: `${sessionLike ? 'This looks like a session or token cookie. ' : ''}Without these flags the cookie can be read by page scripts, sent over plain HTTP, or sent on cross-site requests.`,
      evidence: `Cookie ${shownName}: attributes set = ${[...flags].filter((f) => ATTRIBUTES.has(f)).join(', ') || 'none'}; SameSite = ${shownSameSite}; value not recorded.`,
      fix: 'Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on session cookies, and at least `Secure; SameSite=Lax` on the others.', cwe: [614, 1004, 1275],
    }));
  }
  return out;
}

/** headers: response to a request that carried `Origin: https://untrusted.example`. */
export function analyzeCors(headers, url) {
  const acao = headers.get('access-control-allow-origin');
  const creds = (headers.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';
  if (!acao) return [];
  const fix = 'Allow only an explicit list of trusted origins, never echo the Origin header, and never combine a broad origin policy with Access-Control-Allow-Credentials.';
  if (acao === UNTRUSTED_ORIGIN && creds) {
    return [live({ ruleId: 'cors-reflected-credentials', key: 'cors:reflected-credentials', severity: 'high', confidence: 'confirmed', title: 'CORS reflects any origin and allows credentials', location: { url },
      description: 'Any website can make credentialed requests to this site from a visitor\'s browser and read the responses, including account data.',
      evidence: `Request Origin: ${UNTRUSTED_ORIGIN} returned Access-Control-Allow-Origin: ${acao} and Access-Control-Allow-Credentials: true.`, fix, cwe: [942] })];
  }
  if (acao === '*') {
    return [live({ ruleId: 'cors-wildcard', key: 'cors:wildcard', severity: 'medium', title: 'CORS allows any origin (wildcard)', location: { url },
      description: 'Any website can read responses from this URL. That is fine for public data and wrong for anything user-specific.',
      evidence: `Access-Control-Allow-Origin: *${creds ? ' with Access-Control-Allow-Credentials: true (browsers reject this combination)' : ''}`, fix, cwe: [942] })];
  }
  if (acao === UNTRUSTED_ORIGIN) {
    return [live({ ruleId: 'cors-reflected', key: 'cors:reflected', severity: 'medium', title: 'CORS echoes any requested origin', location: { url },
      description: 'The server reflects the Origin header, so any website can read responses that do not need credentials.',
      evidence: `Request Origin: ${UNTRUSTED_ORIGIN} returned Access-Control-Allow-Origin: ${acao}.`, fix, cwe: [942] })];
  }
  return [];
}
