// dns-mail (optional): SPF, DMARC and CAA records for the target's registrable domain, using Node's dns module.
// Registrable domain is the last two labels, or the last three under a common two-part suffix such as co.uk. (No public suffix
// list is bundled; an unusual suffix gives a wrong domain and the check reports the domain it used.)
import dns from 'node:dns/promises';
import net from 'node:net';
import { retestSentence } from '../../live/retest.mjs';

export const id = 'dns-mail';
export const title = 'Mail and certificate DNS records (SPF, DMARC, CAA)';
export const modes = ['url', 'release'];
export const requiredIn = [];
export const timeoutSec = 120;

const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go']);

export function registrableDomain(hostname) {
  const labels = hostname.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const [tld, sld] = [labels.at(-1), labels.at(-2)];
  return (tld.length === 2 && SECOND_LEVEL.has(sld) ? labels.slice(-3) : labels.slice(-2)).join('.');
}

const isNamed = (hostname) => !net.isIP(hostname.replace(/^\[|\]$/g, '')) && hostname.includes('.') && !/(^|\.)localhost$/.test(hostname);

export function applies(ctx) {
  if (!ctx.live) return { applies: false, reason: 'no target URL was given' };
  return isNamed(ctx.live.hostname) ? true : { applies: false, reason: `${ctx.live.hostname} is not a public domain name` };
}

const EMPTY = new Set(['ENODATA', 'ENOTFOUND', 'NXDOMAIN']);
async function lookup(fn, name) {
  try { return await fn(name); } catch (e) { if (EMPTY.has(e.code)) return []; throw e; }
}

const live = (f) => ({ category: 'live', tool: 'dns', refs: [], confidence: 'high', ...f });

export async function run(ctx) {
  const resolver = ctx.live.resolver ?? dns;
  const domain = registrableDomain(ctx.live.hostname);
  let txt;
  let dmarc;
  let caa;
  try {
    txt = (await lookup((n) => resolver.resolveTxt(n), domain)).map((parts) => parts.join(''));
    dmarc = (await lookup((n) => resolver.resolveTxt(n), `_dmarc.${domain}`)).map((parts) => parts.join(''));
    caa = await lookup((n) => resolver.resolveCaa(n), domain);
  } catch (e) { return { status: 'not_run', reason: `DNS lookup for ${domain} failed: ${e.code ?? e.message}.` }; }

  const findings = [];
  const where = { url: `dns:${domain}` };
  if (!txt.some((r) => /^v=spf1\b/i.test(r))) {
    findings.push(live({ ruleId: 'spf-missing', key: 'spf-missing', severity: 'medium', title: `No SPF record for ${domain}`, location: where,
      description: 'Without SPF, mail servers cannot tell which servers may send email for this domain, so spoofed mail is easier to deliver.',
      evidence: `TXT records for ${domain} contain no "v=spf1" entry.`, fix: `Publish a TXT record such as "v=spf1 include:<your mail provider> -all" at ${domain}. Publish "v=spf1 -all" if the domain sends no mail.`, cwe: [290] }));
  }
  const policy = dmarc.map((r) => /^v=DMARC1\b/i.test(r) && /\bp\s*=\s*(\w+)/i.exec(r)?.[1]?.toLowerCase()).find(Boolean);
  if (!dmarc.some((r) => /^v=DMARC1\b/i.test(r))) {
    findings.push(live({ ruleId: 'dmarc-missing', key: 'dmarc-missing', severity: 'medium', title: `No DMARC record for ${domain}`, location: where,
      description: 'Without DMARC, receivers have no instruction on what to do with mail that fails SPF and DKIM, so the domain can be spoofed in phishing.',
      evidence: `No "v=DMARC1" TXT record at _dmarc.${domain}.`, fix: `Publish a TXT record at _dmarc.${domain}, starting with "v=DMARC1; p=none; rua=mailto:<address>" and moving to p=quarantine and then p=reject.`, cwe: [290] }));
  } else if (policy === 'none') {
    findings.push(live({ ruleId: 'dmarc-none', key: 'dmarc-none', severity: 'low', title: `DMARC policy for ${domain} is p=none`, location: where,
      description: 'The policy only monitors. Spoofed mail is still delivered.', evidence: `DMARC record at _dmarc.${domain} sets p=none.`, fix: 'After reviewing the reports, move to p=quarantine and then p=reject.', cwe: [290] }));
  }
  if (!caa.length) {
    findings.push(live({ ruleId: 'caa-missing', key: 'caa-missing', severity: 'info', title: `No CAA record for ${domain}`, location: where,
      description: 'A CAA record limits which certificate authorities may issue certificates for the domain.', evidence: `No CAA records at ${domain}.`, fix: `Publish CAA records at ${domain} naming the authorities you use, for example 0 issue "letsencrypt.org".`, cwe: [295] }));
  }
  const { verify } = retestSentence(ctx, 'Publish the record, wait for it to spread, then run');
  return { status: 'ran', reason: '', findings: findings.map((f) => ({ ...f, verify })), evidence: { 'summary.json': { domain, spf: txt.some((r) => /^v=spf1\b/i.test(r)), dmarcPolicy: policy ?? null, caaRecords: caa.length } } };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
