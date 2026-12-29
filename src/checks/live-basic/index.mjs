// live-basic: passive observations of a registered target. Security headers, cookie flags, CORS with an untrusted
// Origin, a fixed list of sensitive files (with a random-path baseline) and source maps. Ordinary GETs only.
import { analyzeCookies, analyzeCors, analyzeHeaders, UNTRUSTED_ORIGIN } from '../../live/analyze.mjs';
import { probeSensitiveFiles, SENSITIVE_FILES } from '../../live/exposure.mjs';
import { readEarlierRun } from '../../core/compare.mjs';
import { sealFinding, writeName, writeOrigin, writeText, writeUrl } from '../../live/resources.mjs';
import { retestSentence } from '../../live/retest.mjs';
import { siteText } from '../../live/site-text.mjs';

export const id = 'live-basic';
export const title = 'Live site: headers, cookies, CORS, exposed files, source maps';
export const modes = ['url', 'release'];
export const requiredIn = ['url', 'release'];
export const timeoutSec = 900;

const MAX_MAPS = 20;
const MAP_REF = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/;
const live = (f) => ({ category: 'live', confidence: 'high', tool: 'vsg-live', refs: [], ...f });
/** The path of an address as VSG writes it: private parts hidden. */
const pathOf = (address) => { const u = new URL(writeUrl(address)); return siteText(writeUrl(address).slice(u.origin.length)); };

// The names in an exposed env file come from the site: a wrapped secret or a long line could stand where a name should. Only names
// that read as ordinary setting names are kept.
const SETTING = /^(?=.{1,40}$)[A-Z][A-Z0-9]{0,15}(?:_[A-Z0-9]{1,15})*$/;
function safeNames(finding) {
  if (finding.ruleId === 'cookie-flags') {
    const name = finding.key.slice('cookie:'.length);
    const written = writeName(name);
    if (written === name) return finding;
    const shown = siteText(name);
    return { ...finding, key: `cookie:${written}`, title: finding.title.replace(shown, () => written), evidence: finding.evidence.replace(shown, () => written) };
  }
  if (finding.ruleId !== 'exposed-env') return finding;
  return { ...finding, evidence: finding.evidence.replace(/variable name\(s\): ([\s\S]*?) \(values not recorded\)/, (all, list) => {
    const names = list.split(', ').filter((n) => n !== '...');
    const shown = names.filter((n) => SETTING.test(n) && !/\d{5}/.test(n));
    return `variable name(s): ${[...shown, ...(shown.length < names.length ? [`${names.length - shown.length} not shown`] : []), ...(list.endsWith('...') ? ['...'] : [])].join(', ')} (values not recorded)`;
  }) };
}

// always applies: without a target the run reports not_run, so a required check can never be silently skipped
export const applies = () => true;

// what VSG asks for by guessing, or beyond the page and its scripts: only on this machine or a site proven to be the builder's
const GUESSED = /^(?:exposed-|source-map$)/;

/** What a site without an ownership proof did not get asked, said where the result is read. */
function skippedFinding(displayUrl, origin) {
  return live({
    ruleId: 'probes-skipped', key: 'probes-skipped', severity: 'info', unverified: true, subject: 'live-probes:guessed-files', goneNote: 'The files were asked for in this run.',
    title: `Could not verify: whether private files are public. ${SENSITIVE_FILES.length} addresses (${SENSITIVE_FILES.slice(0, 2).map((f) => f.path).join(', ')}, /.git/config and the like) and source map files were not asked for, because ownership of this site is not proven`,
    location: { url: displayUrl },
    description: 'Without an ownership proof VSG reads only the page you named and the scripts that page loads from the same site.',
    fix: `Run "vsg verify ${origin}", publish the line it prints, and run this command again.`,
  });
}

/** True when the earlier run (--compare) found something this run did not ask about. */
function earlierNeededProbes(ctx) {
  if (!ctx.flags?.compare) return false;
  try { return readEarlierRun(ctx.flags.compare).findings.some((f) => f.check === id && (f.sources ?? []).some((s) => GUESSED.test(s.ruleId))); } catch { return false; }
}

async function sourceMaps(session, fetchMaps) {
  const { items } = await session.scripts();
  const findings = [];
  let probed = 0;
  for (const s of items) {
    const tail = s.body.subarray(Math.max(0, s.body.length - 4096)).toString('utf8');
    const ref = MAP_REF.exec(tail)?.[1] ?? s.headers.get('sourcemap') ?? s.headers.get('x-sourcemap');
    if (!ref) continue;
    const base = {
      ruleId: 'source-map', key: `source-map:${pathOf(s.url)}`, severity: 'medium', confidence: 'confirmed',
      fix: 'Do not deploy source maps to production (or serve them only to authenticated developers, or upload them to your error tracker instead). Disable production browser source maps in the build.', cwe: [540],
    };
    if (ref.startsWith('data:')) {
      findings.push(live({ ...base, title: `Source map embedded in ${pathOf(s.url)}`, location: { url: writeUrl(s.url) }, description: 'The script carries its original source code inline, so anyone can read the unminified source.', evidence: 'sourceMappingURL is an inline data: URI.' }));
      continue;
    }
    if (!fetchMaps || probed >= MAX_MAPS) continue;
    let mapUrl;
    try { mapUrl = new URL(ref, s.url); } catch { continue; }
    if (mapUrl.origin !== session.origin) continue;
    probed++;
    let res;
    try { res = await session.get(mapUrl.href, { maxBytes: 65_536 }); } catch { continue; }
    if (res.status !== 200 || !/"(sources|mappings)"\s*:/.test(res.body.toString('utf8'))) continue;
    findings.push(live({ ...base, key: `source-map:${pathOf(mapUrl.href)}`, title: `Source map is publicly readable: ${pathOf(mapUrl.href)}`, location: { url: writeUrl(mapUrl.href) }, description: 'The site publishes a source map, so anyone can reconstruct the original, readable source code of the script. That shows internal routes, comments and logic that make attacks easier.', evidence: `Referenced by ${pathOf(s.url)}; HTTP 200 and the content has source-map fields.` }));
  }
  return { findings, probed };
}

export async function run(ctx) {
  const session = ctx.live;
  if (!session) return { status: 'not_run', reason: 'No target URL was given. Pass a registered URL (vsg release --url <preview>).' };
  const displayUrl = session.displayUrl ?? session.url;
  let page;
  try { page = await session.page(); } catch (e) { return { status: 'not_run', reason: `Could not read ${displayUrl}: ${writeText(e.message)}. If the address only redirects, use the final address.` }; }
  // a redirect that is still there was not followed: what it leads to was never looked at
  if (page.status >= 300 && page.status < 400) {
    const to = [...(session.offOrigin ?? [])].sort().map((o) => siteText(writeOrigin(o))).join(', ');
    return { status: 'not_run', reason: `${displayUrl} answered with a redirect (HTTP ${page.status})${to ? ` to ${to}` : ''} instead of a page, so nothing about the site was assessed. Use the final address: run VSG with the address the site really serves.` };
  }
  if (page.status < 200 || page.status >= 300) return { status: 'not_run', reason: `${displayUrl} returned HTTP ${page.status}, so its headers could not be assessed. Check that the site is up and does not block automated requests.` };

  const findings = [...analyzeHeaders(page.headers, displayUrl), ...analyzeCookies(page.headers.getSetCookie?.() ?? [], displayUrl)];
  let cors = null;
  try {
    cors = await session.get(session.url, { headers: { origin: UNTRUSTED_ORIGIN }, maxBytes: 65_536 });
    findings.push(...analyzeCors(cors.headers, displayUrl));
  } catch (e) { return { status: 'not_run', reason: `The CORS probe for ${displayUrl} failed: ${writeText(e.message)}` }; }

  const mayGuess = (await session.ownershipProven?.()) === true;
  const files = mayGuess ? await probeSensitiveFiles(session) : { findings: [], probed: [], baselineStatus: null };
  if (!mayGuess) findings.push(skippedFinding(displayUrl, session.origin));
  findings.push(...files.findings);
  if (files.probed.length && files.probed.every((p) => p.error)) return { status: 'not_run', reason: `None of the sensitive-file probes for ${displayUrl} could be read: ${writeText(files.probed[0].error)}` };

  let maps;
  try { maps = await sourceMaps(session, mayGuess); } catch (e) { return { status: 'not_run', reason: `Could not read the scripts served by ${displayUrl}: ${writeText(e.message)}` }; }
  findings.push(...maps.findings);
  // a redirect to another origin (scheme, host and port) is never followed, so whatever is there was not looked at
  for (const to of [...(session.offOrigin ?? [])].sort()) {
    findings.push(live({ ruleId: 'redirect-not-followed', key: `redirect:${writeOrigin(to)}`, severity: 'info', title: `A redirect to another origin was not followed: ${siteText(writeOrigin(to))}`, location: { url: displayUrl },
      description: 'The site answered with a redirect to a different scheme, host or port. VSG stays on the address you gave, so nothing there was checked.', evidence: `Redirected to ${siteText(writeOrigin(to))}.`, fix: 'If that is part of your site, register that address too and run the check on it.' }));
  }
  // the run's request budget ran out somewhere above, so part of this list was never asked for
  if (session.capHit) return { status: 'not_run', reason: `The run reached its request limit before the checks of ${displayUrl} finished.` };

  // an exposed file found earlier that was not asked for now must not read as fixed
  const unconfirmed = !mayGuess && earlierNeededProbes(ctx);
  return {
    status: 'ran', degraded: Boolean(unconfirmed), reason: unconfirmed ? `degraded: the earlier run found files or source maps that this run did not ask for, because ownership of the site is not proven. Run "vsg verify ${session.origin}" and compare again` : '', findings: findings.map((f) => sealFinding(id, safeNames({ ...f, ...retestSentence(ctx) }))),
    evidence: { 'summary.json': { url: displayUrl, entryStatus: page.status, sensitiveFilesProbed: files.probed.map((f) => (f.error ? { ...f, error: writeText(f.error) } : f)), soft404BaselineStatus: files.baselineStatus, ...(mayGuess ? {} : { skippedForLackOfProof: [...SENSITIVE_FILES.map((f) => f.path), 'source map files'] }), mapsProbed: maps.probed, requestsSoFar: session.requests.length } },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
