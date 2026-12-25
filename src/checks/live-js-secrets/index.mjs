// live-js-secrets: secrets in the JavaScript a registered site serves. Fetches the entry HTML, collects same-origin
// scripts (including Next.js _next/static chunks), caps at 200 files and 50 MB, and scans each with Betterleaks. Any secret is
// Critical. JWTs are decoded: a Supabase service_role token is Critical; anon keys and project URLs are recorded in evidence only.
import { hitToFinding, ROTATE, scanSecretsInBuffer } from '../_lib/secrets.mjs';
import { sealFinding, writeText, writeUrl } from '../../live/resources.mjs';
import { retestSentence } from '../../live/retest.mjs';
import { inspectJwts, supabaseRefs } from '../../live/secrets.mjs';

export const id = 'live-js-secrets';
export const title = 'Live site: secrets in served JavaScript';
export const modes = ['url', 'release'];
export const requiredIn = ['url', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 1800;

// always applies: without a target the run reports not_run, so a required check can never be silently skipped
export const applies = () => true;

async function pool(items, limit, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(limit, queue.length) }, async () => { while (queue.length) await fn(queue.shift()); }));
}

export async function run(ctx) {
  const session = ctx.live;
  if (!session) return { status: 'not_run', reason: 'No target URL was given. Pass a registered URL (vsg release --url <preview>).' };
  if (ctx.offline) return { status: 'not_run', reason: 'Not run: this run is offline, and reading the live site needs the network.' };
  const displayUrl = session.displayUrl ?? writeUrl(session.url);
  let page;
  let scripts;
  try {
    page = await session.page();
    // the session follows redirects within the site; one that leads elsewhere comes back as it is, with no page to read
    if (page.status >= 300 && page.status < 400) return { status: 'not_run', reason: `${displayUrl} answered with a redirect (HTTP ${page.status}) that leads away from the registered site, so its JavaScript could not be read. Use the final address: run VSG with the address the site really serves.` };
    if (page.status < 200 || page.status >= 300) return { status: 'not_run', reason: `${displayUrl} returned HTTP ${page.status}, so its JavaScript could not be read. Check that the site is up and does not block automated requests.` };
    if (page.truncated) return { status: 'not_run', reason: `Live JavaScript coverage is incomplete for ${displayUrl}: the entry HTML was truncated before all referenced scripts could be collected. Rerun after the entry page is readable in full.` };
    scripts = await session.scripts();
  } catch (e) { return { status: 'not_run', reason: `Could not read ${displayUrl}: ${writeText(e.message)}. If the address only redirects, use the final address.` }; }
  if (session.capHit) return { status: 'not_run', reason: `The run reached its request limit before the JavaScript of ${displayUrl} was read.` };

  const truncated = scripts.items.filter((s) => s.truncated).map((s) => writeUrl(s.url));
  const failed = scripts.failed.map((s) => ({ url: writeUrl(s.url), reason: writeText(s.reason) }));
  if (failed.length || truncated.length || scripts.capped) {
    const gaps = [];
    if (failed.length) gaps.push(`${failed.length} referenced script(s) could not be read`);
    if (truncated.length) gaps.push(`${truncated.length} referenced script(s) were truncated`);
    if (scripts.capped) gaps.push(`the scan stopped at the file or size cap (${scripts.notScanned} script(s) were not scanned)`);
    return {
      status: 'not_run', reason: `Live JavaScript coverage is incomplete for ${displayUrl}: ${gaps.join('; ')}. Rerun after all referenced scripts are readable and within the scan cap.`,
      evidence: { 'summary.json': { url: displayUrl, documentsScanned: 1 + scripts.items.length, bytes: scripts.bytes, capped: scripts.capped, failed, truncated, validated: ctx.mode === 'release' && !ctx.flags?.noValidate } },
    };
  }

  const validate = ctx.mode === 'release' && !ctx.flags?.noValidate;
  const docs = [{ url: page.url, body: page.body }, ...scripts.items.map((s) => ({ url: s.url, body: s.body }))];
  const findings = [];
  const anon = new Map();
  const projects = new Set();
  let failure = null;

  await pool(docs, 4, async (doc) => {
    if (failure) return;
    const written = writeUrl(doc.url);
    const pathName = written.slice(new URL(written).origin.length) || '/';
    const text = doc.body.toString('utf8');
    for (const ref of supabaseRefs(text)) projects.add(ref);
    const jwts = inspectJwts(text);
    const handled = new Set();
    for (const j of jwts) {
      if (j.role === 'service_role') {
        handled.add(j.hash);
        findings.push({
          category: 'secret', severity: 'critical', confidence: 'confirmed', tool: 'vsg-live', ruleId: 'supabase-service-role-jwt', key: `service-role:${j.hash}`,
          location: { url: written }, title: 'Supabase service_role key in served JavaScript',
          description: 'A JWT whose payload has role "service_role" is served to every visitor. That key bypasses Row Level Security, so anyone can read and change all data in the project.',
          evidence: `${j.redacted} (role service_role${j.ref ? `, project ${j.ref}` : ''})`, refs: [], cwe: [798],
          fix: `${ROTATE} For Supabase, rotate the JWT secret or the service key in the project settings, and use the service key only in server code.`,
        });
      } else if (j.role === 'anon') {
        handled.add(j.hash);
        anon.set(j.hash, { redacted: j.redacted, ref: j.ref, file: pathName });
      }
    }
    const res = await scanSecretsInBuffer(ctx, doc.body, { name: pathName, validate });
    if (res.status !== 'ran') { failure ||= res.reason; return; }
    for (const hit of res.hits) {
      if (handled.has(hit.hash)) continue; // a JWT already classified above (anon keys are public by design)
      const f = hitToFinding(hit, {
        category: 'secret', severity: 'critical', where: 'in served JavaScript',
        fix: `${ROTATE} Then find which source value or public-prefixed environment variable (NEXT_PUBLIC_, EXPO_PUBLIC_, VITE_) reached the bundle and rebuild.`,
      });
      f.location = { url: written };
      findings.push(f);
    }
  });
  if (failure) return { status: 'not_run', reason: failure };

  return {
    status: 'ran', reason: '', findings: findings.map((f) => sealFinding(id, { ...f, ...retestSentence(ctx) })), toolVersion: ctx.registry?.get('betterleaks')?.version ?? null,
    evidence: {
      'summary.json': { url: displayUrl, documentsScanned: docs.length, bytes: scripts.bytes, capped: scripts.capped, failed, validated: validate },
      'supabase.json': { projects: [...projects].sort(), anonKeys: [...anon.values()].map((a) => ({ ...a, note: 'anon keys are public by design; recorded for review, not reported' })) },
    },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
