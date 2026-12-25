// Optional import of the Supabase security advisors (only with --extended and a token).
import fs from 'node:fs';
import path from 'node:path';
import { scrubText } from '../../core/findings.mjs';

export const ADVISOR_URL = (ref) => `https://api.supabase.com/v1/projects/${ref}/advisors/security`;
const REF = /^[A-Za-z0-9_-]{6,64}$/;
const LEVELS = { ERROR: 'high', WARN: 'medium', INFO: 'info' };
const qi = (n) => (/^[a-z_][a-z0-9_$]*$/.test(n) ? n : `"${String(n).replace(/"/g, '""')}"`);

/** Maps advisor lints (shape tolerant: the endpoint is experimental) to raw findings. */
export function mapAdvisorLints(lints) {
  const findings = [];
  let unreadable = 0;
  for (const l of lints) {
    if (!l || typeof l !== 'object' || typeof l.name !== 'string') { unreadable++; continue; }
    const meta = l.metadata && typeof l.metadata === 'object' ? l.metadata : {};
    const object = [meta.schema, meta.name].filter((x) => typeof x === 'string' && x).join('.');
    const level = String(l.level ?? '').toUpperCase();
    const text = (x) => (typeof x === 'string' ? x : '');
    const remediation = text(l.remediation);
    const sql = l.name === 'rls_disabled_in_public' && meta.schema && meta.name ? `alter table ${qi(meta.schema)}.${qi(meta.name)} enable row level security;` : '';
    const subject = `advisor:${l.name}:${text(l.cache_key) || object || text(l.detail).slice(0, 80)}`;
    findings.push({
      category: 'supabase', severity: LEVELS[level] ?? 'info', confidence: 'high', tool: 'supabase-advisor', ruleId: l.name,
      subject, key: `${l.name}:${subject}`,
      location: {}, refs: /^https?:\/\//.test(remediation) ? [remediation] : [],
      impact: 'Supabase flagged this in the live project as a weakness that can expose data or weaken access rules.',
      verify: 'Open the Security Advisor in the Supabase dashboard and confirm the warning is gone. Then run VSG again.',
      title: `Supabase advisor: ${text(l.title) || l.name}${object ? ` (${object})` : ''}`,
      description: [text(l.detail), text(l.description)].filter(Boolean).join(' ') || `Supabase advisor lint ${l.name}.`,
      evidence: `lint ${l.name}, level ${level || 'unknown'}${object ? `, object ${object}` : ''}${meta.type ? `, type ${meta.type}` : ''}`,
      fix: sql || (remediation ? `Follow the Supabase remediation: ${remediation}` : ''),
    });
  }
  return { findings, unreadable };
}

function projectRef(ctx, dirs) {
  const fromConfig = ctx.config?.supabase?.projectRef;
  if (fromConfig) return REF.test(fromConfig) ? fromConfig : null;
  const candidates = [path.join(ctx.repo, 'supabase', '.temp', 'project-ref'), ...dirs.map((d) => path.join(ctx.repo, d, '..', '.temp', 'project-ref'))];
  for (const f of candidates) {
    try {
      const ref = fs.readFileSync(f, 'utf8').trim();
      if (REF.test(ref)) return ref;
    } catch { /* no linked project in this location */ }
  }
  return null;
}

export async function importAdvisors(ctx, dirs) {
  // The default profile uses no token and no network (docs/check-contract.md).
  if (!ctx.extended) return { status: 'skipped', reason: 'The Supabase security advisors are imported only with --extended.' };
  if (ctx.offline) return { status: 'skipped', reason: 'This run was offline, so the Supabase security advisors were not imported.' };
  const token = process.env.SUPABASE_ACCESS_TOKEN;
  if (!token) return { status: 'skipped', reason: 'SUPABASE_ACCESS_TOKEN is not set, so the security advisors were not imported.' };
  const ref = projectRef(ctx, dirs);
  if (!ref) return { status: 'skipped', reason: 'No Supabase project ref is known (set supabase.projectRef in vsg.config.json or link the project), so the security advisors were not imported.' };
  const fail = (why) => ({ status: 'failed', reason: scrubText(`Security advisor import failed: ${why}`, [token]) });
  try {
    const res = await ctx.fetch(ADVISOR_URL(ref), { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' }, timeoutMs: 30_000 });
    if (res.status === 401 || res.status === 403) return fail(`HTTP ${res.status} (the token was rejected or lacks access to the project).`);
    if (!res.ok) return fail(`HTTP ${res.status}.`);
    let body;
    try { body = JSON.parse(res.body.toString('utf8')); } catch { return fail('the response was not JSON.'); }
    const lints = Array.isArray(body) ? body : (body?.lints ?? body?.data?.lints ?? body?.result?.lints);
    if (!Array.isArray(lints)) return fail('the response had no list of lints (the endpoint is experimental and its shape may have changed).');
    const { findings, unreadable } = mapAdvisorLints(lints);
    return { status: 'imported', reason: '', ref, count: lints.length, unreadable, findings, lints: lints.slice(0, 500) };
  } catch (e) {
    return fail(e.message);
  }
}
