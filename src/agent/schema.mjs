// Review file (schemaVersion 2): shape validation with one clear message per problem, and the example shown in the brief.
// The contract is docs/review-contract.md. This file checks shape only; evidence (citations, inventory, proof) is checked by ingest.mjs.
export const REVIEW_SCHEMA_VERSION = 2;
export const AREAS = ['access-control', 'supabase', 'payments', 'webhooks-integrations', 'input-handling', 'secrets-config', 'ai-features', 'privacy-account-recovery', 'mobile-expo', 'desktop-python', 'supply-chain'];
export const WEAKNESSES = ['missing-authentication', 'missing-ownership-check', 'missing-role-check', 'cross-tenant-access', 'mass-assignment', 'client-trusted-value',
  'missing-signature-verification', 'replay-or-duplicate-processing', 'injection', 'unsafe-output', 'secret-exposure', 'excessive-data-exposure', 'insecure-database-policy',
  'insecure-storage-policy', 'unsafe-file-handling', 'server-side-request-forgery', 'open-redirect', 'prompt-injection', 'unsafe-model-output-use', 'weak-account-recovery',
  'missing-rate-limit', 'insecure-configuration', 'business-logic-abuse', 'access-not-revoked', 'data-not-deleted', 'payment-state-not-verified', 'other'];
export const AGENT_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
// The assistant may not claim "confirmed": only VSG sets it, when a reproduction prints this run's proof token.
export const AGENT_CONFIDENCES = ['high', 'medium', 'low'];
export const DISPOSITION_STATUSES = ['protected', 'finding', 'has_findings', 'not_applicable', 'not_checkable'];
export const MAX_OBSERVATIONS = 200;
/** How many observations the report and --json show; the rest are counted. */
export const MAX_OBSERVATIONS_SHOWN = 15;
export const MAX_FINDINGS = 100;
export const MAX_DISPOSITIONS = 2500;
export const MAX_CITATIONS = 10;
// A disposition may have to show many files (an entry-point item names them all).
export const MAX_DISPOSITION_CITATIONS = 50;

export const EXAMPLE = {
  schemaVersion: REVIEW_SCHEMA_VERSION,
  agent: { name: 'your-assistant-name', version: '1.2.3', model: 'the-model-id-you-run-on' },
  dispositions: [
    { item: 'route:GET /api/reports/[id]', status: 'finding', findings: ['F1'] },
    { item: 'action:app/settings/actions.ts#renameWorkspace', status: 'protected', citations: ['cite1:8-12:0123456789abcdef0123:app/settings/actions.ts'], note: 'requireOwner(workspaceId) runs first and the update is limited to that workspace.' },
    { item: 'area:payments', status: 'not_applicable', reason: 'The app only links to a hosted payment page. No amount or price is handled in this code.' },
    { item: 'area:input-handling', status: 'has_findings', findings: ['F1'] },
  ],
  observations: [{ item: 'area:secrets-config', title: 'No Content-Security-Policy header', note: 'The app sets no Content-Security-Policy. Adding one would limit what an injected script could do.' }],
  findings: [{
    id: 'F1',
    item: 'route:GET /api/reports/[id]',
    area: 'access-control',
    weakness: 'cross-tenant-access',
    severity: 'high',
    confidence: 'high',
    title: 'Report download does not check that the report belongs to the caller\'s organization',
    scenario: 'Any signed-in user can request /api/reports/<id> with another organization\'s report id. The handler loads the report by id and returns it after checking only that a session exists.',
    impact: 'Any customer can read every other customer\'s reports.',
    fix: 'Load the report with the caller\'s organization id in the query (where id = $1 and org_id = $2) and return 404 when no row matches.',
    verify: 'Sign in as a user of organization B and request a report id that belongs to organization A. The response must be 404.',
    citations: ['cite1:14-22:89abcdef0123456789ab:app/api/reports/[id]/route.ts'],
    reproduction: { type: 'test', command: 'node --test test/security/report-tenancy.test.mjs', testFile: 'test/security/report-tenancy.test.mjs' },
  }],
};

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v, max = 4000, min = 1) => typeof v === 'string' && v.trim().length >= min && v.length <= max;

/** Returns { errors: [string] }. An empty list means the file has the right shape. */
export function validateReview(doc) {
  const errors = [];
  const is = (c, m) => { if (!c) errors.push(m); return c; };
  if (!is(isObject(doc), 'the file must be a JSON object')) return { errors };
  if (doc.schemaVersion === 1) return { errors: ['schemaVersion 1 review files are from an older VSG. This version needs schemaVersion 2 with dispositions and citation tokens: follow the brief'] };
  is(doc.schemaVersion === REVIEW_SCHEMA_VERSION, `schemaVersion must be ${REVIEW_SCHEMA_VERSION}`);
  if (Object.hasOwn(doc, 'verdict')) errors.push('remove "verdict": only vsg issues verdicts');
  if (is(isObject(doc.agent), 'agent must be { name, version, model }')) {
    for (const k of ['name', 'version', 'model']) is(text(doc.agent[k], 200), `agent.${k} must be a non-empty string`);
  }
  const findingsOk = is(Array.isArray(doc.findings), 'findings must be an array (use [] when nothing was found)');
  const dispositionsOk = is(Array.isArray(doc.dispositions), 'dispositions must be an array with one entry for every inventory item that needs review');
  if (!findingsOk || !dispositionsOk) return { errors };
  is(doc.findings.length <= MAX_FINDINGS, `findings has ${doc.findings.length} entries; the limit is ${MAX_FINDINGS}`);
  is(doc.dispositions.length <= MAX_DISPOSITIONS, `dispositions has ${doc.dispositions.length} entries; the limit is ${MAX_DISPOSITIONS}`);

  const tokens = (list, at, max = MAX_CITATIONS) => {
    if (!is(Array.isArray(list) && list.length >= 1 && list.length <= max, `${at}.citations must list 1 to ${max} citation tokens from "vsg cite"`)) return;
    list.forEach((t, j) => is(text(t, 700), `${at}.citations[${j}] must be a citation token string`));
  };
  const ids = new Set();
  doc.findings.slice(0, MAX_FINDINGS).forEach((f, i) => {
    const at = `findings[${i}]`;
    if (!is(isObject(f), `${at} must be an object`)) return;
    if (is(typeof f.id === 'string' && /^F\d{1,4}$/.test(f.id), `${at}.id must be "F" followed by digits, for example "F1"`)) {
      is(!ids.has(f.id), `${at}.id "${f.id}" is used twice`);
      ids.add(f.id);
    }
    is(text(f.item, 600), `${at}.item must be an inventory item id`);
    is(AREAS.includes(f.area), `${at}.area must be one of ${AREAS.join(', ')}`);
    is(WEAKNESSES.includes(f.weakness), `${at}.weakness must be one of ${WEAKNESSES.join(', ')}`);
    is(AGENT_SEVERITIES.includes(f.severity), `${at}.severity must be one of ${AGENT_SEVERITIES.join(', ')}`);
    if (f.confidence === 'confirmed') errors.push(`${at}.confidence cannot be "confirmed": vsg sets that itself when your reproduction prints this run's proof token; use high, medium or low`);
    else is(AGENT_CONFIDENCES.includes(f.confidence), `${at}.confidence must be one of ${AGENT_CONFIDENCES.join(', ')}`);
    is(text(f.title, 200), `${at}.title must be a non-empty string of at most 200 characters`);
    for (const k of ['scenario', 'impact', 'fix', 'verify']) is(text(f[k]), `${at}.${k} must be a non-empty string`);
    tokens(f.citations, at);
    if (f.relatedTo !== undefined) is(typeof f.relatedTo === 'string' && /^VSG-[0-9a-f]{1,32}$/.test(f.relatedTo), `${at}.relatedTo must be the id of one of VSG's own findings, for example "VSG-1a2b3c4d"`);
    if (f.alsoAffects !== undefined && is(Array.isArray(f.alsoAffects) && f.alsoAffects.length >= 1 && f.alsoAffects.length <= 20, `${at}.alsoAffects must list 1 to 20 entries, each { "item", "citation" }`)) {
      f.alsoAffects.forEach((x, j) => is(isObject(x) && text(x.item, 600) && text(x.citation, 700), `${at}.alsoAffects[${j}] must be { "item": an inventory item id, "citation": a token from "vsg cite" }`));
    }
    if (is(isObject(f.reproduction), `${at}.reproduction must be { "type": "none" } or { "type": "test", "command", "testFile" }`)) {
      const r = f.reproduction;
      if (is(['test', 'none'].includes(r.type), `${at}.reproduction.type must be "test" or "none"`) && r.type === 'test') {
        is(text(r.command, 1000), `${at}.reproduction.command must be a non-empty string when type is "test"`);
        is(text(r.testFile, 500), `${at}.reproduction.testFile must be a non-empty string when type is "test"`);
      }
    }
  });
  doc.dispositions.slice(0, MAX_DISPOSITIONS).forEach((d, i) => {
    const at = `dispositions[${i}]`;
    if (!is(isObject(d), `${at} must be an object`)) return;
    is(text(d.item, 600), `${at}.item must be an inventory item id`);
    if (!is(DISPOSITION_STATUSES.includes(d.status), `${at}.status must be one of ${DISPOSITION_STATUSES.join(', ')}`)) return;
    if (d.status === 'protected' || d.status === 'not_checkable' || d.citations !== undefined) tokens(d.citations, at, MAX_DISPOSITION_CITATIONS);
    if (d.status === 'protected') {
      is(text(d.note, 1000, 20), `${at}.note must say in 20 to 1,000 characters how the cited code protects the item`);
    } else if (d.status === 'finding' || d.status === 'has_findings') {
      is(Array.isArray(d.findings) && d.findings.length >= 1 && d.findings.length <= 20 && d.findings.every((x) => typeof x === 'string'), `${at}.findings must list the ids of 1 to 20 findings in this file`);
    } else {
      is(text(d.reason, 1000, 20), `${at}.reason must say in 20 to 1,000 characters why ${d.status === 'not_checkable' ? 'the item cannot be checked from the code' : 'the item needs no review'}`);
    }
  });
  if (doc.observations !== undefined && is(Array.isArray(doc.observations) && doc.observations.length <= MAX_OBSERVATIONS, `observations must be a list of at most ${MAX_OBSERVATIONS} entries`)) {
    doc.observations.forEach((o, i) => {
      const at = `observations[${i}]`;
      if (!is(isObject(o), `${at} must be an object`)) return;
      is(text(o.item, 600), `${at}.item must be an inventory item id`);
      is(text(o.title, 200), `${at}.title must be a non-empty string of at most 200 characters`);
      is(text(o.note, 600), `${at}.note must say it in one or two sentences (at most 600 characters)`);
      if (o.citation !== undefined) is(text(o.citation, 700), `${at}.citation must be a citation token string`);
    });
  }
  return { errors };
}

/** Kept so older callers keep working: the same check under its earlier name. */
export const validateAgentFindings = (doc) => ({ ...validateReview(doc), value: doc });
