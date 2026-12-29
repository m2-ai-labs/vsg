// Review file (schemaVersion 3; a version 2 file from 2.0.0-alpha.1 is still read): shape validation with one clear message per problem, and the example shown in the brief.
// The contract is docs/review-contract.md. This file checks shape only; evidence (citations, inventory, proof) is checked by ingest.mjs.
import { factsProblem, failing, HOLDS_TEXTS, OLD_NEEDS } from './rating.mjs';
import { DRIVES } from './proof-kind.mjs';
import { FILE_PROVENANCE, GENERAL, RULE_KINDS, RULE_TOPICS } from './rules.mjs';

export const REVIEW_SCHEMA_VERSION = 3;
/** Versions vsg report accepts. Version 2 has no challenges, unfinished, method or carried entries. */
export const READABLE_SCHEMA_VERSIONS = [2, 3];
export const AREAS = ['access-control', 'supabase', 'payments', 'webhooks-integrations', 'input-handling', 'secrets-config', 'ai-features', 'privacy-account-recovery', 'mobile-expo', 'desktop-python', 'supply-chain', 'cost-abuse'];
export const WEAKNESSES = ['missing-authentication', 'missing-ownership-check', 'missing-role-check', 'cross-tenant-access', 'mass-assignment', 'client-trusted-value',
  'missing-signature-verification', 'replay-or-duplicate-processing', 'injection', 'unsafe-output', 'secret-exposure', 'excessive-data-exposure', 'insecure-database-policy',
  'insecure-storage-policy', 'unsafe-file-handling', 'server-side-request-forgery', 'open-redirect', 'prompt-injection', 'unsafe-model-output-use', 'weak-account-recovery',
  'missing-rate-limit', 'insecure-configuration', 'business-logic-abuse', 'access-not-revoked', 'data-not-deleted', 'payment-state-not-verified', 'other'];
export const AGENT_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
// The assistant may not claim "confirmed": only VSG sets it, when a reproduction prints this run's proof token.
export const AGENT_CONFIDENCES = ['high', 'medium', 'low'];
/** "read" is what vsg review writes: the assistant opened the code, and VSG has the record of it (opened.mjs). */
export const DISPOSITION_STATUSES = ['protected', 'finding', 'has_findings', 'not_applicable', 'not_checkable', 'disputed', 'read'];
export const MAX_OBSERVATIONS = 200;
/** How many observations the report and --json show; the rest are counted. */
export const MAX_OBSERVATIONS_SHOWN = 8;
/** Only a guard against a file that is no review: a list of a real app is never cut, and a file over a limit is refused whole, with the reason. */
export const MAX_FINDINGS = 5000;
export const MAX_DISPOSITIONS = 2500;
/** How many repeats, places on VSG's list or findings of VSG's own one finding can answer for. */
export const MAX_LINKS = 1000;
/** One flaw in many places is one finding, so a finding can name many. */
export const MAX_CITATIONS = 100;
// A disposition may have to show many files (an entry-point item names them all).
export const MAX_DISPOSITION_CITATIONS = 50;

// The second look (docs/review-contract.md, section 9): what a fresh run said about a finding, or about one of VSG's own open questions.
export const CHALLENGE_OUTCOMES = ['upheld', 'refuted', 'rerated', 'unsure'];
export const MAX_CHALLENGES = 10_000;
/** What the review says about a package with a known hole: does the app's own code reach it? */
export const PACKAGE_ANSWERS = ['yes', 'no', 'cannot_tell'];
export const MAX_PACKAGES = 100;
/** Who found a problem: the reviewers of vsg review, who did not know of each other, or the part that read what they left out. */
export const FOUND_BY = ['lead', 'second', 'gap'];
export const BLIND = ['lead', 'second'];
/** How many reviewers found it without knowing of each other. */
export const agreedBy = (f) => BLIND.filter((id) => (f.foundBy ?? []).includes(id)).length;
/** What makes a finding the same one in another file: `nth` tells two problems of one kind in one place apart. */
export const identityOf = (f) => `${f.area}|${f.item}|${f.weakness}${f.nth > 1 ? `|${f.nth}` : ''}`;
/** Kept from an earlier review: "kept" for unchanged code, "needs_review" for a finding whose code changed and nobody has looked at since. */
export const CARRIED = ['kept', 'needs_review'];
const VSG_ID = /^VSG-[0-9a-f]{1,32}$/;
/**
 * What a problem is about. Without it, it is about security. A "question" is something only the owner can say: is it meant to be so?
 * "operations" is how the app is run (restarts, monitoring, backups) where nobody attacks: it never holds a release back.
 */
export const ABOUTS = ['security', 'money', 'broken', 'question', 'operations'];
/** What has to be stated about whoever uses a Critical or High problem. */
export const ATTACKER = ['who', 'before', 'gets'];
const V3_ONLY = ['challenges', 'unfinished', 'method', 'carried', 'packages', 'rules', 'notChecked', 'takenBack'];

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
    severity: 'critical',
    rating: { who: 'any_account', gets: 'others_data', much: 'everybody', often: 'unlimited' },
    confidence: 'high',
    title: 'Report download does not check that the report belongs to the caller\'s organization',
    scenario: 'Any signed-in user can request /api/reports/<id> with another organization\'s report id. The handler loads the report by id and returns it after checking only that a session exists.',
    impact: 'Any customer can read every other customer\'s reports.',
    fix: 'Load the report with the caller\'s organization id in the query (where id = $1 and org_id = $2) and return 404 when no row matches.',
    verify: 'Sign in as a user of organization B and request a report id that belongs to organization A. The response must be 404.',
    citations: ['cite1:14-22:89abcdef0123456789ab:app/api/reports/[id]/route.ts'],
    reproduction: { type: 'test', command: 'node --test test/security/report-tenancy.test.mjs', testFile: 'test/security/report-tenancy.test.mjs', drives: 'app_code', target: 'app/api/reports/[id]/route.ts' },
  }],
};

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v, max = 4000, min = 1) => typeof v === 'string' && v.trim().length >= min && v.length <= max;

/** Returns { errors: [string] }. An empty list means the file has the right shape. */
export function validateReview(doc) {
  const errors = [];
  const is = (c, m) => { if (!c) errors.push(m); return c; };
  if (!is(isObject(doc), 'the file must be a JSON object')) return { errors };
  if (doc.schemaVersion === 1) return { errors: [`schemaVersion 1 review files are from an older VSG. This version needs schemaVersion ${REVIEW_SCHEMA_VERSION} with dispositions and citation tokens: follow the brief`] };
  is(READABLE_SCHEMA_VERSIONS.includes(doc.schemaVersion), `schemaVersion must be ${REVIEW_SCHEMA_VERSION}`);
  if (doc.schemaVersion === 2) for (const k of V3_ONLY) is(doc[k] === undefined, `"${k}" needs schemaVersion ${REVIEW_SCHEMA_VERSION}`);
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
    if (is(typeof f.id === 'string' && /^F\d{1,6}$/.test(f.id), `${at}.id must be "F" followed by digits, for example "F1"`)) {
      is(!ids.has(f.id), `${at}.id "${f.id}" is used twice`);
      ids.add(f.id);
    }
    is(text(f.item, 600), `${at}.item must be an inventory item id`);
    is(AREAS.includes(f.area), `${at}.area must be one of ${AREAS.join(', ')}`);
    is(WEAKNESSES.includes(f.weakness), `${at}.weakness must be one of ${WEAKNESSES.join(', ')}`);
    is(AGENT_SEVERITIES.includes(f.severity), `${at}.severity must be one of ${AGENT_SEVERITIES.join(', ')}`);
    if (f.rating !== undefined) { const why = factsProblem(f.rating); is(!why, `${at}: ${why}`); }
    if (f.confidence === 'confirmed') errors.push(`${at}.confidence cannot be "confirmed": vsg sets that itself when your reproduction prints this run's proof token; use high, medium or low`);
    else is(AGENT_CONFIDENCES.includes(f.confidence), `${at}.confidence must be one of ${AGENT_CONFIDENCES.join(', ')}`);
    is(text(f.title, 200), `${at}.title must be a non-empty string of at most 200 characters`);
    for (const k of ['scenario', 'impact', 'fix', 'verify']) is(text(f[k]), `${at}.${k} must be a non-empty string`);
    tokens(f.citations, at);
    if (f.about !== undefined) is(ABOUTS.includes(f.about), `${at}.about must be one of ${ABOUTS.join(', ')}`);
    if (f.warning !== undefined) is(text(f.warning, 1000), `${at}.warning must say in at most 1,000 characters what a repair could break`);
    if (f.attacker !== undefined) is(isObject(f.attacker) && ATTACKER.every((k) => text(f.attacker[k], 600)), `${at}.attacker must be { "who", "before", "gets" }, each a short text`);
    if (f.noLimit !== undefined) is(text(f.noLimit, 600, 20), `${at}.noLimit must say in 20 to 600 characters how you know that nothing limits this anywhere`);
    if (f.unstated !== undefined) is(f.unstated === true, `${at}.unstated can only be true`);
    if (f.rule !== undefined) is(f.rule === GENERAL || /^[RO]\d{1,6}$/.test(f.rule), `${at}.rule must be the id of a rule ("R1", "O1") or "${GENERAL}"`);
    if (f.carried !== undefined) is(CARRIED.includes(f.carried), `${at}.carried must be one of ${CARRIED.join(', ')}`);
    if (f.nth !== undefined) is(Number.isInteger(f.nth) && f.nth >= 1 && f.nth <= MAX_FINDINGS, `${at}.nth must be a whole number from 1 to ${MAX_FINDINGS}`);
    if (f.foundBy !== undefined) is(Array.isArray(f.foundBy) && f.foundBy.length <= 4 && f.foundBy.every((x) => FOUND_BY.includes(x)), `${at}.foundBy may name ${FOUND_BY.join(', ')}`);
    if (f.relatedTo !== undefined) is(typeof f.relatedTo === 'string' && VSG_ID.test(f.relatedTo), `${at}.relatedTo must be the id of one of VSG's own findings, for example "VSG-1a2b3c4d"`);
    if (f.covers !== undefined) is(Array.isArray(f.covers) && f.covers.length <= MAX_LINKS && f.covers.every((x) => typeof x === 'string' && VSG_ID.test(x)), `${at}.covers must list at most ${MAX_LINKS} ids of VSG's own findings that are the same flaw`);
    if (f.alsoAffects !== undefined && is(Array.isArray(f.alsoAffects) && f.alsoAffects.length >= 1 && f.alsoAffects.length <= MAX_LINKS, `${at}.alsoAffects must list 1 to ${MAX_LINKS} entries, each { "item", "citation" }`)) {
      f.alsoAffects.forEach((x, j) => is(isObject(x) && text(x.item, 600) && text(x.citation, 700), `${at}.alsoAffects[${j}] must be { "item": an inventory item id, "citation": a token from "vsg cite" }`));
    }
    // repeats of this finding, folded into it by vsg review: each keeps its own place, rating, repair and test
    if (f.sameProblem !== undefined && is(Array.isArray(f.sameProblem) && f.sameProblem.length <= MAX_LINKS, `${at}.sameProblem must be a list of at most ${MAX_LINKS} entries`)) {
      f.sameProblem.forEach((x, j) => is(isObject(x) && text(x.item, 600) && text(x.title, 200) && Array.isArray(x.citations) && isObject(x.reproduction), `${at}.sameProblem[${j}] must be { "item", "title", "citations", "reproduction" }`));
    }
    if (is(isObject(f.reproduction), `${at}.reproduction must be { "type": "none" } or { "type": "test", "command", "testFile" }`)) {
      const r = f.reproduction;
      if (is(['test', 'none'].includes(r.type), `${at}.reproduction.type must be "test" or "none"`) && r.type === 'test') {
        is(text(r.command, 1000), `${at}.reproduction.command must be a non-empty string when type is "test"`);
        is(text(r.testFile, 500), `${at}.reproduction.testFile must be a non-empty string when type is "test"`);
        if (r.drives !== undefined || doc.schemaVersion !== 2) is(DRIVES.includes(r.drives), `${at}.reproduction.drives must be one of ${DRIVES.join(', ')}`);
        if (r.target !== undefined) is(text(r.target, 500), `${at}.reproduction.target must be the file of the app the test runs`);
      } else {
        if (r.needs !== undefined) is(r.needs === 'database', `${at}.reproduction.needs can only be "database"`);
        if (r.why !== undefined) is(text(r.why, 600), `${at}.reproduction.why must say in at most 600 characters why there is no test`);
      }
    }
  });
  doc.dispositions.slice(0, MAX_DISPOSITIONS).forEach((d, i) => {
    const at = `dispositions[${i}]`;
    if (!is(isObject(d), `${at} must be an object`)) return;
    is(text(d.item, 600), `${at}.item must be an inventory item id`);
    if (!is(DISPOSITION_STATUSES.includes(d.status), `${at}.status must be one of ${DISPOSITION_STATUSES.join(', ')}`)) return;
    if (d.status === 'protected' || d.status === 'not_checkable' || d.status === 'disputed' || d.citations !== undefined) tokens(d.citations, at, MAX_DISPOSITION_CITATIONS);
    if (d.status === 'read') {
      if (d.findings !== undefined) is(Array.isArray(d.findings) && d.findings.length <= MAX_FINDINGS && d.findings.every((x) => typeof x === 'string'), `${at}.findings must list at most ${MAX_FINDINGS} ids of findings in this file`);
    } else if (d.status === 'protected') {
      is(text(d.note, 1000, 20), `${at}.note must say in 20 to 1,000 characters how the cited code protects the item`);
    } else if (d.status === 'finding' || d.status === 'has_findings') {
      is(Array.isArray(d.findings) && d.findings.length >= 1 && d.findings.length <= MAX_FINDINGS && d.findings.every((x) => typeof x === 'string'), `${at}.findings must list the ids of 1 to ${MAX_FINDINGS} findings in this file`);
    } else {
      is(text(d.reason, 1000, 20), `${at}.reason must say in 20 to 1,000 characters why ${{ not_checkable: 'the item cannot be checked from the code', disputed: 'what speaks for the problem and what speaks against it' }[d.status] ?? 'the item needs no review'}`);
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
  const list = (key, max, each) => {
    if (doc[key] === undefined || !is(Array.isArray(doc[key]) && doc[key].length <= max, `${key} must be a list of at most ${max} entries`)) return;
    doc[key].forEach((x, i) => { if (is(isObject(x), `${key}[${i}] must be an object`)) each(x, `${key}[${i}]`); });
  };
  list('challenges', MAX_CHALLENGES, (c, at) => {
    is(typeof c.target === 'string' && (/^F\d{1,6}$/.test(c.target) || VSG_ID.test(c.target)), `${at}.target must be the id of a finding in this file ("F1") or of one of VSG's own ("VSG-1a2b3c4d")`);
    if (!is(CHALLENGE_OUTCOMES.includes(c.outcome), `${at}.outcome must be one of ${CHALLENGE_OUTCOMES.join(', ')}`)) return;
    is(text(c.reason, 1000, 20), `${at}.reason must say in 20 to 1,000 characters what the code shows`);
    if (c.outcome === 'rerated') is(AGENT_SEVERITIES.includes(c.severity), `${at}.severity must be the new rating: one of ${AGENT_SEVERITIES.join(', ')}`);
    if (c.rating !== undefined) { const why = factsProblem(c.rating); is(!why, `${at}: ${why}`); }
    if (c.proof !== undefined) is(c.proof === 'stand_in' && text(c.proofReason, 1000, 20), `${at}.proof can only be "stand_in", with a "proofReason" of 20 to 1,000 characters`);
    if (c.fix !== undefined) is(text(c.fix, 4000, 20) && c.outcome !== 'refuted', `${at}.fix must be a better repair in 20 to 4,000 characters, for a finding that stays`);
    if (c.onPurpose !== undefined) is(c.onPurpose === true && c.outcome === 'refuted' && c.target?.startsWith?.('VSG-'), `${at}.onPurpose can only be true, for one of VSG's own findings with the outcome "refuted"`);
    if (c.notProblem !== undefined) is(c.notProblem === true && c.outcome === 'refuted' && c.target?.startsWith?.('VSG-'), `${at}.notProblem can only be true, for one of VSG's own findings with the outcome "refuted"`);
    if (c.intended !== undefined) is(c.intended === true && c.outcome === 'rerated', `${at}.intended can only be true, with the outcome "rerated"`);
    if (c.needs !== undefined) is(OLD_NEEDS.includes(c.needs), `${at}.needs must be one of ${OLD_NEEDS.join(', ')}`);
    if (c.holds !== undefined) {
      is(isObject(c.holds) && failing(c.holds) !== null, `${at}.holds must answer reachable, steps, beyond and harm, each with yes, no or cannot_tell (beyond also intended)`);
      for (const k of HOLDS_TEXTS) is(c.holds?.[k] === undefined || text(c.holds[k], 1500), `${at}.holds.${k} must be a text of at most 1,500 characters`);
      if (c.outcome !== 'refuted' && c.citations === undefined) tokens(c.citations, at);
    }
    if (c.attacker !== undefined) is(isObject(c.attacker) && ATTACKER.every((k) => text(c.attacker[k], 600)), `${at}.attacker must be { "who", "before", "gets" }, each a short text`);
    if (c.unstated !== undefined) is(c.unstated === true, `${at}.unstated can only be true`);
    if (c.outcome === 'refuted' || c.citations !== undefined) tokens(c.citations, at);
  });
  list('packages', MAX_PACKAGES, (p, at) => {
    is(typeof p.target === 'string' && VSG_ID.test(p.target), `${at}.target must be the id of one of VSG's own findings about a package`);
    if (!is(PACKAGE_ANSWERS.includes(p.answer), `${at}.answer must be one of ${PACKAGE_ANSWERS.join(', ')}`)) return;
    is(text(p.reason, 1000, 20), `${at}.reason must say in 20 to 1,000 characters what the code shows`);
    if (p.answer !== 'cannot_tell' || p.citations !== undefined) tokens(p.citations, at);
  });
  const ruleIds = new Set();
  list('rules', MAX_FINDINGS, (r, at) => {
    if (is(typeof r.id === 'string' && /^R\d{1,6}$/.test(r.id), `${at}.id must be "R" followed by digits, for example "R1"`)) { is(!ruleIds.has(r.id), `${at}.id "${r.id}" is used twice`); ruleIds.add(r.id); }
    is(text(r.statement, 400), `${at}.statement must say the rule in one sentence of at most 400 characters`);
    is(RULE_TOPICS.includes(r.topic), `${at}.topic must be one of ${RULE_TOPICS.join(', ')}`);
    is(RULE_KINDS.includes(r.kind), `${at}.kind must be one of ${RULE_KINDS.join(', ')}`);
    if (r.provenance === 'owner_recorded') errors.push(`${at}.provenance cannot be "owner_recorded": only the owner's own answers can be, and VSG reads those from the owner's file; use ${FILE_PROVENANCE.join(', ')}`);
    else is(FILE_PROVENANCE.includes(r.provenance), `${at}.provenance must be one of ${FILE_PROVENANCE.join(', ')}`);
    if (r.provenance === 'documented' || r.citations !== undefined) tokens(r.citations, at);
    if (r.question !== undefined) is(text(r.question, 400), `${at}.question must be at most 400 characters`);
  });
  list('unfinished', 200, (u, at) => is(text(u.pass, 100) && text(u.title, 200) && text(u.reason, 2000), `${at} must be { "pass", "title", "reason" }`));
  if (doc.takenBack !== undefined) is(Array.isArray(doc.takenBack) && doc.takenBack.length <= MAX_FINDINGS && doc.takenBack.every((x) => text(x, 1000)), `takenBack must be a list of at most ${MAX_FINDINGS} short texts`);
  if (doc.notChecked !== undefined) is(Array.isArray(doc.notChecked) && doc.notChecked.length <= MAX_FINDINGS && doc.notChecked.every((x) => text(x, 500)), `notChecked must be a list of at most ${MAX_FINDINGS} short texts`);
  if (doc.method !== undefined) is(isObject(doc.method), 'method must be an object');
  if (doc.carried !== undefined) is(isObject(doc.carried), 'carried must be an object');
  return { errors };
}

/** Kept so older callers keep working: the same check under its earlier name. */
export const validateAgentFindings = (doc) => ({ ...validateReview(doc), value: doc });
