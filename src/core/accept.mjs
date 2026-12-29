// Acceptances (vsg.accept.json), product config (vsg.config.json), and the human-review listing against a base ref.
import fs from 'node:fs';
import path from 'node:path';
import { resolveBase } from './base-ref.mjs';
import { UsageError } from './errors.mjs';
import { cleanLine } from './findings.mjs';
import { gitText } from './git.mjs';
import { decodeText, stripBom } from './scope.mjs';

const DAY = 24 * 60 * 60 * 1000;
const dateMs = (s, endOfDay = false) => {
  if (typeof s !== 'string') return NaN;
  return Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(s) ? `${s}T${endOfDay ? '23:59:59' : '00:00:00'}Z` : s);
};

function readJson(file, label) {
  let text;
  try { text = decodeText(fs.readFileSync(file)) ?? '\0'; } catch { return undefined; }
  try { return JSON.parse(text); } catch (e) { throw new UsageError(`${label} is not valid JSON (${cleanLine(e.message)}). Fix it and rerun.`); }
}

// A risk is accepted by a person. VSG cannot know who wrote a record, so this is only a courtesy guard: it turns away a value that
// is, as a whole, the name of a tool or a placeholder. A fuller name that merely contains such a word ("Claude Monet") is accepted.
const TOOL_NAMES = new Set(['assistant', 'ai', 'agent', 'bot', 'claude', 'claudecode', 'opus', 'sonnet', 'haiku', 'fable', 'chatgpt', 'gpt', 'openai', 'codex', 'copilot', 'cursor', 'gemini', 'windsurf', 'devin', 'dependabot', 'renovate', 'vsg', 'me', 'self', 'owner', 'user', 'admin', 'none', 'na', 'tbd',
  'aiassistant', 'aiagent', 'aider', 'anthropic', 'llm', 'automation', 'automated']);
/** True when the whole value is a tool or placeholder name, however it is spaced or versioned. */
export function isToolName(value) {
  const plain = String(value).normalize('NFKC').toLowerCase().replace(/\p{Cf}/gu, '').replace(/\[bot\]/g, '').replace(/[\s._\-\u2010-\u2015/()[\]]+/g, '');
  const bare = plain.replace(/(?:v?\d+o?)+$/, '');
  return TOOL_NAMES.has(plain) || TOOL_NAMES.has(bare) || bare === '';
}
const MIN_REASON = 15;

/** Checks one acceptance entry. Returns an error string, or null when it is well formed. A day of clock skew is allowed for approvedAt. */
export function acceptanceProblem(a, now = Date.now()) {
  if (!a || typeof a !== 'object') return 'not an object';
  if (!/^[0-9a-f]{64}$/.test(a.fingerprint ?? '')) return 'fingerprint must be 64 hex characters';
  for (const k of ['reason', 'approvedBy']) if (typeof a[k] !== 'string' || !a[k].trim()) return `${k} is required`;
  if (isToolName(a.approvedBy)) return 'approvedBy is the name of a tool or a placeholder; write the name of the person who accepts the finding';
  if (a.reason.trim().length < MIN_REASON) return `reason must say why, in at least ${MIN_REASON} characters`;
  const approved = dateMs(a.approvedAt);
  const expires = dateMs(a.expires, true);
  if (Number.isNaN(approved)) return 'approvedAt must be a date';
  if (Number.isNaN(expires)) return 'expires is required and must be a date';
  if (approved > now + DAY) return 'approvedAt is in the future';
  if (expires <= approved) return 'expires must be after approvedAt';
  if (expires - approved > 90 * DAY + DAY) return 'expires must be within 90 days of approvedAt';
  return null;
}

/** Loads vsg.accept.json (an array, or { acceptances: [...] }). Returns { valid, invalid }. Invalid or expired entries suppress nothing. */
export function loadAcceptances(repo, { now = Date.now() } = {}) {
  const data = readJson(path.join(repo, 'vsg.accept.json'), 'vsg.accept.json');
  const list = Array.isArray(data) ? data : data?.acceptances ?? [];
  if (data !== undefined && !Array.isArray(list)) throw new UsageError('vsg.accept.json must be an array or { "acceptances": [] }.');
  const valid = [];
  const invalid = [];
  for (const a of list) {
    const problem = acceptanceProblem(a, now);
    if (problem) { invalid.push({ entry: a, problem }); continue; }
    valid.push({ ...a, expired: dateMs(a.expires, true) < now });
  }
  return { valid, invalid };
}

/** Marks findings accepted (valid, unexpired entry) or expired-acceptance. Everything else is left open. */
export function applyAcceptances(findings, { valid }) {
  for (const f of findings) {
    const ids = new Set([f.fingerprint, ...(f.alsoFingerprints ?? [])]);
    const mine = valid.filter((a) => ids.has(a.fingerprint));
    const live = mine.find((a) => !a.expired);
    if (live) { f.status = 'accepted'; f.acceptedBy = cleanLine(live.approvedBy); }
    else if (mine.length) f.status = 'expired-acceptance';
  }
  return findings;
}

const strArray = (v, name) => {
  if (v === undefined) return [];
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) throw new UsageError(`vsg.config.json: ${name} must be an array of strings.`);
  return v;
};

/** authHelpers: function names the code check accepts as a caller check. They go into a regex, so only plain identifiers are allowed. */
const authHelperNames = (v) => {
  const names = strArray(v, 'authHelpers');
  const bad = names.find((n) => !/^[A-Za-z_$][\w$]*$/.test(n));
  if (bad !== undefined) throw new UsageError(`vsg.config.json: authHelpers entries must be plain function names (letters, digits, _ or $), not "${cleanLine(bad)}".`);
  return names;
};

/** Loads and validates vsg.config.json (optional). */
export function loadConfig(repo) {
  const data = readJson(path.join(repo, 'vsg.config.json'), 'vsg.config.json') ?? {};
  if (typeof data !== 'object' || Array.isArray(data)) throw new UsageError('vsg.config.json must be a JSON object.');
  const remove = data.requiredChecks?.remove ?? [];
  if (!Array.isArray(remove) || remove.some((r) => typeof r?.check !== 'string' || typeof r?.reason !== 'string' || !r.reason.trim())) {
    throw new UsageError('vsg.config.json: requiredChecks.remove entries need { "check", "reason" } with a reason.');
  }
  if (data.baseRef !== undefined && typeof data.baseRef !== 'string') throw new UsageError('vsg.config.json: baseRef must be a string.');
  return {
    baseRef: data.baseRef ?? null,
    urls: strArray(data.urls, 'urls'),
    supabase: { projectRef: data.supabase?.projectRef ?? null },
    publicTables: strArray(data.publicTables, 'publicTables'),
    authHelpers: authHelperNames(data.authHelpers),
    artifacts: strArray(data.artifacts, 'artifacts'),
    licenseAllow: strArray(data.licenseAllow, 'licenseAllow'),
    generatedFiles: strArray(data.generatedFiles, 'generatedFiles'),
    agentReview: { command: data.agentReview?.command ?? null },
    mobile: { apk: typeof data.mobile?.apk === 'string' && data.mobile.apk ? data.mobile.apk : null },
    requiredChecks: { remove },
  };
}

const git = (repo, args) => gitText(repo, args, { timeout: 20_000 });

/** The base commit (a SHA): --base flag, then config.baseRef, then the merge-base with the remote default branch (see base-ref.mjs). Null when git can't tell. */
export function resolveBaseRef(repo, opts = {}) {
  return resolveBase(repo, opts).sha;
}

const parseJson = (text) => { try { return JSON.parse(stripBom(text)); } catch { return undefined; } };

/** Lists acceptance and policy changes against the base ref for human review. `why` says why there is no base (see resolveBase). Returns [string]. */
export function reviewItems(repo, baseRef, why) {
  if (!baseRef) {
    // With nothing to compare against, only a file that is there can hold something the owner should look at.
    const present = ['vsg.accept.json', 'vsg.config.json', 'vsg.rules.json'].filter((file) => fs.existsSync(path.join(repo, file)));
    if (!present.length) return [];
    return [`No base ref is available (${why ?? 'no git history or remote default branch'}), so acceptance and policy changes could not be compared. Review ${present.join(' and ')} by hand.`];
  }
  const items = [];
  const baseOf = (file) => { const t = git(repo, ['show', `${baseRef}:./${file}`]); return t === null ? undefined : parseJson(t); };
  const nowOf = (file) => parseJson((() => { try { return decodeText(fs.readFileSync(path.join(repo, file))) ?? 'undefined'; } catch { return 'undefined'; } })());

  const accList = (d) => (Array.isArray(d) ? d : d?.acceptances ?? []);
  const before = new Map(accList(baseOf('vsg.accept.json')).map((a) => [a?.fingerprint, a]));
  const after = new Map(accList(nowOf('vsg.accept.json')).map((a) => [a?.fingerprint, a]));
  for (const [fp, a] of after) {
    const short = String(fp).slice(0, 12);
    if (!before.has(fp)) items.push(`Acceptance added for ${short}: ${a.reason ?? '(no reason)'} (approved by ${a.approvedBy ?? 'nobody'}, expires ${a.expires ?? 'never'}).`);
    else if (JSON.stringify(before.get(fp)) !== JSON.stringify(a)) items.push(`Acceptance changed for ${short}: now expires ${a.expires ?? 'never'}, approved by ${a.approvedBy ?? 'nobody'}.`);
  }
  for (const fp of before.keys()) if (!after.has(fp)) items.push(`Acceptance removed for ${String(fp).slice(0, 12)}.`);

  // an answer in the owner's rules can close a finding, so each new or changed one is listed
  const ruleList = (d) => (Array.isArray(d?.rules) ? d.rules : []).filter((r) => r && typeof r === 'object');
  const saidOf = (r) => `"${cleanLine(String(r.asked ?? ''))}": ${cleanLine(String(r.answer ?? 'no answer'))}${r.answer === 'changed' ? ` ("${cleanLine(String(r.rule ?? ''))}")` : ''}`;
  const ruled = new Set(ruleList(baseOf('vsg.rules.json')).map(saidOf));
  for (const r of ruleList(nowOf('vsg.rules.json'))) if (!ruled.has(saidOf(r))) items.push(`Owner's rule added or changed in vsg.rules.json: ${saidOf(r)}.`);

  const b = baseOf('vsg.config.json') ?? {};
  const n = nowOf('vsg.config.json') ?? {};
  const diff = (label, was, is) => {
    const w = new Set(was.map((x) => JSON.stringify(x)));
    const i = new Set(is.map((x) => JSON.stringify(x)));
    for (const x of i) if (!w.has(x)) items.push(`${label} added: ${x}`);
    for (const x of w) if (!i.has(x)) items.push(`${label} removed: ${x}`);
  };
  diff('publicTables entry', b.publicTables ?? [], n.publicTables ?? []);
  diff('authHelpers entry', b.authHelpers ?? [], n.authHelpers ?? []);
  diff('generatedFiles entry', b.generatedFiles ?? [], n.generatedFiles ?? []);
  diff('requiredChecks.remove entry', b.requiredChecks?.remove ?? [], n.requiredChecks?.remove ?? []);
  return items;
}
