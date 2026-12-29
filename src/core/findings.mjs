// Findings model: schema, fingerprint, dedupe and redaction.
import crypto from 'node:crypto';
import { owaspForCwes } from './sarif.mjs';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const CONFIDENCES = ['confirmed', 'high', 'medium', 'low'];
export const CATEGORIES = [
  'secret', 'secret-history', 'malicious-package', 'dependency-vuln', 'dependency-change', 'code',
  'supabase', 'workflow', 'agent-surface', 'malware', 'replay', 'live', 'release', 'agent-finding',
  'iac', 'posture', 'license', 'config', 'other',
];
export const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
/** Higher number is worse. */
export const severityRank = (s) => SEVERITIES.length - SEVERITIES.indexOf(s);
const confidenceRank = (c) => CONFIDENCES.length - CONFIDENCES.indexOf(c);

/** Redaction (spec): first 4 characters, the length, and an 8-character SHA-256 prefix. Values of 8 or fewer characters show no prefix. */
export function redact(value) {
  const s = String(value);
  const prefix = s.length > 8 ? s.slice(0, 4) : '';
  return `${prefix}[redacted len=${s.length} sha256=${sha256(s).slice(0, 8)}]`;
}

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];
// header and assignment forms: the value is the secret, the name stays readable
const VALUE_PATTERNS = [
  /\b(Bearer|Basic)\s+([A-Za-z0-9._~+\/=-]{12,})/gi,
  /\b(Set-Cookie|Cookie|Authorization|X-Api-Key)(\s*[:=]\s*)([^\r\n]{8,})/gi,
  /\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[A-Za-z0-9_.-]*)(\s*[:=]\s*["']?)([^\s"',;}]{8,})/gi,
];

// A method call written without quotes, such as `password: z.string()` in a check's advice, is code and not a value.
const CODE_CALL = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+\(\)[).\]]*$/;

/** Removes secrets from free text: known values first, then well-known token shapes and secret-named assignments. */
export function scrubText(text, secrets = []) {
  let out = String(text ?? '');
  for (const s of secrets) if (s && String(s).length >= 8) out = out.split(String(s)).join(redact(s));
  for (const re of SECRET_PATTERNS) out = out.replace(re, (m) => redact(m));
  out = out.replace(VALUE_PATTERNS[0], (_m, scheme, v) => `${scheme} ${redact(v)}`);
  out = out.replace(VALUE_PATTERNS[1], (_m, name, sep, v) => (v.includes('[redacted') ? _m : `${name}${sep}${redact(v)}`));
  out = out.replace(VALUE_PATTERNS[2], (_m, name, sep, v) => (v.includes('[redacted') || (!/["']$/.test(sep) && CODE_CALL.test(v)) ? _m : `${name}${sep}${redact(v)}`));
  return out.replace(URL_PATTERN, (u) => scrubUrl(u));
}

// Query and fragment values whose names look like credentials, and userinfo, never reach a finding or its fingerprint.
const SECRET_PARAM = /token|key|secret|sig|auth|password|passwd|code|session|credential|jwt/i;
const URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
const redactParams = (part) => part.split('&').map((kv) => {
  const i = kv.indexOf('=');
  if (i < 0) return kv;
  let name = kv.slice(0, i);
  try { name = decodeURIComponent(name); } catch { /* keep the raw name */ }
  return SECRET_PARAM.test(name) ? `${kv.slice(0, i)}=REDACTED` : kv;
}).join('&');

/** Makes a URL safe to store: drops userinfo, redacts secret-looking query and fragment values, then scrubs token shapes. The rest is left byte for byte. */
export function scrubUrl(url) {
  let s = String(url).replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#]*@/i, '$1');
  const hashAt = s.indexOf('#');
  let hash = hashAt < 0 ? '' : s.slice(hashAt + 1);
  if (hashAt >= 0) s = s.slice(0, hashAt);
  const queryAt = s.indexOf('?');
  const query = queryAt < 0 ? null : s.slice(queryAt + 1);
  if (queryAt >= 0) s = s.slice(0, queryAt);
  if (query !== null) s += `?${redactParams(query)}`;
  if (hashAt >= 0) hash = hash.includes('=') ? redactParams(hash) : hash;
  // token shapes only: scrubText's assignment patterns would swallow the rest of a query string
  let out = hashAt >= 0 ? `${s}#${hash}` : s;
  for (const re of SECRET_PATTERNS) out = out.replace(re, (m) => redact(m));
  return out;
}

// Text taken from a project (table names, action names, file names, setting names) is printed to the terminal and written into the
// report and the repair brief. Control characters in it could move the cursor, hide lines or start a new section, so they never get there.
// C0 and C1 controls, line and paragraph separators, and characters that cannot be seen: direction marks and overrides, zero-width
// characters and Unicode tag characters (invisible text that a language model still reads).
const HIDDEN = '\\u007f-\\u009f\\u00ad\\u034f\\u061c\\u180e\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff\\u{e0000}-\\u{e007f}';
const CONTROLS = new RegExp(`[\\u0000-\\u001f${HIDDEN}]+`, 'gu');
const CONTROLS_BUT_NEWLINE = new RegExp(`[\\u0000-\\u0009\\u000b-\\u001f${HIDDEN}]+`, 'gu');
// What would start a heading, quote, code block or underlined heading at the beginning of a markdown line, and what starts a list item.
const BLOCK_MARK = /^(\s*)(?=#{1,6}(?:\s|$)|>|```|~~~|(?:=+|-+)\s*$)/;
const LIST_MARK = /^(\s*)(?=[-+*]\s)/;
const NUMBERED = /^(\s*\d+)(?=[.)]\s)/;

/** For a value that belongs on one line: every control character, including line breaks and tabs, becomes a space. */
export const cleanLine = (value) => String(value ?? '').replace(CONTROLS, ' ');

/**
 * For text that may have several lines: keeps line breaks only, and no later line may start a heading, quote or code block. With
 * `lists: false` no later line may start a list item either (evidence keeps its own lists; the report prints it on one line).
 */
export const cleanText = (value, { lists = true } = {}) => String(value ?? '').replace(/\r\n?/g, '\n').replace(CONTROLS_BUT_NEWLINE, ' ')
  .split('\n').map((line, i) => {
    if (i === 0) return line;
    const safe = line.replace(BLOCK_MARK, '$1\\');
    return lists ? safe : safe.replace(LIST_MARK, '$1\\').replace(NUMBERED, '$1\\');
  }).join('\n');

const cleanDeep = (value) => (typeof value === 'string' ? cleanLine(value) : Array.isArray(value) ? value.map(cleanDeep)
  : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cleanDeep(v)])) : value);

const posix = (p) => String(p).replace(/\\/g, '/').replace(/^\.\//, '');

const fingerprintFrom = (parts) => sha256(parts.join('\u0000'));
/** The fingerprint of a review finding that was folded into another one, so that a later run still recognises it. */
export const repeatFingerprint = (key, file) => fingerprintFrom(['agent-finding', cleanLine(key), file, '', '', '', '']);

/** Builds a schema-shaped finding from an adapter's raw finding. Throws on an invalid one. */
export const EVIDENCE_TYPES = ['fast-check', 'assistant-review', 'live-test'];

/**
 * A check writes names from the project (an export, a table, a file) into its fix and evidence text. A name can hold a line break, which
 * would let it start a line of its own there, so every such name is put back on one line. VSG's own line breaks are left alone.
 */
function joinNames(text, raw) {
  const subject = String(raw.subject ?? '');
  const names = [raw.location?.file, subject, ...[':', '#', '/', '.'].map((mark) => subject.slice(subject.indexOf(mark) + 1)), subject.slice(subject.lastIndexOf('#') + 1)];
  let out = String(text ?? '');
  for (const name of names) if (name && /[\r\n\u2028\u2029]/.test(name)) out = out.split(String(name)).join(cleanLine(name));
  return out;
}

export function makeFinding(raw, checkId) {
  const loc = raw.location ?? {};
  // what an assistant wrote is never VSG's own layout: it stays on one line
  const outsideText = checkId === 'agent-review';
  const location = {};
  if (loc.file !== undefined) location.file = cleanLine(posix(loc.file));
  for (const k of ['line', 'package', 'version', 'ecosystem']) if (loc[k] !== undefined) location[k] = cleanDeep(loc[k]);
  if (loc.url !== undefined) location.url = cleanLine(scrubUrl(loc.url));
  const title = typeof raw.title === 'string' ? cleanLine(scrubText(raw.title)) : raw.title;
  const key = cleanLine(raw.key ?? raw.ruleId ?? title); // fingerprints come from the scrubbed values, so a rotated secret does not change them
  // fingerprintFile lets a finding that is not tied to one file (a review area question) keep its id when the cited file changes.
  const fingerprint = fingerprintFrom([raw.category, key, typeof raw.fingerprintFile === 'string' ? raw.fingerprintFile : location.file ?? '', location.package ?? '', location.version ?? '',
    location.ecosystem ?? '', location.url ?? '']);
  // The same problem wherever it sits: used to recognize a finding that moved to another file (retest comparison).
  // A subject names its file (action:<file>#<name>), so the file part is left out here: the same action in another file is the same problem.
  const movable = typeof raw.subject === 'string' && raw.subject.includes('#') ? cleanLine(`${raw.ruleId ?? ''}:${raw.subject.replace(/^([A-Za-z-]+:)[^#]*#/, '$1#')}`) : key;
  const identity = sha256([raw.category, movable, location.package ?? '', location.version ?? '', location.ecosystem ?? ''].join('\u0000'));
  const cwes = cleanDeep([].concat(raw.cwe ?? []));
  const owasp = [...new Set([...cleanDeep(raw.owasp ?? []), ...owaspForCwes(cwes)])];
  const finding = {
    id: `VSG-${fingerprint.slice(0, 8)}`,
    fingerprint,
    identity,
    check: checkId,
    sources: cleanDeep(raw.sources ?? [{ tool: raw.tool ?? checkId, ruleId: raw.ruleId ?? null }]),
    // what the rule judged (see docs/check-contract.md), when the check names it
    ...(typeof raw.subject === 'string' ? { subject: cleanLine(raw.subject) } : {}),
    ...(raw.fixedWhenGone === true ? { fixedWhenGone: true } : {}),
    // what the retest says when this finding's subject is gone (a check's own sentence, cleaned like its other text)
    ...(typeof raw.goneNote === 'string' && raw.goneNote ? { goneNote: scrubText(raw.goneNote).slice(0, 400) } : {}),
    // Dependency findings: whether the package ships to users, is named in the project's own manifest, and which version fixes it.
    ...(raw.devOnly === true ? { devOnly: true } : {}), ...(raw.direct === true ? { direct: true } : {}),
    ...(raw.fixAvailable === true ? { fixAvailable: true } : {}), ...(typeof raw.fixedVersion === 'string' ? { fixedVersion: cleanLine(raw.fixedVersion).slice(0, 100) } : {}),
    category: raw.category,
    severity: raw.severity,
    confidence: raw.confidence ?? 'medium',
    title,
    description: cleanLine(scrubText(raw.description ?? '')),
    location,
    evidence: cleanText(scrubText(joinNames(raw.evidence, raw))),
    refs: cleanDeep(raw.refs ?? []),
    fix: outsideText ? cleanLine(scrubText(raw.fix ?? '')) : cleanText(scrubText(joinNames(raw.fix, raw)), { lists: false }),
    // Five-part form (what, where, why it matters, how to fix, how to verify): impact is the why, verify is the confirmation step.
    impact: cleanLine(scrubText(raw.impact ?? '')),
    verify: cleanLine(scrubText(raw.verify ?? '')),
    // true when the check saw something it could not decide either way. Reported as "could not verify"; never blocks.
    unverified: raw.unverified === true,
    // what would let VSG verify it, in the check's own words, when that is not the fix
    ...(typeof raw.unlock === 'string' && raw.unlock ? { unlock: cleanLine(scrubText(raw.unlock)).slice(0, 500) } : {}),
    // true when the file's presence is itself the problem (a served or committed secrets file), so removing it is the fix.
    subjectIsFile: raw.subjectIsFile === true,
    // Where the evidence came from: a check VSG ran itself, the assistant's review (VSG checked only that the cited lines exist) or a test against the live site.
    evidenceType: EVIDENCE_TYPES.includes(raw.evidenceType) ? raw.evidenceType : String(checkId).startsWith('live') ? 'live-test' : 'fast-check',
    // Review findings only: the inventory item, weakness class, citation tokens and reproduction state.
    ...(raw.review ? { review: cleanDeep(raw.review) } : {}),
    // Fingerprints of repeats folded into this finding. The comparison reads them; an acceptance does not, so accepting one never hides another.
    ...(raw.absorbedFingerprints?.length ? { absorbedFingerprints: raw.absorbedFingerprints } : {}),
    exploited: { kev: raw.exploited?.kev ?? false, epss: raw.exploited?.epss ?? null },
    // Dependency findings only. A later review step sets this on a High hole after showing that the running app reaches the
    // vulnerable code; the gate then blocks it (gate.mjs, dependency-vuln). Nothing in VSG's own checks sets it.
    ...(raw.reachConfirmed === true ? { reachConfirmed: true } : {}),
    owasp,
    blocking: false,
    blockReason: '',
    status: 'open',
    isNew: null,
  };
  const errors = validateFinding(finding);
  if (errors.length) throw new Error(`invalid finding "${raw.title ?? '?'}": ${errors.join('; ')}`);
  return finding;
}

export function validateFinding(f) {
  const errors = [];
  const need = (c, m) => { if (!c) errors.push(m); };
  need(/^VSG-[0-9a-f]{8}$/.test(f?.id ?? ''), 'id');
  need(/^[0-9a-f]{64}$/.test(f?.fingerprint ?? ''), 'fingerprint');
  need(typeof f?.check === 'string' && f.check, 'check');
  need(Array.isArray(f?.sources) && f.sources.length > 0, 'sources');
  need(CATEGORIES.includes(f?.category), `category "${f?.category}"`);
  need(SEVERITIES.includes(f?.severity), `severity "${f?.severity}"`);
  need(CONFIDENCES.includes(f?.confidence), `confidence "${f?.confidence}"`);
  need(typeof f?.title === 'string' && f.title, 'title');
  need(typeof f?.description === 'string', 'description');
  need(f?.location && typeof f.location === 'object', 'location');
  need(typeof f?.evidence === 'string', 'evidence');
  need(Array.isArray(f?.refs), 'refs');
  need(typeof f?.fix === 'string', 'fix');
  need(f?.impact === undefined || typeof f.impact === 'string', 'impact');
  need(f?.verify === undefined || typeof f.verify === 'string', 'verify');
  need(f?.unverified === undefined || typeof f.unverified === 'boolean', 'unverified');
  need(f?.evidenceType === undefined || EVIDENCE_TYPES.includes(f.evidenceType), 'evidenceType');
  need(typeof f?.exploited?.kev === 'boolean', 'exploited.kev');
  need(Array.isArray(f?.owasp), 'owasp');
  need(typeof f?.blocking === 'boolean', 'blocking');
  need(['open', 'accepted', 'expired-acceptance'].includes(f?.status), 'status');
  return errors;
}

/** One issue reported by several tools becomes one finding with every source. Deterministic regardless of input order. */
export function dedupe(findings) {
  const groups = new Map();
  for (const f of findings) {
    if (!groups.has(f.fingerprint)) groups.set(f.fingerprint, []);
    groups.get(f.fingerprint).push(f);
  }
  const out = [];
  for (const group of groups.values()) {
    group.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.check.localeCompare(b.check));
    const merged = structuredClone(group[0]);
    const seen = new Set();
    merged.sources = [];
    for (const g of group) {
      for (const s of g.sources) {
        const k = `${s.tool}\u0000${s.ruleId}`;
        if (!seen.has(k)) { seen.add(k); merged.sources.push(s); }
      }
      if (confidenceRank(g.confidence) > confidenceRank(merged.confidence)) merged.confidence = g.confidence;
      merged.refs = [...new Set([...merged.refs, ...g.refs])];
      merged.owasp = [...new Set([...merged.owasp, ...g.owasp])];
      merged.exploited.kev ||= g.exploited.kev;
      if (g.exploited.epss != null && (merged.exploited.epss == null || g.exploited.epss > merged.exploited.epss)) merged.exploited.epss = g.exploited.epss;
      if (!merged.fix && g.fix) merged.fix = g.fix;
      if (!merged.impact && g.impact) merged.impact = g.impact;
      if (!merged.verify && g.verify) merged.verify = g.verify;
      // one source that could decide outranks one that could not
      if (g.unverified === false) merged.unverified = false;
    }
    merged.sources.sort((a, b) => `${a.tool}${a.ruleId}`.localeCompare(`${b.tool}${b.ruleId}`));
    out.push(merged);
  }
  return sortFindings(mergeDependencyTwins(out));
}

const DEPENDENCY = new Set(['dependency-vuln', 'malicious-package']);
const versionParts = (v) => String(v).replace(/^v/i, '').split(/[.\-+_]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0));
const higherVersion = (a, b) => {
  const [x, y] = [versionParts(a), versionParts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0) ? a : b;
  return a;
};

/**
 * Two dependency checks can report the same installed package version (deps-advisories, and deps-vuln with --extended). That is one
 * problem, so it is one finding with one fix. The deps-advisories finding leads, so that it keeps the same id with and without
 * --extended; the other ids stay on it as `alsoFingerprints`, so that an earlier run or an acceptance that used one still matches.
 */
function mergeDependencyTwins(findings) {
  const groups = new Map();
  const out = [];
  for (const f of findings) {
    const { ecosystem = '', package: name, version } = f.location ?? {};
    if (!DEPENDENCY.has(f.category) || f.unverified === true || !name || !version) { out.push(f); continue; }
    const key = [ecosystem.toLowerCase(), ecosystem === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name, version].join('\u0000');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  const lead = (f) => [f.category === 'malicious-package' ? 0 : 1, f.check === 'deps-advisories' ? 0 : 1, -severityRank(f.severity)];
  const order = (a, b) => { const [x, y] = [lead(a), lead(b)]; return x[0] - y[0] || x[1] - y[1] || x[2] - y[2] || a.fingerprint.localeCompare(b.fingerprint); };
  for (const group of groups.values()) {
    if (group.length === 1) { out.push(group[0]); continue; }
    group.sort(order);
    const merged = structuredClone(group[0]);
    for (const g of group.slice(1)) {
      if (severityRank(g.severity) > severityRank(merged.severity)) merged.severity = g.severity;
      merged.sources.push(...g.sources.filter((s) => !merged.sources.some((m) => m.tool === s.tool && m.ruleId === s.ruleId)));
      merged.refs = [...new Set([...merged.refs, ...g.refs])];
      merged.owasp = [...new Set([...merged.owasp, ...g.owasp])];
      merged.exploited.kev ||= g.exploited.kev;
      if (g.exploited.epss != null && (merged.exploited.epss == null || g.exploited.epss > merged.exploited.epss)) merged.exploited.epss = g.exploited.epss;
      if (!merged.fix && g.fix) merged.fix = g.fix;
      // one version must fix both lists: the higher of the two
      if (g.fixedVersion) merged.fixedVersion = merged.fixedVersion ? higherVersion(merged.fixedVersion, g.fixedVersion) : g.fixedVersion;
      if (g.devOnly !== true) delete merged.devOnly;
      if (g.direct === true) merged.direct = true;
      if (g.reachConfirmed === true) merged.reachConfirmed = true;
    }
    const others = group.flatMap((g) => [g.fingerprint, ...(g.alsoFingerprints ?? [])]).filter((x) => x !== merged.fingerprint);
    merged.alsoFingerprints = [...new Set(others)].sort();
    out.push(merged);
  }
  return out;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.fingerprint.localeCompare(b.fingerprint));
}
