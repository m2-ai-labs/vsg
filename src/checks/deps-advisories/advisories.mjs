// Reading OSV advisory records. Everything in them is untrusted text: it is bounded and stripped before it is stored or shown.
import { VERSION_SAFE } from '../_lib/lockfiles.mjs';

export const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,100}$/;
const MAX_SUMMARY = 160;
const MAX_ALIASES = 30;
const MAX_RANGES = 200;

/** One plain line: no control or direction characters, no markup, no links, at most 160 characters. */
export function cleanText(value, max = MAX_SUMMARY) {
  const text = String(value ?? '').slice(0, 4000)
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b\[[0-9;?]*[A-Za-z]/g, ' ')
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ')
    .replace(/[a-z][a-z0-9+.-]*:\/\/\S+/gi, ' ')
    .replace(/[`*_~<>[\]{}|\\#$;&"]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return text.length > max ? `${text.slice(0, max - 3).trim()}...` : text;
}

export const safeVersion = (v) => typeof v === 'string' && v.length <= 64 && VERSION_SAFE.test(v);

// ---- versions ----
const PRE_RANK = { dev: 0, a: 1, alpha: 1, b: 2, beta: 2, c: 3, rc: 3, pre: 3, preview: 3 };
function splitVersion(v, ecosystem) {
  const text = String(v).toLowerCase().replace(/^v/, '').split('+')[0];
  const m = ecosystem === 'npm' ? /^(\d+(?:\.\d+)*)(?:-(.*))?$/.exec(text) : /^(?:\d+!)?(\d+(?:\.\d+)*)[-_.]?(.*)$/.exec(text);
  const release = (m?.[1] ?? '0').split('.').map(Number);
  return { epoch: Number(/^(\d+)!/.exec(text)?.[1] ?? 0), release, rest: m ? m[2] ?? '' : text };
}

/** npm: semantic version order. PyPI: release numbers, then dev < a < b < rc < final < post. Build metadata is ignored. */
export function compareVersions(a, b, ecosystem = 'npm') {
  const x = splitVersion(a, ecosystem);
  const y = splitVersion(b, ecosystem);
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  for (let i = 0; i < Math.max(x.release.length, y.release.length); i++) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d) return d;
  }
  if (ecosystem !== 'npm') {
    const tail = (rest) => {
      if (!rest) return [4, 0];
      const m = /^([a-z]*)[-_.]?(\d*)/.exec(rest);
      return [m[1] === 'post' || m[1] === 'rev' || !m[1] ? 5 : PRE_RANK[m[1]] ?? 3, Number(m[2] || 0)];
    };
    const [ra, na] = tail(x.rest);
    const [rb, nb] = tail(y.rest);
    return ra - rb || na - nb;
  }
  if (!x.rest || !y.rest) return x.rest ? -1 : y.rest ? 1 : 0;
  const p = x.rest.split('.');
  const q = y.rest.split('.');
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined) return -1;
    if (q[i] === undefined) return 1;
    const np = /^\d+$/.test(p[i]);
    const nq = /^\d+$/.test(q[i]);
    if (np && nq) { if (Number(p[i]) !== Number(q[i])) return Number(p[i]) - Number(q[i]); } else if (np !== nq) return np ? -1 : 1; else if (p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  }
  return 0;
}

// ---- severity ----
const roundUp = (n) => { const i = Math.round(n * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };

/** CVSS 3.0 / 3.1 base score from a vector string, or null. */
export function cvss3Score(vector) {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = Object.fromEntries(String(vector).split('/').slice(1).map((p) => p.split(':')));
  const changed = m.S === 'C';
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
  const ac = { L: 0.77, H: 0.44 }[m.AC];
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR];
  const ui = { N: 0.85, R: 0.62 }[m.UI];
  const cia = { H: 0.56, L: 0.22, N: 0 };
  const [c, i, a] = [cia[m.C], cia[m.I], cia[m.A]];
  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined) || !['U', 'C'].includes(m.S)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10));
}

/**
 * A rating for a CVSS 4.0 vector, or null. VSG does not compute the official 4.0 score (it needs a large table); it puts the same
 * answers into the 3.1 formula, taking the worse of the impact on the system itself and on the systems after it. Near the border of
 * two ratings this can differ from the official one.
 */
export function cvss4Estimate(vector) {
  if (!/^CVSS:4\.0\//.test(vector)) return null;
  const m = Object.fromEntries(String(vector).split('/').slice(1).map((p) => p.split(':')));
  const rank = { N: 0, L: 1, H: 2 };
  if (!['AT', 'UI', 'VC', 'VI', 'VA'].every((k) => m[k] !== undefined)) return null;
  const worst = (a, b) => ((rank[m[b]] ?? 0) > (rank[m[a]] ?? 0) ? m[b] : m[a]);
  const scope = ['SC', 'SI', 'SA'].some((k) => m[k] === 'L' || m[k] === 'H') ? 'C' : 'U';
  return cvss3Score(`CVSS:3.1/AV:${m.AV}/AC:${m.AC === 'H' || m.AT === 'P' ? 'H' : m.AC}/PR:${m.PR}/UI:${m.UI === 'N' ? 'N' : 'R'}/S:${scope}/C:${worst('VC', 'SC')}/I:${worst('VI', 'SI')}/A:${worst('VA', 'SA')}`);
}

export const severityOfScore = (s) => (s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : 'low');
const LABELS = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

/** CVSS score first (a number, or a CVSS 3 vector), then the database's own label, then a CVSS 4.0 vector, then medium. */
export function severityOfRecord(v) {
  const entries = [v?.severity, ...(Array.isArray(v?.affected) ? v.affected.map((a) => a?.severity) : [])].filter(Array.isArray).flat();
  const scores = entries.map((s) => (/^\d+(\.\d+)?$/.test(String(s?.score)) ? Number(s.score) : cvss3Score(String(s?.score ?? '').slice(0, 300))))
    .filter((s) => s !== null && s <= 10);
  if (scores.length) return severityOfScore(Math.max(...scores));
  const labels = [v?.database_specific?.severity, ...(Array.isArray(v?.affected) ? v.affected.flatMap((a) => [a?.database_specific?.severity, a?.ecosystem_specific?.severity]) : [])];
  for (const l of labels) { const s = LABELS[String(l ?? '').toUpperCase()]; if (s) return s; }
  const estimates = entries.map((s) => cvss4Estimate(String(s?.score ?? '').slice(0, 300))).filter((s) => s !== null);
  return estimates.length ? severityOfScore(Math.max(...estimates)) : 'medium';
}

/** The bounded, cleaned part of an OSV record that VSG keeps (and caches). */
export function slimRecord(v) {
  const affected = [];
  for (const a of Array.isArray(v.affected) ? v.affected.slice(0, MAX_RANGES) : []) {
    const name = String(a?.package?.name ?? '').slice(0, 214);
    const ecosystem = String(a?.package?.ecosystem ?? '').slice(0, 40);
    for (const r of Array.isArray(a?.ranges) ? a.ranges.slice(0, MAX_RANGES) : []) {
      if (r?.type === 'GIT' || !Array.isArray(r?.events)) continue;
      const events = r.events.slice(0, MAX_RANGES).flatMap((e) => ['introduced', 'fixed', 'last_affected']
        .filter((k) => e?.[k] !== undefined).map((k) => [k, safeVersion(e[k]) ? e[k] : null]));
      affected.push({ name, ecosystem, events });
    }
  }
  const strings = (list, re) => (Array.isArray(list) ? list.filter((x) => typeof x === 'string' && re.test(x)).slice(0, MAX_ALIASES) : []);
  return {
    id: v.id,
    aliases: strings(v.aliases, ADVISORY_ID),
    summary: cleanText(v.summary || String(v.details ?? '').split('\n')[0]),
    severity: severityOfRecord(v),
    withdrawn: !!v.withdrawn,
    cwe: strings(v.database_specific?.cwe_ids, /^CWE-\d{1,5}$/),
    affected,
  };
}

const sameName = (a, b, ecosystem) => (ecosystem === 'PyPI' ? a.toLowerCase().replace(/[-_.]+/g, '-') === b.toLowerCase().replace(/[-_.]+/g, '-') : a === b);

/** Version intervals of one advisory for one package: [{ from, fixed, last }]. */
function intervals(record, pkg) {
  const out = [];
  for (const a of record.affected) {
    if (!sameName(a.name, pkg.name, pkg.ecosystem) || (a.ecosystem && a.ecosystem !== pkg.ecosystem)) continue;
    let open = null;
    for (const [kind, version] of a.events) {
      if (kind === 'introduced') open = { from: version ?? '0', fixed: null, last: null };
      else if (open) { open[kind === 'fixed' ? 'fixed' : 'last'] = version; out.push(open); open = null; }
    }
    if (open) out.push(open);
  }
  return out;
}
const inside = (version, i, eco) => (i.from === '0' || compareVersions(version, i.from, eco) >= 0)
  && (i.fixed ? compareVersions(version, i.fixed, eco) < 0 : i.last ? compareVersions(version, i.last, eco) <= 0 : true);

/**
 * The lowest version above the installed one that fixes every advisory that has a fix.
 * Returns { version ('' when there is none), fixable: [record], unfixed: [record] }.
 */
export function fixFor(records, pkg) {
  const eco = pkg.ecosystem;
  const perRecord = records.map((r) => {
    const all = intervals(r, pkg);
    const fixes = all.filter((i) => i.fixed && inside(pkg.version, i, eco)).map((i) => i.fixed);
    return { r, all, fixes };
  });
  const fixable = perRecord.filter((p) => p.fixes.length);
  const candidates = [...new Set(perRecord.flatMap((p) => p.all.map((i) => i.fixed)).filter((v) => v && compareVersions(v, pkg.version, eco) > 0))]
    .sort((a, b) => compareVersions(a, b, eco));
  const version = candidates.find((c) => fixable.every((p) => !p.all.some((i) => inside(c, i, eco)))) ?? '';
  return { version: fixable.length ? version : '', fixable: version ? fixable.map((p) => p.r) : [], unfixed: perRecord.filter((p) => !version || !p.fixes.length).map((p) => p.r) };
}
