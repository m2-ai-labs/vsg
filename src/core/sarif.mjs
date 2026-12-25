// SARIF 2.1.0 in (normalizer) and out (results.sarif), plus the CWE to OWASP Top 10:2025 map.
import crypto from 'node:crypto';
import { scrubText, redact } from './findings.mjs';

const A = {
  A01: 'A01:2025 Broken Access Control',
  A02: 'A02:2025 Security Misconfiguration',
  A03: 'A03:2025 Software Supply Chain Failures',
  A04: 'A04:2025 Cryptographic Failures',
  A05: 'A05:2025 Injection',
  A06: 'A06:2025 Insecure Design',
  A07: 'A07:2025 Authentication Failures',
  A08: 'A08:2025 Software or Data Integrity Failures',
  A09: 'A09:2025 Security Logging and Alerting Failures',
  A10: 'A10:2025 Mishandling of Exceptional Conditions',
};
const GROUPS = {
  A01: [22, 23, 36, 73, 200, 201, 219, 284, 285, 352, 359, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 668, 706, 862, 863, 918, 922, 1275],
  A02: [2, 11, 13, 15, 16, 260, 315, 489, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
  A03: [829, 937, 1035, 1104, 1357, 1395],
  A04: [261, 296, 310, 311, 312, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 757, 759, 760, 780, 818, 916],
  A05: [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917, 943, 1236, 1336],
  A06: [73, 183, 256, 266, 269, 311, 419, 430, 434, 444, 451, 463, 501, 522, 525, 539, 579, 598, 602, 642, 646, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173],
  A07: [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 941, 1216],
  A08: [345, 353, 426, 494, 502, 565, 784, 830, 915],
  A09: [117, 223, 532, 778],
  A10: [209, 215, 234, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 431, 456, 476, 636, 703, 754, 755, 833],
};
// first group listed wins when a CWE appears in several groups
export const CWE_TO_OWASP = {};
for (const [group, cwes] of Object.entries(GROUPS)) for (const n of cwes) CWE_TO_OWASP[n] ??= A[group];

export function owaspForCwes(cwes) {
  const out = new Set();
  for (const c of cwes) {
    const n = Number(String(c).replace(/\D/g, ''));
    if (CWE_TO_OWASP[n]) out.add(CWE_TO_OWASP[n]);
  }
  return [...out];
}

/** security-severity 9+ critical, 7+ high, 4+ medium, above 0 low; otherwise level error/warning/note -> high/medium/low. */
export function severityFromSarif(result, rule) {
  const raw = result?.properties?.['security-severity'] ?? rule?.properties?.['security-severity'];
  const score = raw === undefined ? NaN : Number(raw);
  if (Number.isFinite(score) && score > 0) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  const level = result?.level ?? rule?.defaultConfiguration?.level ?? 'warning';
  return { error: 'high', warning: 'medium', note: 'low' }[level] ?? 'info';
}

const PRECISION = { 'very-high': 'high', high: 'high', medium: 'medium', low: 'low' };

function cwesOf(rule, result) {
  const found = new Set();
  const sources = [...(rule?.properties?.tags ?? []), ...(result?.properties?.tags ?? []), rule?.properties?.cwe, ...(rule?.relationships ?? []).map((r) => r?.target?.id)].flat();
  for (const s of sources) {
    const m = typeof s === 'string' ? /cwe[-/ _]?(\d+)/i.exec(s) : null;
    if (m) found.add(`CWE-${m[1]}`);
  }
  return [...found];
}

function uriToPath(uri, repo) {
  let p = String(uri ?? '');
  if (p.startsWith('file:///')) p = p.slice(8);
  else if (p.startsWith('file://')) p = p.slice(7);
  try { p = decodeURIComponent(p); } catch { /* keep raw */ }
  p = p.replace(/\\/g, '/');
  if (repo) {
    const root = repo.replace(/\\/g, '/').replace(/\/$/, '');
    if (p.toLowerCase().startsWith(`${root.toLowerCase()}/`)) p = p.slice(root.length + 1);
  }
  return p.replace(/^\.\//, '');
}

/**
 * Normalizes SARIF 2.1.0 to raw findings (input for makeFinding).
 * opts: { tool, category, repo, secrets (redact snippets), fix, confidence }
 */
export function normalizeSarif(sarif, opts = {}) {
  const out = [];
  for (const run of sarif?.runs ?? []) {
    const driver = run.tool?.driver ?? {};
    const rules = driver.rules ?? [];
    const byId = new Map(rules.map((r) => [r.id, r]));
    for (const result of run.results ?? []) {
      const rule = byId.get(result.ruleId) ?? rules[result.ruleIndex];
      const ruleId = result.ruleId ?? rule?.id ?? 'unknown';
      const phys = result.locations?.[0]?.physicalLocation;
      const file = phys?.artifactLocation?.uri ? uriToPath(phys.artifactLocation.uri, opts.repo) : undefined;
      const line = phys?.region?.startLine;
      const snippet = phys?.region?.snippet?.text ?? phys?.contextRegion?.snippet?.text ?? '';
      const evidence = snippet ? (opts.secrets ? redact(snippet.trim()) : scrubText(snippet.trim().slice(0, 500))) : '';
      const cwe = cwesOf(rule, result);
      out.push({
        tool: opts.tool ?? driver.name,
        ruleId,
        key: `${ruleId}:${crypto.createHash('sha256').update(snippet.trim() || String(line ?? '')).digest('hex').slice(0, 12)}`,
        category: opts.category ?? 'other',
        severity: severityFromSarif(result, rule),
        confidence: opts.confidence ?? PRECISION[rule?.properties?.precision] ?? 'medium',
        title: rule?.shortDescription?.text ?? rule?.name ?? ruleId,
        description: result.message?.text ?? rule?.fullDescription?.text ?? '',
        location: { file, line },
        evidence,
        refs: [rule?.helpUri].filter(Boolean),
        fix: opts.fix ?? '',
        cwe,
      });
    }
  }
  return out;
}

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SCORE = { critical: 9.5, high: 8, medium: 5, low: 2 };

/** Writes our findings as SARIF 2.1.0 (results.sarif). */
export function toSarif(findings, { vsgVersion = '0.0.0' } = {}) {
  // SARIF reads [words](address) in a message as a link: text from a project must stay text
  const plain = (text) => String(text).replace(/\](?=\()/g, '\\]');
  const rules = new Map();
  const results = findings.map((f) => {
    const ruleId = `${f.check}/${f.sources[0]?.ruleId ?? f.id}`;
    if (!rules.has(ruleId)) rules.set(ruleId, { id: ruleId, name: ruleId, shortDescription: { text: plain(f.title) } });
    const result = {
      ruleId,
      level: LEVEL[f.severity],
      message: { text: plain(f.description ? `${f.title}: ${f.description}` : f.title) },
      partialFingerprints: { vsgFingerprint: f.fingerprint },
      properties: { ...(SCORE[f.severity] ? { 'security-severity': String(SCORE[f.severity]) } : {}), severity: f.severity, blocking: f.blocking, status: f.status },
    };
    if (f.location.file) {
      result.locations = [{ physicalLocation: { artifactLocation: { uri: f.location.file }, ...(f.location.line ? { region: { startLine: f.location.line } } : {}) } }];
    }
    return result;
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'vsg', version: vsgVersion, rules: [...rules.values()] } }, results }],
  };
}
