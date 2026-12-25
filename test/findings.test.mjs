// SARIF normalizer, severity map, CWE map, fingerprints, dedupe and redaction.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dedupe, makeFinding, redact, scrubText, validateFinding, sha256 } from '../src/core/findings.mjs';
import { CWE_TO_OWASP, normalizeSarif, severityFromSarif, toSarif } from '../src/core/sarif.mjs';
import { makeSecrets } from './helpers/index.mjs';

const sarifOf = (results, rules = []) => ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'stubscan', rules } }, results }] });
const result = (extra = {}) => ({
  ruleId: 'rule.one', level: 'warning', message: { text: 'Something is wrong' },
  locations: [{ physicalLocation: { artifactLocation: { uri: 'file:///src/app.js' }, region: { startLine: 12, snippet: { text: 'eval(input)' } } } }], ...extra,
});

test('severity mapping: security-severity thresholds, then level fallback', () => {
  const sev = (score, level, where = 'result') => severityFromSarif(
    where === 'result' ? { level, properties: { 'security-severity': score } } : { level }, where === 'rule' ? { properties: { 'security-severity': score } } : undefined);
  for (const [score, expected] of [['10.0', 'critical'], ['9.0', 'critical'], ['8.9', 'high'], ['7.0', 'high'], ['6.9', 'medium'], ['4.0', 'medium'], ['3.9', 'low'], ['0.1', 'low']]) {
    assert.equal(sev(score, 'note'), expected, `score ${score}`);
  }
  assert.equal(sev('9.1', 'note', 'rule'), 'critical', 'rule-level score is used');
  assert.equal(sev('0', 'error'), 'high', 'zero score falls back to level');
  assert.equal(sev(undefined, 'error'), 'high');
  assert.equal(sev(undefined, 'warning'), 'medium');
  assert.equal(sev(undefined, 'note'), 'low');
  assert.equal(severityFromSarif({}, undefined), 'medium', 'SARIF default level is warning');
});

test('CWE to OWASP Top 10:2025 mapping', () => {
  assert.match(CWE_TO_OWASP[79], /^A05:2025 Injection/);
  assert.match(CWE_TO_OWASP[89], /^A05:2025/);
  assert.match(CWE_TO_OWASP[862], /^A01:2025 Broken Access Control/);
  assert.match(CWE_TO_OWASP[327], /^A04:2025/);
  assert.match(CWE_TO_OWASP[1104], /^A03:2025 Software Supply Chain/);
  const rules = [{ id: 'rule.one', properties: { tags: ['security', 'external/cwe/cwe-79'], 'security-severity': '7.5' } }];
  const [raw] = normalizeSarif(sarifOf([result()], rules), { category: 'code' });
  const finding = makeFinding(raw, 'code');
  assert.deepEqual(finding.owasp, ['A05:2025 Injection']);
  assert.equal(finding.severity, 'high');
  assert.deepEqual(validateFinding(finding), []);
});

test('normalizer output is schema-valid and carries location and evidence', () => {
  const [raw] = normalizeSarif(sarifOf([result()]), { tool: 'stubscan', category: 'code' });
  const f = makeFinding(raw, 'code');
  assert.deepEqual([f.location.file, f.location.line, f.evidence], ['src/app.js', 12, 'eval(input)']);
  assert.match(f.id, /^VSG-[0-9a-f]{8}$/);
  assert.equal(f.sources[0].tool, 'stubscan');
  assert.throws(() => makeFinding({ ...raw, severity: 'catastrophic' }, 'code'), /invalid finding/);
  assert.throws(() => makeFinding({ ...raw, category: 'made-up' }, 'code'), /invalid finding/);
});

test('fingerprints are stable across runs and independent of line and tool', () => {
  const a = makeFinding({ ...normalizeSarif(sarifOf([result()]), { category: 'code' })[0] }, 'code');
  const b = makeFinding({ ...normalizeSarif(sarifOf([result()]), { category: 'code' })[0] }, 'code');
  assert.equal(a.fingerprint, b.fingerprint);
  const moved = result();
  moved.locations[0].physicalLocation.region.startLine = 99;
  assert.equal(makeFinding(normalizeSarif(sarifOf([moved]), { category: 'code' })[0], 'code').fingerprint, a.fingerprint, 'line shifts do not change identity');
  const otherFile = result();
  otherFile.locations[0].physicalLocation.artifactLocation.uri = 'src/other.js';
  assert.notEqual(makeFinding(normalizeSarif(sarifOf([otherFile]), { category: 'code' })[0], 'code').fingerprint, a.fingerprint);
});

test('one issue reported by two tools appears once with both sources and the worst severity', () => {
  const issue = { category: 'dependency-vuln', key: 'GHSA-xxxx-yyyy-zzzz', title: 'Prototype pollution', severity: 'medium', location: { package: 'lodash', version: '4.17.20', ecosystem: 'npm', file: 'package-lock.json' } };
  const one = makeFinding({ ...issue, tool: 'osv-scanner', ruleId: 'GHSA-xxxx-yyyy-zzzz' }, 'deps-vuln');
  const two = makeFinding({ ...issue, severity: 'high', tool: 'trivy', ruleId: 'CVE-2021-23337', exploited: { kev: true, epss: 0.9 }, refs: ['https://example.com/a'] }, 'deps-iac');
  const merged = dedupe([one, two]);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].sources.map((s) => s.tool), ['osv-scanner', 'trivy']);
  assert.equal(merged[0].severity, 'high');
  assert.equal(merged[0].exploited.kev, true);
  assert.deepEqual(dedupe([two, one]).map((f) => f.fingerprint), merged.map((f) => f.fingerprint), 'order independent');
});

test('redaction keeps 4 characters, the length and an 8 character hash, never the full secret', () => {
  const { generic } = makeSecrets();
  const r = redact(generic);
  assert.equal(r, `${generic.slice(0, 4)}[redacted len=32 sha256=${sha256(generic).slice(0, 8)}]`);
  assert.ok(!r.includes(generic));
  assert.ok(!redact('short').includes('short'.slice(0, 1)) || redact('short').startsWith('['), 'very short values show no prefix');
});

test('scrubText removes generated secrets of every well-known shape and secret-named assignments', () => {
  const s = makeSecrets();
  const text = [
    `token=${s.github}`, `aws ${s.aws}`, `stripe ${s.stripe}`, `jwt ${s.jwt}`,
    `Authorization: Bearer ${s.generic}`, `Set-Cookie: session=${s.generic}; HttpOnly`, `password = "${s.generic}"`,
    `-----BEGIN PRIVATE KEY-----\n${s.generic}\n-----END PRIVATE KEY-----`,
  ].join('\n');
  const out = scrubText(text);
  for (const value of [s.github, s.aws, s.stripe, s.jwt, s.generic]) assert.ok(!out.includes(value), `leaked ${value.slice(0, 6)}`);
  assert.match(out, /\[redacted len=/);
  assert.ok(scrubText(`custom ${s.generic}`, [s.generic]).indexOf(s.generic) === -1, 'known secrets are removed wherever they appear');
});

test('findings built from raw input never carry a full secret in evidence, description or fix', () => {
  const s = makeSecrets();
  const f = makeFinding({ category: 'secret', severity: 'critical', title: 'Key', key: 'k', evidence: `key=${s.stripe}`, description: `found ${s.github}`, fix: `rotate ${s.aws}` }, 'secrets-tree');
  assert.ok(!JSON.stringify(f).match(new RegExp(`${s.stripe}|${s.github}|${s.aws}`)));
});

test('results.sarif output is valid SARIF 2.1.0 and round-trips severity', () => {
  const f = makeFinding({ category: 'code', severity: 'high', title: 'Eval', ruleId: 'r1', location: { file: 'a.js', line: 3 } }, 'code');
  const sarif = toSarif([f], { vsgVersion: '9.9.9' });
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.version, '9.9.9');
  const [raw] = normalizeSarif(sarif, { category: 'code' });
  assert.equal(raw.severity, 'high');
  assert.equal(raw.location.file, 'a.js');
});
