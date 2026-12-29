// Runs one check over a fixture project and returns its findings in a comparable form. Used by test/check-fixtures.test.mjs.
// The fixture is copied to a temporary directory outside any git repository first, so results never depend on this repository's git state.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverChecks } from '../../src/core/checks.mjs';
import { runPipeline } from '../../src/core/pipeline.mjs';

let checksPromise;
const allChecks = () => (checksPromise ??= discoverChecks());

/** Returns { status, reason, findings: [{ ruleId, file, unverified, blocking, severity, title }] } for the named check on caseDir. */
export async function runCheckOnFixture(checkId, caseDir) {
  const check = (await allChecks()).find((c) => c.id === checkId);
  if (!check) throw new Error(`No check named "${checkId}".`);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-fixture-'));
  try {
    const repo = path.join(work, 'project');
    fs.cpSync(caseDir, repo, { recursive: true });
    const result = await runPipeline({ mode: 'scan', repo, out: path.join(work, 'out'), checks: [check], flags: { offline: true, noReview: true } });
    const coverage = result.coverage.find((c) => c.id === checkId);
    const findings = result.findings.filter((f) => f.check === checkId).flatMap((f) => f.sources.map((s) => ({
      ruleId: s.ruleId, file: f.location.file ?? null, unverified: f.unverified === true, blocking: f.blocking, severity: f.severity, title: f.title,
    })));
    return { status: coverage?.status, reason: coverage?.reason ?? '', findings };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

const key = (f) => `${f.ruleId} | ${f.file ?? '(no file)'} | ${f.unverified ? 'could not verify' : 'finding'}`;

/**
 * Compares a fixture set with its expected.json. Returns a list of problems (empty when every case matches).
 * The rule ids listed in expected.rules are compared exactly. Findings from other rules of the same check are allowed only when
 * they do not block.
 */
export async function checkFixtureSet(setDir) {
  const expected = JSON.parse(fs.readFileSync(path.join(setDir, 'expected.json'), 'utf8'));
  const problems = [];
  const owned = new Set(expected.rules);
  for (const [name, spec] of Object.entries(expected.cases)) {
    const caseDir = path.join(setDir, name);
    if (!fs.existsSync(caseDir)) { problems.push(`${name}: fixture directory is missing`); continue; }
    const got = await runCheckOnFixture(expected.check, caseDir);
    if (got.status !== 'ran') { problems.push(`${name}: check status was ${got.status} (${got.reason}), expected ran`); continue; }
    const mine = got.findings.filter((f) => owned.has(f.ruleId));
    const want = spec.expect.map((e) => ({ ruleId: e.ruleId, file: e.file ?? null, unverified: e.unverified === true, decide: typeof e.decide === 'string' }));
    const gotKeys = mine.map(key).sort();
    const wantKeys = want.map(key).sort();
    if (JSON.stringify(gotKeys) !== JSON.stringify(wantKeys)) problems.push(`${name} (${spec.kind}): expected [${wantKeys.join('; ')}] but got [${gotKeys.join('; ')}]`);
    // handlers and actions the check says it could not judge: named in its note, not listed as findings
    const noted = (/guarded, not traced: [^:]*: (.*)$/.exec(got.reason)?.[1] ?? '').split(', ').filter(Boolean).sort();
    const toNote = [...(spec.couldNotTell ?? [])].sort();
    if (JSON.stringify(noted) !== JSON.stringify(toNote)) problems.push(`${name}: expected the note to name [${toNote.join('; ')}] but it names [${noted.join('; ')}]`);
    for (const f of mine) {
      if (f.unverified && f.blocking) problems.push(`${name}: a "could not verify" item blocks (${key(f)})`);
      // "decide" says why one is real and still does not block: nothing about it says a stranger must not
      const decide = want.some((w) => w.decide && w.ruleId === f.ruleId && w.file === f.file);
      if (decide && f.blocking) problems.push(`${name}: expected to be left for the owner to decide, but it blocks (${key(f)})`);
      if (spec.kind === 'vulnerable' && !f.unverified && !f.blocking && !decide) problems.push(`${name}: a vulnerable-case finding does not block (${key(f)})`);
    }
    if (spec.kind === 'vulnerable' && !want.some((w) => !w.unverified)) problems.push(`${name}: a vulnerable case must expect at least one finding`);
    // Rules outside the set under test still count where it matters: a safe case must not block through any of them, and no case
    // may carry a blocking finding that its expected.json does not list.
    for (const f of got.findings.filter((x) => !owned.has(x.ruleId) && x.blocking)) {
      if (!want.some((w) => w.ruleId === f.ruleId && w.file === f.file)) problems.push(`${name} (${spec.kind}): an unlisted rule blocks (${key(f)}). List it in "rules" and "expect", or fix the check`);
    }
    if (spec.kind === 'safe' && (want.length || toNote.length)) problems.push(`${name}: a safe case must expect no findings from the rules under test`);
    if (spec.kind === 'ambiguous' && ((!want.length && !toNote.length) || want.some((w) => !w.unverified))) problems.push(`${name}: an ambiguous case must expect only "could not verify" items`);
  }
  return { check: expected.check, cases: Object.keys(expected.cases).length, problems };
}
