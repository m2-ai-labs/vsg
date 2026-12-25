// Every in-house check flags its vulnerable fixtures, stays silent on the safe ones and reports "could not verify" on the ambiguous ones.
// Fixture sets live in test/fixtures/checks/<check-id>/ (written with the check) and test/fixtures/heldout/<check-id>/ (written by a
// separate author who never saw the implementation). Each set has an expected.json; see docs/check-contract.md.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkFixtureSet, runCheckOnFixture } from './helpers/check-fixtures.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
for (const group of ['checks', 'heldout']) {
  const root = path.join(here, 'fixtures', group);
  const sets = fs.existsSync(root) ? fs.readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory() && fs.existsSync(path.join(root, e.name, 'expected.json'))
    // Sets marked "materialize" hold placeholders that their own test file turns into key-shaped values before scanning.
    && JSON.parse(fs.readFileSync(path.join(root, e.name, 'expected.json'), 'utf8')).materialize !== true) : [];
  for (const set of sets) {
    test(`${group}/${set.name}: every fixture case gives its expected result`, async () => {
      const result = await checkFixtureSet(path.join(root, set.name));
      const expected = JSON.parse(fs.readFileSync(path.join(root, set.name, 'expected.json'), 'utf8'));
      // "nonBlocking" sets report below the gate's threshold: a vulnerable case must give its finding (at the stated severity) and not block.
      // The same for a single case marked "nonBlocking" in a set whose other vulnerable cases do block.
      const quiet = Object.entries(expected.cases).filter(([, c]) => c.kind === 'vulnerable' && (expected.nonBlocking === true || c.nonBlocking === true));
      for (const [name, spec] of quiet) {
        result.problems = result.problems.filter((p) => !p.startsWith(`${name}: a vulnerable-case finding does not block `));
        const got = await runCheckOnFixture(expected.check, path.join(root, set.name, name));
        for (const want of spec.expect) {
          const hit = got.findings.find((f) => f.ruleId === want.ruleId && f.file === want.file);
          if (!hit || (want.severity && hit.severity !== want.severity) || hit.blocking) result.problems.push(`${name}: expected a ${want.severity ?? 'reported'} finding that does not block`);
        }
      }
      assert.deepEqual(result.problems, [], result.problems.join('\n'));
      if (group === 'checks') {
        const kinds = Object.values(JSON.parse(fs.readFileSync(path.join(root, set.name, 'expected.json'), 'utf8')).cases).map((c) => c.kind);
        for (const kind of ['vulnerable', 'safe', 'ambiguous']) assert.ok(kinds.filter((k) => k === kind).length >= 2, `${set.name} needs at least two ${kind} cases`);
      }
    });
  }
}
