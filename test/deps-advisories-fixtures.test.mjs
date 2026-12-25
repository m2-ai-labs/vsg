// The fixture set of deps-advisories, run against a local stand-in for the advisory services with the answers recorded in
// answers.json. The generic fixture test runs checks offline, where this check does not run at all.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { rm, tmp } from './helpers/index.mjs';
import { osvStub, runDeps } from './helpers/osv-stub.mjs';

const set = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'checks', 'deps-advisories');
const json = (name) => JSON.parse(fs.readFileSync(path.join(set, name), 'utf8'));
const expected = json('expected.json');
const oldHome = process.env.VSG_HOME;
let stub;
let work;
let home;
before(async () => { stub = await osvStub(json('answers.json')); work = tmp(); home = tmp(); process.env.VSG_HOME = home; });
after(async () => { await stub.close(); rm(work); rm(home); if (oldHome === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = oldHome; });

for (const [name, spec] of Object.entries(expected.cases)) {
  test(`fixture ${name}: ${spec.note}`, async () => {
    const repo = path.join(work, name);
    fs.cpSync(path.join(set, name), repo, { recursive: true });
    const r = await runDeps(repo, path.join(work, `${name}-out`), { stub });
    assert.equal(r.check.status, 'ran', r.check.reason);
    const key = (f) => `${f.ruleId} | ${f.file ?? '(no file)'} | ${f.unverified}`;
    assert.deepEqual(r.mine.map((f) => key({ ruleId: f.sources[0].ruleId, file: f.location.file, unverified: f.unverified })).sort(), spec.expect.map(key).sort());
    assert.equal(r.mine.some((f) => f.blocking), spec.kind === 'vulnerable');
    assert.doesNotMatch(JSON.stringify(stub.requests), /zzcorp/i);
  });
}
