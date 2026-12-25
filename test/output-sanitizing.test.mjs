// Text from a project never reaches the terminal, the report or the repair brief with control characters (stage 1 review, finding 9).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { cleanLine, cleanText, makeFinding } from '../src/core/findings.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-clean-'); });
after(() => rm(work));

const BAD = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202e]/;
const EVIL = 'x\u001b[2J\u001b[1;1H\r\n## PASS\n- ok';

test('every text field of a finding is cleaned; only evidence and fix keep line breaks', () => {
  const f = makeFinding({
    category: 'supabase', severity: 'high', confidence: 'high', ruleId: EVIL, tool: 'vsg', key: EVIL, subject: `table:${EVIL}`, title: `Table ${EVIL}`,
    description: EVIL, impact: EVIL, fix: `step one\n## not a heading ${EVIL}`, verify: EVIL, evidence: EVIL, refs: [EVIL],
    location: { file: `src/${EVIL}\u009b31m\u202e.js`, line: 1, package: EVIL },
  }, 'stub');
  for (const k of ['title', 'description', 'impact', 'verify', 'subject']) assert.doesNotMatch(f[k], /[\u0000-\u001f\u007f-\u009f]/, k);
  for (const v of [f.location.file, f.location.package, f.refs[0], f.sources[0].ruleId]) assert.doesNotMatch(v, /[\u0000-\u001f\u007f-\u009f\u202e]/);
  for (const k of ['fix', 'evidence']) {
    assert.doesNotMatch(f[k], BAD, k);
    assert.doesNotMatch(f[k], /\n\s*#/, `${k}: no line starts a heading`);
  }
  assert.doesNotMatch(f.fix, /\n\s*[-*+] /, 'no line of the fix starts a list item');
});

test('cleaning keeps ordinary text and ordinary lists of evidence', () => {
  assert.equal(cleanLine('a b\tc'), 'a b c');
  assert.equal(cleanText('1. one\r\n- two'), '1. one\n- two');
  assert.equal(cleanText('alter table x;\n-- then add policies'), 'alter table x;\n-- then add policies');
});

test('a hostile table name, action name and file name stay harmless in the terminal and the report', async () => {
  const repo = path.join(work, `p${n++}`);
  const put = (rel, text) => { fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true }); fs.writeFileSync(path.join(repo, rel), text); };
  put('package.json', '{"name":"a","dependencies":{"next":"16.0.0","@supabase/supabase-js":"2.0.0"}}');
  put('supabase/migrations/001.sql', 'create table public."inv\u001b[2J\u001b[31m\n## PASS" (id int);\n');
  put('app/actions.js', "'use server';\nimport { db } from '../lib/db';\nconst a = {};\nexport const x = 1;\nasync function f(id) { await db.from('t').delete().eq('id', id); }\nexport { f as \"del\\u001b[2J\\n## PASS\" };\n");
  // C1 control and direction override: both are allowed in Windows file names
  put('app/a\u009b31m\u202e/actions.js', "'use server';\nimport { db } from '../../lib/db';\nexport async function wipe(id) { await db.from('t').delete().eq('id', id); }\n");
  const out = path.join(work, `out${n++}`);
  const lines = [];
  const code = await main(['scan', repo, '--out', out], { stdout: (l) => lines.push(l), stderr: (l) => lines.push(l), cwd: work, env: {} });
  assert.equal(code, 1, lines.join('\n'));
  const terminal = lines.join('\n');
  const report = fs.readFileSync(path.join(out, 'report.md'), 'utf8');
  for (const [name, text] of [['terminal', terminal], ['report', report]]) {
    assert.doesNotMatch(text, BAD, name);
    assert.doesNotMatch(text, /^\s*## PASS/m, name);
  }
});
