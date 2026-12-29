// Project files that change the result (vsg.accept.json, vsg.config.json) must leave a trace in the
// terminal output, the JSON summary and the report. A quiet setting must never hide a problem.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { headline, settingsInUse, settingsLines } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';

// These tests are about other things than dependency lookups, which are the one part of a default run that uses the network.
process.env.VSG_OFFLINE = '1';

const sample = fileURLToPath(new URL('../examples/sample-saas/', import.meta.url));
const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
let work;
let n = 0;
before(() => { work = tmp('vsg-settings-'); });
after(() => rm(work));
const vsg = (args) => {
  const r = spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', env: { ...process.env, VSG_HOME: path.join(work, 'home'), VSG_EXTENDED: '' } });
  return { ...r, flat: r.stdout.replace(/\s+/g, ' ') }; // the terminal output wraps long lines
};
const copy = (which) => { const repo = path.join(work, `app${n++}`); fs.cpSync(path.join(sample, which), repo, { recursive: true }); return repo; };

test('accepted findings are named in the terminal, the JSON summary, the report and the headline', () => {
  const repo = copy('vulnerable');
  const out = path.join(work, `out${n++}`);
  const first = JSON.parse(vsg(['scan', repo, '--out', out, '--json']).stdout);
  assert.equal(first.verdict, 'BLOCKED');
  const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
  const blocking = doc.findings.filter((f) => f.blocking);
  assert.equal(blocking.length, 4);
  const today = new Date();
  const day = (d) => d.toISOString().slice(0, 10);
  const later = new Date(today.getTime() + 30 * 86400000);
  fs.writeFileSync(path.join(repo, 'vsg.accept.json'), JSON.stringify(blocking.map((f) => ({ fingerprint: f.fingerprint, reason: 'accepted for the test', approvedBy: 'Sam Rivera', approvedAt: day(today), expires: day(later) }))));
  const text = vsg(['scan', repo, '--out', out]);
  assert.equal(text.status, 0, text.stdout + text.stderr);
  const lines = text.stdout.split('\n');
  assert.equal(lines[0], 'PASS: resting on 4 accepted must-fix findings');
  assert.match(text.flat, /The highest rated of them is critical \(1 critical, 3 high\)\. Accepted by Sam Rivera \(VSG records the name given and cannot confirm that a person wrote it\)\. Passed the \d+ Quick checks that ran\./);
  assert.match(text.flat, /Known holes in your packages were not looked up \(offline\)\./);
  assert.match(text.flat, /Setting: 4 findings are switched off by vsg\.accept\.json and not counted: /);
  assert.match(text.flat, /this Stripe webhook never checks the signature/);
  const json = JSON.parse(vsg(['scan', repo, '--out', out, '--json']).stdout);
  assert.equal(json.accepted.length, 4);
  assert.ok(json.accepted.every((a) => a.title && a.severity));
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /## Settings that change this result\n\n- 4 findings are switched off by vsg\.accept\.json/);
});

test('vsg.config.json settings that relax the gate are shown with every result', () => {
  const repo = copy('fixed');
  fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ authHelpers: ['createClient'], publicTables: ['public.invoices'], requiredChecks: { remove: [{ check: 'stripe-webhook', reason: 'handled elsewhere' }] } }));
  const out = path.join(work, `out${n++}`);
  const text = vsg(['scan', repo, '--out', out]);
  assert.match(text.flat, /Setting: vsg\.config\.json says 1 required check may be skipped: stripe-webhook\./);
  assert.match(text.flat, /Setting: vsg\.config\.json tells VSG to trust these functions as sign-in checks: createClient\./);
  assert.match(text.flat, /Setting: vsg\.config\.json marks these tables as public on purpose: public\.invoices\./);
  const json = JSON.parse(vsg(['scan', repo, '--out', out, '--json']).stdout);
  assert.deepEqual(json.settings.authHelpers, ['createClient']);
  assert.deepEqual(json.settings.publicTables, ['public.invoices']);
  assert.deepEqual(json.settings.removedChecks.map((r) => r.id), ['stripe-webhook']);
  const report = fs.readFileSync(path.join(out, 'report.md'), 'utf8');
  assert.match(report, /## Settings that change this result/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')).settings.authHelpers[0], 'createClient');
});

test('a project with no settings prints no settings lines', () => {
  const text = vsg(['scan', copy('fixed'), '--out', path.join(work, `out${n++}`)]);
  assert.doesNotMatch(text.stdout, /Setting:/);
  assert.deepEqual(settingsLines(settingsInUse({}, []), []), []);
});

test('the terminal names the checks that did not apply, and the headline counts them', () => {
  const repo = path.join(work, `plain${n++}`);
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'plain', dependencies: { express: '4.19.2' } }));
  fs.writeFileSync(path.join(repo, 'server.js'), "const app = require('express')();\napp.listen(3000);\n");
  const text = vsg(['scan', repo, '--out', path.join(work, `out${n++}`)]);
  assert.equal(text.status, 0, text.stdout + text.stderr);
  assert.match(text.stdout.split('\n')[0], /^PASS: passed the \d+ Quick checks? that ran$/);
  assert.match(text.flat, /\d+ checks did not apply to this project\./);
  assert.match(text.flat, /Did not apply to this project: .*supabase-static/);
  assert.match(text.flat, /Limited coverage: this project uses Express, .* 0 request handlers/);
  assert.equal(headline('PASS', { blocking: 0, accepted: 0 }, [], 'scan'), 'PASS: passed the Quick checks that ran');
});
