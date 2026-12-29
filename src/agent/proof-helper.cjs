// Loaded by reproduction tests through VSG_PROOF_HELPER (docs/review-contract.md section 4). It reports the outcome of one test run.
// Keep it free of imports so that it loads fast and cannot fail because of the rest of VSG.
// It is a CommonJS file on purpose: Node, Jest and Vitest can all load a CommonJS file the same way, while an ES module
// fails inside Jest ("Must use import to load ES Module").
'use strict';

// Held on the process object so a test runner that loads this module twice still allows only one report.
const REPORTED = Symbol.for('vsg.proof.reported');

// Outside a test runner nothing ends a test that left a timer, a server or a database connection open. So the helper does: soon after an
// outcome was reported, and after a minute in any case. Neither timer keeps a finished test alive.
const ownRunner = Boolean(process.env.JEST_WORKER_ID || process.env.VITEST) || typeof setTimeout !== 'function';
const GUARD = Symbol.for('vsg.proof.guard');
if (!ownRunner && !process[GUARD]) {
  process[GUARD] = true;
  setTimeout(() => { process.stdout.write('\nStopped by VSG after 55 seconds without an end.\n', () => process.exit(1)); }, 55000).unref();
}

function report(outcome, detail) {
  const token = process.env.VSG_PROOF_TOKEN;
  // Without any token the test is being tried out by hand: say what it would report, in words that can never count as proof.
  if (token && !/^[0-9a-f]{32}$/.test(token)) throw new Error('VSG_PROOF_TOKEN is not a proof token: this test must be run by vsg report.');
  if (process[REPORTED]) throw new Error('The outcome of this test was already reported; call reproduced(), notReproduced() or inconclusive() only once.');
  process[REPORTED] = true;
  // The leading line break keeps the proof on its own line after output that did not end with one.
  let text = token ? `\nVSG-PROOF ${token} ${outcome}\n` : `\nDry run (no VSG_PROOF_TOKEN): this test would report "${outcome}". Only vsg report can confirm a finding.\n`;
  const extra = String(detail ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '').slice(0, 300);
  if (extra) text += `${extra}\n`;
  process.stdout.write(text);
  if (!ownRunner) setTimeout(() => process.exit(process.exitCode ?? 0), 1500).unref();
}

exports.reproduced = function reproduced(detail) { report('reproduced', detail); };

exports.notReproduced = function notReproduced(detail) { report('not-reproduced', detail); };

// The control failed, or the answer was one the test cannot judge: it says nothing for or against the problem.
exports.inconclusive = function inconclusive(detail) { report('inconclusive', detail); };
