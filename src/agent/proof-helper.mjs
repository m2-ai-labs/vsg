// Imported by reproduction tests through VSG_PROOF_HELPER (docs/review-contract.md section 4). It reports the outcome of one test run.
// Keep it free of imports so that it loads fast and cannot fail because of the rest of VSG.

// Held on the process object so a test runner that loads this module twice still allows only one report.
const REPORTED = Symbol.for('vsg.proof.reported');

function report(outcome, detail) {
  const token = process.env.VSG_PROOF_TOKEN;
  // Without any token the test is being tried out by hand: say what it would report, in words that can never count as proof.
  if (token && !/^[0-9a-f]{32}$/.test(token)) throw new Error('VSG_PROOF_TOKEN is not a proof token: this test must be run by vsg report.');
  if (process[REPORTED]) throw new Error('The outcome of this test was already reported; call reproduced() or notReproduced() only once.');
  process[REPORTED] = true;
  // The leading line break keeps the proof on its own line after output that did not end with one.
  let text = token ? `\nVSG-PROOF ${token} ${outcome}\n` : `\nDry run (no VSG_PROOF_TOKEN): this test would report "${outcome}". Only vsg report can confirm a finding.\n`;
  const extra = String(detail ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '').slice(0, 300);
  if (extra) text += `${extra}\n`;
  process.stdout.write(text);
}

export function reproduced(detail) { report('reproduced', detail); }

export function notReproduced(detail) { report('not-reproduced', detail); }
