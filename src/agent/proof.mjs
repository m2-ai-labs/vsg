// Proof tokens (docs/review-contract.md section 4): a reproduction counts only when its output carries this run's one-time token.
// The exit code is never used to decide the outcome.
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const helperPath = fileURLToPath(new URL('./proof-helper.mjs', import.meta.url));

export const newProofToken = () => crypto.randomBytes(16).toString('hex');

// node --test prints a test's own output as a TAP comment ("# ...") when its output is piped, so one leading "# " is allowed.
const PROOF_LINE = /^(?:# )?VSG-PROOF ([0-9a-f]{32}) (reproduced|not-reproduced)$/;

/**
 * Reads the combined stdout and stderr of a reproduction command. Returns 'reproduced', 'not-reproduced' or 'did-not-run'.
 * Only whole lines with this token count. Repeats of one outcome count once; both outcomes, or no line, mean the test did not run.
 */
export function readProof(output, token) {
  const outcomes = new Set();
  for (const line of String(output ?? '').split(/\r\n|\r|\n/)) {
    const m = PROOF_LINE.exec(line.trim());
    if (m && m[1] === token) outcomes.add(m[2]);
  }
  return outcomes.size === 1 ? [...outcomes][0] : 'did-not-run';
}
