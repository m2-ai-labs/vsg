// Asking the owner something in the terminal: one line at a time, with a time limit, and only when a person can be there to answer.
import readline from 'node:readline/promises';

export const ANSWER_WAIT_MS = 2 * 60_000;

/**
 * Returns a function (text) -> what was typed, or null when nobody answered in time, or null when there is nobody to ask: no terminal,
 * piped input, a build server (CI), --json. `io.ask`, `input` and `output` let tests answer.
 */
export function terminalAsker(io, { json = false, waitMs = ANSWER_WAIT_MS, signal, input = process.stdin, output = process.stderr } = {}) {
  if (json || io.env?.CI) return null;
  if (io.ask) return io.ask;
  if (!input.isTTY || !output.isTTY) return null;
  return async (text) => {
    const rl = readline.createInterface({ input, output });
    // readline takes Ctrl+C for itself: pass it on, so that it stops the review like anywhere else
    rl.on('SIGINT', () => process.emit('SIGINT'));
    const late = AbortSignal.timeout(waitMs);
    try {
      return await rl.question(text, { signal: signal ? AbortSignal.any([late, signal]) : late });
    } catch { output.write('\n'); return null; } finally { rl.close(); }
  };
}
