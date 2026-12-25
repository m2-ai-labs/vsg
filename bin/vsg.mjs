#!/usr/bin/env node
// Entry point. Commands live in src/cli/; shared logic in src/core/.
import v8 from 'node:v8';
import { fileURLToPath } from 'node:url';

// A check reads and parses many files and then drops them. Left to itself, Node lets several hundred MiB of that dropped data pile up
// before it clears any (on the 1,000-file benchmark: about 100 MiB in use, 520 MiB held). This lets the pile grow only to about twice
// what is in use. It changes when memory is freed, never what the checks see, and it sets no upper limit, so a large project still fits.
v8.setFlagsFromString('--heap-growing-percent=100');

// Loaded here and not with "import" above, so that a copy whose packages were never installed gets a plain answer.
async function load() {
  try {
    return (await import('../src/cli/index.mjs')).main;
  } catch (e) {
    const missing = e?.code === 'ERR_MODULE_NOT_FOUND' ? /Cannot find package '([^']+)'/.exec(e.message)?.[1] : null;
    if (!missing) throw e;
    const message = `VSG needs the package "${missing}", which is not installed. Run "npm ci" in ${fileURLToPath(new URL('..', import.meta.url))} and then try again.`;
    if (process.argv.includes('--json')) process.stdout.write(`${JSON.stringify({ verdict: null, error: message, exitCode: 3 })}\n`);
    process.stderr.write(`${message}\n`);
    return null;
  }
}

const main = await load();
process.exitCode = main ? await main(process.argv.slice(2)) : 3;
