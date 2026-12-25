// The vsg command with stub checks standing in for real ones, for tests that need a check to fail or find something on demand. The stubs
// are folders in VSG_TEST_STUB_DIR. The product itself refuses this: VSG_EXTRA_CHECKS_DIR may only add checks, never replace one.
import { main } from '../../src/cli/index.mjs';
import { discoverChecks } from '../../src/core/checks.mjs';

const byId = new Map((await discoverChecks()).map((c) => [c.id, c]));
for (const c of await discoverChecks([process.env.VSG_TEST_STUB_DIR])) byId.set(c.id, c);
process.exitCode = await main(process.argv.slice(2), { checks: [...byId.values()].sort((a, b) => a.id.localeCompare(b.id)) });
