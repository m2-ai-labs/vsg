import { discoverChecks, selectChecks } from '../core/checks.mjs';
import { REQUIRED_CHECKS } from '../core/gate.mjs';
import { RUN_OPTIONS, runMode } from './run-common.mjs';

const WHEN = { supabase: 'with Supabase', stripe: 'with Stripe', nextjs: 'with Next.js' };

/**
 * One line for each check a plain scan runs: the same selection the run makes, so the help cannot leave one out. The gate table gives
 * the order and the condition; a check that is not in that table only gives advice, and the result never depends on it.
 */
async function quickChecks() {
  const table = REQUIRED_CHECKS.scan.map((row) => row.id);
  const place = (id) => (table.includes(id) ? table.indexOf(id) : table.length);
  return selectChecks(await discoverChecks(), 'scan').sort((a, b) => place(a.id) - place(b.id)).map(({ id, title }) => {
    const row = REQUIRED_CHECKS.scan.find((r) => r.id === id);
    const note = id === 'unsafe-html' ? ' (with React, Vue, Svelte, Angular or Astro)' : !row ? ' (advice only)' : WHEN[row.when] ? ` (${WHEN[row.when]})` : '';
    return `  ${id}: ${title}${note}`;
  });
}

const command = {
  name: 'scan',
  summary: 'Quick check of a project folder; needs only Node and never runs project code',
  usage: '[path]',
  maxPositionals: 1,
  purpose: 'Runs the Quick checks, listed below, on a project folder. It gives a PASS, BLOCKED or INCOMPLETE verdict and says what it did not check. It needs only Node, downloads no tools, never installs packages or runs project code, and writes only to its output directory. It looks up your package versions in a public database of known problems unless --offline is given. Add --extended for the tool-backed checks (dependency changes and known problems, secret scanning, code rules, workflows, container settings) after running vsg setup.',
  options: RUN_OPTIONS,
  examples: ['vsg scan', 'vsg scan ../my-app --out ../scan-output', 'vsg scan --json'],
  run: (args, io) => runMode('scan', args, io),
  /** The help page, with the list of checks. */
  describe: async () => ({ ...command, purpose: `${command.purpose}\n\nQuick checks (some decide for themselves that there is nothing to judge):\n${(await quickChecks()).join('\n')}` }),
};

export default command;
