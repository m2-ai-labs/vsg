import path from 'node:path';
import { discoverChecks } from '../core/checks.mjs';
import { defaultChecksDir, vsgHome } from '../core/paths.mjs';
import { loadRegistry } from '../core/registry.mjs';
import { loadPortfolio, runPortfolio } from '../portfolio/index.mjs';
import { prepareLive } from './live-common.mjs';

export default {
  name: 'portfolio',
  summary: 'Run across every product in ~/.vsg/portfolio.json',
  usage: '',
  maxPositionals: 0,
  purpose: 'Runs each registered product through scan or deep, one after another, and writes the outputs plus summary.md and summary.json to ~/.vsg/portfolio/<date>/ (never inside a product). A product with a registered "url" also gets the passive live checks. The tool-backed checks run only when VSG_EXTENDED=1 is set. A product that fails is recorded and the run continues. The exit code is the worst verdict. Dated folders older than 90 days are removed. Schedule it with Windows Task Scheduler (see README); vsg never creates scheduled tasks.',
  options: [
    { flag: '--config', type: 'string', arg: 'file', help: 'Portfolio file (default: ~/.vsg/portfolio.json)' },
    { flag: '--offline', type: 'bool', help: 'Make no network request: the code checks run offline and no URL is checked' },
  ],
  examples: ['vsg portfolio', 'vsg portfolio --config ./portfolio.json --json'],
  async run({ flags }, io) {
    const home = io.env?.VSG_HOME || vsgHome();
    const products = loadPortfolio(flags.config ? path.resolve(io.cwd, flags.config) : path.join(home, 'portfolio.json'));
    const dirs = [defaultChecksDir, ...(io.env.VSG_EXTRA_CHECKS_DIR ? [io.env.VSG_EXTRA_CHECKS_DIR] : [])];
    const checks = io.checks ?? await discoverChecks(dirs);
    const registry = loadRegistry(io.registryDir);
    const { summary, dir, pruned, exitCode } = await runPortfolio(products, {
      home, checks, registry, offline: flags.offline === true, now: io.now, progress: (l) => io.stderr(l),
      prepareLive: (url, repo) => prepareLive(url, { io, repo, offline: flags.offline === true }),
    });
    if (flags.json) io.stdout(JSON.stringify({ ...summary, outputs: { dir, summary: path.join(dir, 'summary.md') }, pruned }));
    else {
      io.stdout(`Portfolio ${summary.verdict}: ${summary.products.length} product(s)`);
      for (const p of summary.products) io.stdout(`  ${p.name}: ${p.verdict}, ${p.mustFix} must fix, ${p.error ? `run failed: ${p.error}` : `${p.notRun.length} check(s) did not run`}`);
      io.stdout(`Summary: ${path.join(dir, 'summary.md')}`);
    }
    return exitCode;
  },
};
