import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { UsageError } from '../core/errors.mjs';
import { vsgHome } from '../core/paths.mjs';
import { retestCommand } from '../live/retest.mjs';
import { LIVE_OPTIONS, prepareLive, requireDirectory } from './live-common.mjs';
import { RUN_OPTIONS, runMode } from './run-common.mjs';

export default {
  name: 'url',
  summary: 'Live checks of a registered target (headers, cookies, CORS, exposed files; with --extended, keys in served JavaScript; with --active, data exposure)',
  usage: '<url>',
  maxPositionals: 1,
  purpose: 'Reads pages and files of a registered target with ordinary GET requests (2 per second or less) and reports headers, cookie flags, CORS, exposed sensitive files, source maps and mail DNS records. With --extended (after vsg setup) it also scans the served JavaScript for secret keys. The origin must be listed in ~/.vsg/targets.json or in the "urls" of the repository\'s vsg.config.json; otherwise it exits 3 before any request. Nothing is written to the target. With --active (ownership proof required, see vsg verify) it also asks whether a visitor or a second test account can read data they should not (docs/live.md).',
  options: [
    { flag: '--out', type: 'string', arg: 'dir', help: 'Output directory (default: ~/.vsg/url/<host>)' },
    { flag: '--repo', type: 'string', arg: 'dir', help: 'Product repository whose vsg.config.json urls and vsg.accept.json apply (default: the current directory when it has a vsg.config.json)' },
    { flag: '--extended', type: 'bool', help: 'Also scan the served JavaScript for secret keys (run vsg setup first). VSG_EXTENDED=1 does the same' },
    RUN_OPTIONS.find((o) => o.flag === '--compare'),
    ...LIVE_OPTIONS,
  ],
  examples: ['vsg url https://staging.example.com', 'vsg url http://127.0.0.1:3000 --extended --json', 'vsg url https://preview.example.com --repo ../my-app', 'vsg url https://staging.example.com --compare ~/.vsg/url/staging.example.com'],
  async run(args, io) {
    const urlText = args.positionals[0];
    if (!urlText) throw new UsageError('vsg url needs the URL to check. Run vsg url --help.');
    let repo = args.flags.repo ? path.resolve(io.cwd, args.flags.repo) : null;
    if (repo) requireDirectory(repo);
    else if (fs.existsSync(path.join(io.cwd, 'vsg.config.json'))) repo = io.cwd;
    const live = await prepareLive(urlText, { io, repo, rateFlag: args.flags.rate, active: args.flags.active, resourcesFlag: args.flags.resources });
    const home = io.env?.VSG_HOME || vsgHome();
    const out = path.join(home, 'url', live.auth.host.replace(/[^A-Za-z0-9.-]/g, '_'));
    // The pipeline wants a repository directory for config and acceptances. With none, an empty scratch directory stands in.
    const scratch = repo ? null : fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-url-'));
    const resources = args.flags.resources ? path.resolve(io.cwd, args.flags.resources) : null;
    live.session.retest = retestCommand({ command: 'url', urlText, shownUrl: live.auth.displayUrl, repo, flags: { ...args.flags, resources } });
    try {
      return await runMode('url', args, io, { repo: repo ?? scratch, out, flags: { ...live.flags, noReview: !repo, noProject: !repo }, info: live.info, retest: live.session.retest });
    } finally {
      if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
    }
  },
};
