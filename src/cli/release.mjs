import path from 'node:path';
import { UsageError } from '../core/errors.mjs';
import { retestCommand } from '../live/retest.mjs';
import { LIVE_OPTIONS, prepareLive, requireDirectory } from './live-common.mjs';
import { RUN_OPTIONS, runMode } from './run-common.mjs';

export default {
  name: 'release',
  summary: 'Deep audit plus passive live checks against a registered preview URL',
  usage: '[path]',
  maxPositionals: 1,
  purpose: 'Runs the deep audit in release mode, then the passive live checks against the registered preview URL, and writes one combined set of outputs and one verdict. Only with --extended (after vsg setup) does it run the tool-backed checks, including malware, your project scripts (typecheck, lint, test, build), the SBOM (list of packages) and the scan of served JavaScript for keys. The URL must be registered (see vsg url --help). Without --url the live checks are reported as did-not-run, so the verdict is INCOMPLETE rather than PASS. vsg never starts the app. With --active (ownership proof required, see vsg verify) it also runs the database exposure and cross-account tests (docs/live.md).',
  options: [
    ...RUN_OPTIONS,
    { flag: '--url', type: 'string', arg: 'url', help: 'Registered preview URL to check (required for a PASS)' },
    { flag: '--no-validate', type: 'bool', help: 'Do not validate found credentials against their issuers' },
    ...LIVE_OPTIONS,
  ],
  examples: ['vsg release --url https://preview.example.com', 'vsg release ../my-app --url http://127.0.0.1:3000 --json'],
  async run(args, io) {
    const repo = path.resolve(io.cwd, args.positionals[0] ?? '.');
    requireDirectory(repo);
    if (!args.flags.url) {
      if (args.flags.active || args.flags.resources) throw new UsageError('--active and --resources need --url <your site>.');
      io.stderr('No --url was given, so the live checks will not run and the verdict cannot be PASS.');
      return runMode('release', args, io);
    }
    const live = await prepareLive(args.flags.url, { io, repo, rateFlag: args.flags.rate, active: args.flags.active, resourcesFlag: args.flags.resources, offline: args.flags.offline });
    const resources = args.flags.resources ? path.resolve(io.cwd, args.flags.resources) : null;
    live.session.retest = retestCommand({ command: 'release', urlText: args.flags.url, shownUrl: live.auth.displayUrl, repo, flags: { ...args.flags, resources } });
    return runMode('release', args, io, { repo, flags: live.flags, info: live.info, retest: live.session.retest });
  },
};
