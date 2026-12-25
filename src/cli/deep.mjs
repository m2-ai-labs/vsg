import { RUN_OPTIONS, runMode } from './run-common.mjs';

export default {
  name: 'deep',
  summary: 'Repository audit with the expert-review brief; --extended adds the tool-backed checks',
  usage: '[path]',
  maxPositionals: 1,
  purpose: 'Runs the Quick checks, also looks for keys in the git history, and writes the expert-review brief for your coding assistant; the verdict is INCOMPLETE until the review is in (vsg report). Malware, licenses and the outside secret, code and dependency scanners run only with --extended (after vsg setup).',
  options: [...RUN_OPTIONS,
    { flag: '--no-validate', type: 'bool', help: 'Do not validate found credentials against their issuers' },
    { flag: '--agent-command', type: 'string', arg: 'command', help: 'A command that does the review by itself (for example your assistant in headless mode). VSG prints it, then runs it without a shell' },
  ],
  examples: ['vsg deep', 'vsg deep ../my-app --json'],
  run: (args, io) => runMode('deep', args, io, { flags: { announce: (line) => io.stderr(line), ...(args.flags['agent-command'] ? { agentCommand: args.flags['agent-command'] } : {}) } }),
};
