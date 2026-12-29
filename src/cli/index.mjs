// Command dispatch. main() returns the exit code (0 PASS, 1 BLOCKED, 2 INCOMPLETE, 3 usage, configuration, authorization or lock error).
import { UsageError } from '../core/errors.mjs';
import { cleanLine } from '../core/findings.mjs';
import { vsgVersion } from '../core/pipeline.mjs';
import { commandHelp, EXIT_TEXT, parseArgs } from './parse.mjs';
import cite from './cite.mjs';
import deep from './deep.mjs';
import doctor from './doctor.mjs';
import portfolio from './portfolio.mjs';
import proof from './proof.mjs';
import report from './report.mjs';
import review from './review.mjs';
import release from './release.mjs';
import rules from './rules.mjs';
import scan from './scan.mjs';
import setup from './setup.mjs';
import url from './url.mjs';
import verify from './verify.mjs';

const byName = new Map([setup, doctor, scan, deep, review, rules, cite, proof, report, url, verify, release, portfolio].map((c) => [c.name, c]));
export const COMMANDS = [...byName.values()].map((c) => [c.name, c.summary]);
export const EXIT = { PASS: 0, BLOCKED: 1, INCOMPLETE: 2, USAGE: 3 };

export function helpText() {
  const width = Math.max(...COMMANDS.map(([name]) => name.length));
  return [
    'Usage: vsg <command> [options]',
    '',
    'Commands:',
    ...COMMANDS.map(([name, summary]) => `  ${name.padEnd(width)}  ${summary}`),
    '',
    'Run vsg <command> --help for a command\'s options and examples.',
    'Common options: --out <dir> (output directory), --json (one JSON summary on stdout), --help; vsg --version prints the version.',
    EXIT_TEXT,
  ].join('\n');
}

const defaultIo = () => ({
  stdout: (l) => process.stdout.write(`${l}\n`),
  stderr: (l) => process.stderr.write(`${l}\n`),
  cwd: process.cwd(),
  env: process.env,
});

export async function main(argv, ioOverrides = {}) {
  const io = { ...defaultIo(), ...ioOverrides };
  const [name, ...rest] = argv;
  if (name === '--version' || name === '-v') { io.stdout(`vsg ${vsgVersion()}`); return EXIT.PASS; }
  if (!name || name === '--help' || name === '-h' || name === 'help') { io.stdout(helpText()); return EXIT.PASS; }
  const cmd = byName.get(name);
  if (!cmd) { io.stderr(`Unknown command "${name}". Run vsg --help.`); return EXIT.USAGE; }
  // with --json a caller gets one JSON line whatever happens, so an empty answer never has to be guessed at
  const failed = (code, message) => {
    if (rest.includes('--json')) io.stdout(JSON.stringify({ verdict: code === EXIT.INCOMPLETE ? 'INCOMPLETE' : null, error: message, exitCode: code }));
    io.stderr(message);
    return code;
  };
  try {
    const args = parseArgs(name, rest, cmd.options);
    if (args.flags.help) { io.stdout(commandHelp(cmd.describe ? await cmd.describe() : cmd)); return EXIT.PASS; }
    if (args.positionals.length > cmd.maxPositionals) throw new UsageError(`Too many arguments for vsg ${name}. Run vsg ${name} --help.`);
    return await cmd.run(args, io);
  } catch (e) {
    if (e instanceof UsageError) return failed(EXIT.USAGE, cleanLine(e.message));
    // an unexpected internal error is never a PASS
    return failed(EXIT.INCOMPLETE, `VSG itself failed while running "vsg ${name}", so no result was produced. This is not a pass: nothing was judged. Details: ${cleanLine(e.message)}`);
  }
}
