// Minimal argument parser driven by each command's option table. Unknown flags are a usage error (exit 3).
import { UsageError } from '../core/errors.mjs';

export const COMMON_OPTIONS = [
  { flag: '--json', type: 'bool', help: 'Print one JSON summary to stdout instead of text' },
  { flag: '--help', alias: '-h', type: 'bool', help: 'Show this help' },
];

// For a command that never uses the network, so that somebody who adds --offline to every command is not stopped.
export const OFFLINE_NO_EFFECT = { flag: '--offline', type: 'bool', help: 'Accepted and changes nothing: this command makes no network request' };

export function parseArgs(command, argv, options) {
  const all = [...options, ...COMMON_OPTIONS];
  const flags = {};
  const positionals = [];
  const find = (token) => all.find((o) => o.flag === token || o.alias === token);
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') { positionals.push(...argv.slice(i + 1)); break; }
    if (!token.startsWith('-') || token === '-') { positionals.push(token); continue; }
    const eq = token.indexOf('=');
    const name = token.startsWith('--') && eq > 0 ? token.slice(0, eq) : token;
    const opt = find(name);
    if (!opt) throw new UsageError(`Unknown option "${name}" for vsg ${command}. Run vsg ${command} --help.`);
    const key = opt.flag.slice(2);
    if (opt.type === 'bool') {
      if (eq > 0) throw new UsageError(`Option ${opt.flag} does not take a value. Run vsg ${command} --help.`);
      flags[key] = true;
    } else {
      const value = eq > 0 ? token.slice(eq + 1) : argv[++i];
      if (value === undefined || value.startsWith('--')) throw new UsageError(`Option ${opt.flag} needs a value. Run vsg ${command} --help.`);
      flags[key] = value;
    }
  }
  return { flags, positionals };
}

export const EXIT_TEXT = 'Exit codes: 0 PASS, 1 BLOCKED, 2 INCOMPLETE, 3 usage, configuration, authorization or lock error';

export function commandHelp(cmd) {
  const opts = [...cmd.options, ...COMMON_OPTIONS];
  const label = (o) => `${o.alias ? `${o.alias}, ` : ''}${o.flag}${o.type === 'string' ? ` <${o.arg ?? 'value'}>` : ''}`;
  const width = Math.max(...opts.map((o) => label(o).length));
  return [
    `vsg ${cmd.name}: ${cmd.summary}`,
    '',
    `Usage: vsg ${cmd.name}${cmd.usage ? ` ${cmd.usage}` : ''} [options]`,
    '',
    cmd.purpose,
    '',
    'Options:',
    ...opts.map((o) => `  ${label(o).padEnd(width)}  ${o.help}`),
    '',
    'Examples:',
    ...cmd.examples.map((e) => `  ${e}`),
    '',
    EXIT_TEXT,
  ].join('\n');
}
