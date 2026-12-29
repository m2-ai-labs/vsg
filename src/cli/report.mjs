import path from 'node:path';
import { findingsPath, NOT_SHOWN, shownPath } from '../agent/ingest.mjs';
import { idLabel } from '../core/report.mjs';
import { reportWithAgentFindings } from '../agent/report.mjs';
import { cleanLine } from '../core/findings.mjs';
import { OFFLINE_NO_EFFECT } from './parse.mjs';
import { printResult, reviewCommand } from './run-common.mjs';
import { shownOnce } from '../core/twins.mjs';

export default {
  name: 'report',
  summary: 'Merge agent findings and recompute the verdict',
  usage: '[path]',
  maxPositionals: 1,
  purpose: 'Reads the previous deep run in the output directory plus <out>/agent/findings.json. It validates the file, rejects findings that cite missing files, runs each reproduction command (at most 20, 120 seconds each, no shell), and rewrites the report and verdict. It does not rescan.',
  options: [{ flag: '--out', type: 'string', arg: 'dir', help: 'Output directory of the deep run (default: <path>/.vsg)' },
    { ...OFFLINE_NO_EFFECT, help: 'Accepted and changes nothing: VSG makes no network request here (the test commands in the review file run as written)' }],
  examples: ['vsg report', 'vsg report ../my-app --out ../scan-output', 'vsg report --json'],
  async run({ flags, positionals }, io, extra = {}) {
    const repo = path.resolve(io.cwd, positionals[0] ?? '.');
    const result = await reportWithAgentFindings({ repo, out: flags.out ? path.resolve(io.cwd, flags.out) : undefined, now: io.now, progress: (l) => io.stderr(l) });
    const code = printResult('deep', result, flags, io, { review: reviewCommand(positionals, flags), ...extra });
    const notShown = shownOnce(result.findings).filter((f) => f.review?.reproduction === 'not-reproduced' && f.status !== 'accepted');
    // after vsg review the builder edits no review file: the report lists these, and the result stays one screen
    if (!flags.json && notShown.length && !extra.byReview) {
      const serious = notShown.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
      io.stdout(`${NOT_SHOWN}${serious ? ` (${serious} rated High or Critical)` : ''}:`);
      for (const f of notShown) io.stdout(`  ${f.severity === 'critical' || f.severity === 'high' ? f.severity.toUpperCase() : f.severity}: ${cleanLine(f.title)}${f.location?.file ? ` (${cleanLine(f.location.file)}${f.location.line ? `:${f.location.line}` : ''})` : ''} [${idLabel(f)}]`);
      io.stdout('A test that does not show a flaw is not proof that the flaw is gone. Check each one; if it really is fixed, remove the finding from the review file and run vsg report again.');
      io.stdout(`Review file: ${shownPath(repo, findingsPath(result.outputs.dir))}`);
    }
    return code;
  },
};
