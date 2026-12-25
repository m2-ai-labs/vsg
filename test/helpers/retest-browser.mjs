// Runs one browser-side check on a project held in memory, and on a changed copy of it, then compares the two runs the way
// `vsg scan --compare` does.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareRuns } from '../../src/core/compare.mjs';
import { detect } from '../../src/core/detect.mjs';
import { makeFinding } from '../../src/core/findings.mjs';

const write = (repo, files) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
};
const fresh = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-rt-'));
const context = (repo) => ({ repo, detection: detect(repo), config: {} });

export async function scanFiles(check, files) {
  const repo = fresh();
  try {
    write(repo, files);
    return await check.run(context(repo));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

/** The states the comparison gives the findings of the first run, after the project is replaced by `after`. */
export async function retest(check, before, after) {
  const repo = fresh();
  try {
    const run = async (files) => {
      for (const entry of fs.readdirSync(repo)) fs.rmSync(path.join(repo, entry), { recursive: true, force: true });
      write(repo, files);
      const ctx = context(repo);
      const applies = check.applies(ctx);
      const result = applies === true ? await check.run(ctx) : null;
      return {
        vsgVersion: 'test', runtimeSnapshot: { end: { checksDigest: 'same' } }, mode: 'scan',
        findings: (result?.findings ?? []).map((f) => makeFinding(f, check.id)),
        coverage: [result ? { id: check.id, status: 'ran', reason: result.reason, subjects: result.subjects } : { id: check.id, status: 'not_applicable', reason: applies.reason }],
      };
    };
    const first = await run(before);
    const second = await run(after);
    const comparison = compareRuns(first, second, { repo, scopedFiles: new Set(Object.keys(after)) });
    return { first: first.findings, states: comparison.items.filter((i) => i.previous).map((i) => i.state) };
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
