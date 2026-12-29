// How to write a proof test in this project: which test runner it has, a working example for that runner, and the exact command. The
// commands start the runner's own file with node, because VSG runs them without a shell and the same line then works on every system.
import fs from 'node:fs';
import path from 'node:path';
import { packageRoot } from '../core/paths.mjs';
import { projectTests } from './project-tests.mjs';


/** The only folder proof tests of vsg review may go in. Its parent is the test folder of the project, or of the package `home` in it. */
export function proofFolder(repo, home = '') {
  const parent = ['test', 'tests', '__tests__'].find((d) => { try { return fs.statSync(path.join(repo, home, d)).isDirectory(); } catch { return false; } }) ?? 'test';
  return `${home ? `${home}/` : ''}${parent}/vsg-proofs`;
}

/** What projectTests() found, with the folder for the tests and the name of the first one: { runner, main, commands, same, missing, esm, folder, file }. */
export function proofRunner(repo) {
  const found = projectTests(repo);
  let pkg = {};
  try { pkg = JSON.parse(fs.readFileSync(path.join(repo, found.home, 'package.json'), 'utf8')); } catch { /* no manifest: plain node */ }
  const esm = pkg.type === 'module';
  const folder = proofFolder(repo, found.home);
  return { ...found, esm, folder, file: `${folder}/f101.test.${found.runner === 'vitest' || found.runner === 'bun' ? 'ts' : found.runner === 'jest' && !esm ? 'js' : 'mjs'}` };
}

/** The way from a folder of the project back to its root, for the imports of a test. */
export const up = (folder) => '../'.repeat(folder.split('/').length);

const BODY = `  // The control: the owner can read their own record. If this fails, the set-up is broken and the test decides nothing.
  if ((await callAs('user-a')).status !== 200) return inconclusive('control failed: the owner cannot read the record');
  const response = await callAs('user-b'); // user B asks for user A's record
  if (response.status === 200) reproduced('user B read a record of user A');
  else if (response.status === 403 || response.status === 404) notReproduced('user B was refused');
  else inconclusive(\`unexpected answer \${response.status}\`);`;

export const JEST_CJS_EXAMPLE = `/** @jest-environment node */
const helper = process.env.VSG_PROOF_HELPER; // set by VSG
if (!helper) throw new Error('This is a proof test of VSG. Run it with: vsg proof');
const { reproduced, notReproduced, inconclusive } = require(helper);
// jest.mock('...') calls for the outside world go here (database client, provider SDK). Never mock the code under test.

test('user B asks for a record of user A', async () => {
  // callAs(user) stands for your own few lines that call the real handler with fake request and session objects
${BODY}
});
`;

export const JEST_ESM_EXAMPLE = `/** @jest-environment node */
import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER; // set by VSG
if (!helper) throw new Error('This is a proof test of VSG. Run it with: vsg proof');
const { reproduced, notReproduced, inconclusive } = createRequire(import.meta.url)(helper);
// jest.unstable_mockModule('...') and then await import('...') of the real code go here

test('user B asks for a record of user A', async () => {
  // callAs(user) stands for your own few lines that call the real handler with fake request and session objects
${BODY}
});
`;

export const VITEST_EXAMPLE = `// @vitest-environment node
import { createRequire } from 'node:module';
import { test, vi } from 'vitest';
const helper = process.env.VSG_PROOF_HELPER; // set by VSG
if (!helper) throw new Error('This is a proof test of VSG. Run it with: vsg proof');
const { reproduced, notReproduced, inconclusive } = createRequire(import.meta.url)(helper);
// vi.mock('...') calls for the outside world go here (database client, provider SDK). Never mock the code under test.

test('user B asks for a record of user A', async () => {
  // callAs(user) stands for your own few lines that call the real handler with fake request and session objects
${BODY}
});
`;

export const BUN_EXAMPLE = VITEST_EXAMPLE.replace('// @vitest-environment node\n', '').replace("import { test, vi } from 'vitest';", "import { mock, test } from 'bun:test';").replace("vi.mock('...')", "mock.module('...', () => ({ ... }))");

/** The complete Node example of the playbook: it needs no packages and finds the "@/" alias. */
export function nodeExample() {
  const text = fs.readFileSync(path.join(packageRoot, 'playbook', 'README.md'), 'utf8').replace(/\r\n/g, '\n');
  const code = /```js\n(\/\/ test\/security\/invoice-owner\.test\.mjs[\s\S]*?)```/.exec(text)?.[1] ?? '';
  return code.replace(/^\/\/ vsg report sets VSG_PROOF_HELPER\..*\n/m, '// Set by VSG. Never write its path into the test.\n');
}

/** [{ title, code, command }] for the project's runner, plain node last. */
export function proofExamples(r) {
  const node = { title: 'Plain Node, with stand-ins for the framework and the database (no packages needed)', code: nodeExample().replaceAll('test/security/', `${r.folder}/`).replaceAll("'../../", `'${up(r.folder)}`), command: `node ${r.folder}/invoice-owner.test.mjs` };
  if (r.runner === 'jest') {
    return [r.esm
      ? { title: 'Jest, in a project of ES modules', code: JEST_ESM_EXAMPLE, command: `${r.main} ${r.file}` }
      : { title: 'Jest', code: JEST_CJS_EXAMPLE, command: `${r.main} ${r.file}` }];
  }
  if (r.runner === 'vitest') return [{ title: 'Vitest', code: VITEST_EXAMPLE, command: `${r.main} ${r.file}` }];
  if (r.runner === 'bun') return [{ title: 'The test runner of Bun', code: BUN_EXAMPLE, command: `${r.main} ${r.file}` }];
  return [node];
}
