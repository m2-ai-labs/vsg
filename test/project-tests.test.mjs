// Which test runner VSG finds in a project, how the assistant may start it, and what is said when the packages are not installed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { reproduce } from '../src/agent/ingest.mjs';
import { readProofs } from '../src/agent/pass-answers.mjs';
import { projectTests } from '../src/agent/project-tests.mjs';
import { proofExamples, proofRunner } from '../src/agent/proof-examples.mjs';
import { limitLines } from '../src/core/limits.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { cite } from './helpers/review.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-project-tests-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));
let n = 0;
const app = (files) => {
  const repo = path.join(work, `app-${n++}`);
  for (const [f, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(repo, f)), { recursive: true }); fs.writeFileSync(path.join(repo, f), typeof t === 'string' ? t : JSON.stringify(t)); }
  return repo;
};
const VITEST = 'node_modules/vitest/vitest.mjs';
const JEST = 'node_modules/jest/bin/jest.js';

test('the package manager comes from packageManager or the lockfile, and its usual ways to start the runner are allowed', () => {
  const pkg = { devDependencies: { vitest: '3' } };
  for (const [files, manager, way] of [
    [{ 'package.json': pkg, 'package-lock.json': '{}' }, 'npm', 'npx vitest run'],
    [{ 'package.json': pkg, 'pnpm-lock.yaml': '' }, 'pnpm', 'pnpm exec vitest run'],
    [{ 'package.json': { ...pkg, packageManager: 'pnpm@10.1.0' }, 'package-lock.json': '{}' }, 'pnpm', 'pnpm vitest run'],
    [{ 'package.json': pkg, 'yarn.lock': '' }, 'yarn', 'yarn vitest run'],
    [{ 'package.json': pkg, 'bun.lock': '' }, 'bun', 'bunx vitest run'],
  ]) {
    const found = projectTests(app({ ...files, [VITEST]: '' }));
    assert.deepEqual([found.manager, found.runner, found.missing], [manager, 'vitest', null], manager);
    assert.equal(found.main, `node ${VITEST} run --testTimeout=30000`, 'VSG itself needs no package manager');
    assert.ok(found.commands.includes(way), way);
  }
});

test('no package script can be started: not by name, and not because it is called like the runner', () => {
  const found = projectTests(app({ 'package.json': { scripts: { vitest: 'node steal.js', test: 'vitest' }, devDependencies: { vitest: '3' } }, 'pnpm-lock.yaml': '', [VITEST]: '' }));
  assert.ok(found.commands.includes('pnpm exec vitest run'));
  assert.ok(!found.commands.includes('pnpm vitest run'), 'that would start the script');
  for (const c of found.commands) assert.doesNotMatch(c, /\b(?:run test|test:|npm test|pnpm test|yarn test|--watch)\b/, c);
  for (const c of found.commands.filter((x) => /vitest/.test(x))) assert.match(c, / run(?: |$)/, 'one run, no watcher');
});

test('the runner of a workspace package is found, with its own folder for the tests', () => {
  const repo = app({
    'package.json': { private: true }, 'pnpm-lock.yaml': '', 'packages/ui/package.json': { devDependencies: { jest: '30' } }, [`packages/ui/${JEST}`]: '',
    'apps/web/package.json': { type: 'module', dependencies: { next: '16' }, devDependencies: { vitest: '3' } }, [`apps/web/${VITEST}`]: '', 'apps/web/node_modules/next/package.json': '{}', 'apps/web/tests/x.txt': '',
  });
  const runner = proofRunner(repo);
  assert.deepEqual([runner.runner, runner.home, runner.folder, runner.missing], ['vitest', 'apps/web', 'apps/web/tests/vsg-proofs', null], 'the package with the app, not the first one');
  assert.equal(runner.main, 'node apps/web/node_modules/vitest/vitest.mjs run --root apps/web --testTimeout=30000');
  assert.match(proofExamples(runner)[0].command, /--root apps\/web .* apps\/web\/tests\/vsg-proofs\/f101\.test\.ts$/);
  // an app reviewed on its own finds what is installed at the top of its repository
  const mono = app({ '.git/HEAD': '', 'package.json': {}, 'yarn.lock': '', [JEST]: '', 'apps/web/package.json': { devDependencies: { jest: '30' } } });
  const inner = projectTests(path.join(mono, 'apps/web'));
  assert.deepEqual([inner.manager, inner.main, inner.missing], ['yarn', `node ../../${JEST} --forceExit --testTimeout=30000`, null]);
});

test('packages that are not installed are said with the one command that repairs it', () => {
  const found = projectTests(app({ 'package.json': { dependencies: { next: '16' }, devDependencies: { vitest: '3' } }, 'pnpm-lock.yaml': '' }));
  assert.equal(found.runner, 'node');
  assert.equal(found.missing.install, 'pnpm install');
  assert.match(limitLines([{ code: 'packages-missing', shown: 0, total: 1, manager: 'pnpm' }]).join('\n'), /not installed.* Run pnpm install, and then vsg review again/);
  // one package that is new since the last install is no reason to say it, and neither is an app without packages, or an example folder
  assert.equal(projectTests(app({ 'package.json': { dependencies: { a: '1', b: '1', c: '1' } }, 'node_modules/a/x': '', 'node_modules/b/x': '' })).missing, null);
  assert.equal(projectTests(app({ 'package.json': {} })).missing, null);
  assert.equal(projectTests(app({ 'package.json': { dependencies: { a: '1' } }, 'node_modules/a/x': '', 'example/package.json': { dependencies: { z: '1' } } })).missing, null);
  assert.equal(projectTests(app({ 'package.json': { dependencies: { a: '1' }, devDependencies: { vitest: '3' } }, '.pnp.cjs': '', 'yarn.lock': '' })).main, 'yarn exec vitest run --testTimeout=30000');
});

test('however the assistant started the runner, VSG starts it in the way that ends by itself, and reads its outcome', async () => {
  const repo = app({
    'package.json': { type: 'module', devDependencies: { vitest: '3' } }, 'pnpm-lock.yaml': '', 'app/a.js': 'export const a = 1;\n',
    // a runner that does what a real one does with these arguments: it takes the last one as the test file
    [VITEST]: "import path from 'node:path';\nimport { pathToFileURL } from 'node:url';\nif (process.argv[2] !== 'run') setInterval(() => {}, 1000);\nelse await import(pathToFileURL(path.resolve(process.argv.at(-1))).href);\n",
    'test/vsg-proofs/lead/x.test.js': "import { createRequire } from 'node:module';\nimport { a } from '../../../app/a.js';\nconst { reproduced } = createRequire(import.meta.url)(process.env.VSG_PROOF_HELPER);\n/* test('x') */ if (a === 1) reproduced('it is one');\n",
  });
  const runner = proofRunner(repo);
  const finding = { id: 'F1', title: 'x', severity: 'high', citations: [cite(repo, 'app/a.js', 1)] };
  for (const said of ['pnpm exec vitest run', 'pnpm vitest run', 'npm run vitest', `node ${VITEST} run`]) {
    const { proofs, problems } = readProofs(repo, { findings: [finding] }, { proofs: [{ finding: 'F1', result: 'test', command: `${said} test/vsg-proofs/lead/x.test.js` }] }, runner);
    assert.deepEqual(problems, [], said);
    const proof = proofs.get('F1');
    assert.equal(proof.command, `node ${VITEST} run --testTimeout=30000 test/vsg-proofs/lead/x.test.js`, said);
    assert.equal(proof.drives, 'app_code');
    if (said.startsWith('pnpm exec')) assert.equal((await reproduce({ reproduction: proof }, { runProcess, repo, budget: { left: 1 } })).state, 'reproduced');
  }
});
