// The privacy promise: a private package name is never part of a request. Each layout is run against a local stand-in that records
// every request. Private names all carry the marker "zzcorp" (or "ZZCorp"); public ones do not. All names are invented.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { rm, tmp } from './helpers/index.mjs';
import { osvStub, runDeps, writeTree } from './helpers/osv-stub.mjs';

const oldHome = process.env.VSG_HOME;
let work;
let home;
let n = 0;
before(() => { work = tmp(); home = tmp(); process.env.VSG_HOME = home; });
after(() => { rm(work); rm(home); if (oldHome === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = oldHome; });

const INDEX = '--extra-index-url https://pypi.zzcorp.example/simple';
const reg = (name) => `https://registry.npmjs.org/${name}/-/x.tgz`;
const uvPackage = (name, registry = 'https://pypi.org/simple') => `[[package]]\nname = "${name}"\nversion = "1.0.0"\nsource = { registry = "${registry}" }\n`;
const uvLock = (...packages) => `version = 1\n\n${packages.join('\n')}`;
const npmLock = (packages) => ({ lockfileVersion: 3, packages: { '': {}, ...packages } });
const pnpmLock = (...names) => `lockfileVersion: '9.0'\npackages:\n${names.map((x) => `  '${x}@1.0.0':\n    resolution: {integrity: sha512-a}\n`).join('')}`;
const utf16 = (text) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);

/** Runs one project and returns the names that were sent. Fails when a private marker is in any part of any request. */
async function sent(files) {
  const repo = path.join(work, `p${++n}`);
  writeTree(repo, {});
  for (const [rel, content] of Object.entries(files)) {
    if (Buffer.isBuffer(content)) { writeTree(repo, { [rel]: '' }); fs.writeFileSync(path.join(repo, rel), content); } else writeTree(repo, { [rel]: content });
  }
  const stub = await osvStub();
  try {
    // a fresh cache per layout: a cached answer would hide a name from the recording
    process.env.VSG_HOME = path.join(home, `h${n}`);
    const r = await runDeps(repo, path.join(work, `o${n}`), { stub });
    assert.equal(r.check.status, 'ran', r.check.reason);
    assert.doesNotMatch(JSON.stringify(stub.requests), /zzcorp/i);
    return stub.queried().map((q) => q.package.name).sort();
  } finally { await stub.close(); }
}

const LAYOUTS = {
  'p12: an index line covers the file it includes': [[], {
    'requirements.txt': '--index-url https://pypi.zzcorp.example/simple\n-r requirements-internal.txt\nquill-pin==1.0.0\n',
    'requirements-internal.txt': 'zzcorp-billing-core==2.3.1\nzzcorp-auth-client==0.9.4\n' }],
  'p13: an index line covers the file that includes it': [[], {
    'requirements.txt': `${INDEX}\nzzcorp-req-main==1.0.0\n`, 'requirements-dev.txt': '-r requirements.txt\nzzcorp-test-kit==1.0.0\nquill-pin==1.0.0\n' }],
  'p14: a name uv.lock marks private is not sent from the exported requirements file': [['quill-pin'], {
    'uv.lock': uvLock(uvPackage('zzcorp-ml-two', 'https://pypi.zzcorp.example/simple'), uvPackage('quill-pin')),
    'requirements.txt': 'quill-pin==1.0.0\nzzcorp-ml-two==1.0.0\n' }],
  'names are compared the Python way (ZZCorp_Core and zzcorp.core)': [['quill-pin'], {
    'uv.lock': uvLock(uvPackage('zzcorp-core', 'https://pypi.zzcorp.example/simple')),
    'requirements.txt': 'ZZCorp_Core==1.0.0\nquill-pin==1.0.0\n', 'docs/requirements.txt': 'ZZcorp.Core==2.0.0\n' }],
  'a private name that also exists publicly stays private everywhere': [['quill-pin'], {
    'requirements.txt': `${INDEX}\nzzcorp-shared==1.0.0\n`,
    'tools/uv.lock': uvLock(uvPackage('zzcorp-shared')), 'other/requirements.txt': 'zzcorp_shared==3.0.0\nquill-pin==1.0.0\n' }],
  'extras, environment markers, hashes and line continuations': [[], {
    'requirements.txt': '--extra-index-url \\\n    https://pypi.zzcorp.example/simple\n-r more.txt\n',
    'more.txt': 'ZZCorp_Kit[aws,gcp]==1.0.0 ; sys_platform == "linux"  # internal\nzzcorp-hashed==2.0.0 \\\n    --hash=sha256:aaaa\n' }],
  'includes three levels deep, short and joined option forms': [[], {
    'requirements.txt': '-rdeps/one.txt\nzzcorp-top==1.0.0\n', 'deps/one.txt': '--requirement=two.txt\nzzcorp-one==1.0.0\n',
    'deps/two.txt': '-r three.txt\n', 'deps/three.txt': '-ihttps://pypi.zzcorp.example/simple\nzzcorp-three==1.0.0\n' }],
  'a relative include that leaves a folder and comes back in': [[], {
    'requirements/dev.txt': '-r ../requirements/base.txt\nzzcorp-dev-kit==1.0.0\n', 'requirements/base.txt': `${INDEX}\nzzcorp-base==1.0.0\n` }],
  'a file of another name that includes the requirements and sets the index': [[], {
    'deploy/server.txt': `${INDEX}\n-r ../requirements.txt\n`, 'requirements.txt': 'zzcorp-app==1.0.0\n' }],
  'a constraints file that sets the index': [[], {
    'requirements.txt': '-c constraints.txt\nzzcorp-constrained==1.0.0\n', 'constraints.txt': `${INDEX}\nzzcorp-pin==1.0.0\n` }],
  'an include that leads out of the project, to a file VSG cannot read': [[], {
    'requirements.txt': '-r ../shared/index.txt\nzzcorp-outside==1.0.0\n' }],
  'a private index in a UTF-16 file': [[], {
    'requirements.txt': utf16(`${INDEX}\r\nzzcorp-wide==1.0.0\r\n`) }],
  'the index line is only in requirements.in': [[], {
    'requirements.in': `${INDEX}\nzzcorp-source\n`, 'requirements.txt': 'zzcorp-source==1.0.0\nzzcorp-transitive==1.0.0\n' }],
  'a private index set in a Dockerfile': [[], {
    Dockerfile: 'FROM python:3.12\nENV PIP_EXTRA_INDEX_URL=https://pypi.zzcorp.example/simple\nRUN pip install -r requirements.txt\n',
    'requirements.txt': 'zzcorp-docker==1.0.0\n' }],
  'a private index in pip.conf inside the project': [[], {
    'pip.conf': '[global]\nextra-index-url = https://pypi.zzcorp.example/simple\n', 'requirements.txt': 'zzcorp-conf==1.0.0\n' }],
  'a private index declared in pyproject.toml, with one name a lockfile shows as public': [['quill-pin'], {
    'pyproject.toml': '[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.zzcorp.example/simple"\n', 'uv.lock': uvLock(uvPackage('quill-pin')),
    'requirements.txt': 'quill-pin==1.0.0\nzzcorp-undeclared==1.0.0\n' }],
  'a [[tool.poetry.source]] and a package poetry.lock records from it': [['quill-pin'], {
    'pyproject.toml': '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.zzcorp.example/simple"\n',
    'poetry.lock': '[[package]]\nname = "zzcorp-po"\nversion = "1.0.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://pypi.zzcorp.example/simple"\n\n[[package]]\nname = "quill-pin"\nversion = "1.0.0"\n',
    'requirements.txt': 'zzcorp-po==1.0.0\nzzcorp-other==1.0.0\n' }],
  'git, path and workspace sources named in pyproject.toml and requirements': [['quill-pin'], {
    'pyproject.toml': '[project]\nname = "zzcorp-app"\ndependencies = ["zzcorp-direct @ git+https://git.example/x.git"]\n[tool.uv.sources]\nzzcorp-git = { git = "https://git.example/y.git" }\nzzcorp-ws = { workspace = true }\n',
    'requirements.txt': 'zzcorp-app==1.0.0\nzzcorp-direct==1.0.0\nzzcorp-git==1.0.0\nzzcorp-ws==1.0.0\nquill-pin==1.0.0\nzzcorp-vcs @ git+https://git.example/z.git\n',
    'api/requirements.txt': 'zzcorp-vcs==1.0.0\n' }],
  'an npm name private in one lockfile is not sent from another': [['quill-pub'], {
    'a/package-lock.json': npmLock({ 'node_modules/zzcorp-ui': { version: '1.0.0', resolved: 'https://npm.zzcorp.example/ui.tgz' } }),
    'b/pnpm-lock.yaml': pnpmLock('zzcorp-ui', 'quill-pub') }],
  'a scoped registry in a sub-folder .npmrc, against a lockfile that records the public one': [['quill-pub'], {
    'packages/x/.npmrc': '@zzcorp:registry=https://npm.zzcorp.example/\n',
    'package-lock.json': npmLock({ 'node_modules/@zzcorp/deep': { version: '1.0.0', resolved: reg('@zzcorp/deep') }, 'node_modules/quill-pub': { version: '1.0.0', resolved: reg('quill-pub') } }) }],
  'Yarn 1 .yarnrc scope, used by a pnpm lockfile elsewhere': [['quill-pub'], {
    '.yarnrc': '"@zzcorp:registry" "https://npm.zzcorp.example/"\n', 'web/pnpm-lock.yaml': pnpmLock('@zzcorp/y1', 'quill-pub') }],
  'workspace, file: and publishConfig names pinned from the public registry elsewhere': [['quill-pub'], {
    'package.json': { workspaces: ['packages/*'], dependencies: { 'zzcorp-file': 'file:../x', 'zzcorp-fork': 'github:o/r' } },
    'packages/w/package.json': { name: 'zzcorp-member' },
    'packages/p/package.json': { name: 'zzcorp-published', publishConfig: { registry: 'https://npm.zzcorp.example/' } },
    'old/pnpm-lock.yaml': pnpmLock('zzcorp-member', 'zzcorp-published', 'zzcorp-file', 'zzcorp-fork', 'quill-pub') }],
  'a registry set in a CI workflow, for a lockfile that records no addresses': [[], {
    '.github/workflows/ci.yml': 'env:\n  NPM_CONFIG_REGISTRY: https://npm.zzcorp.example/\n', 'pnpm-lock.yaml': pnpmLock('zzcorp-ci-lib') }],
  'a uv.lock that cannot be read holds back the exported requirements': [[], {
    'uv.lock': '<<<<<<< HEAD\nversion = 1\n=======\n', 'requirements.txt': 'zzcorp-hidden==1.0.0\n' }],
};

for (const [title, [expected, files]] of Object.entries(LAYOUTS)) {
  test(`no private name is sent: ${title}`, async () => assert.deepEqual(await sent(files), expected));
}
