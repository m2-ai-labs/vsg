// readLockGraph: source, direct, dev-only and path facts for every supported lockfile format. Invented package names.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseJsonc, readLockGraph, registryPolicy } from '../src/checks/_lib/lockfiles.mjs';

const facts = (g) => Object.fromEntries(g.packages.map((p) => [`${p.name}@${p.version}`, [p.skip ? 'skip' : 'send', p.direct ? 'direct' : 'indirect', p.devOnly ? 'dev' : 'prod', p.path.join('>')]]));
const reg = (n) => `https://registry.npmjs.org/${n}/-/x.tgz`;

test('package-lock v3 with a workspace, nesting, dev and private packages', () => {
  const g = readLockGraph('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: {
    '': { workspaces: ['packages/*'], dependencies: { a: '1' }, devDependencies: { t: '1' } },
    'packages/w': { name: 'w', version: '0.1.0', dependencies: { b: '2' } },
    'node_modules/w': { resolved: 'packages/w', link: true },
    'node_modules/a': { version: '1.0.0', resolved: reg('a'), dependencies: { b: '1' } },
    'node_modules/a/node_modules/b': { version: '1.0.0', resolved: reg('b') },
    'node_modules/b': { version: '2.0.0', resolved: reg('b') },
    'node_modules/t': { version: '1.0.0', resolved: reg('t'), dev: true, dependencies: { u: '1' } },
    'node_modules/u': { version: '1.0.0', resolved: 'https://registry.npmjs.org.evil.example/u.tgz', dev: true },
  } }));
  assert.deepEqual(facts(g), {
    'a@1.0.0': ['send', 'direct', 'prod', 'a'], 'b@1.0.0': ['send', 'indirect', 'prod', 'a>b'], 'b@2.0.0': ['send', 'direct', 'prod', 'b'],
    't@1.0.0': ['send', 'direct', 'dev', 't'], 'u@1.0.0': ['skip', 'indirect', 'dev', 't>u'], 'w@0.1.0': ['skip', 'indirect', 'prod', ''],
  });
  assert.deepEqual([...g.members].sort(), ['', 'packages/w']);
  assert.throws(() => readLockGraph('package-lock.json', '{"lockfileVersion":1,"dependencies":{}}'), /old or unknown/);
});

test('pnpm v9 workspace with peers, aliases and links', () => {
  const g = readLockGraph('pnpm-lock.yaml', `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      t:
        specifier: ^1
        version: 1.0.0
  apps/web:
    dependencies:
      '@s/a':
        specifier: ^1
        version: 1.0.0(react@18.0.0)
      alias:
        specifier: npm:real@1
        version: real@1.0.0
      shared:
        specifier: workspace:*
        version: link:../../packages/shared
packages:
  '@s/a@1.0.0':
    resolution: {integrity: sha512-a}
  b@2.0.0:
    resolution: {integrity: sha512-b}
  real@1.0.0:
    resolution: {integrity: sha512-r}
  t@1.0.0:
    resolution: {integrity: sha512-t}
  g@https://codeload.github.com/o/g/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/o/g/tar.gz/abc}
    version: 1.0.0
snapshots:
  '@s/a@1.0.0(react@18.0.0)':
    dependencies:
      b: 2.0.0
  b@2.0.0: {}
`);
  const f = facts(g);
  assert.deepEqual(f['@s/a@1.0.0'], ['send', 'direct', 'prod', '@s/a']);
  assert.deepEqual(f['b@2.0.0'], ['send', 'indirect', 'prod', '@s/a>b']);
  assert.deepEqual(f['real@1.0.0'], ['send', 'direct', 'prod', 'real']);
  assert.deepEqual(f['t@1.0.0'], ['send', 'direct', 'dev', 't']);
  assert.equal(f['g@1.0.0'][0], 'skip');
  assert.equal(f['shared@'][0], 'skip');
  assert.ok(g.members.has('apps/web'));
});

test('pnpm v6 and v5 key forms', () => {
  const v6 = readLockGraph('pnpm-lock.yaml', "lockfileVersion: '6.0'\ndependencies:\n  a:\n    specifier: ^1\n    version: 1.0.0\npackages:\n  /a@1.0.0:\n    resolution: {integrity: x}\n    dependencies:\n      b: 2.0.0\n  /b@2.0.0:\n    resolution: {integrity: y}\n");
  assert.deepEqual(facts(v6)['b@2.0.0'], ['send', 'indirect', 'prod', 'a>b']);
  const v5 = readLockGraph('pnpm-lock.yaml', 'lockfileVersion: 5.4\nspecifiers:\n  a: ^1\ndevDependencies:\n  a: 1.0.0\npackages:\n  /a/1.0.0:\n    resolution: {integrity: x}\n    dependencies:\n      b: 2.0.0_c@1.0.0\n  /b/2.0.0_c@1.0.0:\n    resolution: {integrity: y}\n');
  assert.deepEqual(facts(v5)['b@2.0.0'], ['send', 'indirect', 'dev', 'a>b']);
});

const manifests = new Map([['', { name: 'root', devDependencies: { t: '^1' } }], ['packages/w', { name: 'w', dependencies: { a: '^1' } }], ['packages/x', { name: 'x', dependencies: { w: '*' } }]]);

test('yarn v1 with workspaces', () => {
  const g = readLockGraph('yarn.lock', `# yarn lockfile v1

"a@^1", a@~1.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#x"
  dependencies:
    "@s/b" "^2"

"@s/b@^2":
  version "2.0.0"
  resolved "https://npm.private.example/b.tgz"

t@^1:
  version "1.0.0"
  resolved "https://registry.npmjs.org/t/-/t-1.0.0.tgz"
`, { manifests });
  assert.deepEqual(facts(g), {
    'a@1.0.0': ['send', 'direct', 'prod', 'a'], '@s/b@2.0.0': ['skip', 'indirect', 'prod', 'a>@s/b'],
    't@1.0.0': ['send', 'direct', 'dev', 't'], 'w@': ['skip', 'direct', 'prod', 'w'],
  });
});

test('yarn Berry', () => {
  const g = readLockGraph('yarn.lock', `__metadata:
  version: 8

"a@npm:^1":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  dependencies:
    b: "npm:^2"

"b@npm:^2":
  version: 2.0.0
  resolution: "b@npm:2.0.0"

"p@npm:^1":
  version: 1.0.0
  resolution: "p@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.private.example%2Fp.tgz"

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."

"t@npm:^1":
  version: 1.0.0
  resolution: "t@npm:1.0.0"

"w@*, w@workspace:packages/w":
  version: 0.0.0-use.local
  resolution: "w@workspace:packages/w"
`, { manifests });
  const f = facts(g);
  assert.deepEqual(f['b@2.0.0'], ['send', 'indirect', 'prod', 'a>b']);
  assert.deepEqual(f['t@1.0.0'], ['send', 'direct', 'dev', 't']);
  assert.equal(f['p@1.0.0'][0], 'skip');
  assert.equal(f['w@0.0.0-use.local'][0], 'skip');
  assert.equal(f['root@0.0.0-use.local'], undefined);
});

test('bun.lock with a workspace, nested keys and trailing commas', () => {
  const g = readLockGraph('bun.lock', `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "devDependencies": { "t": "^1", }, },
    "packages/w": { "name": "w", "dependencies": { "a": "^1" } },
  },
  "packages": {
    "a": ["a@1.0.0", "", { "dependencies": { "b": "^2" } }, "sha512-a"],
    "a/b": ["b@2.0.0", "", {}, "sha512-b"],
    "b": ["b@3.0.0", "https://npm.private.example/", {}, "sha512-c"],
    "g": ["g@github:o/g#abc", {}, "abc"],
    "t": ["t@1.0.0", "", {}, "sha512-t"],
    "w": ["w@workspace:packages/w"],
  },
}`);
  const f = facts(g);
  assert.deepEqual(f['b@2.0.0'], ['send', 'indirect', 'prod', 'a>b']);
  assert.equal(f['b@3.0.0'][0], 'skip');
  assert.deepEqual(f['t@1.0.0'], ['send', 'direct', 'dev', 't']);
  assert.equal(f['g@'][0], 'skip');
  assert.equal(f['w@'][0], 'skip');
  assert.deepEqual(parseJsonc('{"a":"//x,}", // c\n}'), { a: '//x,}' });
});

test('uv.lock and poetry.lock', () => {
  const uv = readLockGraph('uv.lock', `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "a" },
]
[package.dev-dependencies]
dev = [{ name = "t" }]
[[package]]
name = "a"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "b" }]
[[package]]
name = "b"
version = "2.0.0"
source = { registry = "https://pypi.private.example/simple" }
[[package]]
name = "t"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
`);
  assert.deepEqual(facts(uv), { 'a@1.0.0': ['send', 'direct', 'prod', 'a'], 'b@2.0.0': ['skip', 'indirect', 'prod', 'a>b'], 't@1.0.0': ['send', 'direct', 'dev', 't'] });
  const poetry = readLockGraph('poetry.lock', `[[package]]
name = "A_pkg"
version = "1.0.0"
[package.dependencies]
b = ">=2"
[[package]]
name = "b"
version = "2.0.0"
[[package]]
name = "t"
version = "1.0.0"
[package.source]
type = "git"
url = "https://example.invalid/t.git"
`, { pyproject: '[tool.poetry.dependencies]\npython = "^3.11"\na-pkg = "^1"\n[tool.poetry.group.dev.dependencies]\nt = "*"\n' });
  assert.deepEqual(facts(poetry), { 'A_pkg@1.0.0': ['send', 'direct', 'prod', 'A_pkg'], 'b@2.0.0': ['send', 'indirect', 'prod', 'A_pkg>b'], 't@1.0.0': ['skip', 'direct', 'dev', 't'] });
});

test('requirements files and registry settings', () => {
  const g = readLockGraph('requirements-dev.txt', 'a==1.0 --hash=sha256:x\nloose>=1\ngit+https://example.invalid/x.git#egg=x\n');
  assert.deepEqual(g.packages.map((p) => [p.name, p.version, !!p.skip, p.devOnly]), [['a', '1.0', false, true], ['x', '', true, true]]);
  assert.deepEqual(g.unpinned, ['loose']);
  const npmrc = registryPolicy([{ name: '.npmrc', text: '@s:registry=https://npm.private.example/\n//x/:_authToken=abc\n' }]);
  assert.deepEqual([...npmrc.privateScopes], ['@s']);
  assert.equal(npmrc.privateDefault, false);
  assert.equal(registryPolicy([{ name: '.yarnrc.yml', text: 'npmRegistryServer: "https://npm.private.example"\n' }]).privateDefault, true);
  assert.deepEqual([...registryPolicy([{ name: '.yarnrc.yml', text: 'npmScopes:\n  s:\n    npmRegistryServer: "https://npm.private.example"\n' }]).privateScopes], ['@s']);
  assert.equal(registryPolicy([{ name: 'bunfig.toml', text: '[install]\nregistry = "https://npm.private.example"\n' }]).privateDefault, true);
  assert.equal(registryPolicy([{ name: '.npmrc', text: 'registry=https://registry.npmjs.org/\n' }]).privateDefault, false);
});
