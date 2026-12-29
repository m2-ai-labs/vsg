// Which test runner this project really has, and how to start it (docs/review.md, "Which test runner"). The package manager comes from
// the packageManager field or the lockfile. A runner counts only when it is installed: in the project, in one of its packages, or in a
// folder above it that belongs to the same repository. No package script is ever started, only the runner itself.
import fs from 'node:fs';
import path from 'node:path';
import { findOnPath } from '../checks/project-scripts/index.mjs';

const RUNNERS = { vitest: 'node_modules/vitest/vitest.mjs', jest: 'node_modules/jest/bin/jest.js' };
const LOCKFILES = [['pnpm-lock.yaml', 'pnpm'], ['yarn.lock', 'yarn'], ['bun.lock', 'bun'], ['bun.lockb', 'bun'], ['package-lock.json', 'npm'], ['npm-shrinkwrap.json', 'npm']];
const FRAMEWORK = /^(?:next|nuxt|astro|express|hono|fastify|koa|@nestjs\/core|@sveltejs\/kit|@remix-run\/.+|@react-router\/.+)$/;
const isFile = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };
const exists = (p) => { try { fs.statSync(p); return true; } catch { return false; } };
const manifest = (dir) => { try { const d = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8').replace(/^\uFEFF/, '')); return d && typeof d === 'object' ? d : {}; } catch { return null; } };
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** The project folder and the folders above it, up to the one that holds .git. Without a repository only the project itself. */
function upwards(repo) {
  const all = [];
  for (let dir = repo; ; dir = path.dirname(dir)) {
    all.push(dir);
    if (exists(path.join(dir, '.git'))) return all;
    if (path.dirname(dir) === dir) return [repo];
  }
}

/** The packages inside the project, as paths with forward slashes: apps/web, packages/api. At most three folders down. */
function packagesOf(repo) {
  const found = [];
  let left = 2000;
  const walk = (rel, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(path.join(repo, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (!e.isDirectory() || e.name.startsWith('.') || /^(?:node_modules|dist|build|out|vendor|coverage)$/.test(e.name) || left-- <= 0) continue;
      const dir = rel ? `${rel}/${e.name}` : e.name;
      if (isFile(path.join(repo, dir, 'package.json'))) found.push(dir);
      if (depth < 3) walk(dir, depth + 1);
    }
  };
  walk('', 1);
  return found;
}

function managerOf(dirs) {
  for (const dir of dirs) {
    const named = /^(npm|pnpm|yarn|bun)@/.exec(String(manifest(dir)?.packageManager ?? ''))?.[1];
    const lock = named ?? LOCKFILES.find(([name]) => isFile(path.join(dir, name)))?.[1];
    if (lock) return { manager: lock, managerDir: dir };
  }
  return { manager: 'npm', managerDir: dirs[0] };
}

/**
 * { manager, runner: 'vitest' | 'jest' | 'bun' | 'node', home, main, commands, same, missing }.
 * `home` is the package the runner belongs to ('' for the project itself), `main` the command VSG runs its tests with, `commands` every
 * way to start a test that is allowed, `same` other ways to write `main`. `missing` is null, or { install, dir } when the packages the
 * project names are not there.
 */
export function projectTests(repo, { env = process.env } = {}) {
  repo = path.resolve(repo);
  const dirs = upwards(repo);
  const { manager, managerDir } = managerOf(dirs);
  const root = manifest(repo);
  const packages = packagesOf(repo).map((dir) => ({ dir, pkg: manifest(path.join(repo, dir)) ?? {} }));
  const pnp = dirs.map((d) => path.join(d, '.pnp.cjs')).find(isFile) ?? null;
  const rel = (p) => path.relative(repo, p).split(path.sep).join('/');
  const declared = (pkg) => ({ ...(isObject(pkg?.dependencies) ? pkg.dependencies : {}), ...(isObject(pkg?.devDependencies) ? pkg.devDependencies : {}) });
  /** Where a package would be found from a folder of the project: beside it or in a folder above. */
  const lookup = (from, inner) => {
    const inside = from ? from.split('/').map((_, i, all) => path.join(repo, ...all.slice(0, all.length - i))) : [];
    return [...inside, ...dirs].map((d) => path.join(d, inner)).find(exists) ?? null;
  };

  // ---- the runner: the project's own first, then that of the package that is most likely the app ----
  const ordered = [{ dir: '', pkg: root ?? {} }, ...packages.sort((a, b) => Object.keys(declared(b.pkg)).some((n) => FRAMEWORK.test(n)) - Object.keys(declared(a.pkg)).some((n) => FRAMEWORK.test(n)))];
  let runner = 'node';
  let home = '';
  let main = null;
  const same = [];
  for (const { dir, pkg } of ordered) {
    const own = Object.keys(RUNNERS).find((name) => exists(path.join(repo, dir, RUNNERS[name])) || (Object.hasOwn(declared(pkg), name) && lookup(dir, RUNNERS[name])));
    if (!own) continue;
    [runner, home] = [own, dir];
    const file = rel(lookup(dir, RUNNERS[own]));
    const esm = own === 'jest' && pkg.type === 'module' ? '--experimental-vm-modules ' : '';
    main = own === 'vitest' ? `node ${file} run${dir ? ` --root ${dir}` : ''} --testTimeout=30000` : `node ${esm}${file}${dir ? ` --rootDir ${dir}` : ''} --forceExit --testTimeout=30000`;
    same.push(main.replace(/ --forceExit| --testTimeout=30000/g, ''));
    if (own === 'jest') same.push(`node ${esm ? '' : '--experimental-vm-modules '}${file}${dir ? ` --rootDir ${dir}` : ''} --forceExit --testTimeout=30000`);
    if (!dir) {
      const call = own === 'vitest' ? 'vitest run' : 'jest';
      const script = Object.hasOwn(isObject(pkg.scripts) ? pkg.scripts : {}, own); // "pnpm vitest" would start a script of that name
      same.push(...{ npm: [`npx ${call}`, `npx --no-install ${call}`], pnpm: [`pnpm exec ${call}`, ...(script ? [] : [`pnpm ${call}`])], yarn: script ? [] : [`yarn ${call}`], bun: [`bunx ${call}`] }[manager]);
    }
    break;
  }
  if (!main && pnp && manager === 'yarn') {
    const own = Object.keys(RUNNERS).find((name) => Object.hasOwn(declared(root), name));
    if (own) { runner = own; main = own === 'vitest' ? 'yarn exec vitest run --testTimeout=30000' : 'yarn exec jest --forceExit --testTimeout=30000'; same.push(own === 'vitest' ? 'yarn exec vitest run' : 'yarn exec jest'); }
  }
  if (!main && (manager === 'bun' || /\bbun test\b/.test(String(root?.scripts?.test ?? ''))) && findOnPath('bun', env)) {
    runner = 'bun';
    main = 'bun test --timeout 30000';
    same.push('bun test');
  }

  // ---- plain Node, always there ----
  const node = ['node', 'node --test', 'node --experimental-strip-types', 'node --experimental-transform-types'];
  if (lookup('', 'node_modules/tsx/package.json')) node.push('node --import tsx', 'node --import tsx --test');
  if (pnp) node.push(`node -r ${rel(pnp).startsWith('.') ? '' : './'}${rel(pnp)}`);

  // ---- are the packages there at all? ----
  const lacks = ({ dir, pkg }) => {
    const names = Object.entries(declared(pkg)).filter(([, v]) => !/^(?:workspace|file|link|portal):/.test(String(v))).map(([name]) => name);
    const gone = names.filter((name) => !lookup(dir, `node_modules/${name}`));
    return { some: names.length > 0, gone: names.length > 0 && (gone.length * 2 > names.length || Object.keys(RUNNERS).some((r) => gone.includes(r) && !main)) };
  };
  const state = ordered.map(lacks);
  // an example folder that nobody installed says nothing about the app: the project itself counts, or else all of its packages
  const missing = !pnp && (state[0].some ? state[0].gone : state.some((s) => s.some) && state.every((s) => !s.some || s.gone));
  return { manager, runner, home, main, commands: [...(main ? [main, ...same.filter((x, i) => x !== main && same.indexOf(x) === i)] : []), ...node], same, missing: missing ? { install: `${manager} install`, dir: managerDir } : null };
}
