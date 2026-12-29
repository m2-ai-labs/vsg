// How a package with a known hole gets into the running app, and what moves it to the fixed version. Reads lockfiles, package.json
// files and source as text only.
//
// reach, on every known-hole finding:
//   dev-only      every lockfile marks it as a development package, and no app code imports what brings it in
//   not-imported  no code outside tests imports any of the packages in package.json that bring it in
//   loaded        app code imports (or a start command runs) something that brings it in
//   unknown       VSG cannot tell. The gate treats it as loaded.
// It is worked out to err towards "loaded": for a production package any quoted text that starts like its name counts as an import, test files are
// the only files left out, and a source file that cannot be read means nothing is called "not imported". What it cannot see is a
// package name that is put together while the app runs.
import { parseSource, walk } from './js-ast.mjs';
import { inventory } from '../deps-advisories/inventory.mjs';
import { manifestDeps, normPyName } from './lockfiles.mjs';
import { largeFileSize, projectFiles, readText, searchPieces } from './source.mjs';
import { isTestPath } from './test-files.mjs';
import { cleanLine } from '../../core/findings.mjs';
import { onlyTooling } from '../../core/gate.mjs';

const CODE = /\.(?:[cm]?[jt]s|[jt]sx|vue|svelte|astro|mdx|css|scss|sass|less|html?)$/i;
const START = /(^|\/)(?:Procfile|Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|compose\.ya?ml|fly\.toml|render\.yaml)$/i;
// settings and helper scripts: they can use a development package without that package ever being part of the app
const TOOLING = /(^|\/)(?:scripts|tools)\/|(^|\/)[^/]*\.config\.[cm]?[jt]s$|(^|\/)\.[^/]+rc\.[cm]?js$/i;
// a quoted word that starts like a package name: 'pkg', 'pkg/part', "@scope/name", `pkg/${part}`, '~pkg/style'
const QUOTED = /['"`]~?(@[A-Za-z0-9~][\w.~-]*\/[A-Za-z0-9~][\w.~-]*|[A-Za-z0-9~][\w.~-]*)(?=['"`/])/g;
// the same word where it is really loaded: import, require, export from
const LOADED = /(?:\bfrom|\bimport\s*\(?|\brequire(?:\.resolve)?\s*\()\s*['"`]~?(@[A-Za-z0-9~][\w.~-]*\/[A-Za-z0-9~][\w.~-]*|[A-Za-z0-9~][\w.~-]*)(?=['"`/])/g;
const RUN_SCRIPT = /^(?:start|serve|preview|worker|prod)(?:$|[:_-])/i;

const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');
const json = (text) => { try { const j = JSON.parse(text.replace(/^\uFEFF/, '')); return j && typeof j === 'object' ? j : null; } catch { return null; } };
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

/** The names a file really loads. Code that is only written inside a text (a project generator's templates) does not count. */
function loadedIn(text, file) {
  const worded = [...text.matchAll(LOADED)].map((m) => m[1]);
  const ast = worded.length && /\.[cm]?[jt]sx?$/i.test(file) ? parseSource(text, file)?.ast : null;
  if (!ast) return worded;
  const out = [];
  const add = (node) => {
    const said = node?.type === 'StringLiteral' ? node.value : node?.type === 'TemplateLiteral' ? node.quasis[0].value.raw : '';
    const name = /^~?((?:@[^/]+\/)?[^/]+)/.exec(said)?.[1];
    if (name) out.push(name);
  };
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' || node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') add(node.source);
    else if (node.type === 'TSExternalModuleReference') add(node.expression);
    else if (node.type === 'ImportExpression') add(node.source);
    else if (node.type === 'CallExpression') {
      const c = node.callee;
      if (c.type === 'Import' || (c.type === 'Identifier' && c.name === 'require') || (c.type === 'MemberExpression' && c.object.name === 'require')) add(node.arguments[0]);
    }
  });
  return out;
}

/** The package names the project's files mention: { app, imports (app code that loads them), tooling, tests: Sets, complete }. */
function mentions(ctx) {
  const found = { app: new Set(), imports: new Set(), tooling: new Set(), tests: new Set(), complete: true };
  const startWords = new Set();
  for (const file of projectFiles(ctx)) {
    const base = file.slice(file.lastIndexOf('/') + 1);
    if (base === 'package.json') {
      const pj = json(readText(ctx, file) ?? '');
      for (const [name, command] of Object.entries(obj(pj?.scripts))) if (RUN_SCRIPT.test(name)) for (const w of String(command).split(/[\s;&|"'=]+/)) startWords.add(w);
      continue;
    }
    if (START.test(file)) {
      for (const w of (readText(ctx, file) ?? '').split(/[\s;&|"',=[\]]+/)) startWords.add(w);
      continue;
    }
    if (!CODE.test(file)) continue;
    const into = isTestPath(file) ? found.tests : TOOLING.test(file) ? found.tooling : found.app;
    const note = (text) => {
      for (const m of text.matchAll(QUOTED)) into.add(m[1]);
      if (into === found.app) for (const name of loadedIn(text, file)) found.imports.add(name);
    };
    let text = largeFileSize(ctx, file) ? null : readText(ctx, file);
    if (text !== null && text !== '') { note(text); continue; }
    if (text === '' && !largeFileSize(ctx, file)) continue;
    const { why } = searchPieces(ctx, file, (piece) => note(piece.text));
    if (why && into !== found.tests) found.complete = false;
  }
  found.startWords = startWords;
  return found;
}

/** True when a start command runs this package's program. Its program is usually named after it. */
const started = (name, words) => {
  const [scope, last = scope] = name.replace(/^@/, '').split('/');
  return [...words].some((w) => w === name || w === last || w === `${scope}-${last}` || (name.startsWith('@') && w === `${scope.split('-')[0]}-${last}`));
};

/** Names a dependency is imported under: its own, and every "npm:" alias package.json gives it. */
function aliasesOf(manifests) {
  const out = new Map();
  for (const pj of manifests) for (const d of manifestDeps(pj)) {
    const real = /^npm:((?:@[^/@]+\/)?[^@]+)(?:@|$)/.exec(d.spec)?.[1];
    if (real) out.set(real, [...(out.get(real) ?? []), d.name]);
  }
  return out;
}

/** The packages in package.json that bring `nodeIds` in: Map name -> dev (false when any of them is a production dependency). */
function bringers({ nodes, roots }, nodeIds) {
  const out = new Map();
  for (const root of roots) {
    const seen = new Set([root.id]);
    const queue = [root.id];
    for (let i = 0; i < queue.length; i++) for (const next of nodes.get(queue[i]).deps ?? []) if (nodes.has(next) && !seen.has(next)) { seen.add(next); queue.push(next); }
    if (!nodeIds.some((id) => seen.has(id))) continue;
    const name = nodes.get(root.id).name;
    out.set(name, root.dev && out.get(name) !== false);
  }
  return out;
}

/** A requirements file, or a lockfile that leads from no manifest, does not say which packages are only for development. */
export const cannotTellUse = (lock) => lock.kind === 'requirements' || lock.packages.graph?.roots.length === 0;

const TEST_TOOL = /(?:^|[/@-])(?:vitest|jest|playwright|mocha|cypress|karma|jasmine|testing-library|supertest|ava|pytest)(?:$|[/-])/;
const BUILD_TOOL = /^(?:@(?:swc|babel|esbuild|rollup|vitejs|sveltejs|angular-devkit)\/.+|vite|webpack(?:-.+)?|esbuild|rollup|turbo|tsup|tsc|typescript|parcel|babel-.+|postcss|autoprefixer|tailwindcss|eslint(?:-.+)?|prettier)$/;
/** One line saying who runs a package that only development brings in. */
function onlyWho(f) {
  const names = f.broughtBy?.length ? f.broughtBy : [f.location.package];
  const who = names.every((n) => TEST_TOOL.test(n)) ? 'your test runner uses' : names.every((n) => BUILD_TOOL.test(n)) ? 'your build tools use' : 'your development tools use';
  return `Only ${who} it, not the running app.`;
}

const WORSE = ['dev-only', 'not-imported', 'unknown', 'loaded'];

/** Works out reach for one package version in one lockfile. */
function reachIn(lock, f, said, aliases) {
  const py = f.location.ecosystem === 'PyPI';
  const same = (p) => (py ? normPyName(p.name) === normPyName(f.location.package) : p.name === f.location.package) && p.version === f.location.version;
  const copies = lock.packages.filter(same);
  if (!copies.length) return null;
  const devOnly = copies.every((p) => p.devOnly);
  const graph = lock.packages.graph;
  const ids = graph ? [...graph.nodes].filter(([, n]) => same(n)).map(([id]) => id) : [];
  const roots = graph ? bringers(graph, ids) : new Map();
  const through = [...roots].sort((a, b) => Number(a[1]) - Number(b[1]) || a[0].localeCompare(b[0])).map(([name]) => name);
  const direct = roots.has(f.location.package) || copies.some((p) => p.direct);
  const result = (reach, how) => ({ reach, how, through, direct });
  // import names of Python packages often differ from their package names, so only the lockfile's own marks are used
  if (py) return result(devOnly ? 'dev-only' : 'unknown', cannotTellUse(lock) ? 'unmarked' : '');
  const names = through.flatMap((n) => [n, ...(aliases.get(n) ?? [])]);
  const inApp = names.some((n) => said.app.has(n));
  // the lockfile says these are for development, so only code that really loads one says otherwise: a tool's name in a text
  // (a project generator, a settings list) does not
  if (devOnly) return result(names.some((n) => said.imports.has(n)) ? 'unknown' : 'dev-only');
  if (inApp || names.some((n) => said.tooling.has(n) || started(n, said.startWords))) return result('loaded');
  // VSG must be seen to follow this project's imports before "not imported" means anything: a folder where no app code names any
  // installed dependency (a front end kept elsewhere, code VSG cannot read) says nothing about one in particular
  const followed = graph.roots.some((root) => { const name = graph.nodes.get(root.id).name; return !root.dev && [name, ...(aliases.get(name) ?? [])].some((n) => said.app.has(n)); });
  if (!roots.size || !said.complete || !followed) return result('unknown');
  return result('not-imported', names.some((n) => said.tests.has(n)) ? 'tests' : '');
}

// ---- version ranges (enough of semver to say a fixed version is outside what a parent asks for; anything else is "cannot say") ----
const parts = (v) => String(v).replace(/^[v=]+/, '').split(/[-+]/)[0].split('.').map((x) => (/^\d+$/.test(x) ? Number(x) : null));
const compare = (a, b) => { for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0); return 0; };
const VERSION = String.raw`v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-[\w.-]+)?(?:\+[\w.-]+)?`;
const COMPARATOR = new RegExp(`^(\\^|~>?|>=|<=|>|<|=)?\\s*${VERSION}$`);

/** true or false, or null when the range is not one VSG reads. */
export function satisfies(version, range) {
  const v = parts(version);
  const one = (token) => {
    const m = COMPARATOR.exec(token);
    if (!m) return null;
    const [op = '', ...nums] = [m[1], m[2], m[3], m[4]];
    const known = nums.findIndex((n) => n === undefined || /^[xX*]$/.test(n));
    const given = known < 0 ? 3 : known;
    const low = [0, 1, 2].map((i) => (i < given ? Number(nums[i]) : 0));
    const above = (at) => (at < 0 ? [Infinity, 0, 0] : low.map((x, i) => (i < at ? x : i === at ? x + 1 : 0)));
    if (!given) return true;
    if (op === '>=') return compare(v, low) >= 0;
    if (op === '>') return given === 3 ? compare(v, low) > 0 : compare(v, above(given - 1)) >= 0;
    if (op === '<') return compare(v, low) < 0;
    if (op === '<=') return given === 3 ? compare(v, low) <= 0 : compare(v, above(given - 1)) < 0;
    let at = given === 3 ? -2 : given - 1;
    if (op === '^') at = low[0] > 0 || given === 1 ? 0 : low[1] > 0 || given === 2 ? 1 : 2;
    else if (op.startsWith('~')) at = given === 1 ? 0 : 1;
    if (at === -2) return compare(v, low) === 0;
    return compare(v, low) >= 0 && compare(v, above(at)) < 0;
  };
  const answers = String(range).split('||').map((alternative) => {
    const text = alternative.trim().replace(/(\^|~>?|>=|<=|>|<|=)\s+/g, '$1');
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(text);
    const tokens = hyphen ? [`>=${hyphen[1]}`, `<=${hyphen[2]}`] : text.split(/\s+/).filter(Boolean);
    const each = (tokens.length ? tokens : ['*']).map(one);
    return each.includes(false) ? false : each.includes(null) ? null : true;
  });
  return answers.includes(true) ? true : answers.includes(null) ? null : false;
}

// ---- advice ----
const NAME = /^(?:@[A-Za-z0-9~][\w.~-]*\/)?[A-Za-z0-9~][\w.~-]*$/;
const SAFE = /^[\w.^~<>=| *:@/+-]{1,80}$/;
const nameIn = (key) => /((?:@[^/@>]+\/)?[^/@>]+)(?:@[^>/]*)?$/.exec(key.replace(/^.*>(?!=)/, ''))?.[1];

/** An "overrides" or "resolutions" entry that already pins this package: { where, key, value } or null. */
function overrideFor(ctx, lockFile, name) {
  const dir = dirOf(lockFile);
  const file = dir ? `${dir}/package.json` : 'package.json';
  const pj = json(readText(ctx, file) ?? '') ?? {};
  const find = (where, table, depth = 0, parent = '') => {
    for (const [key, value] of Object.entries(obj(table))) {
      const target = key === '.' ? parent : nameIn(key);
      if (typeof value === 'string') { if (target === name) return { file, where, value }; }
      else if (depth < 6) { const hit = find(where, value, depth + 1, target); if (hit) return hit; }
    }
    return null;
  };
  const found = find('overrides', pj.overrides) ?? find('pnpm.overrides', pj.pnpm?.overrides) ?? find('resolutions', pj.resolutions);
  if (found) return found;
  const workspace = dir ? `${dir}/pnpm-workspace.yaml` : 'pnpm-workspace.yaml';
  let inside = false;
  for (const line of (readText(ctx, workspace) ?? '').split(/\r?\n/)) {
    if (/^\S/.test(line)) { inside = /^overrides\s*:/.test(line); continue; }
    const m = inside && /^\s+["']?([^"':]+(?:@[^"':]+)?)["']?\s*:\s*["']?([^"'#]+?)["']?\s*(?:#.*)?$/.exec(line);
    if (m && nameIn(m[1].trim()) === name) return { file: workspace, where: 'overrides', value: m[2] };
  }
  return null;
}

/** Packages in this lockfile that ask for a version range of `name` which does not include `fixed`. */
function tooNarrow(lock, f, fixed) {
  const graph = lock?.packages.graph;
  if (!graph) return [];
  const ids = new Set([...graph.nodes].filter(([, n]) => n.name === f.location.package && n.version === f.location.version).map(([id]) => id));
  const out = new Map();
  for (const node of graph.nodes.values()) for (const [to, range] of node.ranges ?? []) {
    if (ids.has(to) && satisfies(fixed, range) === false && NAME.test(node.name) && SAFE.test(range)) out.set(node.name, range);
  }
  return [...out].sort((a, b) => a[0].localeCompare(b[0]));
}

const OVERRIDE_KEY = { 'npm-lock': '"overrides"', 'bun-lock': '"overrides"', 'pnpm-lock': '"pnpm.overrides"', 'yarn-lock': '"resolutions"' };
const INSTALL = { 'npm-lock': 'npm install', 'pnpm-lock': 'pnpm install', 'yarn-lock': 'yarn install', 'bun-lock': 'bun install' };
const major = (v) => parts(v)[0];

/** Makes the upgrade advice fit the project: an existing override, a parent that forbids the fixed version, a major-version jump. */
function advise(ctx, f, lock) {
  const { package: name, version } = f.location;
  const fixed = f.fixedVersion;
  if (f.category !== 'dependency-vuln' || f.location.ecosystem !== 'npm' || !fixed || !NAME.test(name) || !SAFE.test(fixed) || !f.fix) return;
  const kind = lock?.kind ?? 'npm-lock';
  const override = lock ? overrideFor(ctx, lock.file, name) : null;
  if (override && override.file && SAFE.test(override.value)) {
    f.fix = `${override.file} already has an entry under "${override.where}" that sets ${name} to "${override.value}". Change that entry to ${fixed} or later, then run ${INSTALL[kind]}. An update command alone does not change it.`;
  } else if (!f.direct) {
    const narrow = tooNarrow(lock, f, fixed);
    if (narrow.length) {
      const [parent, range] = narrow[0];
      f.fix = `${parent} asks for ${name} "${range}", which does not allow ${fixed}, so updating ${name} alone will not work. Upgrade ${parent} to a release that allows it, or add ${/^[aeiou]/i.test(OVERRIDE_KEY[kind].slice(1)) ? 'an' : 'a'} ${OVERRIDE_KEY[kind]} entry in package.json that sets ${name} to ${fixed} (then test ${parent}).`;
    }
  }
  if (major(version) !== null && major(fixed) !== null && major(fixed) !== major(version) && !/major-version jump/.test(f.fix)) {
    f.fix = `${f.fix} This is a major-version jump (${major(version)}.x to ${major(fixed)}.x): it can break things, so read the changelog and test.`;
  }
}

/** Sets reach, broughtBy and fitting advice on every known-hole finding. Changes `findings` in place. */
export function applyReach(findings, ctx) {
  const holes = findings.filter((f) => (f.category === 'dependency-vuln' || f.category === 'malicious-package') && !f.unverified && f.location.package && f.location.version);
  if (!holes.length) return findings;
  let locks = [];
  let said = null;
  let aliases = new Map();
  try {
    locks = inventory(ctx).locks;
    said = mentions(ctx);
    aliases = aliasesOf(projectFiles(ctx).filter((f) => f === 'package.json' || f.endsWith('/package.json')).map((f) => json(readText(ctx, f) ?? '') ?? {}));
  } catch (e) {
    ctx.log?.(`reach could not be worked out, so every package counts as used by the app: ${e.message}`);
  }
  for (const f of holes) {
    const found = said ? locks.map((lock) => ({ lock, at: reachIn(lock, f, said, aliases) })).filter((x) => x.at) : [];
    // several lockfiles: the one where the app uses it most decides
    const worst = found.sort((a, b) => WORSE.indexOf(b.at.reach) - WORSE.indexOf(a.at.reach))[0];
    f.reach = worst?.at.reach ?? 'unknown';
    if (worst?.at.how) f.reachHow = worst.at.how;
    if (worst?.at.through.length) f.broughtBy = worst.at.through.slice(0, 5).map((n) => cleanLine(n).slice(0, 214));
    if (worst?.at.direct) f.direct = true;
    advise(ctx, f, worst?.lock);
    // said first, so that a list that shows one line of the repair shows why this one can wait
    if (f.category === 'dependency-vuln' && onlyTooling(f) && (f.exploited?.kev || f.severity === 'critical')) f.fix = `${onlyWho(f)} ${f.fix ?? ''}`.trim();
  }
  return findings;
}

/** A Critical hole in a package only development uses: it does not block, but it is listed before the other updates. */
export const criticalForDevelopment = (f) => f.severity === 'critical' && (f.reach ?? (f.devOnly ? 'dev-only' : 'unknown')) === 'dev-only';

/** One plain line on how the package gets into the project, and why it is not on the fix-first list. */
export function comesIn(f) {
  const name = f.location.package;
  const through = (f.broughtBy ?? []).filter((n) => n !== name);
  const from = f.direct || !through.length ? 'You installed it yourself' : `Comes in through ${through.slice(0, 2).join(' and ')}${through.length > 2 ? ` and ${through.length - 2} more` : ''}`;
  const uses = f.direct || !through.length ? 'it' : through.length === 1 ? through[0] : 'those';
  const app = f.direct || !through.length ? 'your app' : 'which your app';
  const how = {
    'dev-only': f.direct || !through.length ? 'only for development' : `${app} uses only for development`,
    'not-imported': f.reachHow === 'tests' ? (f.direct || !through.length ? 'and your app uses it only in tests' : `${app} uses only in tests`)
      : (f.direct || !through.length ? 'and your app does not import it' : `${app} does not import`),
    loaded: f.direct || !through.length ? 'and your app uses it' : `${app} uses`,
    unknown: f.direct || !through.length ? 'and VSG could not tell whether your app loads it' : `and VSG could not tell whether your app loads ${uses}`,
  }[f.reach ?? (f.devOnly ? 'dev-only' : 'unknown')];
  const low = (f.reach === 'loaded' || f.reach === 'unknown') && f.severity === 'high' && !f.exploited?.kev ? ' Rated High, not Critical, and not on the list of holes attackers are using.' : '';
  const kev = f.exploited?.kev ? ' Attackers are using this hole, so update it soon.' : '';
  // said first, so that a line cut short still says it
  const own = criticalForDevelopment(f) || (f.exploited?.kev && onlyTooling(f)) ? 'It can affect your own computer and build, not your visitors. ' : '';
  // what the expert review found out (agent/package-pass.mjs)
  const r = f.reviewReach;
  const said = r?.answer === 'yes' ? ` Your app reaches the hole, says your assistant (${r.where.join(', ')}): ${r.reason}` : r?.answer === 'no' ? ` Not reachable as used, says your assistant (${r.where.join(', ')}): ${r.reason}` : '';
  return `${own}${from}, ${how}.${low}${kev}${said}`;
}
