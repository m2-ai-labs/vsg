// Shared lockfile parsing for dep-change and sbom. Pure functions over lockfile text; nothing is installed or executed.
// Supported: npm package-lock.json / npm-shrinkwrap.json (v1-v3), pnpm-lock.yaml (line-based, no YAML library),
// Python requirements*.txt pinned lines, uv.lock and poetry.lock (simple TOML [[package]] tables).

export const NPM_NAME = /^(?:@[a-z0-9~][a-z0-9._~-]*\/)?[a-z0-9~][a-z0-9._~-]*$/;
export const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
export const VERSION_SAFE = /^[A-Za-z0-9][A-Za-z0-9._+!-]*$/;
const REGISTRY_HOSTS = ['https://registry.npmjs.org/', 'https://registry.yarnpkg.com/'];

export const normPyName = (n) => n.toLowerCase().replace(/[-_.]+/g, '-');
const base = (f) => f.slice(f.lastIndexOf('/') + 1);

/** Which parser handles a repository-relative path, or null. */
import { stripBom } from '../../core/scope.mjs';

export function lockfileKind(file) {
  const b = base(file);
  if (b === 'package-lock.json' || b === 'npm-shrinkwrap.json') return 'npm-lock';
  if (b === 'pnpm-lock.yaml') return 'pnpm-lock';
  if (b === 'uv.lock') return 'uv-lock';
  if (b === 'poetry.lock') return 'poetry-lock';
  if (/^requirements.*\.txt$/.test(b)) return 'requirements';
  return null;
}

// Each parser returns [{ name, version, ecosystem, direct?, skip? }]. `skip` is a reason when the package does not come from the public registry.

export function parseNpmLock(text) {
  const j = JSON.parse(stripBom(text));
  const out = [];
  const skipFor = (resolved, confirmedBundle = false) => (confirmedBundle
    ? 'bundled dependency (package-lock bundleDependencies)'
    : (resolved && !REGISTRY_HOSTS.some((h) => String(resolved).startsWith(h)) ? 'not from the public npm registry' : null));
  const packageEntries = j.packages && typeof j.packages === 'object' ? j.packages : {};
  const bundleChild = (ownerKey, name) => `${ownerKey ? `${ownerKey}/` : ''}node_modules/${name}`;
  const bundleRoots = [];
  for (const [ownerKey, owner] of Object.entries(packageEntries)) {
    const declared = owner?.bundleDependencies ?? owner?.bundledDependencies;
    if (Array.isArray(declared)) for (const name of declared) bundleRoots.push({ key: bundleChild(ownerKey, name), ownerKey });
  }
  const parentScope = (scope) => {
    const marker = '/node_modules/';
    const index = scope.lastIndexOf(marker);
    return index < 0 ? '' : scope.slice(0, index);
  };
  // Resolve bundled dependencies with npm's nearest-package lookup, but keep
  // each queue item's original declaring bundle as the authority boundary.
  const nearestWithinOwner = (currentKey, name, ownerKey) => {
    let scope = currentKey;
    while (true) {
      const candidate = bundleChild(scope, name);
      if (Object.prototype.hasOwnProperty.call(packageEntries, candidate)) return candidate;
      if (scope === ownerKey) return null;
      const next = parentScope(scope);
      if (next === scope) return null;
      scope = next;
    }
  };
  const bundledPaths = new Set();
  const pending = [...bundleRoots];
  while (pending.length) {
    const { key, ownerKey } = pending.pop();
    if (bundledPaths.has(key)) continue;
    const entry = packageEntries[key];
    if (!entry || entry.inBundle !== true || entry.resolved) continue;
    bundledPaths.add(key);
    for (const name of Object.keys({ ...(entry.dependencies ?? {}), ...(entry.optionalDependencies ?? {}) })) {
      const child = nearestWithinOwner(key, name, ownerKey);
      if (child) pending.push({ key: child, ownerKey });
    }
  }
  if (j.packages && typeof j.packages === 'object') {
    for (const [key, v] of Object.entries(j.packages)) {
      if (key === '' || !v || v.link) continue;
      const idx = key.lastIndexOf('node_modules/');
      if (idx < 0) continue; // workspace package folders
      const name = v.name ?? key.slice(idx + 'node_modules/'.length);
      if (!v.version) continue;
      const confirmedBundle = bundledPaths.has(key);
      out.push({ name, version: v.version, ecosystem: 'npm', top: key === `node_modules/${name}`, lockPath: key,
        inBundle: v.inBundle === true, bundleConfirmed: confirmedBundle, skip: skipFor(v.resolved, confirmedBundle), installScript: !!v.hasInstallScript });
    }
  } else if (j.dependencies && typeof j.dependencies === 'object') {
    const walk = (deps, top) => {
      for (const [name, v] of Object.entries(deps)) {
        if (v?.version && !/^(file|link|git|github|https?):/.test(v.version)) out.push({ name, version: v.version, ecosystem: 'npm', top,
          lockPath: null, inBundle: false, bundleConfirmed: false, skip: skipFor(v.resolved) });
        if (v?.dependencies) walk(v.dependencies, false);
      }
    };
    walk(j.dependencies, true);
  }
  return out;
}

const unquote = (s) => s.trim().replace(/^(['"])(.*)\1$/, '$2');

export function parsePnpmLock(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let inPackages = false;
  let entry = null;
  const flush = () => {
    if (!entry) return;
    const k = entry.key.replace(/^\//, '').replace(/\(.*$/, '');
    let name; let version;
    let m = /^(@?[^@/]+(?:\/[^@/]+)?)@([^@]+)$/.exec(k); // v6 and v9: name@version
    if (m) [, name, version] = m;
    else if ((m = /^(@?[^/]+(?:\/[^/]+)?)\/([^/_]+)(?:_.*)?$/.exec(k))) [, name, version] = m; // v5: name/version
    if (name && version && /^\d/.test(version)) {
      const body = entry.body.join('\n');
      const res = /^\s+resolution:.*$/m.exec(body)?.[0] ?? '';
      const skip = /tarball:\s*(?!https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\/)\S|type:\s*(git|directory)|\brepo:|\bdirectory:/.test(res)
        ? 'not from the public npm registry' : null;
      out.push({ name, version, ecosystem: 'npm', skip, installScript: /requiresBuild:\s*true/.test(body) });
    }
    entry = null;
  };
  for (const line of lines) {
    if (/^\S/.test(line)) { flush(); inPackages = /^packages:\s*$/.test(line); continue; }
    if (!inPackages) continue;
    const key = /^ {2}(\S.*):\s*$/.exec(line);
    if (key) { flush(); entry = { key: unquote(key[1]), body: [] }; continue; }
    if (entry) entry.body.push(line);
  }
  flush();
  return out;
}

/** Pinned requirements only (name==version). Unpinned lines are not parsed here (deps-vuln reports them). */
export function parseRequirementsPinned(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#') || line.startsWith('-') || line.includes('://')) continue;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*(?:;.*)?(?:\\)?$/.exec(line);
    if (m && !/\*/.test(m[2])) out.push({ name: m[1], version: m[2], ecosystem: 'PyPI', direct: true });
  }
  return out;
}

/** uv.lock and poetry.lock: [[package]] tables with name and version lines. Non-registry sources are skipped. */
export function parseTomlLock(text, kind) {
  const out = [];
  let cur = null;
  const flush = () => {
    if (cur?.name && cur.version) {
      const skip = cur.skip ?? null;
      out.push({ name: cur.name, version: cur.version, ecosystem: 'PyPI', skip });
    }
    cur = null;
  };
  let inSource = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\[\[package\]\]\s*$/.test(line)) { flush(); cur = {}; inSource = false; continue; }
    if (/^\[/.test(line)) { inSource = /^\[package\.source\]/.test(line); if (!inSource && !/^\[package\./.test(line)) flush(); continue; }
    if (!cur) continue;
    let m;
    if (!inSource && (m = /^name\s*=\s*"([^"]+)"/.exec(line))) cur.name = m[1];
    else if (!inSource && (m = /^version\s*=\s*"([^"]+)"/.exec(line))) cur.version = m[1];
    else if (kind === 'uv-lock' && (m = /^source\s*=\s*\{(.*)\}/.exec(line)) && !/registry\s*=\s*"https:\/\/pypi\.org\//.test(m[1])) cur.skip = 'not from PyPI';
    else if (inSource && (m = /^type\s*=\s*"([^"]+)"/.exec(line)) && m[1] !== 'pypi') cur.skip = 'not from PyPI';
  }
  flush();
  return out;
}

/** Parses one lockfile by kind. Throws on malformed JSON (callers record the file as unreadable). */
export function parseLockfile(file, text) {
  switch (lockfileKind(file)) {
    case 'npm-lock': return parseNpmLock(text);
    case 'pnpm-lock': return parsePnpmLock(text);
    case 'requirements': return parseRequirementsPinned(text);
    case 'uv-lock': return parseTomlLock(text, 'uv-lock');
    case 'poetry-lock': return parseTomlLock(text, 'poetry-lock');
    default: return null;
  }
}

export const keyOf = (p) => `${p.ecosystem}:${p.ecosystem === 'PyPI' ? normPyName(p.name) : p.name}@${p.version}`;

// ---- dependency graph (deps-advisories) ------------------------------------------------------------------------------------------
// readLockGraph adds what the advisory lookup needs on top of the parsers above: where each package comes from, which are direct,
// which are only reachable from development dependencies, and the shortest path from a direct dependency. Pure functions over text.

/** Hosts whose packages are public, so their names may be sent to an advisory database. Exact host names only. */
export const PUBLIC_HOSTS = { npm: ['registry.npmjs.org', 'registry.yarnpkg.com'], PyPI: ['pypi.org', 'files.pythonhosted.org', 'download.pytorch.org'] };
const hostOf = (url) => { try { const u = new URL(String(url)); return /^https?:$/.test(u.protocol) ? u.hostname.toLowerCase() : null; } catch { return null; } };
export const isPublicUrl = (url, ecosystem = 'npm') => { const h = hostOf(url); return h !== null && PUBLIC_HOSTS[ecosystem].includes(h); };

const NOT_PUBLIC = 'not from a public registry';
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

/**
 * Which npm names the project's own registry settings send somewhere private. `configs` is [{ name, text }] for .npmrc,
 * .yarnrc.yml, bunfig.toml and pnpm-workspace.yaml. Only registry addresses are read; tokens and everything else are ignored.
 */
export function registryPolicy(configs = []) {
  let privateDefault = false;
  const privateScopes = new Set();
  const set = (scope, url) => {
    const clean = String(url).trim().replace(/^["']|["',]$/g, '');
    if (!clean || isPublicUrl(clean)) return;
    if (scope) privateScopes.add(`@${scope.replace(/^@/, '').toLowerCase()}`); else privateDefault = true;
  };
  for (const { name, text } of configs) {
    let section = '';
    let yamlScope = '';
    for (const raw of String(text).split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith(';')) continue;
      let m;
      if (name === '.npmrc') {
        if ((m = /^(?:(@[^:=\s]+):)?registry\s*=\s*(\S+)/.exec(line))) set(m[1], m[2]);
      } else if (name === '.yarnrc') {
        if ((m = /^["']?(?:(@[^:"'\s]+):)?registry["']?\s+(\S+)/.exec(line))) set(m[1], m[2]);
      } else if (name === 'bunfig.toml') {
        if ((m = /^\[(.+)\]$/.exec(line))) section = m[1].trim();
        else if (section === 'install' && (m = /^registry\s*=\s*(.+)$/.exec(line))) set('', /https?:\/\/[^"'\s]+/.exec(m[1])?.[0] ?? m[1]);
        else if (section === 'install.scopes' && (m = /^["']?(@?[A-Za-z0-9._~-]+)["']?\s*=\s*(.+)$/.exec(line))) set(m[1], /https?:\/\/[^"'\s]+/.exec(m[2])?.[0] ?? m[2]);
      } else {
        const indent = raw.length - raw.trimStart().length;
        if (indent === 0) { section = line.replace(/:.*$/, ''); yamlScope = ''; }
        if ((m = /^npmRegistryServer\s*:\s*(\S+)/.exec(line))) set(section === 'npmScopes' ? yamlScope : '', m[1]);
        else if (section === 'npmScopes' && (m = /^["']?(@?[A-Za-z0-9._~-]+)["']?\s*:\s*$/.exec(line))) yamlScope = m[1];
        else if (section === 'registries' && indent > 0 && (m = /^["']?(default|@[A-Za-z0-9._~-]+)["']?\s*:\s*(\S+)/.exec(line))) set(m[1] === 'default' ? '' : m[1], m[2]);
      }
    }
  }
  return { privateDefault, privateScopes };
}
const defaultRegistrySkip = (name, policy) => {
  const scope = name.startsWith('@') ? name.slice(0, name.indexOf('/')).toLowerCase() : null;
  if (scope && policy.privateScopes.has(scope)) return NOT_PUBLIC;
  return policy.privateDefault ? NOT_PUBLIC : null;
};

/**
 * nodes: Map id -> { name, version, ecosystem, skip, deps: [id] }. roots: [{ id, dev }]. Returns the packages with direct, devOnly
 * and path (names from a direct dependency to the package). A package nobody leads to is not marked dev-only.
 */
function resolveGraph(nodes, roots, devHint = new Map()) {
  const ordered = [...roots].filter((r) => nodes.has(r.id)).sort((a, b) => Number(a.dev) - Number(b.dev) || byText(a.id, b.id));
  const walk = (start) => {
    const parent = new Map();
    const queue = [];
    for (const r of start) if (!parent.has(r.id)) { parent.set(r.id, null); queue.push(r.id); }
    for (let i = 0; i < queue.length; i++) {
      for (const next of [...(nodes.get(queue[i]).deps ?? [])].sort(byText)) {
        if (nodes.has(next) && !parent.has(next)) { parent.set(next, queue[i]); queue.push(next); }
      }
    }
    return parent;
  };
  const prod = walk(ordered.filter((r) => !r.dev));
  const all = walk(ordered);
  const direct = new Set(ordered.map((r) => r.id));
  const pathOf = (parents, id) => {
    const out = [];
    for (let at = id; at !== null && at !== undefined; at = parents.get(at)) out.unshift(nodes.get(at).name);
    return out;
  };
  const list = [...nodes.keys()].sort(byText).map((id) => {
    const n = nodes.get(id);
    return {
      name: n.name, version: n.version, ecosystem: n.ecosystem, skip: n.skip ?? null, direct: direct.has(id),
      // own: the project's own code. assumed: the lockfile records no address. patched: a public package with a local patch.
      own: n.own === true, assumed: n.assumed === true, patched: n.patched === true,
      devOnly: all.has(id) ? !prod.has(id) : devHint.get(id) === true,
      path: prod.has(id) ? pathOf(prod, id) : all.has(id) ? pathOf(all, id) : [],
    };
  });
  // the graph itself, for reach.mjs (who brings a package in, and which version ranges ask for it). Not enumerable: not part of the list.
  return Object.defineProperty(list, 'graph', { value: { nodes, roots: ordered } });
}

const DEP_FIELDS = [['dependencies', false], ['optionalDependencies', false], ['peerDependencies', false], ['devDependencies', true]];
/** [{ name, spec, dev }] from a package.json-shaped object. A name listed both ways counts as a production dependency. */
export function manifestDeps(pj) {
  const out = new Map();
  for (const [field, dev] of DEP_FIELDS) {
    for (const [name, spec] of Object.entries(obj(pj?.[field]))) if (!out.has(name)) out.set(name, { name, spec: String(spec), dev });
  }
  return [...out.values()];
}

// Block-mapping reader for pnpm-lock.yaml and both yarn.lock formats (no YAML library). Lists are ignored, flow values kept as text.
const stripQuotes = (s) => s.trim().replace(/^["']+|["']+$/g, '');
function parseBlocks(text, spaceSeparated = false) {
  if (/^(<{7}|>{7}) /m.test(text)) throw new Error('the file has unresolved merge conflict markers');
  const root = Object.create(null);
  const stack = [{ indent: -1, node: root }];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line === '---' || line.startsWith('- ')) continue;
    const indent = raw.length - raw.trimStart().length;
    while (stack.at(-1).indent >= indent) stack.pop();
    const parent = stack.at(-1).node;
    if (line.endsWith(':')) {
      const node = Object.create(null);
      parent[stripQuotes(line.slice(0, -1))] = node;
      stack.push({ indent, node });
      continue;
    }
    const m = spaceSeparated ? /^("(?:[^"\\]|\\.)*"|\S+?):?\s+(.*)$/.exec(line) : /^("(?:[^"\\]|\\.)*"|'[^']*'|.+?):\s+(.*)$/.exec(line);
    if (m) parent[stripQuotes(m[1])] = stripQuotes(m[2]);
  }
  return root;
}

/** npm package-lock.json / npm-shrinkwrap.json, lockfileVersion 2 and 3. */
function npmGraph(text, { policy }) {
  const j = JSON.parse(stripBom(text));
  const entries = j?.packages;
  if (!entries || typeof entries !== 'object') throw new Error('it is an old or unknown lockfile format (no "packages" section)');
  const flat = new Map(parseNpmLock(text).map((p) => [p.lockPath, p]));
  const nodes = new Map();
  const roots = [];
  const members = new Set();
  const devHint = new Map();
  const nameAt = (key) => key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
  const names = new Set(); // every installed name, aliases included
  const inWorkspaces = workspaceMatcher(entries['']?.workspaces);
  const lookup = (from, name) => {
    let scope = from;
    for (;;) {
      const candidate = `${scope ? `${scope}/` : ''}node_modules/${name}`;
      if (Object.hasOwn(entries, candidate)) return candidate;
      if (!scope) return null;
      const i = scope.lastIndexOf('/node_modules/');
      scope = i >= 0 ? scope.slice(0, i) : scope.includes('/') && !scope.startsWith('node_modules/') ? scope.slice(0, scope.lastIndexOf('/')) : '';
    }
  };
  const target = (key) => (entries[key]?.link ? String(entries[key].resolved ?? '') : key);
  const depIds = (key, v) => Object.keys({ ...obj(v.dependencies), ...obj(v.optionalDependencies), ...obj(v.peerDependencies) })
    .map((n) => lookup(key, n)).filter(Boolean);
  const rangesOf = (key, v) => new Map(Object.entries({ ...obj(v.peerDependencies), ...obj(v.optionalDependencies), ...obj(v.dependencies) })
    .map(([n, range]) => [lookup(key, n), String(range)]).filter(([id]) => id));
  for (const [key, v] of Object.entries(entries)) {
    if (!v || typeof v !== 'object') continue;
    if (!key.includes('node_modules/')) { // the project itself and its local packages
      members.add(key);
      for (const d of manifestDeps(v)) {
        const found = lookup(key, d.name);
        if (found) roots.push({ id: found, dev: d.dev });
      }
      continue;
    }
    names.add(nameAt(key));
    if (typeof v.name === 'string') names.add(v.name);
    if (v.link) { // a local folder linked into node_modules: counted, never sent; its own entry is a root above
      const local = entries[target(key)];
      nodes.set(key, { name: nameAt(key), version: String(local?.version ?? ''), ecosystem: 'npm', skip: 'a local or workspace package', own: inWorkspaces(target(key)), deps: local ? depIds(target(key), local) : [] });
      continue;
    }
    const p = flat.get(key);
    if (!p) continue;
    const resolved = v.resolved === undefined ? null : String(v.resolved);
    const skip = p.bundleConfirmed ? 'bundled inside another package'
      : resolved !== null ? (isPublicUrl(resolved) ? null : NOT_PUBLIC)
        : v.inBundle ? 'bundled inside another package' : defaultRegistrySkip(p.name, policy);
    nodes.set(key, { name: p.name, version: p.version, ecosystem: 'npm', skip, assumed: resolved === null, deps: depIds(key, v), ranges: rangesOf(key, v) });
    devHint.set(key, v.dev === true);
  }
  // the folders whose package.json npm installs in full: the project and its workspace packages
  const installs = [...members].filter((m) => m === '' || inWorkspaces(m));
  return { packages: resolveGraph(nodes, roots, devHint), members, names, installs };
}

const noPeers = (s) => String(s).replace(/\(.*$/, '');
/** pnpm-lock.yaml, lockfile versions 5, 6 and 9. */
function pnpmGraph(text, { policy }) {
  const y = parseBlocks(text);
  if (y.lockfileVersion === undefined) throw new Error('it has no lockfileVersion line');
  const major = parseInt(y.lockfileVersion, 10);
  const idOf = (key) => {
    const k = noPeers(key.replace(/^\//, ''));
    const m = major >= 6 ? /^(@?[^@]+)@(.+)$/.exec(k) : /^((?:@[^/]+\/)?[^/]+)\/([^_]+)/.exec(k);
    return m ? { id: `${m[1]}@${m[2]}`, name: m[1], version: m[2] } : null;
  };
  // a dependency value is a version, "alias-target@version" (or /name/version in v5), or link:/file:
  const refId = (name, ref) => {
    const r = noPeers(ref);
    if (/^(link|workspace):/.test(r)) return `local:${name}`;
    if (r.startsWith('/')) return idOf(r)?.id ?? null;
    const plain = major >= 6 ? r : r.replace(/_.*$/, '');
    if (/^\d/.test(plain)) return `${name}@${plain}`;
    return idOf(plain)?.id ?? `${name}@${plain}`;
  };
  const nodes = new Map();
  const depsOf = (body) => Object.entries({ ...obj(body.dependencies), ...obj(body.optionalDependencies) })
    .map(([n, ref]) => refId(n, typeof ref === 'string' ? ref : String(ref.version ?? ''))).filter(Boolean);
  for (const [key, body] of Object.entries(obj(y.packages))) {
    const at = idOf(key);
    if (!at) continue;
    const res = typeof body.resolution === 'string' ? body.resolution : '';
    const tarball = /tarball:\s*['"]?([^,'"}\s]+)/.exec(res)?.[1];
    const name = typeof body.name === 'string' ? body.name : at.name;
    const version = typeof body.version === 'string' ? body.version : at.version;
    const skip = !/^\d/.test(at.version) || /type:\s*(git|directory)|\brepo:|\bdirectory:/.test(res) ? 'a git, file or local source'
      : tarball ? (isPublicUrl(tarball) ? null : NOT_PUBLIC) : defaultRegistrySkip(name, policy);
    nodes.set(at.id, { name, version, ecosystem: 'npm', skip, assumed: !tarball, deps: depsOf(body) });
  }
  for (const [key, body] of Object.entries(obj(y.snapshots))) {
    const at = idOf(key);
    const node = at && nodes.get(at.id);
    if (node) node.deps = [...new Set([...node.deps, ...depsOf(body)])];
  }
  const members = new Set();
  const roots = [];
  const names = new Set();
  const importers = y.importers ? Object.entries(obj(y.importers)) : [['.', y]];
  for (const [dir, body] of importers) {
    members.add(dir === '.' ? '' : dir);
    for (const [field, dev] of DEP_FIELDS) {
      for (const [n, v] of Object.entries(obj(body[field]))) {
        const id = refId(n, typeof v === 'string' ? v : String(v.version ?? ''));
        if (!id) continue;
        names.add(n);
        if (id.startsWith('local:') && !nodes.has(id)) nodes.set(id, { name: n, version: '', ecosystem: 'npm', skip: 'a local or workspace package', own: true, deps: [] });
        roots.push({ id, dev });
      }
    }
  }
  for (const n of nodes.values()) names.add(n.name);
  return { packages: resolveGraph(nodes, roots), members, names, installs: [...members] };
}

/** yarn.lock, classic (v1) and Berry. `manifests` is Map dir -> package.json for the project and its workspace packages. */
function yarnGraph(text, { policy, manifests }) {
  const berry = /^__metadata:/m.test(text);
  const y = parseBlocks(text, !berry);
  delete y.__metadata;
  const nodes = new Map();
  const byDescriptor = new Map();
  const byName = new Map();
  const members = new Set(manifests.keys());
  const pendingDeps = [];
  const nameOf = (descriptor) => descriptor.slice(0, descriptor.indexOf('@', 1) < 0 ? descriptor.length : descriptor.indexOf('@', 1));
  let entries = 0;
  for (const [header, body] of Object.entries(y)) {
    if (!body || typeof body !== 'object' || typeof body.version !== 'string') continue;
    entries++;
    const descriptors = header.split(',').map(stripQuotes);
    let name = nameOf(descriptors[0]);
    let skip = null;
    let own = false;
    let assumed = false;
    let patched = false;
    if (berry) {
      const resolution = String(body.resolution ?? '');
      name = nameOf(resolution) || name;
      const protocol = resolution.slice(name.length + 1);
      if (protocol.startsWith('workspace:')) {
        const dir = protocol.slice('workspace:'.length);
        members.add(dir === '.' ? '' : dir);
        if (dir === '.') continue; // the project itself
        skip = 'a local or workspace package';
        own = true;
      } else if (!protocol.startsWith('npm:')) {
        skip = 'a git, file or patched source';
        patched = protocol.startsWith('patch:') && /npm(%3A|:)/i.test(protocol);
      } else {
        const archive = /__archiveUrl=([^&]+)/.exec(protocol)?.[1];
        let url = null;
        try { url = archive ? decodeURIComponent(archive) : null; } catch { url = 'invalid:'; }
        skip = url ? (isPublicUrl(url) ? null : NOT_PUBLIC) : defaultRegistrySkip(name, policy);
        assumed = !url;
      }
    } else {
      const alias = /^.+?@npm:(.+)$/.exec(descriptors[0])?.[1];
      if (alias) name = nameOf(alias);
      skip = body.resolved && isPublicUrl(body.resolved) ? null : NOT_PUBLIC;
    }
    const id = `${descriptors[0]}#${body.version}`;
    nodes.set(id, { name, version: body.version, ecosystem: 'npm', skip, own, assumed, patched, deps: [] });
    for (const d of descriptors) byDescriptor.set(d, id);
    for (const n of new Set([name, nameOf(descriptors[0])])) byName.set(n, [...(byName.get(n) ?? []), id]);
    pendingDeps.push([id, { ...obj(body.dependencies), ...obj(body.optionalDependencies), ...obj(body.peerDependencies) }]);
  }
  if (!entries && !berry && !/yarn lockfile v1/.test(text)) throw new Error('no yarn.lock entries were found in it');
  const find = (name, spec) => byDescriptor.get(`${name}@${spec}`) ?? byDescriptor.get(`${name}@npm:${spec}`)
    ?? (byName.get(name)?.length === 1 ? byName.get(name)[0] : null);
  for (const [id, deps] of pendingDeps) {
    const found = Object.entries(deps).map(([n, spec]) => [find(n, spec), String(spec).replace(/^npm:/, '')]).filter(([to]) => to);
    nodes.get(id).deps = found.map(([to]) => to);
    nodes.get(id).ranges = new Map(found);
  }
  const roots = [];
  const localNames = new Set([...manifests.values()].map((m) => m?.name).filter(Boolean));
  for (const pj of manifests.values()) {
    for (const d of manifestDeps(pj)) {
      let id = find(d.name, d.spec);
      if (!id && (localNames.has(d.name) || /^(file|link|portal|workspace|git|https?):|^git\+|^github:/.test(d.spec))) {
        id = `local:${d.name}`;
        if (!nodes.has(id)) nodes.set(id, { name: d.name, version: '', ecosystem: 'npm', skip: 'a local, workspace or git source', own: localNames.has(d.name) || d.spec.startsWith('workspace:'), deps: [] });
      }
      if (id) roots.push({ id, dev: d.dev });
    }
  }
  const names = new Set([...byName.keys(), ...[...nodes.values()].map((n) => n.name)]);
  return { packages: resolveGraph(nodes, roots), members, names, installs: [...manifests.keys()] };
}

/** JSON with trailing commas and comments, which is what bun.lock is. */
export function parseJsonc(text) {
  const clean = stripBom(String(text)).replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\/|,(?=(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*[}\]])/g, (_m, str) => str ?? '');
  return JSON.parse(clean);
}

/** bun.lock (the text format). */
function bunGraph(text, { policy }) {
  const j = parseJsonc(text);
  if (!j || typeof j.packages !== 'object' || typeof j.workspaces !== 'object') throw new Error('it has no "workspaces" and "packages" sections');
  const entries = new Map(Object.entries(j.packages));
  const segments = (key) => {
    const parts = key.split('/');
    const out = [];
    for (let i = 0; i < parts.length; i++) out.push(parts[i].startsWith('@') ? `${parts[i]}/${parts[++i] ?? ''}` : parts[i]);
    return out;
  };
  const lookup = (from, name) => {
    const chain = from ? segments(from) : [];
    for (let i = chain.length; i >= 0; i--) {
      const candidate = [...chain.slice(0, i), name].join('/');
      if (entries.has(candidate)) return candidate;
    }
    return null;
  };
  const nodes = new Map();
  const names = new Set();
  for (const [key, value] of entries) {
    names.add(segments(key).at(-1));
    if (!Array.isArray(value) || typeof value[0] !== 'string') continue;
    const at = value[0].indexOf('@', 1);
    if (at < 0) continue;
    const name = value[0].slice(0, at);
    const version = value[0].slice(at + 1);
    const info = obj(value.find((x) => x && typeof x === 'object'));
    const local = /^(workspace|file|link|root):/.test(version) || !/^\d/.test(version);
    const registry = typeof value[1] === 'string' ? value[1] : '';
    const skip = local ? 'a local, workspace or git source' : registry ? (isPublicUrl(registry) ? null : NOT_PUBLIC) : defaultRegistrySkip(name, policy);
    const deps = Object.keys({ ...obj(info.dependencies), ...obj(info.optionalDependencies), ...obj(info.peerDependencies) })
      .map((n) => lookup(key, n)).filter(Boolean);
    names.add(name);
    nodes.set(key, { name, version: local ? '' : version, ecosystem: 'npm', skip, own: /^(workspace|root):/.test(version), assumed: !local && !registry, deps });
  }
  const roots = [];
  const members = new Set();
  for (const [dir, ws] of Object.entries(j.workspaces)) {
    members.add(dir);
    for (const d of manifestDeps(ws)) {
      const id = lookup(dir ? ws.name ?? '' : '', d.name);
      if (id) roots.push({ id, dev: d.dev });
    }
  }
  return { packages: resolveGraph(nodes, roots), members, names, installs: [...members] };
}

/** A small TOML reader: [{ table, key, value }] with multi-line arrays joined. Enough for uv.lock, poetry.lock and pyproject.toml. */
function tomlEntries(text) {
  const out = [{ table: '', key: null, value: '' }];
  let table = '';
  let open = null;
  const depth = (s) => {
    const bare = s.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""').replace(/#.*$/, '');
    return (bare.match(/[[{]/g)?.length ?? 0) - (bare.match(/[\]}]/g)?.length ?? 0);
  };
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (open) {
      if (!line.startsWith('#')) { open.value += ` ${line}`; open.depth += depth(line); }
      if (open.depth <= 0) open = null;
      continue;
    }
    if (!line || line.startsWith('#')) continue;
    let m;
    if ((m = /^\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$/.exec(line))) { table = m[1].replace(/["']/g, ''); out.push({ table, key: null, value: '' }); continue; }
    if ((m = /^("[^"]*"|'[^']*'|[A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(line))) {
      const entry = { table, key: stripQuotes(m[1]), value: m[2], depth: depth(m[2]) };
      out.push(entry);
      if (entry.depth > 0) open = entry;
    }
  }
  return out;
}
const strings = (value) => [...String(value).matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
const requirementName = (s) => /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(s)?.[1] ?? null;

/** Direct dependencies declared in pyproject.toml: Map normalized name -> dev (false when also a production dependency). */
export function pyprojectDeps(text) {
  const out = new Map();
  const add = (name, dev) => {
    if (!name || name.toLowerCase() === 'python') return;
    const key = normPyName(name);
    out.set(key, out.has(key) ? out.get(key) && dev : dev);
  };
  for (const e of tomlEntries(text ?? '')) {
    let m;
    if (e.key === null) {
      if ((m = /^tool\.poetry\.(?:group\.([^.]+)\.)?(dev-)?dependencies\.(.+)$/.exec(e.table))) add(m[3], !!m[2] || (!!m[1] && m[1] !== 'main'));
      continue;
    }
    const listed = () => strings(e.value).map(requirementName);
    if (e.table === 'project' && e.key === 'dependencies') for (const n of listed()) add(n, false);
    else if (e.table === 'project.optional-dependencies') for (const n of listed()) add(n, false);
    else if (e.table === 'dependency-groups') for (const n of listed()) add(n, true);
    else if (e.table === 'tool.uv' && e.key === 'dev-dependencies') for (const n of listed()) add(n, true);
    else if (e.table === 'tool.poetry.dependencies') add(e.key, false);
    else if (e.table === 'tool.poetry.dev-dependencies') add(e.key, true);
    else if ((m = /^tool\.poetry\.group\.([^.]+)\.dependencies$/.exec(e.table))) add(e.key, m[1] !== 'main');
  }
  return out;
}

/** uv.lock and poetry.lock. */
function tomlGraph(text, kind, { pyproject }) {
  if (/^(<{7}|>{7}) /m.test(text)) throw new Error('the file has unresolved merge conflict markers');
  const packages = [];
  let cur = null;
  for (const e of tomlEntries(text)) {
    if (e.key === null) {
      if (e.table === 'package') { cur = { deps: [], devDeps: [], source: null, sourceType: null, sourceUrl: null }; packages.push(cur); }
      continue;
    }
    if (!cur) continue;
    if (e.table === 'package') {
      if (e.key === 'name') cur.name = stripQuotes(e.value);
      else if (e.key === 'version') cur.version = stripQuotes(e.value);
      else if (e.key === 'source') cur.source = e.value;
      else if (e.key === 'dependencies') cur.deps.push(...[...e.value.matchAll(/name\s*=\s*"([^"]+)"/g)].map((m) => m[1]));
    } else if (e.table === 'package.source') {
      if (e.key === 'type') cur.sourceType = stripQuotes(e.value);
      if (e.key === 'url') cur.sourceUrl = stripQuotes(e.value);
    } else if (e.table === 'package.dependencies') cur.deps.push(e.key);
    else if (e.table === 'package.optional-dependencies') cur.deps.push(...[...e.value.matchAll(/name\s*=\s*"([^"]+)"/g)].map((m) => m[1]));
    else if (e.table === 'package.dev-dependencies') cur.devDeps.push(...[...e.value.matchAll(/name\s*=\s*"([^"]+)"/g)].map((m) => m[1]));
  }
  if (!packages.length && !/^(version|\[metadata\])/m.test(text)) throw new Error('no package entries were found in it');
  const nodes = new Map();
  const ids = new Map();
  const own = [];
  for (const p of packages) {
    if (!p.name || !p.version) continue;
    let skip = null;
    let local = false;
    if (kind === 'uv-lock' && p.source === null) skip = 'the lockfile does not say where it came from';
    else if (kind === 'uv-lock') {
      if (/(virtual|editable)\s*=\s*"\."/.test(p.source)) { own.push(p); continue; } // the project itself
      const registry = /registry\s*=\s*"([^"]+)"/.exec(p.source)?.[1];
      skip = registry && isPublicUrl(registry, 'PyPI') ? null : 'not from PyPI';
      local = /(virtual|editable)\s*=\s*"(?!\.\.|\/|[A-Za-z]:)/.test(p.source); // another package inside the project
    } else if (kind === 'poetry-lock' && p.sourceType !== null) {
      skip = ['pypi', 'legacy'].includes(p.sourceType) && (p.sourceType === 'pypi' || isPublicUrl(p.sourceUrl, 'PyPI')) ? null : 'not from PyPI';
    }
    const id = `${normPyName(p.name)}@${p.version}`;
    nodes.set(id, { name: p.name, version: p.version, ecosystem: 'PyPI', skip, own: local, deps: p.deps });
    ids.set(normPyName(p.name), [...(ids.get(normPyName(p.name)) ?? []), id]);
  }
  const resolve = (name) => ids.get(normPyName(name)) ?? [];
  for (const n of nodes.values()) n.deps = n.deps.flatMap(resolve);
  const declared = pyprojectDeps(pyproject);
  for (const p of own) {
    for (const n of p.deps) if (!declared.has(normPyName(n))) declared.set(normPyName(n), false);
    for (const n of p.devDeps) if (!declared.has(normPyName(n))) declared.set(normPyName(n), true);
  }
  const roots = [...declared].flatMap(([name, dev]) => resolve(name).map((id) => ({ id, dev })));
  return { packages: resolveGraph(nodes, roots), members: new Set(['']) };
}

const PYPI_HOSTS = PUBLIC_HOSTS.PyPI;
const unquoted = (v) => v.replace(/^(["'])(.*)\1$/, '$2');

/** The logical lines of a requirements file: continuations joined, comments removed, as pip reads them. */
function requirementLines(text) {
  const out = [];
  let open = '';
  for (const raw of String(text).split(/\r\n|\r|\n/)) {
    const comment = /^\s*#/.test(raw);
    if (!comment && /\\$/.test(raw)) { open += `${raw.slice(0, -1)} `; continue; }
    const line = (open + (comment ? '' : raw)).replace(/(^|\s)#.*$/, '').replace(/\s--hash[= ]\S+/g, '').trim();
    open = '';
    if (line) out.push(line);
  }
  if (open.trim()) out.push(open.trim());
  return out;
}

/**
 * What a requirements file says about other files and about where packages come from: { lines, privateIndex, includes: [{ target,
 * constraint }] }. privateIndex is true when any option names an index, a link folder or a trusted host that is not the public one.
 */
export function requirementsFacts(text) {
  const lines = requirementLines(text);
  const includes = [];
  let privateIndex = false;
  for (const line of lines) {
    if (!line.startsWith('-')) continue;
    for (const m of line.matchAll(/(?:^|\s)(--requirement|--constraint|-r|-c)(?:\s*=\s*|\s*)("[^"]*"|'[^']*'|\S+)/g)) {
      includes.push({ target: unquoted(m[2]), constraint: m[1] === '-c' || m[1] === '--constraint' });
    }
    // pip also accepts shortened long options (--extra-index)
    for (const m of line.matchAll(/(?:^|\s)(--(?:index|extra|find)[a-z-]*|--trusted-host|-i|-f)(?:\s*=\s*|\s*)("[^"]*"|'[^']*'|\S+)/g)) {
      const value = unquoted(m[2]);
      if (m[1] === '--trusted-host' ? !PYPI_HOSTS.includes(value.replace(/:\d+$/, '').toLowerCase()) : !isPublicUrl(value, 'PyPI')) privateIndex = true;
    }
  }
  return { lines, privateIndex, includes };
}

/**
 * requirements*.txt: exact pins are packages; `unpinned` lists the lines whose installed version cannot be known. `privateIndex` is
 * true when this file, or a file linked to it with -r or -c, names a private package index.
 */
function requirementsGraph(text, { file, pyproject, privateIndex = false }) {
  const facts = requirementsFacts(text);
  const hidden = privateIndex || facts.privateIndex;
  const declared = pyprojectDeps(pyproject);
  const devFile = /(^|[-_.])(dev|test|tests|lint|docs)([-_.]|$)/i.test(base(file).replace(/^requirements|\.txt$/g, ''));
  const packages = [];
  const unpinned = [];
  const other = (name, skip, more) => packages.push({ name: name ?? 'a local or URL requirement', unnamed: !name, version: '', ecosystem: 'PyPI', skip, direct: true, devOnly: devFile, path: [name], ...more });
  for (const line of facts.lines) {
    const egg = /#egg=([A-Za-z0-9._-]+)/.exec(line)?.[1];
    if (line.startsWith('-')) {
      const editable = /^(?:-e|--editable)(?:\s*=\s*|\s*)(\S+)/.exec(line)?.[1];
      if (editable) other(egg, 'a git, file or URL source', { own: !editable.includes('://') && /^\.(?![.])/.test(editable) });
      continue;
    }
    const at = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@/.exec(line)?.[1];
    const pin = at ? null : parseRequirementsPinned(line)[0];
    if (pin) {
      const key = normPyName(pin.name);
      packages.push({ name: pin.name, version: pin.version, ecosystem: 'PyPI', skip: hidden ? 'the file, or one linked to it, uses a private package index' : null,
        assumed: true, direct: declared.size ? declared.has(key) : true, devOnly: devFile || declared.get(key) === true, path: [pin.name] });
    } else if (at || line.includes('://') || /^(git\+|file:|\.{0,2}[\\/])/.test(line) || line === '.') other(at ?? egg, 'a git, file or URL source', { own: line === '.' });
    else if (requirementName(line)) unpinned.push(requirementName(line));
  }
  return { packages, members: new Set(['']), unpinned };
}

/** Folder patterns of a package.json "workspaces" value: a test for a folder relative to that package.json. */
export function workspaceMatcher(workspaces) {
  const list = Array.isArray(workspaces) ? workspaces : workspaces?.packages;
  const patterns = (Array.isArray(list) ? list : []).filter((p) => typeof p === 'string' && p.length < 200 && !p.startsWith('!')).map((p) => new RegExp(`^${p
    .replace(/^\.\//, '').replace(/\/$/, '').split(/(\*\*|\*)/)
    .map((part) => (part === '**' ? '.*' : part === '*' ? '[^/]*' : part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))).join('')}$`));
  return (folder) => patterns.some((re) => re.test(folder));
}

/**
 * What a pyproject.toml says that decides whether a name may be sent. names: the project's own name and every dependency that does not
 * come from PyPI (git, path, URL, workspace or another index). privateIndex: it declares a package index that is not the public one.
 */
export function pyprojectPrivacy(text) {
  const names = new Set();
  let privateIndex = false;
  const add = (name) => { if (name) names.add(normPyName(name)); };
  const elsewhere = (value) => /\b(git|path|url|workspace|file)\s*=/.test(value) || [...value.matchAll(/\b(?:index|source)\s*=\s*["']([^"']+)["']/g)].some((m) => m[1].toLowerCase() !== 'pypi');
  for (const e of tomlEntries(text ?? '')) {
    let m;
    if (e.key === null) continue;
    if ((e.table === 'project' || e.table === 'tool.poetry') && e.key === 'name') add(stripQuotes(e.value));
    if ((e.table === 'project' && e.key === 'dependencies') || /^(project\.optional-dependencies|dependency-groups)$/.test(e.table) || e.key === 'dev-dependencies') {
      for (const s of strings(e.value)) if (/^\s*[A-Za-z0-9._-]+\s*(\[[^\]]*\])?\s*@/.test(s)) add(requirementName(s));
    }
    if (e.table === 'tool.uv.sources' && !/^\{[^{}]*index\s*=\s*["']pypi["'][^{}]*\}$/i.test(e.value)) add(e.key);
    if ((m = /^tool\.uv\.sources\.(.+)$/.exec(e.table))) add(m[1]);
    if (/^tool\.poetry\.(.*dependencies)$/.test(e.table) && elsewhere(e.value)) add(e.key);
    if ((m = /^tool\.poetry\.(?:group\.[^.]+\.)?(?:dev-)?dependencies\.(.+)$/.exec(e.table)) && /^(git|path|url|file|source)$/.test(e.key)) add(m[1]);
    const declares = (/^tool\.(uv\.index|poetry\.source|pdm\.source)$/.test(e.table) && e.key === 'url') || (e.table === 'tool.uv' && /^(extra-index-url|index-url|find-links)$/.test(e.key));
    if (declares && strings(e.value).some((url) => !isPublicUrl(url, 'PyPI'))) privateIndex = true;
  }
  return { names, privateIndex };
}

export const graphKind = (file) => (base(file) === 'yarn.lock' ? 'yarn-lock' : base(file) === 'bun.lock' ? 'bun-lock' : lockfileKind(file));

/**
 * Reads one lockfile with its dependency facts. Returns { packages: [{ name, version, ecosystem, skip, direct, devOnly, path }],
 * members: Set of folders (relative to the lockfile) whose manifests it covers, unpinned?: [name] }, or null for a file of an
 * unknown kind. Throws when the file cannot be understood. Options: manifests (Map dir -> package.json), pyproject (text),
 * configs ([{ name, text }] of registry settings), privateIndex (a linked requirements file names a private index).
 */
export function readLockGraph(file, text, { manifests = new Map(), pyproject = '', configs = [], privateIndex = false, kind = graphKind(file) } = {}) {
  const policy = registryPolicy(configs);
  switch (kind) {
    case 'npm-lock': return npmGraph(text, { policy });
    case 'pnpm-lock': return pnpmGraph(text, { policy });
    case 'yarn-lock': return yarnGraph(text, { policy, manifests });
    case 'bun-lock': return bunGraph(text, { policy });
    case 'uv-lock': return tomlGraph(text, 'uv-lock', { pyproject });
    case 'poetry-lock': return tomlGraph(text, 'poetry-lock', { pyproject });
    case 'requirements': return requirementsGraph(text, { file, pyproject, privateIndex });
    default: return null;
  }
}
