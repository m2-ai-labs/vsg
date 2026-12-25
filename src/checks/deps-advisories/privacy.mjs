// What the project itself says about which package names are private. A name collected here is not sent, from any lockfile.
// Reads project files as text only; nothing from them is printed or kept except package names.
import { isPublicUrl, manifestDeps, normPyName, pyprojectPrivacy } from '../_lib/lockfiles.mjs';
import { readText } from '../_lib/source.mjs';

const base = (f) => f.slice(f.lastIndexOf('/') + 1);

export const REGISTRY_CONFIGS = ['.npmrc', '.yarnrc', '.yarnrc.yml', 'bunfig.toml', 'pnpm-workspace.yaml'];
// files that set up an install: a private registry or index named in one of them counts as much as one in a lockfile
const SETUP_FILE = /^(?:dockerfile.*|.*\.dockerfile|(?:docker-)?compose.*\.ya?ml|makefile|\.env.*|pip\.conf|pip\.ini|uv\.toml|tox\.ini|noxfile\.py|pipfile(?:\.lock)?|.*\.(?:sh|ps1|bat|cmd)|netlify\.toml|vercel\.json|render\.ya?ml|\.gitlab-ci\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml)$/i;
const CI_FILE = /(^|\/)(?:\.github\/(?:workflows|actions)\/.*|\.circleci\/.*)\.ya?ml$/i;
const INI_FILE = /^(?:pip\.conf|pip\.ini|uv\.toml|tox\.ini|pipfile(?:\.lock)?)$/i;

const PIP_SETTING = /(?:--index-url|--extra-index-url|--find-links|\b(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|PIP_FIND_LINKS|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|UV_FIND_LINKS))(?:["']?\s*[=:]\s*|\s+)["']?([^\s"']+)/g;
const PIP_SHORT = /\bpip3?\b.*?\s-i\s+["']?([^\s"']+)/g;
const INI_SETTING = /^\s*["']?(?:index-url|extra-index-url|find-links|url)["']?\s*[=:]\s*["']?([^\s"',]+)/g;
const NPM_DEFAULT = /(?:\b(?:NPM_CONFIG_REGISTRY|npm_config_registry|YARN_NPM_REGISTRY_SERVER|YARN_REGISTRY|BUN_CONFIG_REGISTRY)["']?\s*[=:]\s*|\bconfig\s+set\s+(?:registry|npmRegistryServer)\s+)["']?([^\s"']+)/g;
const NPM_SCOPED = /(@[A-Za-z0-9._~-]+):registry(?:\s*=\s*|\s+)["']?([^\s"'>]+)/g;

const privatePy = (value) => !isPublicUrl(value.replace(/^[A-Za-z0-9_-]+=/, ''), 'PyPI');

/** A dependency value in package.json that does not name a registry version: a folder, a file, a repository or an address. */
const NOT_A_VERSION = /^(?:file|link|portal|workspace|git|https?|ssh|github|gitlab|bitbucket|jsr):|^git\+|^git@|^\.{0,2}\/|^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#.*)?$/;

/** Every name a package.json keeps off the public registry: its own, and dependencies taken from somewhere else. */
function manifestNames(pj, names) {
  const own = typeof pj.name === 'string' ? pj.name.toLowerCase() : '';
  if (own) names.add(own);
  const overrides = [pj.overrides, pj.resolutions, pj.pnpm?.overrides];
  const specs = manifestDeps(pj).map((d) => [d.name, d.spec]);
  for (const block of overrides) for (const [key, value] of Object.entries(block && typeof block === 'object' ? block : {})) {
    if (typeof value === 'string') specs.push([key.replace(/^.*[>/](?=(?:@[^/]+\/)?[^/>]+$)/, '').replace(/(.)@[^@/]*$/, '$1'), value]);
  }
  for (const [name, spec] of specs) {
    if (!NOT_A_VERSION.test(spec.trim())) continue;
    names.add(name.toLowerCase());
  }
}

/**
 * Returns { names: { npm: Set, PyPI: Set }, pythonIndexDeclared, configs }. configs are the registry settings of the whole project, as
 * readLockGraph takes them. `files` is every project file; `packageJson(file)` returns the parsed manifest or null.
 */
export function declaredPrivate(ctx, files, packageJson) {
  const names = { npm: new Set(), PyPI: new Set() };
  let pythonIndexDeclared = false;
  const configs = [];
  const npmLines = [];
  for (const file of files) {
    const name = base(file);
    if (REGISTRY_CONFIGS.includes(name)) {
      const text = readText(ctx, file);
      // settings that cannot be read could name any registry, so nothing without a recorded address is taken for public
      configs.push(text === null ? { name: '.npmrc', text: 'registry=unreadable' } : { name, text });
    }
    if (name === 'package.json') {
      const pj = packageJson(file);
      if (!pj) continue;
      manifestNames(pj, names.npm);
      if (pj.publishConfig?.registry && !isPublicUrl(pj.publishConfig.registry) && typeof pj.name === 'string') names.npm.add(pj.name.toLowerCase());
    } else if (name === 'pyproject.toml') {
      const facts = pyprojectPrivacy(readText(ctx, file) ?? '');
      for (const n of facts.names) names.PyPI.add(n);
      if (facts.privateIndex) pythonIndexDeclared = true;
    } else if (name === 'setup.py' || name === 'setup.cfg') {
      const own = /^\s*name\s*=\s*["']?([A-Za-z0-9._-]+)["']?\s*,?\s*$/m.exec(readText(ctx, file) ?? '')?.[1];
      if (own) names.PyPI.add(normPyName(own));
    }
    if (!SETUP_FILE.test(name) && !CI_FILE.test(file)) continue;
    let scopeOfSetupNode = '';
    for (const line of (readText(ctx, file) ?? '').split(/\r?\n/)) {
      if (/^\s*(#|\/\/|rem\b|::)/i.test(line)) continue;
      const patterns = INI_FILE.test(name) ? [PIP_SETTING, INI_SETTING] : [PIP_SETTING, PIP_SHORT];
      if (patterns.some((re) => [...line.matchAll(re)].some((m) => privatePy(m[1])))) pythonIndexDeclared = true;
      for (const m of line.matchAll(NPM_DEFAULT)) npmLines.push(`registry=${m[1]}`);
      for (const m of line.matchAll(NPM_SCOPED)) npmLines.push(`${m[1]}:registry=${m[2]}`);
      scopeOfSetupNode = /^\s*scope\s*:\s*["']?(@?[A-Za-z0-9._~-]+)/.exec(line)?.[1] ?? scopeOfSetupNode;
    }
    const url = CI_FILE.test(file) && scopeOfSetupNode ? /^\s*registry-url\s*:\s*["']?([^\s"']+)/m.exec(readText(ctx, file) ?? '')?.[1] : null;
    if (url) npmLines.push(`@${scopeOfSetupNode.replace(/^@/, '')}:registry=${url}`);
  }
  if (npmLines.length) configs.push({ name: '.npmrc', text: npmLines.join('\n') });
  return { names, pythonIndexDeclared, configs };
}

