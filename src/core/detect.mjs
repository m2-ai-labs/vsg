// Stack detection. Walks the repository once (no symlink following), then applies rule tables. A stack is recognized from the
// declared dependencies and also from the files themselves, so a missing or broken package.json cannot switch its checks off.
import fs from 'node:fs';
import path from 'node:path';
import { findNestedRepos, leftoverCopies } from './nested.mjs';
import { decodeText, primedScope, primeScope, walkProject } from './scope.mjs';

const LOCKFILES = {
  'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'pnpm-lock.yaml': 'pnpm', 'yarn.lock': 'yarn', 'bun.lock': 'bun', 'bun.lockb': 'bun',
  'poetry.lock': 'poetry', 'Pipfile.lock': 'pipenv', 'uv.lock': 'uv', 'Cargo.lock': 'cargo', 'go.sum': 'go', 'composer.lock': 'composer', 'Gemfile.lock': 'bundler',
};
const AI_NODE = [/^openai$/, /^@anthropic-ai\//, /^ai$/, /^@ai-sdk\//, /^@google\/generative-ai$/, /^@google\/genai$/, /^langchain$/, /^@langchain\//, /^@mistralai\//, /^groq-sdk$/];
// Server frameworks, by the packages that bring them. The Quick sign-in checks read Next.js handlers only.
const SERVER_FRAMEWORKS = [['Express', /^express$/], ['Hono', /^hono$/], ['Fastify', /^fastify$/], ['Koa', /^koa$/], ['SvelteKit', /^@sveltejs\/kit$/], ['Nuxt', /^nuxt3?$/],
  ['Remix', /^@remix-run\/(?:node|server-runtime|cloudflare|express)$/], ['React Router server', /^@react-router\/(?:node|serve|cloudflare|express)$/], ['Astro', /^astro$/], ['NestJS', /^@nestjs\/core$/],
  ['Cloudflare Workers', /^(?:wrangler|@cloudflare\/workers-types)$/], ['Elysia', /^elysia$/], ['hapi', /^@hapi\/hapi$/], ['Restify', /^restify$/], ['H3 or Nitro', /^(?:h3|nitropack)$/], ['SolidStart', /^@solidjs\/start$/]];
const AI_PY = ['openai', 'anthropic', 'langchain', 'google-generativeai', 'mistralai', 'groq'];

/** Every file below root (posix relative paths), leaving out nested repositories, worktrees and the run's output folder. */
export function listFiles(root, nested = primedScope(root)?.nested ?? findNestedRepos(root)) {
  return walkProject(root, { nested, out: primedScope(root)?.out }).files;
}

const MAX_MANIFEST_BYTES = 10 * 1024 * 1024;
const HEAD_BYTES = 256 * 1024;

/** The first `limit` bytes of a file as text, or '' when it cannot be read as text. */
function readHead(root, rel, limit) {
  let fd;
  try {
    const full = path.join(root, rel);
    const stat = fs.lstatSync(full);
    if (!stat.isFile()) return '';
    const buffer = Buffer.alloc(Math.min(stat.size, limit));
    fd = fs.openSync(full, 'r');
    const read = fs.readSync(fd, buffer, 0, buffer.length, 0);
    return decodeText(buffer.subarray(0, read)) ?? '';
  } catch { return ''; } finally { if (fd !== undefined) fs.closeSync(fd); }
}
const base = (f) => f.slice(f.lastIndexOf('/') + 1);

/** A package.json as an object, or null when it cannot be read or is not valid JSON. */
function readPackageJson(root, rel) {
  try {
    if (fs.statSync(path.join(root, rel)).size > MAX_MANIFEST_BYTES) return null;
    const value = JSON.parse(decodeText(fs.readFileSync(path.join(root, rel))));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch { return null; }
}

const SOURCE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const NEXT_ROUTE = /(^|\/)app\/(?:.*\/)?(?:route|page)\.(?:[cm]?[jt]s|[jt]sx)$/;
const USE_SERVER = /^\s*(['"])use server\1/m;
// where a browser or Deno file imports a package from without installing it
const CDN = String.raw`npm:|https://esm\.sh/(?:v\d+/)?|https://cdn\.jsdelivr\.net/npm/|https://unpkg\.com/`;
const imports = (name) => new RegExp(`(?:\\bfrom|\\brequire\\s*\\(|\\bimport\\s*\\(|\\bimport)\\s*['"](?:${CDN})?${name}(?:[/@?][^'"]*)?['"]`);
const IMPORTS = { supabase: imports('@supabase/[^/\'"@]+'), stripe: imports('stripe') };

/** Looks in the source for what the manifests did not say. Stops reading as soon as every question is answered. */
function fromSource(root, files, found) {
  for (const file of files) {
    if (found.nextjs && found.supabase && found.stripe) break;
    if (!SOURCE.test(file) || /\.min\./.test(file)) continue;
    const text = readHead(root, file, HEAD_BYTES);
    found.nextjs ||= USE_SERVER.test(text);
    found.supabase ||= IMPORTS.supabase.test(text);
    found.stripe ||= IMPORTS.stripe.test(text);
  }
  return found;
}

export function detect(root) {
  const out = primedScope(root)?.out ?? null;
  const nestedRepos = findNestedRepos(root);
  primeScope(root, { ...primedScope(root), nested: nestedRepos });
  const { files, cut, unreadable, passedOver, outside } = walkProject(root, { nested: nestedRepos, out });
  const lockfiles = files.filter((f) => LOCKFILES[base(f)]).map((file) => ({ file, manager: LOCKFILES[base(file)] }));
  const packageJsons = files.filter((f) => base(f) === 'package.json');
  const manifests = files.filter((f) => /^requirements.*\.txt$/.test(base(f)) || ['pyproject.toml', 'Pipfile', 'setup.py', 'go.mod', 'Cargo.toml', 'composer.json', 'Gemfile'].includes(base(f)));

  const nodeDeps = new Set();
  const badManifests = [];
  for (const pj of packageJsons) {
    const j = readPackageJson(root, pj);
    if (!j) { badManifests.push(pj); continue; }
    for (const k of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) for (const n of Object.keys(j[k] ?? {})) nodeDeps.add(n);
  }
  const pyText = files.filter((f) => /^requirements.*\.txt$/.test(base(f)) || ['pyproject.toml', 'Pipfile', 'setup.py'].includes(base(f)))
    .map((f) => readHead(root, f, MAX_MANIFEST_BYTES).toLowerCase()).join('\n');
  const pyHas = (name) => new RegExp(`(^|[^a-z0-9_.-])${name.replace(/[-.]/g, '[-_.]')}($|[^a-z0-9_.-])`, 'm').test(pyText);
  const anyNode = (re) => [...nodeDeps].some((d) => re.test(d));

  const agentConfigs = files.filter((f) => {
    const b = base(f);
    return ['AGENTS.md', 'CLAUDE.md', 'GEMINI.md', 'SKILL.md', '.cursorrules', '.windsurfrules', '.mcp.json', 'copilot-instructions.md'].includes(b)
      || /^\.(cursor|claude|codex|gemini|windsurf|continue|aider)\//.test(f) || /(^|\/)\.cursor\/rules\//.test(f)
      || /(^|\/)\.vscode\/(tasks|mcp)\.json$/.test(f) || /(^|\/)\.devcontainer(\/|\.json$)/.test(f)
      || /(^|\/)\.(husky|githooks)\//.test(f);
  });
  const workflows = files.filter((f) => /(^|\/)\.github\/(workflows\/[^/]+\.ya?ml|actions\/.+\/action\.ya?ml)$/.test(f));
  const docker = files.filter((f) => /^(Dockerfile(\..+)?|.+\.dockerfile|(docker-)?compose([.-].+)?\.ya?ml)$/i.test(base(f)));
  const iac = files.filter((f) => f.endsWith('.tf') || base(f) === 'Chart.yaml' || /(^|\/)(k8s|kubernetes)\/.+\.ya?ml$/.test(f));

  const found = fromSource(root, files, {
    nextjs: nodeDeps.has('next') || files.some((f) => /^next\.config\.(js|mjs|ts|cjs|mts)$/.test(base(f)) || NEXT_ROUTE.test(f)),
    supabase: anyNode(/^@supabase\//) || nodeDeps.has('supabase') || files.some((f) => /(^|\/)supabase\/(config\.toml$|migrations\/|schema\.sql$|schemas\/.+\.sql$)/i.test(f)),
    stripe: nodeDeps.has('stripe') || anyNode(/^@stripe\//) || pyHas('stripe'),
  });

  const detection = {
    fileCount: files.length,
    htmlFiles: files.filter((x) => /\.html?$/i.test(x)).length,
    nestedRepos,
    leftoverCopies: leftoverCopies(root, files, packageJsons),
    lockfiles,
    packageManagers: [...new Set(lockfiles.map((l) => l.manager))].sort(),
    manifests,
    packageJsons,
    badManifests,
    notListed: [...cut, ...unreadable],
    // everything left out on purpose, so that a result can say what it did not look at
    notLookedAt: [...passedOver, ...nestedRepos.map((n) => ({ path: `${n.path}/`, why: { worktree: 'another working copy of this project (git worktree)', submodule: 'a git submodule; run VSG inside it' }[n.kind] ?? 'a separate git repository; run VSG inside it' }))],
    linkedOutside: outside,
    serverFrameworks: SERVER_FRAMEWORKS.filter(([, re]) => anyNode(re)).map(([name]) => name).concat(files.some((f) => /(^|\/)supabase\/functions\/.+\.[cm]?[jt]s$/.test(f)) ? ['Supabase Edge Functions'] : []),
    nextjs: found.nextjs,
    expo: nodeDeps.has('expo') || files.some((f) => /^app\.config\.(js|ts)$/.test(base(f))),
    supabase: found.supabase,
    stripe: found.stripe,
    aiSdk: anyNode({ test: (d) => AI_NODE.some((re) => re.test(d)) }) || AI_PY.some(pyHas),
    python: files.some((f) => f.endsWith('.py')) || manifests.some((m) => /requirements|pyproject|Pipfile|setup\.py/.test(m)),
    workflows,
    docker,
    iac,
    agentConfigs,
  };
  detection.stacks = ['nextjs', 'expo', 'supabase', 'stripe', 'aiSdk', 'python'].filter((k) => detection[k])
    .concat(workflows.length ? ['workflows'] : [], docker.length || iac.length ? ['containers-iac'] : [], agentConfigs.length ? ['agent-configs'] : []);
  return detection;
}
