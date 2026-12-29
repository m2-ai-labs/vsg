// install-posture: is the product's install path protected? Reports a dependency firewall in CI workflows, pnpm build-script
// restrictions and npm ignore-scripts. Warning only: category "posture" never blocks, and the check is not required in any mode.
import { savedCopyOf } from '../../core/nested.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { decodeText } from '../../core/scope.mjs';
import { parsePnpmLock } from '../_lib/lockfiles.mjs';

export const id = 'install-posture';
export const title = 'Install-time protection posture (dependency firewall, pnpm builds, npm ignore-scripts)';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 120;

const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const INSTALL = /\b(?:npm\s+(?:ci|install|i)\b|pnpm\s+(?:install|i|add)\b|yarn(?:\s+(?:install|add))?\s*(?:$|--)|yarn\s+(?:install|add)\b|bun\s+(?:install|i)\b|pip3?\s+install\b|python3?\s+-m\s+pip\s+install\b|uv\s+(?:sync|pip\s+install)\b|poetry\s+install\b)/;
// Aikido Safe Chain (safe-chain, @aikidosec/safe-chain, aikido setup actions) and Socket Firewall (sfw).
const FIREWALL = [/safe-chain/i, /aikido/i, /(^|[\s"'`/@])sfw(?=$|[\s"'`])/m, /socket[-\s]?firewall/i];
const stripComments = (text) => text.split(/\r?\n/).map((l) => (/^\s*#/.test(l) ? '' : l.replace(/\s+#.*$/, ''))).join('\n');
const read = (repo, rel) => { try { return decodeText(fs.readFileSync(path.join(repo, rel))); } catch { return null; } };

export function applies(ctx) {
  const d = ctx.detection;
  return d.workflows.length || d.packageJsons.length || d.lockfiles.length
    ? true
    : { applies: false, reason: 'no CI workflows or package manager files were found' };
}

const posture = (o) => ({ category: 'posture', tool: 'vsg', confidence: 'high', refs: [], ...o });

// ---- a missing lockfile ----
const LOCK_NAMES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
const SAMPLE_PLACE = /(^|\/)(?:tests?|__tests__|__fixtures__|fixtures?|templates?|examples?)\//i;
const COMMANDS = {
  npm: ['npm install', 'package-lock.json'], pnpm: ['pnpm install', 'pnpm-lock.yaml'], yarn: ['yarn install', 'yarn.lock'], bun: ['bun install', 'bun.lock'],
};

const json = (repo, rel) => { try { return JSON.parse(read(repo, rel) ?? ''); } catch { return null; } };

/** The folder patterns a workspace root declares (package.json "workspaces", or pnpm-workspace.yaml "packages"). */
function workspacePatterns(repo, dir) {
  const declared = json(repo, path.posix.join(dir, 'package.json'))?.workspaces;
  const out = [...(Array.isArray(declared) ? declared : Array.isArray(declared?.packages) ? declared.packages : [])];
  let inList = false;
  for (const line of stripComments(read(repo, path.posix.join(dir, 'pnpm-workspace.yaml')) ?? '').split('\n')) {
    if (/^packages\s*:/.test(line)) { inList = true; continue; }
    const item = inList ? /^\s+-\s*['"]?([^'"]+?)['"]?\s*$/.exec(line) : null;
    if (item) out.push(item[1]);
    else if (/^\S/.test(line)) inList = false;
  }
  return out.filter((p) => typeof p === 'string');
}

const patternRe = (pattern) => new RegExp(`^${pattern.replace(/^\.\//, '').replace(/\/+$/, '').split('**').map((part) => part.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')).join('.*')}$`);

/** The workspace root above `dir` that lists it as a member, or `dir` itself when there is none. */
function projectRoot(repo, dir) {
  for (let up = dir; up !== '.';) {
    up = path.posix.dirname(up);
    const patterns = workspacePatterns(repo, up);
    const rest = up === '.' ? dir : dir.slice(up.length + 1);
    if (patterns.some((p) => !p.startsWith('!') && patternRe(p).test(rest)) && !patterns.some((p) => p.startsWith('!') && patternRe(p.slice(1)).test(rest))) return up;
  }
  return dir;
}

const locked = (repo, dir) => LOCK_NAMES.some((name) => fs.existsSync(path.join(repo, dir, name)));

/** The folders that a project installs from its own tree ("file:vendor/kit"): its lockfile records what they ask for. */
function installedByPath(repo, packageJsons) {
  const covered = new Set();
  for (const file of packageJsons) {
    const dir = path.posix.dirname(file);
    if (!locked(repo, dir) && !locked(repo, projectRoot(repo, dir))) continue;
    const pkg = json(repo, file);
    for (const spec of ['dependencies', 'devDependencies', 'optionalDependencies'].flatMap((k) => Object.values(pkg?.[k] ?? {}))) {
      const local = /^(?:file|link):(.+)$/.exec(String(spec))?.[1];
      if (local) covered.add(path.posix.join(dir, local));
    }
  }
  return covered;
}

/** One finding per project whose package.json asks for packages and that has no lockfile of any package manager. */
function missingLockfiles(repo, packageJsons) {
  const roots = new Map(); // project root folder -> the package.json files that ask for packages
  const covered = installedByPath(repo, packageJsons);
  for (const file of packageJsons) {
    if (SAMPLE_PLACE.test(file) || savedCopyOf(file, packageJsons, (x) => json(repo, x)?.name)) continue;
    const pkg = json(repo, file);
    if (!['dependencies', 'devDependencies', 'optionalDependencies'].some((k) => Object.keys(pkg?.[k] ?? {}).length)) continue;
    const dir = path.posix.dirname(file);
    const root = projectRoot(repo, dir);
    if (locked(repo, dir) || locked(repo, root) || covered.has(dir)) continue;
    roots.set(root, [...(roots.get(root) ?? []), file]);
  }
  return [...roots].map(([root, files]) => {
    const file = root === '.' ? 'package.json' : `${root}/package.json`;
    const manager = /^(npm|pnpm|yarn|bun)@/.exec(String(json(repo, file)?.packageManager ?? ''))?.[1];
    const where = root === '.' ? 'the project folder' : root;
    const how = manager
      ? `Run \`${COMMANDS[manager][0]}\` in ${where} and commit ${COMMANDS[manager][1]}.`
      : `In ${where}, run the install command of the package manager you use (\`npm install\`, \`pnpm install\`, \`yarn install\` or \`bun install\`) and commit the file it writes (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock).`;
    return posture({
      severity: 'low', ruleId: 'install-posture/no-lockfile', subject: `file:${file}`, key: `install-posture/no-lockfile:file:${file}`, location: { file },
      title: `No lockfile: ${file}`,
      description: 'A lockfile records the exact version of every package. Without one, two installs can get different code, and a newly published bad version is picked up without anyone choosing it.',
      evidence: `${files.join(', ')} ask${files.length === 1 ? 's' : ''} for packages and no lockfile was found beside ${files.length === 1 ? 'it' : 'them'} or in a workspace folder above.`,
      fix: how,
    });
  });
}

export async function run(ctx) {
  const repo = ctx.repo;
  const d = ctx.detection;
  const files = listFiles(repo);
  const findings = [];
  const evidence = { workflows: [], pnpm: [], npm: [] };

  // ---- CI workflows ----
  const texts = new Map(d.workflows.map((f) => [f, stripComments(read(repo, f) ?? '')]));
  const isAction = (f) => /\/actions\//.test(f);
  const actionProtected = [...texts].some(([f, t]) => isAction(f) && FIREWALL.some((re) => re.test(t)));
  for (const [file, text] of texts) {
    if (isAction(file) || !text.split(/\r?\n/).some((l) => INSTALL.test(l))) continue;
    const protectedHere = FIREWALL.some((re) => re.test(text)) || actionProtected;
    evidence.workflows.push({ file, installSteps: true, firewall: protectedHere });
    findings.push(posture(protectedHere
      ? { severity: 'info', key: 'firewall-present', ruleId: 'install-posture/firewall-present', location: { file }, title: `CI installs run through a dependency firewall: ${file}`, description: 'This workflow installs dependencies and references Aikido Safe Chain or Socket Firewall.', evidence: file, fix: '' }
      : {
        severity: 'medium', key: 'firewall-absent', ruleId: 'install-posture/firewall-absent', location: { file },
        title: `CI installs run without a dependency firewall: ${file}`,
        description: 'This workflow installs dependencies with no Aikido Safe Chain (safe-chain, aikido setup action) or Socket Firewall (sfw) in front of the package manager, so a freshly published malicious package is installed without a check.',
        evidence: `${file} runs a package install and mentions no dependency firewall.`,
        fix: 'Install Aikido Safe Chain in the workflow before the install step (the project owner approves any CI change), or prefix installs with sfw. See the Safe Chain documentation for the setup step.',
      }));
  }
  if (!evidence.workflows.length) evidence.workflows.push({ note: d.workflows.length ? 'workflows contain no package install steps' : 'no CI workflows found' });

  findings.push(...missingLockfiles(repo, d.packageJsons));

  // ---- pnpm ----
  const pnpmLocks = d.lockfiles.filter((l) => l.manager === 'pnpm');
  const workspaceFiles = files.filter((f) => base(f) === 'pnpm-workspace.yaml');
  const npmrcFiles = files.filter((f) => base(f) === '.npmrc');
  const pkgJsons = d.packageJsons.map((f) => ({ file: f, json: (() => { try { return JSON.parse(read(repo, f) ?? ''); } catch { return null; } })() }));
  const dangerous = [];
  let hasAllowList = false;
  for (const f of workspaceFiles) {
    const t = stripComments(read(repo, f) ?? '');
    if (/^\s*dangerouslyAllowAllBuilds\s*:\s*true\b/m.test(t)) dangerous.push(f);
    if (/^\s*(onlyBuiltDependencies|neverBuiltDependencies)\s*:/m.test(t)) hasAllowList = true;
  }
  for (const { file, json } of pkgJsons) {
    if (json?.pnpm?.dangerouslyAllowAllBuilds === true) dangerous.push(file);
    if (json?.pnpm?.onlyBuiltDependencies || json?.pnpm?.neverBuiltDependencies) hasAllowList = true;
  }
  for (const f of npmrcFiles) {
    const t = stripComments(read(repo, f) ?? '');
    if (/^\s*dangerously-allow-all-builds\s*=\s*true\b/m.test(t)) dangerous.push(f);
    if (/^\s*(only-built-dependencies|never-built-dependencies)/m.test(t)) hasAllowList = true;
  }
  for (const file of [...new Set(dangerous)]) {
    findings.push(posture({
      severity: 'high', key: 'pnpm-allow-all-builds', ruleId: 'install-posture/pnpm-allow-all-builds', location: { file },
      title: `pnpm runs every dependency's build script: ${file}`,
      description: 'dangerouslyAllowAllBuilds is true, so any dependency (including a newly compromised one) can run install-time scripts on developer machines and CI. This is a warning and does not block the release.',
      evidence: `${file} sets dangerouslyAllowAllBuilds: true`,
      fix: 'Remove dangerouslyAllowAllBuilds and list only the packages that need build scripts under onlyBuiltDependencies.',
    }));
  }
  for (const l of pnpmLocks) {
    const text = read(repo, l.file);
    let withScripts = 0;
    try { withScripts = parsePnpmLock(text ?? '').filter((p) => p.installScript).length; } catch { /* unreadable lockfile: no install-script count */ }
    evidence.pnpm.push({ lockfile: l.file, packagesWithBuildScripts: withScripts, allowListConfigured: hasAllowList, dangerouslyAllowAllBuilds: dangerous.length > 0 });
    if (withScripts > 0 && !hasAllowList && !dangerous.length) {
      findings.push(posture({
        severity: 'info', key: 'pnpm-no-only-built', ruleId: 'install-posture/pnpm-no-only-built', location: { file: l.file },
        title: `pnpm has no onlyBuiltDependencies list although ${withScripts} dependencies have build scripts`,
        description: 'Without an explicit allowlist, which dependency build scripts may run depends on the pnpm version in use.',
        evidence: `${l.file}: ${withScripts} packages require a build step; no onlyBuiltDependencies setting was found.`,
        fix: 'Add onlyBuiltDependencies to pnpm-workspace.yaml (or the pnpm field of package.json) listing only the packages that need to build.',
      }));
    }
  }

  // ---- npm ----
  const npmLocks = d.lockfiles.filter((l) => l.manager === 'npm');
  if (npmLocks.length) {
    const rcWith = npmrcFiles.filter((f) => /^\s*ignore-scripts\s*=\s*true\b/m.test(stripComments(read(repo, f) ?? '')));
    evidence.npm.push({ lockfiles: npmLocks.map((l) => l.file), ignoreScripts: rcWith });
    findings.push(posture(rcWith.length
      ? { severity: 'info', key: 'npm-ignore-scripts-set', ruleId: 'install-posture/npm-ignore-scripts-set', location: { file: rcWith[0] }, title: 'npm ignores dependency install scripts (.npmrc ignore-scripts=true)', description: 'Dependency lifecycle scripts do not run during npm install.', evidence: `${rcWith[0]} sets ignore-scripts=true`, fix: '' }
      : {
        severity: 'low', key: 'npm-ignore-scripts-unset', ruleId: 'install-posture/npm-ignore-scripts-unset', location: { file: npmLocks[0].file },
        title: '.npmrc does not set ignore-scripts=true',
        description: 'npm runs install-time scripts of every dependency. Malicious packages commonly use them to steal credentials.',
        evidence: `No .npmrc with ignore-scripts=true was found next to ${npmLocks.map((l) => l.file).join(', ')}.`,
        fix: 'Some packages build a part of themselves in an install script, and the app breaks without it. Set ignore-scripts=true in .npmrc, then run npm rebuild <package> for each of those (after every install, in CI too) and check that the build still works before you keep the change.',
      }));
  }
  if (!evidence.pnpm.length) delete evidence.pnpm;
  if (!evidence.npm.length) delete evidence.npm;
  return { status: 'ran', reason: '', findings, evidence: { 'posture.json': JSON.stringify(evidence, null, 2) } };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
