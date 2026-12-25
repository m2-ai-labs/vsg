// desktop-config: packaging, code signing and updater checks for a Python Windows desktop app.
// Reads files as text only. Requirement pinning is deps-vuln's job; installer and executable malware scans are the malware check's job.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { outputRel } from '../_lib/targets.mjs';
import { isTestPath } from '../_lib/test-files.mjs';
import { resolveArtifacts, walkTree } from '../malware/targets.mjs';

export const id = 'desktop-config';
export const title = 'Desktop (Python) packaging, signing and updater';
export const modes = ['deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 300;

const MAX_BYTES = 1024 * 1024;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const read = (repo, rel) => { try { const p = path.join(repo, rel); return fs.statSync(p).size > MAX_BYTES ? '' : fs.readFileSync(p, 'utf8'); } catch { return ''; } };

const PACKAGER = /\b(pyinstaller|cx[-_]?freeze|nuitka|py2exe|briefcase)\b/i;
const MANIFEST = /^(requirements.*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg)$/;
const SCRIPT = /\.(?:bat|cmd|ps1|sh|ya?ml|iss|nsi|toml|cfg|spec|py|txt|md)$/i;
const SIGNING = /\b(signtool|AzureSignTool|trusted-signing|azure\/trusted-signing-action|codesign|osslsigncode|jsign|signpath|smctl)\b/i;
// test files by the shared rule; sample and documentation folders are not the app either
const NOT_APP = /(^|\/)(fixtures|docs?)\//i;
const skipped = (f) => isTestPath(f) || NOT_APP.test(f);

function packagingMarkers(repo, files) {
  const hits = [];
  for (const f of files) {
    if (f.endsWith('.spec')) { hits.push({ file: f, marker: '.spec file' }); continue; }
    if (MANIFEST.test(base(f)) || /\.(?:bat|cmd|ps1|ya?ml)$/i.test(f)) {
      const m = PACKAGER.exec(read(repo, f));
      if (m) hits.push({ file: f, marker: m[1].toLowerCase() });
    }
  }
  return hits;
}

export const applies = (ctx) => {
  if (!ctx.detection.python) return { applies: false, reason: 'no Python project was detected' };
  return packagingMarkers(ctx.repo, listFiles(ctx.repo)).length > 0
    ? true
    : { applies: false, reason: 'no Python desktop packaging marker (pyinstaller, cx_Freeze, nuitka, py2exe, briefcase or a .spec file) was found' };
};

// update-check heuristics
const UPDATER = /update|upgrade|self[-_]?update|new[-_]version|latest[-_]version/i;
const DOWNLOAD = /\b(?:requests\.(?:get|post)|urllib\.request\.(?:urlretrieve|urlopen)|urlretrieve|httpx\.(?:get|stream|Client)|session\.get)\s*\(/;
const EXECUTES = /\b(?:os\.startfile|subprocess\.(?:run|Popen|call|check_call)|os\.exec\w*|os\.replace|os\.rename|shutil\.(?:move|copy\w*)|ShellExecute\w*|\.extractall)\b/;
const VERIFY = /\b(?:hashlib|sha256|sha512|hmac|minisign|nacl|gpg|pgp|ed25519|rsa|cryptography|signature|signed|checksum|verify_\w+|verify\s*\()/i; // "verify=" (TLS flag) does not count
const WINDOW = 60;

export function updaterFindings(file, text) {
  if (!UPDATER.test(file) && !/def\s+\w*(?:update|upgrade)\w*\s*\(/i.test(text)) return [];
  const lines = text.split(/\r?\n/);
  const out = [];
  lines.forEach((line, i) => {
    if (out.length || line.trim().startsWith('#') || !DOWNLOAD.test(line)) return;
    const near = lines.slice(Math.max(0, i - WINDOW), i + WINDOW).join('\n');
    if (!EXECUTES.test(near) || VERIFY.test(near)) return;
    out.push({
      category: 'config', severity: 'medium', confidence: 'low', tool: 'vsg', ruleId: 'vsg/desktop/update-unverified', key: 'desktop:update-unverified',
      title: 'Update code downloads a file and runs or replaces files with no visible signature or hash check',
      description: 'This update routine downloads with requests, urllib or httpx and then executes, extracts or replaces files, and nothing within 60 lines of the download checks a signature or hash. Anyone who can alter the download (a compromised host, a bad TLS setting, a hijacked URL) can run code on every installation. Found by text heuristic; the agent review should read the updater end to end (playbook/desktop-python.md, item 7).',
      location: { file, line: i + 1 }, evidence: `file: ${file}\nline: ${line.trim().slice(0, 160)}`,
      fix: 'Publish a SHA-256 (or better, a detached signature) with each release, ship the verifying public key or pinned hash inside the app, verify the downloaded file before running or extracting it, use HTTPS with certificate checks on, and refuse versions older than the installed one.',
    });
  });
  return out;
}

export async function run(ctx) {
  const repo = ctx.repo;
  const files = listFiles(repo);
  const markers = packagingMarkers(repo, files);
  const findings = [];

  // (b) executables and installers: the malware check scans the tree, build output and configured artifacts
  const art = resolveArtifacts(repo, ctx.config?.artifacts ?? []);
  const out = outputRel(ctx);
  const tree = walkTree(repo, { skip: ['.vsg', 'node_modules', '.venv', 'venv', ...(out ? [out] : []), ...(ctx.nestedRepos ?? []).map((n) => n.path)] });
  const isBin = (f) => /\.(?:exe|msi)$/i.test(f);
  const built = tree.filter((f) => isBin(f) && /(^|\/)(dist|build|out|installer|release)\//i.test(f));
  const configured = [...art.inside].filter(isBin);
  const binaries = [...new Set([...built, ...configured])].sort();
  if (binaries.length) {
    findings.push({
      category: 'config', severity: 'info', confidence: 'high', tool: 'vsg', ruleId: 'vsg/desktop/binaries-scanned', key: 'desktop:binaries-scanned',
      title: `${binaries.length} Windows executable or installer file(s) in build output or configured artifacts`,
      description: `Files: ${binaries.slice(0, 10).join(', ')}${binaries.length > 10 ? ', ...' : ''}. The malware check (Defender and YARA) scans these files; see that check's coverage entry and evidence for the engines that actually ran. Before release, also configure the installer path in vsg.config.json artifacts if it is built outside the repository.`,
      location: { file: binaries[0] }, evidence: `files: ${binaries.length}`, fix: 'Confirm the malware check ran with at least one antivirus engine on the exact files you will publish.',
    });
  }

  // (c) code signing in packaging or CI
  const texts = files.filter((f) => SCRIPT.test(f) && !skipped(f) && !/^(README|CHANGELOG)/i.test(base(f)));
  const signingFile = texts.find((f) => SIGNING.test(read(repo, f)));
  if (!signingFile) {
    const anchor = markers[0].file;
    findings.push({
      category: 'config', severity: 'low', confidence: 'medium', tool: 'vsg', ruleId: 'vsg/desktop/no-code-signing', key: 'desktop:no-code-signing',
      title: 'No Windows code-signing step found in the packaging scripts or CI',
      description: 'No signtool, AzureSignTool, trusted-signing, osslsigncode or codesign step appears in the repository. Unsigned Windows executables and installers trigger SmartScreen and Defender reputation warnings, and users cannot tell a tampered copy from the real one.',
      location: { file: anchor }, evidence: `packaging marker: ${markers[0].marker} in ${anchor}`,
      fix: 'Sign the executable and installer in the build (for example Azure Trusted Signing or signtool with a certificate held in a secrets store, never in the repository) and timestamp the signature. If signing happens outside this repository, record that in the release notes.',
    });
  }

  // (d) unverified updater
  for (const f of files.filter((x) => x.endsWith('.py') && !skipped(x))) findings.push(...updaterFindings(f, read(repo, f)));

  const evidence = { packagingMarkers: markers, binaries, malwareCheck: 'The malware check scans these files; read its coverage entry for the engines that ran.', signingStep: signingFile ?? null };
  return { status: 'ran', reason: '', findings, evidence };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
