import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { platformFor, resolveTool, resolveVerifiedArchive, verifyTool } from '../core/installer.mjs';
import { defaultRegistryDir, platformKey, toolsDir } from '../core/paths.mjs';
import { loadRegistry } from '../core/registry.mjs';
import { runProcess } from '../core/runner.mjs';
import { OFFLINE_NO_EFFECT } from './parse.mjs';

const GIT_NEEDED_FOR = 'secrets history, posture, and the dependency-change base diff';
const firstLine = (r) => `${r.stdout}\n${r.stderr}`.trim().split('\n')[0].trim();
const probe = async (command, args) => {
  const r = await runProcess({ command, args, timeoutMs: 15_000 });
  return r.status === 'ran' ? r : null;
};

function findDefender() {
  if (process.platform !== 'win32') return null;
  const candidates = [path.join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Windows Defender', 'MpCmdRun.exe')];
  const platformDir = path.join(process.env.ProgramData ?? 'C:\\ProgramData', 'Microsoft', 'Windows Defender', 'Platform');
  try { for (const v of fs.readdirSync(platformDir).sort().reverse()) candidates.unshift(path.join(platformDir, v, 'MpCmdRun.exe')); } catch { /* no platform folder */ }
  return candidates.find((c) => fs.existsSync(c)) ?? null;
}

export default {
  name: 'doctor',
  summary: 'Report which tools, Docker and antivirus engines are available',
  usage: '',
  maxPositionals: 0,
  purpose: 'Lists each registry tool with its installed version, and reports Node, git, Docker, Microsoft Defender and ClamAV status. Read-only; it changes nothing.',
  options: [OFFLINE_NO_EFFECT],
  examples: ['vsg doctor', 'vsg doctor --json'],
  async run(args, io) {
    return runDoctor(args, io);
  },
};

/** Command core; probeFn is a test seam. */
export async function runDoctor({ flags }, io, { probeFn = probe } = {}) {
    const registry = loadRegistry(io.registryDir ?? defaultRegistryDir);
    const tools = [];
    const git = await probeFn('git', ['--version']);
    const dockerClient = await probeFn('docker', ['version', '--format', '{{.Client.Version}}']);
    const dockerServer = dockerClient?.exitCode === 0 ? await probeFn('docker', ['version', '--format', '{{.Server.Version}}']) : null;
    for (const tool of registry.values()) {
      if (tool.image) {
        tools.push({ name: tool.name, version: tool.version, status: 'image', detail: `${tool.image} (pulled by digest when used)` });
        continue;
      }
      if (process.platform === 'win32' && tool.name === 'semgrep-rules') {
        const archive = resolveVerifiedArchive(tool);
        tools.push({ name: tool.name, version: tool.version, status: archive ? 'installed' : 'not installed', detail: archive ? `${archive.path} (verified archive; Linux runner)` : 'run vsg setup --repair' });
        continue;
      }
      const resolved = resolveTool(tool);
      if (!resolved) { tools.push({ name: tool.name, version: tool.version, status: tool.platforms[platformFor(tool)] ? 'not installed' : `no build for ${platformKey()}`, detail: 'run vsg setup' }); continue; }
      const check = await verifyTool(tool, resolved);
      const linuxRunner = check.ok && process.platform === 'win32' && tool.name === 'opengrep' ? resolveTool(tool, 'linux-x64') : null;
      if (check.ok && process.platform === 'win32' && tool.name === 'opengrep' && !linuxRunner) {
        tools.push({ name: tool.name, version: tool.version, status: 'broken', detail: 'Linux runner binary missing; run vsg setup --repair' });
      } else {
        tools.push({ name: tool.name, version: tool.version, status: check.ok ? 'installed' : 'broken', detail: check.ok ? `${resolved.path}${linuxRunner ? `; Linux runner: ${linuxRunner.path}` : ''}` : `version check failed: ${check.output}; run vsg setup --repair` });
      }
    }
    const clam = await probeFn('clamscan', ['--version']);
    const defender = findDefender();
    const env = {
      platform: platformKey(), node: process.version, toolsDir: toolsDir(), os: `${os.type()} ${os.release()}`,
      git: git?.exitCode === 0 ? firstLine(git) : 'not found',
      gitNeededFor: GIT_NEEDED_FOR,
      docker: !dockerClient || dockerClient.exitCode !== 0 ? 'not found' : dockerServer?.exitCode === 0 ? `client ${firstLine(dockerClient)}, engine ${firstLine(dockerServer)}` : `client ${firstLine(dockerClient)}, engine not running`,
      defender: process.platform === 'win32' ? (defender ?? 'MpCmdRun.exe not found') : 'not applicable on this platform',
      clamav: clam?.exitCode === 0 ? firstLine(clam) : 'not found',
    };
    // These tools serve the extended checks only. The default profile needs none of them, so a missing tool is never an error here.
    const missing = tools.filter((t) => t.status !== 'installed' && t.status !== 'image');
    const headline = !tools.length ? 'READY: the registry has no tools yet'
      : missing.length ? `NOT READY for extended checks: ${missing.length} of ${tools.length} tools missing. Run vsg setup. The default checks need none of them.`
        : `READY: all ${tools.length} extended-check tools installed`;
    if (flags.json) io.stdout(JSON.stringify({ headline, ...env, tools }));
    else {
      io.stdout(headline);
      io.stdout(`Platform: ${env.platform} (${env.os}), Node ${env.node}`);
      io.stdout(`Tools cache: ${env.toolsDir}`);
      for (const t of tools) io.stdout(`  ${t.name} ${t.version}: ${t.status}${t.detail ? ` (${t.detail})` : ''}`);
      io.stdout(env.git === 'not found' ? `git: NOT FOUND. These checks cannot run without it: ${GIT_NEEDED_FOR}. Install git.` : `git: ${env.git} (needed for ${GIT_NEEDED_FOR})`);
      io.stdout(`Docker: ${env.docker}`);
      io.stdout(`Microsoft Defender: ${env.defender}`);
      io.stdout(`ClamAV: ${env.clamav}`);
    }
  return 0;
}
