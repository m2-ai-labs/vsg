import { FetchError, InstallError } from '../core/errors.mjs';
import { installTool, installVerifiedArchive } from '../core/installer.mjs';
import { UsageError } from '../core/errors.mjs';
import { defaultRegistryDir, toolsDir } from '../core/paths.mjs';
import { loadRegistry } from '../core/registry.mjs';
import { runProcess } from '../core/runner.mjs';

export default {
  name: 'setup',
  summary: 'Download and verify the pinned tools used by --extended checks',
  usage: '[tool...]',
  maxPositionals: 99,
  purpose: 'Installs the pinned tools that the optional --extended checks use into the tools cache. The default checks need none of them. Each download is checked against its pinned SHA-256 before anything is extracted. PATH and system settings are never changed.',
  options: [{ flag: '--repair', type: 'bool', help: 'Reinstall tools even if they look installed' }],
  examples: ['vsg setup', 'vsg setup osv-scanner', 'vsg setup --repair'],
  async run(args, io) {
    return runSetup(args, io);
  },
};

/** Command core; processRunner is a test seam. */
export async function runSetup({ flags, positionals }, io, { processRunner = runProcess } = {}) {
  const registry = loadRegistry(io.registryDir ?? defaultRegistryDir);
  const names = positionals.length ? [...positionals] : [...registry.keys()];
  for (const name of names) if (!registry.has(name)) throw new UsageError(`Unknown tool "${name}". Run vsg doctor to list registry tools.`);
  const results = [];
  // said before anything is fetched, so that nobody is surprised by gigabytes
  const chosen = names.map((name) => registry.get(name));
  const total = (key) => chosen.reduce((sum, t) => sum + (t[key] ?? 0), 0);
  const size = (mb) => (mb >= 1000 ? `${(mb / 1000).toFixed(1)} GB` : `${mb} MB`);
  const downloads = total('downloadMB');
  const images = total('imageMB');
  if (downloads || images) {
    io.stderr([
      'What vsg setup fetches, at most (anything already here is not fetched again):',
      ...(downloads ? [`  tools: about ${size(downloads)} of downloads.`] : []),
      ...(images ? [`  Docker images (sealed boxes that some checks run in): about ${size(images)} of disk. The download is smaller.`] : []),
    ].join('\n'));
  }
    for (const name of names) {
      const tool = registry.get(name);
      try {
        if (tool.image) {
          const docker = await processRunner({ command: 'docker', args: ['pull', tool.image], timeoutMs: 600_000 });
          if (docker.status !== 'ran' || docker.exitCode !== 0) throw new InstallError(`Docker could not pull ${tool.image}. Start Docker Desktop and rerun vsg setup.`);
          results.push({ name, status: 'installed', detail: tool.image });
        } else {
          const options = { force: !!flags.repair, log: (l) => io.stderr(l) };
          if (process.platform === 'win32' && name === 'semgrep-rules') {
            const r = await installVerifiedArchive(tool, options);
            results.push({ name, status: r.status, detail: `${r.path} (verified archive; extracted only in Linux)` });
          } else {
            const r = await installTool(tool, options);
            if (process.platform === 'win32' && name === 'opengrep') {
              const linux = await installTool(tool, { ...options, platform: 'linux-x64' });
              results.push({ name, status: r.status === 'already' && linux.status === 'already' ? 'already' : 'installed', detail: `${r.path}; Linux runner: ${linux.path}` });
            } else {
              results.push({ name, status: r.status, detail: r.path });
            }
          }
        }
      } catch (e) {
        if (!(e instanceof InstallError) && !(e instanceof FetchError)) throw e;
        results.push({ name, status: 'failed', detail: e.message });
      }
    }
    const failed = results.filter((r) => r.status === 'failed');
    const headline = !results.length ? 'SETUP: the registry has no tools yet'
      : failed.length ? `SETUP FAILED: ${failed.length} of ${results.length} tools were not installed`
        : `SETUP OK: ${results.length} of ${results.length} tools ready`;
    if (flags.json) io.stdout(JSON.stringify({ headline, toolsDir: toolsDir(), results }));
    else {
      io.stdout(headline);
      for (const r of results) io.stdout(`  ${r.name}: ${r.status}${r.detail ? `: ${r.detail}` : ''}`);
      if (failed.length) io.stdout('Fix the problem above and rerun vsg setup. Nothing was installed from a failed download.');
    }
    return failed.length ? 2 : 0;
}
