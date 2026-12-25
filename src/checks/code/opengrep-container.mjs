import crypto from 'node:crypto';
import path from 'node:path';
import { packageRoot } from '../../core/paths.mjs';

const RUNNER = path.join(packageRoot, 'src', 'checks', 'code', 'opengrep-runner.mjs');
const lastJson = (stdout) => {
  for (const line of String(stdout).split('\n').reverse()) {
    if (!line.startsWith('{')) continue;
    try { return JSON.parse(line); } catch { /* keep looking */ }
  }
  return null;
};

export async function runOpengrepContainer(ctx, { args, opengrep, rulesArchive, rulesRoot, vsgRulesDir, timeoutMs }) {
  const runner = ctx.registry?.get('yara-runner');
  if (!runner?.image) return { status: 'not_run', reason: 'The pinned Linux runner image is not in the tool registry.' };
  const docker = await ctx.runProcess({ command: 'docker', args: ['version', '--format', '{{.Server.Version}}'], timeoutMs: 20_000 });
  if (docker.status !== 'ran' || docker.exitCode !== 0) return { status: 'not_run', reason: 'Docker is not available, so the verified Linux Opengrep runner cannot start.' };
  const name = `vsg-opengrep-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const dockerArgs = [
    'run', '--pull', 'never', '--rm', '--init', '-i', '--name', name, '--network', 'none', '--read-only', '--tmpfs', '/tmp:rw,exec,size=2g', '--memory', '4g', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '-v', `${RUNNER}:/vsg/src/checks/code/opengrep-runner.mjs:ro`,
    '-v', `${path.join(packageRoot, 'src', 'core')}:/vsg/src/core:ro`,
    '-v', `${vsgRulesDir}:/vsg/rules:ro`,
    '-v', `${opengrep.path}:/vsg/in/opengrep:ro`,
    '-v', `${rulesArchive.path}:/vsg/in/rules.tar.gz:ro`,
    '-v', `${ctx.repo}:/scan:ro`,
    '-w', '/scan', runner.image, 'node', '/vsg/src/checks/code/opengrep-runner.mjs',
    '--opengrep', '/vsg/in/opengrep', '--rules', '/vsg/in/rules.tar.gz', '--root', '/scan', '--work', '/tmp/vsg-opengrep',
  ];
  const input = JSON.stringify({
    args, timeoutMs, opengrepSha256: opengrep.sha256,
    rulesSha256: rulesArchive.sha256, rulesManifest: rulesArchive.files, rulesRoot,
  });
  const result = await ctx.runProcess({ command: 'docker', args: dockerArgs, input, timeoutMs: timeoutMs + 120_000, maxOutputBytes: 80 * 1024 * 1024 });
  if (result.status !== 'ran') {
    await ctx.runProcess({ command: 'docker', args: ['rm', '-f', name], timeoutMs: 30_000 });
    return { status: 'not_run', reason: `Linux Opengrep runner ${result.reason}` };
  }
  if (result.exitCode !== 0 || result.truncated) {
    await ctx.runProcess({ command: 'docker', args: ['rm', '-f', name], timeoutMs: 30_000 });
    const detail = result.truncated ? 'produced truncated output' : `exited with code ${result.exitCode}`;
    return { status: 'not_run', reason: `Linux Opengrep runner ${detail}.` };
  }
  const output = lastJson(result.stdout);
  if (!output) return { status: 'not_run', reason: `Linux Opengrep runner produced no result (exit ${result.exitCode}).` };
  if (!output.ok) return { status: 'not_run', reason: `Linux Opengrep runner failed: ${output.error}` };
  return output.result;
}
