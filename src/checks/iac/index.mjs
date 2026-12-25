// iac: Trivy config scanning over Dockerfiles, compose files, Kubernetes manifests and Terraform.
// `trivy config` runs only the misconfiguration scanners (vulnerabilities and secrets are covered by deps-vuln and the secrets checks).
// Image scanning of images named in config is not done: it would pull images.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { normalizeSarif } from '../../core/sarif.mjs';
import { outputRel } from '../_lib/targets.mjs';

export const id = 'iac';
export const title = 'Container and infrastructure-as-code misconfiguration (Trivy)';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 600;

const MAX_YAML_BYTES = 1_000_000;

/** A Kubernetes manifest is a YAML file with top-level apiVersion and kind. */
export function hasKubernetesManifest(repo, files = listFiles(repo)) {
  return files.some((f) => {
    if (!/\.ya?ml$/i.test(f) || /(^|\/)\.github\//.test(f)) return false;
    try {
      const full = path.join(repo, f);
      if (fs.statSync(full).size > MAX_YAML_BYTES) return false;
      const text = fs.readFileSync(full, 'utf8');
      return /^apiVersion:/m.test(text) && /^kind:/m.test(text);
    } catch { return false; }
  });
}

export function applies(ctx) {
  const d = ctx.detection;
  if (d.docker.length || d.iac.length || hasKubernetesManifest(ctx.repo)) return true;
  return { applies: false, reason: 'no Dockerfile, compose file, Kubernetes manifest or Terraform file was found' };
}

/** Maps Trivy SARIF to raw findings. Category "iac": the gate blocks a High or Critical one (core/gate.mjs); lower ones are warnings. */
export function mapTrivy(sarif, repo) {
  const rules = new Map((sarif?.runs ?? []).flatMap((r) => r.tool?.driver?.rules ?? []).map((r) => [r.id, r]));
  return normalizeSarif(sarif, { tool: 'trivy', category: 'iac', repo }).map((f) => {
    const rule = rules.get(f.ruleId);
    // Trivy's result message repeats the artifact path and says "Vulnerability"; the rule help carries the useful parts.
    const message = /^Message: (.+)$/m.exec(rule?.help?.text ?? '')?.[1] ?? '';
    return {
      ...f,
      title: `${f.title} (${f.ruleId})`,
      description: rule?.fullDescription?.text ?? f.description,
      fix: message || (rule?.helpUri ? `See ${rule.helpUri}.` : 'See the Trivy check documentation for this rule.'),
    };
  });
}

export async function run(ctx) {
  const out = outputRel(ctx); // --out inside the project: VSG's own results are not the project's configuration
  // cwd is the output directory, not the repository, so a trivy.yaml or .trivyignore inside the scanned repo cannot change the scan;
  // --config "" and --ignorefile "" disable both anyway. --skip-check-update keeps the run offline with the checks built into the pinned binary.
  const args = [
    'config', '--format', 'sarif', '--config', '', '--ignorefile', '', '--skip-check-update', '--disable-telemetry', '--skip-version-check', '-q',
    '--skip-dirs', '**/node_modules', '--skip-dirs', '**/.git', '--skip-dirs', '**/.vsg',
    // nested repositories and worktrees: exact paths relative to the target (verified on 0.75.0 with a worktree fixture)
    ...(ctx.nestedRepos ?? []).flatMap((n) => ['--skip-dirs', n.path]),
    ...(out ? ['--skip-dirs', out] : []),
    ctx.repo,
  ];
  const res = await ctx.runTool('trivy', args, { cwd: ctx.out });
  if (res.status !== 'ran') return { status: 'not_run', reason: res.reason };
  if (res.truncated) return { status: 'not_run', reason: 'Trivy output was too large to read completely.' };
  if (res.exitCode !== 0) {
    const tail = res.stderr.trim().split(/\r?\n/).slice(-3).join(' | ');
    return { status: 'not_run', reason: `Trivy failed with exit code ${res.exitCode}${tail ? `: ${tail}` : ''}.` };
  }
  let sarif;
  try { sarif = JSON.parse(res.stdout); } catch { return { status: 'not_run', reason: 'Trivy did not return valid SARIF.' }; }
  const findings = mapTrivy(sarif, ctx.repo);
  const version = ctx.registry?.get('trivy')?.version ?? null;
  return {
    status: 'ran',
    reason: '',
    findings,
    toolVersion: version,
    dataVersions: { checks: version ? `built into trivy ${version} (update skipped)` : 'built in' },
    evidence: { trivyExitCode: res.exitCode, results: findings.length, imageScanning: 'not performed (would pull images)' },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
