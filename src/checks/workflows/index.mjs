// workflows: zizmor over GitHub Actions workflows and composite action files.
// Offline unless a GitHub token is present (then zizmor also runs its online audits). The token reaches only zizmor.
import fs from 'node:fs';
import path from 'node:path';
import { normalizeSarif } from '../../core/sarif.mjs';

export const id = 'workflows';
export const title = 'GitHub Actions workflow security';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 300;

export const applies = (ctx) => (ctx.detection.workflows.length > 0
  ? true
  : { applies: false, reason: 'no GitHub Actions workflow or composite action file was found' });

const SEVERITY = { informational: 'info', low: 'low', medium: 'medium', high: 'high' };
const CONFIDENCE = { low: 'low', medium: 'medium', high: 'high' };
const FIX = {
  'zizmor/unpinned-uses': 'Pin the action to a full commit SHA (with the version in a comment), not a tag or branch.',
  'zizmor/template-injection': 'Pass the value through an environment variable (env: NAME: ${{ ... }}) and use "$NAME" in the script instead of expanding it inline.',
  'zizmor/excessive-permissions': 'Set the narrowest permissions the job needs (for example permissions: contents: read) instead of write-all or broad write scopes.',
  'zizmor/dangerous-triggers': 'Use pull_request instead of pull_request_target or workflow_run, or never check out or run code from the pull request in that workflow.',
  'zizmor/artipacked': 'Set persist-credentials: false on actions/checkout so the token is not left in .git/config.',
};

const hasToken = () => !!(process.env.GH_TOKEN || process.env.GITHUB_TOKEN);

/** zizmor reports paths relative to the git root, which can sit above the scanned directory: find the real file under repo. */
function repoRelative(repo, file) {
  const parts = String(file ?? '').split('/').filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const rest = parts.slice(i).join('/');
    if (fs.existsSync(path.join(repo, rest))) return rest;
  }
  return parts.join('/');
}

/** Maps zizmor SARIF to raw findings: zizmor's own severity and confidence decide, so High with High confidence blocks. */
export function mapZizmor(sarif, repo) {
  const results = (sarif?.runs ?? []).flatMap((r) => r.results ?? []);
  const rules = new Map((sarif?.runs ?? []).flatMap((r) => r.tool?.driver?.rules ?? []).map((r) => [r.id, r]));
  const raw = normalizeSarif(sarif, { tool: 'zizmor', category: 'workflow', repo });
  return raw.map((f, i) => {
    const p = results[i]?.properties ?? {};
    const rule = rules.get(f.ruleId);
    const fix = FIX[f.ruleId] ?? (rule?.helpUri ? `Follow the guidance at ${rule.helpUri}.` : 'See the zizmor audit documentation for this rule.');
    return {
      ...f,
      title: rule?.help?.text ? `${rule.help.text} (${rule.name ?? f.ruleId})` : f.title,
      severity: SEVERITY[String(p['zizmor/severity'] ?? '').toLowerCase()] ?? f.severity,
      confidence: CONFIDENCE[String(p['zizmor/confidence'] ?? '').toLowerCase()] ?? 'medium',
      location: { file: repoRelative(repo, f.location.file), line: f.location.line },
      fix,
    };
  });
}

export async function run(ctx) {
  // auditor persona: write-all permissions are only reported there. Below Medium is style noise (unnamed jobs, missing concurrency).
  // --no-config and --no-ignores: the scanned repository cannot switch rules off; acceptances live in vsg.accept.json.
  const base = ['--format', 'sarif', '--persona', 'auditor', '--min-severity', 'medium', '--no-config', '--no-ignores', '--no-progress', '--strict-collection', '--collect=workflows', '--collect=actions'];
  const online = hasToken();
  // Inputs are the .github folders that detection found (it already leaves out nested repositories and worktrees), not "." which would walk them.
  const inputs = [...new Set(ctx.detection.workflows.map((w) => w.slice(0, w.indexOf('.github/') + '.github'.length)))].sort().map((d) => `./${d}`);
  let res = await ctx.runTool('zizmor', [...base, ...(online ? [] : ['--offline']), ...inputs]);
  let degraded = '';
  if (online && res.status === 'ran' && res.exitCode !== 0 && !(res.exitCode >= 10 && res.exitCode <= 14)) {
    // the online audits need the GitHub API; fall back to the offline audits rather than reporting nothing
    degraded = `online audits failed (exit ${res.exitCode}); ran offline instead`;
    res = await ctx.runTool('zizmor', [...base, '--offline', ...inputs]);
  }
  if (res.status !== 'ran') return { status: 'not_run', reason: res.reason };
  if (res.truncated) return { status: 'not_run', reason: 'zizmor output was too large to read completely.' };
  // zizmor signals findings through exit codes 10 to 14 (and 0 with SARIF): those are results, not failures.
  if (res.exitCode !== 0 && !(res.exitCode >= 10 && res.exitCode <= 14)) {
    const tail = res.stderr.trim().split(/\r?\n/).slice(-3).join(' | ');
    return { status: 'not_run', reason: `zizmor failed with exit code ${res.exitCode}${tail ? `: ${tail}` : ''}.` };
  }
  let sarif;
  try { sarif = JSON.parse(res.stdout); } catch { return { status: 'not_run', reason: 'zizmor did not return valid SARIF.' }; }
  const findings = mapZizmor(sarif, ctx.repo);
  return {
    status: 'ran',
    degraded: Boolean(degraded), reason: degraded ? `degraded: ${degraded}` : '',
    findings,
    toolVersion: ctx.registry?.get('zizmor')?.version ?? null,
    dataVersions: { mode: online && !degraded ? 'online' : 'offline' },
    evidence: { zizmorExitCode: res.exitCode, mode: online && !degraded ? 'online' : 'offline', results: findings.length },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
