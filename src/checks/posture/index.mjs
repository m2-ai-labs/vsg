// posture: repository settings on GitHub. Warning only: findings are category "posture", which never blocks, and the check
// is never required. Needs a token (GH_TOKEN or GITHUB_TOKEN); without one it is not_run: no token. The token is sent only to
// api.github.com through the fetch wrapper and never appears in findings, evidence or logs.
import { gitProcess } from '../../core/git.mjs';

export const id = 'posture';
export const title = 'GitHub repository posture';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 180;

export const API = 'https://api.github.com';
const tokenFromEnv = () => process.env.GH_TOKEN || process.env.GITHUB_TOKEN || '';

/** Parses a github.com remote (https, ssh or scp-style, with or without credentials). Returns { owner, repo } or null. */
export function parseGithubRemote(url) {
  const s = String(url ?? '').trim();
  const m = /^(?:https?:\/\/(?:[^@/]+@)?|ssh:\/\/(?:[^@/]+@)?|git@)github\.com[/:]([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/i.exec(s);
  return m ? { owner: m[1], repo: m[2] } : null;
}

async function originOf(ctx) {
  const r = await ctx.runProcess(gitProcess(ctx.repo, ['remote', 'get-url', 'origin'], { timeoutMs: 15_000 }));
  return r.status === 'ran' && r.exitCode === 0 ? parseGithubRemote(r.stdout) : null;
}

export async function applies(ctx) {
  return (await originOf(ctx)) ? true : { applies: false, reason: 'no github.com "origin" remote' };
}

const finding = (key, title, description, fix, severity = 'medium') => ({
  tool: 'github-api', ruleId: key, key, category: 'posture', severity, confidence: 'high', title, description, fix,
  location: { url: 'https://github.com' },
});
const unchecked = (what, why) => finding(`unchecked-${what}`, `Could not check ${what}`, `${why}. This setting was not verified.`, 'Run vsg with a token that can read repository settings (a fine-grained token with Administration: read).', 'info');

/**
 * Runs the four checks. `get(path)` returns { status, json }. Returns { findings, checked: { item: 'ok' | 'finding' | 'could not check' } }.
 * Exported for tests with recorded responses.
 */
export async function checkPosture({ owner, repo, get }) {
  const findings = [];
  const checked = {};
  const base = `/repos/${owner}/${repo}`;
  const repoRes = await get(base);
  if (repoRes.status !== 200) return { fatal: `GitHub returned HTTP ${repoRes.status} for the repository (check the token and that the repository exists)`, findings, checked };
  const branch = repoRes.json?.default_branch;

  // (a) default-branch protection. Classic protection only: a 404 "Branch not protected" means none; other statuses mean we could not tell.
  if (!branch) {
    checked.branchProtection = 'could not check';
    findings.push(unchecked('default-branch protection', 'GitHub did not report a default branch'));
  } else {
    const r = await get(`${base}/branches/${encodeURIComponent(branch)}/protection`);
    if (r.status === 200) checked.branchProtection = 'ok';
    else if (r.status === 404 && /not protected/i.test(r.json?.message ?? '')) {
      checked.branchProtection = 'finding';
      findings.push(finding('branch-protection', `Default branch "${branch}" has no branch protection`,
        'Anyone with write access can push directly to the default branch, or force-push it, without review or required checks. Only classic branch protection rules were checked; repository rulesets were not.',
        'Enable branch protection or a ruleset on the default branch: require a pull request and the vsg status check, and block force pushes.'));
    } else {
      checked.branchProtection = 'could not check';
      findings.push(unchecked('default-branch protection', `GitHub returned HTTP ${r.status}`));
    }
  }

  // (b) secret scanning and push protection, from security_and_analysis (only returned to tokens with admin access)
  const sa = repoRes.json?.security_and_analysis;
  for (const [key, label, fix] of [
    ['secret_scanning', 'secret scanning', 'Enable secret scanning under Settings, Code security.'],
    ['secret_scanning_push_protection', 'secret scanning push protection', 'Enable push protection under Settings, Code security, so commits containing secrets are rejected.'],
  ]) {
    const status = sa?.[key]?.status;
    if (status === 'enabled') checked[key] = 'ok';
    else if (status === 'disabled') {
      checked[key] = 'finding';
      findings.push(finding(key, `${label[0].toUpperCase()}${label.slice(1)} is disabled`, `GitHub ${label} is turned off for this repository.`, fix));
    } else {
      checked[key] = 'could not check';
      findings.push(unchecked(label, 'GitHub did not return security_and_analysis for this token'));
    }
  }

  // (c) Dependabot alerts: 204 enabled, 404 disabled
  const alerts = await get(`${base}/vulnerability-alerts`);
  if (alerts.status === 204) checked.dependabotAlerts = 'ok';
  else if (alerts.status === 404) {
    checked.dependabotAlerts = 'finding';
    findings.push(finding('dependabot-alerts', 'Dependabot alerts are disabled', 'GitHub is not alerting on vulnerable dependencies in this repository.', 'Enable Dependabot alerts under Settings, Code security.'));
  } else {
    checked.dependabotAlerts = 'could not check';
    findings.push(unchecked('Dependabot alerts', `GitHub returned HTTP ${alerts.status}`));
  }

  // (d) default GITHUB_TOKEN permissions for Actions
  const perms = await get(`${base}/actions/permissions/workflow`);
  if (perms.status === 200) {
    if (perms.json?.default_workflow_permissions === 'write') {
      checked.actionsTokenPermissions = 'finding';
      findings.push(finding('actions-default-write', 'Actions default token permission is read and write',
        'Every workflow that does not set its own permissions gets a GITHUB_TOKEN with write access to the repository.',
        'Under Settings, Actions, General, set Workflow permissions to "Read repository contents and packages permissions", and grant write per job.'));
    } else checked.actionsTokenPermissions = 'ok';
  } else {
    checked.actionsTokenPermissions = 'could not check';
    findings.push(unchecked('default Actions token permissions', `GitHub returned HTTP ${perms.status}`));
  }
  for (const f of findings) f.location = { url: `https://github.com/${owner}/${repo}` };
  return { findings, checked };
}

export async function run(ctx) {
  const token = tokenFromEnv();
  if (!token) return { status: 'not_run', reason: 'no token: set GH_TOKEN or GITHUB_TOKEN to check repository posture' };
  const origin = await originOf(ctx);
  if (!origin) return { status: 'not_applicable', reason: 'no github.com "origin" remote' };
  const get = async (p) => {
    const res = await ctx.fetch(`${API}${p}`, {
      timeoutMs: 20_000,
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'vsg' },
    });
    let json = null;
    try { json = res.body.length ? JSON.parse(res.body.toString('utf8')) : null; } catch { /* not JSON */ }
    return { status: res.status, json };
  };
  const { findings, checked, fatal } = await checkPosture({ ...origin, get });
  if (fatal) return { status: 'not_run', reason: fatal };
  return {
    status: 'ran', reason: '', findings,
    dataVersions: { api: 'GitHub REST 2022-11-28' },
    evidence: { repository: `${origin.owner}/${origin.repo}`, checked },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
