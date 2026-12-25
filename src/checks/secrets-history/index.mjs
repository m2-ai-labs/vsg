// secrets-history: Betterleaks over the full git history (deep and release).
// Blocking policy: a secret only in history blocks at High unless validated inactive, so inactive ones are emitted at Medium.
// The same value in several files or commits is one finding; a low-precision generic-rule hit in a file that no longer exists
// is "history only" and does not block.
import fs from 'node:fs';
import path from 'node:path';
import { severityRank } from '../../core/findings.mjs';
import { demoJwtFinding, effectiveSeverity, gitState, hitToFinding, ignoredPaths, isGenericRule, ROTATE, runBetterleaks, skipPatterns, supabasePublicKeyFinding } from '../_lib/secrets.mjs';

export const id = 'secrets-history';
export const title = 'Secrets in git history';
export const modes = ['deep', 'release'];
export const requiredIn = ['deep', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 1800;

const MAX_LOCATIONS = 25;
const locationLines = (members) => {
  const lines = members.slice(0, MAX_LOCATIONS).map((m) => {
    const c = m.commits;
    const commits = c.length ? `${c.length} commit${c.length === 1 ? '' : 's'}: ${c.slice(0, 3).map((x) => x.slice(0, 12)).join(', ')}${c.length > 3 ? ', ...' : ''}` : 'no commit';
    return `${m.file}${m.line ? `:${m.line}` : ''} (${m.ruleId}; ${commits})`;
  });
  if (members.length > MAX_LOCATIONS) lines.push(`and ${members.length - MAX_LOCATIONS} more`);
  return lines.join('\n');
};

/**
 * One group per secret value (hash): the same value in several files or commits is one finding, and its severity is the worst member's.
 * A generic-rule hit whose file no longer exists in the tree is "history only" and capped at Medium; a group is history only when every
 * member is such a hit. Returns [{ rep, members, severity, historyOnly }].
 */
export function groupHistoryHits(hits, exists) {
  const base = (h) => (h.validation.state === 'valid' ? 'critical' : h.validation.state === 'inactive' ? 'medium' : 'high');
  const gone = (h) => isGenericRule(h.ruleId) && h.validation.state !== 'valid' && !exists(h.file);
  const sevOf = (h) => effectiveSeverity(h, gone(h) ? 'medium' : base(h));
  const byHash = new Map();
  for (const h of hits) {
    if (!byHash.has(h.hash)) byHash.set(h.hash, []);
    byHash.get(h.hash).push(h);
  }
  return [...byHash.values()].map((members) => {
    members.sort((a, b) => severityRank(sevOf(b)) - severityRank(sevOf(a))
      || Number(isGenericRule(a.ruleId)) - Number(isGenericRule(b.ruleId))
      || `${a.file}:${a.line ?? 0}`.localeCompare(`${b.file}:${b.line ?? 0}`));
    const rep = members[0];
    const historyOnly = members.every(gone);
    return { rep, members, severity: sevOf(rep), historyOnly };
  });
}

export async function applies(ctx) {
  const s = await gitState(ctx);
  if (!s.usable) return { applies: false, reason: 'not a git repository, so there is no history to scan' };
  if (!s.hasCommits) return { applies: false, reason: 'the repository has no commits yet' };
  return true;
}

export async function run(ctx) {
  const s = await gitState(ctx);
  // A truncated history cannot support a "no secrets in history" result, so the check does not claim it.
  if (s.shallow) return { status: 'not_run', reason: 'This is a shallow clone, so older commits are missing. Fetch the full history (git fetch --unshallow) and run again.' };
  const validate = !ctx.flags?.noValidate && !ctx.offline;
  const scan = await runBetterleaks(ctx, { kind: 'git', validate });
  if (scan.status !== 'ran') return { status: 'not_run', reason: scan.reason };
  // A value that is still in the working tree is already reported by secrets-tree (same rule, file and value), so it is not repeated as a
  // history finding. Rotation is required either way and the tree finding says so. The commits are kept in evidence.
  const alsoInTree = [];
  let hits = scan.hits;
  if (hits.length) {
    const tree = await runBetterleaks(ctx, { kind: 'dir', paths: ['.'], validate: false, skip: skipPatterns(await ignoredPaths(ctx)) });
    if (tree.status === 'ran') {
      const keyOf = (h) => JSON.stringify([h.ruleId, h.file, h.hash]);
      const inTree = new Set(tree.hits.map(keyOf));
      hits = hits.filter((h) => {
        if (!inTree.has(keyOf(h))) return true;
        alsoInTree.push({ ruleId: h.ruleId, file: h.file, commits: h.commits.slice(0, 5).map((c) => c.slice(0, 12)), commitCount: h.commits.length });
        return false;
      });
    }
  }
  const exists = (file) => { try { return fs.existsSync(path.join(ctx.repo, file)); } catch { return false; } };
  const groups = groupHistoryHits(hits, exists);
  const findings = groups.map(({ rep, members, severity, historyOnly }) => {
    const commits = [...new Set(members.flatMap((m) => m.commits))];
    const f = hitToFinding(rep, {
      category: 'secret-history',
      severity,
      where: historyOnly ? 'in git history (history only)' : 'in git history',
      extra: `${commits.length ? ` First seen in commit ${commits[0].slice(0, 12)}${commits.length > 1 ? ` and ${commits.length - 1} more` : ''}.` : ''}${historyOnly ? ' History only: the file no longer exists in the current tree and the rule is a low-precision generic one, so this does not block.' : ''}${members.length > 1 ? ` The same value appears in ${members.length} places (listed in the evidence).` : ''}`,
      fix: `${ROTATE} Removing the file now does not help: the value stays in every earlier commit and clone until the history is rewritten or the credential is revoked. Rotation is the fix; rewrite history only if the repository must stay private to the value.`,
    });
    if (members.length > 1) f.evidence += `\n${members.length} locations:\n${locationLines(members)}`;
    if (rep.validation.state === 'inactive') f.confidence = 'high';
    return f;
  });
  const demo = demoJwtFinding(scan.demoJwts, { where: 'in git history' });
  if (demo) findings.push(demo);
  const publicKey = supabasePublicKeyFinding(scan.publicKeys, { where: 'in git history' });
  if (publicKey) findings.push(publicKey);
  return {
    status: 'ran',
    reason: validate ? '' : ctx.offline ? 'found keys were not checked with their providers because this run is offline' : 'credential validation was disabled by --no-validate',
    findings, toolVersion: ctx.registry?.get('betterleaks')?.version ?? null,
    evidence: {
      hits: scan.hits.length, reported: findings.length, groupedByValue: hits.length - groups.length, historyOnly: groups.filter((g) => g.historyOnly).length,
      filteredLocalizationNoise: scan.filtered, suppressed: scan.suppressed,
      duplicatesOfWorkingTree: alsoInTree.length, duplicatesOfWorkingTreeSample: alsoInTree.slice(0, 20), validated: validate,
    },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
