// agent-review (docs/review-contract.md): writes the inventory, the brief and the review template, optionally runs the configured
// headless reviewer, and checks <out>/agent/findings.json. Until that file exists the check is not_run, so `deep` is INCOMPLETE until
// the review is done and every inventory item is accounted for.
// vsg never calls an LLM itself. A review command is run only when the user gives it (--agent-command, or their own settings file
// outside the project), is printed first, and runs without a shell. A command named by the project's vsg.config.json is not run.
import fs from 'node:fs';
import path from 'node:path';
import { renderBrief, renderTemplate, templatePath } from '../../agent/brief.mjs';
import { buildInventory, inventoryPath } from '../../inventory/index.mjs';
import { runCommandString } from '../../agent/exec.mjs';
import { agentDir, awaitingReason, briefPath, changedFiles, findingsPath, ingestReview, itemFileHashes, ownDigest, readReviewMeta, reviewIdentity, reviewIdentityError, reviewMetaPath, reviewNotices, MAX_REPRODUCTIONS, REPRODUCTION_TIMEOUT_MS, rotateFindings, userSettingsPath } from '../../agent/ingest.mjs';
import { carriedLine, carriedReview, carryReview, readEarlierReview } from '../../agent/carry.mjs';
import { keptReading, writeReading } from '../../agent/opened.mjs';
import { AWAITING_REVIEW } from '../../core/gate.mjs';
import { packageRoot } from '../../core/paths.mjs';
import { cleanLine, scrubText } from '../../core/findings.mjs';

export const id = 'agent-review';
export const title = 'Expert review by your coding assistant (inventory, brief and evidence checks)';
export const modes = ['deep', 'release'];
export const requiredIn = ['deep', 'release'];
export const HOOK_TIMEOUT_MS = 30 * 60 * 1000;
// the hook, then the reproduction commands, each up to its limit, plus slack
export const timeoutSec = (HOOK_TIMEOUT_MS + MAX_REPRODUCTIONS * REPRODUCTION_TIMEOUT_MS) / 1000 + 300;
/** Runs after the other checks, so the brief can list this run's scanner findings. */
export const last = true;
export const applies = () => true;

/** What vsg review keeps from an earlier review, for the passes that follow. */
export const carriedPath = (out) => path.join(agentDir(out), 'carried.json');

const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** The review command the user gave: { command, from }, or { problem }, or {}. The project's own files are never a source. */
function userCommand(ctx) {
  if (ctx.flags?.agentCommand) return { command: ctx.flags.agentCommand, from: '--agent-command' };
  const file = userSettingsPath();
  let real;
  try { real = fs.realpathSync(file); } catch { return {}; }
  const inside = path.relative(fs.realpathSync(ctx.repo), real);
  if (inside !== '..' && !inside.startsWith(`..${path.sep}`) && !path.isAbsolute(inside)) return { problem: `${file} is inside the project, so VSG did not take a review command from it` };
  try {
    const command = JSON.parse(fs.readFileSync(real, 'utf8').replace(/^\uFEFF/, ''))?.agentReview?.command;
    return typeof command === 'string' && command.trim() ? { command, from: file } : {};
  } catch (e) {
    return { problem: `${file} is not valid JSON (${scrubText(cleanLine(e.message))}). Fix it, then run vsg deep again` };
  }
}

export async function run(ctx) {
  const dir = agentDir(ctx.out);
  fs.mkdirSync(dir, { recursive: true });
  // Every deep/release run starts a fresh review. Keep any manually supplied findings recoverable, even when no hook is configured.
  // Read first: with --compare the earlier review is often in this same folder.
  const earlierReview = readEarlierReview(ctx.flags?.compare, ctx.repo);
  const keptReview = rotateFindings(ctx.out);
  const earlier = readReviewMeta(ctx.out);
  const identity = reviewIdentity(ctx.repo, ctx.runId, ctx.out);
  fs.writeFileSync(reviewMetaPath(ctx.out), `${JSON.stringify(identity, null, 2)}\n`);
  const built = buildInventory(ctx);
  const inventory = { schemaVersion: built.schemaVersion, sourceHash: identity.sourceHash, truncated: built.truncated, ...(built.cut ? { cut: built.cut } : {}), items: built.items };
  fs.writeFileSync(inventoryPath(ctx.out), `${JSON.stringify(inventory, null, 2)}\n`);
  fs.writeFileSync(templatePath(ctx.out), `${JSON.stringify(renderTemplate(inventory), null, 2)}\n`);
  const prior = (ctx.priorFindings?.() ?? []).sort((a, b) => Number(b.blocking) - Number(a.blocking) || rank[a.severity] - rank[b.severity] || a.fingerprint.localeCompare(b.fingerprint));
  const { command, from, problem } = ctx.flags?.reviewDriver ? {} : userCommand(ctx);
  const carried = earlierReview ? carryReview({ ctx, inventory, earlier: earlierReview, files: identity.files }) : null;
  fs.rmSync(carriedPath(ctx.out), { force: true });
  fs.writeFileSync(briefPath(ctx.out), renderBrief({ repo: ctx.repo, out: ctx.out, mode: ctx.mode, detection: ctx.detection, findings: prior, inventory, changed: changedFiles(earlier, identity), keptReview, carried: command ? null : carried, vsgVersion: ctx.vsgVersion ?? '0.0.0', vsgRoot: packageRoot }));
  // Recorded so that vsg report can tell that findings.json and the reviewed files are still what this run saw.
  fs.writeFileSync(reviewMetaPath(ctx.out), `${JSON.stringify({ ...identity, ownDigest: ownDigest(prior), itemFiles: itemFileHashes(ctx.repo, inventory.items) }, null, 2)}\n`);
  ctx.log(`review brief written to ${briefPath(ctx.out)} (${inventory.items.filter((i) => i.review).length} inventory items)`);

  const say = ctx.flags?.announce ?? ((line) => process.stderr.write(`${line}\n`));
  for (const notice of reviewNotices(ctx.repo)) say(`${notice}.`);
  // Retest: the answers about unchanged code are put in place, so that this result does not wait for a review that is mostly done. A review
  // command writes its own file, and vsg review asks for the rest itself.
  if (carried && !command) {
    if (ctx.flags?.reviewDriver) fs.writeFileSync(carriedPath(ctx.out), `${JSON.stringify(carried)}\n`);
    else {
      writeReading(ctx.out, { runId: ctx.runId, ...keptReading(carried) });
      fs.writeFileSync(findingsPath(ctx.out), `${JSON.stringify(carriedReview(carried, { inventory, own: prior }), null, 2)}\n`);
    }
    say(carriedLine(carried));
  }
  if (ctx.flags?.reviewDriver) return { status: 'not_run', code: AWAITING_REVIEW, reason: awaitingReason(ctx.out) };
  if (problem && !carried) return { status: 'not_run', code: AWAITING_REVIEW, detail: problem, reason: `${awaitingReason(ctx.out)}. ${problem}` };
  if (command) {
    const line = `Running your review command (from ${from}): ${scrubText(cleanLine(command))}`;
    say(line);
    ctx.log(line);
    const extra = (process.env.VSG_AGENT_ENV ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    const r = await runCommandString(ctx.runProcess, command, {
      repo: ctx.repo, timeoutMs: HOOK_TIMEOUT_MS, envNames: extra,
      extraEnv: { VSG_AGENT_BRIEF: briefPath(ctx.out), VSG_AGENT_FINDINGS: findingsPath(ctx.out) },
    });
    if (r.status !== 'ran') return { status: 'not_run', code: 'review-command-failed', reason: `The review command did not run to completion: ${scrubText(r.reason)}. ${awaitingReason(ctx.out)}` };
    if (r.exitCode !== 0) return { status: 'not_run', code: 'review-command-failed', reason: `The review command exited with code ${r.exitCode}. ${awaitingReason(ctx.out)}` };
    if (!fs.existsSync(findingsPath(ctx.out))) return { status: 'not_run', code: 'review-command-failed', reason: `The review command finished but wrote no findings file. ${awaitingReason(ctx.out)}` };
  }
  const identityProblem = reviewIdentityError({ repo: ctx.repo, out: ctx.out });
  if (identityProblem) return { status: 'not_run', code: 'project-changed', reason: identityProblem };
  return ingestReview({ repo: ctx.repo, out: ctx.out, inventory, ownFindings: prior, runProcess: ctx.runProcess, note: ctx.log });
}

export default { id, title, modes, requiredIn, timeoutSec, last, applies, run };
