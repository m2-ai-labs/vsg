// The attack-surface inventory (docs/review-contract.md, section 1). Reads source text only: nothing from the project is imported or
// run, no process is started and nothing goes over the network. The same source gives the same result.
import path from 'node:path';
import { projectFiles, readText } from '../checks/_lib/source.mjs';
import { actionItems } from './actions.mjs';
import { byCodePoint, item, packageIndex } from './common.mjs';
import { databaseItems, extraDataItems } from './database.mjs';
import { entryPointItems, missingEntryPoints } from './entry-points.mjs';
import { envItems } from './env.mjs';
import { routeItems } from './routes.mjs';

export const REVIEW_AREAS = Object.freeze([
  'access-control', 'supabase', 'payments', 'webhooks-integrations', 'input-handling', 'secrets-config', 'ai-features', 'privacy-account-recovery',
  'supply-chain', 'mobile-expo', 'desktop-python',
]);

const MAX_REVIEWABLE = 2000;
const BUILD_OUTPUT = /(?:^|\/)(?:\.vercel|\.output|storybook-static)\//;

export const inventoryPath = (out) => path.join(out, 'inventory.json');

/** Files that are build output or VSG's own output, beyond the folders the file listing already leaves out. */
function skipper(ctx, files) {
  const known = new Set(files);
  const outDir = ctx.out ? path.relative(path.resolve(ctx.repo), path.resolve(ctx.out)).split(path.sep).join('/') : '';
  const own = outDir && outDir !== '..' && !outDir.startsWith('../') && !path.isAbsolute(outDir) ? `${outDir}/` : null;
  // "out/" is Next.js static export output when it sits next to a package.json.
  const exported = [...known].filter((f) => f === 'package.json' || f.endsWith('/package.json')).map((f) => `${f.slice(0, -'package.json'.length)}out/`);
  return (file) => BUILD_OUTPUT.test(file) || (own !== null && file.startsWith(own)) || exported.some((dir) => file.startsWith(dir));
}

/** Area items are always kept; the other reviewable items are cut after the first MAX_REVIEWABLE in id order. */
function limit(items) {
  const reviewable = items.filter((i) => i.review);
  if (reviewable.length <= MAX_REVIEWABLE) return { truncated: false, items };
  let room = MAX_REVIEWABLE - reviewable.filter((i) => i.kind === 'area').length;
  return { truncated: true, cut: reviewable.length - MAX_REVIEWABLE, items: items.filter((i) => !i.review || i.kind === 'area' || room-- > 0) };
}

/** ctx: { repo, detection, out? }. Returns { schemaVersion: 1, truncated, cut?, items } (cut: how many were left out). The caller adds sourceHash. */
export function buildInventory(ctx) {
  // Passing the nested checkouts detection already found keeps the file listing from asking git again.
  const context = { ...ctx, nestedRepos: ctx.nestedRepos ?? ctx.detection?.nestedRepos };
  const files = projectFiles(context);
  const skip = skipper(context, files);
  const packages = packageIndex(files, (file) => readText(context, file));
  const routes = routeItems(context, files, skip, packages);
  const actions = actionItems(context, files, skip);
  const grouped = entryPointItems(context, files, skip, packages, new Set(routes.filter((r) => r.detail.framework === 'express').map((r) => r.file)));
  // Middleware runs in front of handlers. Finding only that does not mean VSG found where requests are handled.
  if (!actions.length && !grouped.length && routes.every((r) => r.detail.middleware)) grouped.push(...missingEntryPoints(packages));
  const hasEntryPoints = routes.length + actions.length + grouped.length > 0;
  const data = databaseItems(context, files, skip);
  const areas = [
    'secrets-config',
    'supply-chain',
    ...(ctx.detection?.expo ? ['mobile-expo'] : []),
    ...(ctx.detection?.python ? ['desktop-python'] : []),
    ...(hasEntryPoints ? ['input-handling', 'privacy-account-recovery'] : []),
    ...(ctx.detection?.stripe ? ['payments'] : []),
    ...(ctx.detection?.aiSdk ? ['ai-features'] : []),
  ].map((area) => item('area', area, { areas: [area] }));

  const all = [...routes, ...actions, ...data, ...extraDataItems(context, files, skip, data), ...grouped, ...areas, ...envItems(context, files, skip)]
    .sort((a, b) => byCodePoint(a.id, b.id));
  return { schemaVersion: 1, ...limit(all) };
}
