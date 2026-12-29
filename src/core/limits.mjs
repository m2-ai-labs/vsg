// What a result does not cover, from recorded facts and never from the words of a message: [{ code, ...facts }]. The sentences are made
// at the end, by limitLine, and the same list goes into findings.json.

/** Frameworks whose routes the inventory does not list one by one. */
export const NOT_LISTED = new Set(['Fastify', 'Hono', 'Koa', 'NestJS']);
const parse = (v) => { try { return typeof v === 'string' ? JSON.parse(v) : v ?? null; } catch { return null; } };

/** `run` is what the output writer gets: mode, offline, leftOut, coverage, detection, raw. */
export function limitsOf(run) {
  const review = parse(run.raw?.['agent-review']?.['ingest.json']);
  const reviewed = run.coverage.some((c) => c.id === 'agent-review' && c.status === 'ran');
  const out = [];
  const add = (code, facts = {}) => out.push({ code, ...facts });
  if (run.mode === 'scan' || run.mode === 'deep') add('live-site');
  if (run.mode !== 'url') {
    const history = run.coverage.find((c) => c.id === 'secret-keys')?.scope?.history ?? null;
    if (history) add('git-history', { searched: history, extended: run.coverage.some((c) => c.id === 'secrets-history' && c.status === 'ran') });
    add('provider-settings');
    const unlisted = (run.detection?.serverFrameworks ?? []).filter((n) => NOT_LISTED.has(n));
    if (unlisted.length) add('unlisted-routes', { frameworks: unlisted });
  }
  if (reviewed && review?.limits) {
    const l = review.limits;
    if (l.inventoryCut) add('inventory-cut', { left: l.inventoryCut });
    for (const c of l.cuts ?? []) add(c.code, { shown: c.shown, total: c.total, ...(c.manager ? { manager: c.manager } : {}), ...(c.part ? { part: c.part } : {}) });
    for (const i of review.filesNotRequired ?? []) add('files-not-required', { item: i.item, required: i.required, left: i.notRequired });
    if (l.wholeFile?.length) add('whole-file', { items: l.wholeFile });
  }
  if (run.leftOut?.length) add('optional-tools', { checks: run.leftOut });
  if (run.offline) add('offline');
  return out;
}

const count = (n, one, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** Limits every review has. They are said in one sentence; the others get one each, because they are about this project. */
const ALWAYS = {
  'live-site': () => 'your live site',
  'git-history': (l) => (l.searched === 'none' ? 'your git history' : l.searched === 'part' ? 'your whole git history (it was searched for keys only in part)' : 'your git history, except for a search for keys'),
  'provider-settings': () => 'settings at your providers that are not in the code (database dashboard, payment provider, hosting)',
  'optional-tools': () => 'what the optional tool-backed checks look for',
  offline: () => 'anything that needs the network',
};
const HERE = {
  'unlisted-routes': (l) => `VSG cannot list ${l.frameworks.join(', ')} routes one by one, so the review looked at the files that register them as a whole.`,
  'inventory-cut': (l) => `VSG lists at most 2,000 things to review. ${count(l.left, 'more was', 'more were')} left out.`,
  'review-time': (l) => `${l.total === 1 ? 'The reviewer' : `${l.total - l.shown} of the ${l.total} reviewers`} ran out of time or broke off. What ${l.total - l.shown === 1 ? 'it' : 'they'} had written down by then is in this result.`,
  proofs: (l) => `VSG asked for a test for ${l.shown} of the ${count(l.total, 'serious problem')} that needed one.`,
  declined: (l) => `The assistant declined this part of the review, and VSG did not ask again: ${l.part}. That says nothing about your app.`,
  'packages-missing': (l) => `The packages of your app are not installed, so tests that need them could not run. Run ${l.manager ?? 'npm'} install, and then vsg review again, to have more shown by a test.`,
  'files-not-required': (l) => `${l.item} names more files than VSG asks a review to cover: ${count(l.left, 'file was', 'files were')} not required.`,
  'whole-file': (l) => `For ${count(l.items.length, 'route or action', 'routes or actions')} VSG could not find the exact lines that handle the request, so it accepted any line of that file as an answer.`,
};

/** The limits in words: [one sentence for what no review covers, then one for each limit of this project]. */
export function limitLines(limits) {
  const always = limits.filter((l) => ALWAYS[l.code]).map((l) => ALWAYS[l.code](l));
  return [...(always.length ? [`Not reviewed: ${always.join('; ')}.`] : []), ...limits.filter((l) => HERE[l.code]).map((l) => HERE[l.code](l))];
}
