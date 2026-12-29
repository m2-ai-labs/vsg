// Files a problem a reviewer describes under the right thing of VSG's list, so that nobody has to copy ids (docs/review.md, "Filing").
// The place in the code decides: the route whose lines are cited, the table whose rules are cited, the entry point that loads a helper.
// The same places always give the same item, because a retest recognises a problem by it.
import path from 'node:path';
import { checkCitation } from './cite.mjs';
import { drivesProblem } from './proof-kind.mjs';
import { handlerRanges, knownRanges, overlaps, sqlRanges, WHOLE_FILE } from './relate.mjs';
import { pinTest } from './retest.mjs';
import { AREAS } from './schema.mjs';
import { isTestFile } from '../inventory/common.mjs';
import { readProjectText } from '../checks/_lib/source.mjs';

const AREA_OF = {
  'missing-authentication': 'access-control', 'missing-ownership-check': 'access-control', 'missing-role-check': 'access-control', 'cross-tenant-access': 'access-control',
  'mass-assignment': 'access-control', 'excessive-data-exposure': 'access-control', 'access-not-revoked': 'access-control',
  'client-trusted-value': 'payments', 'business-logic-abuse': 'payments', 'payment-state-not-verified': 'payments',
  'missing-signature-verification': 'webhooks-integrations', 'replay-or-duplicate-processing': 'webhooks-integrations',
  injection: 'input-handling', 'unsafe-output': 'input-handling', 'unsafe-file-handling': 'input-handling', 'server-side-request-forgery': 'input-handling', 'open-redirect': 'input-handling',
  'secret-exposure': 'secrets-config', 'insecure-configuration': 'secrets-config', 'insecure-database-policy': 'supabase', 'insecure-storage-policy': 'supabase',
  'prompt-injection': 'ai-features', 'unsafe-model-output-use': 'ai-features', 'weak-account-recovery': 'privacy-account-recovery', 'data-not-deleted': 'privacy-account-recovery', 'missing-rate-limit': 'cost-abuse',
};
const DATABASE_SQL = /(^|\/)supabase\/.*\.sql$/i;
/** Files that decide what runs when somebody installs, builds or opens the project. */
const SUPPLY = /(?:^|\/)(?:package\.json|[^/]*lock[^/]*|\.github\/.*|\.claude\/.*|\.codex\/.*|\.cursor\/.*|\.vscode\/.*|\.mcp\.json|Dockerfile)$/;
/** A helper that more entry points than this load belongs to none of them. */
const FEW = 3;
const MAX_ALSO = 200;

/** `reach(files)` gives the files a file leads to through imports (carry.mjs, reachOf). */
export function filer({ repo, inventory, reach }) {
  const items = inventory.items.filter((i) => i.review);
  const placed = items.filter((i) => i.kind !== 'area' && i.file);
  const areas = new Map(items.filter((i) => i.kind === 'area').map((i) => [i.name, i]));
  const cache = new Map();
  const rangesIn = (item, file) => {
    const key = `${item.id}\0${file}`;
    if (!cache.has(key)) {
      const rules = (item.kind === 'table' || item.kind === 'bucket') && !item.detail?.source && DATABASE_SQL.test(file);
      cache.set(key, rules ? sqlRanges(repo, file, item) : file !== item.file ? [] : item.kind === 'route' || item.kind === 'action' ? handlerRanges(repo, item) : knownRanges(repo, item));
    }
    return cache.get(key);
  };
  const size = (ranges) => ranges.reduce((n, r) => n + r.end - r.start + 1, 0);
  /** The items whose own lines a place shows, the one with the fewest lines first. */
  const at = (c) => placed.map((item) => ({ item, ranges: rangesIn(item, c.file) })).filter((x) => x.ranges.length && overlaps(c, x.ranges))
    .sort((a, b) => Number(a.ranges === WHOLE_FILE) - Number(b.ranges === WHOLE_FILE) || size(a.ranges) - size(b.ranges) || (a.item.id < b.item.id ? -1 : 1)).map((x) => x.item);
  let leads = null;
  const loading = (file) => {
    leads ??= placed.filter((i) => i.kind === 'route' || i.kind === 'action').map((item) => ({ item, files: reach([item.file]) }));
    const found = leads.filter((x) => x.files.has(file)).map((x) => x.item);
    return found.length <= FEW ? found : [];
  };

  /** `cited`: [{ file, start, end, token }], the line to change first. Returns { item, area, alsoAffects }. */
  return (cited, weakness) => {
    const direct = cited.flatMap((c) => at(c).slice(0, 1).map((item) => ({ item, token: c.token })));
    const supply = cited.length > 0 && cited.every((c) => SUPPLY.test(c.file));
    const kind = supply ? 'supply-chain' : AREA_OF[weakness];
    const whole = [kind, 'secrets-config', 'input-handling'].map((name) => areas.get(name)).find((i) => i && !i.detail?.files?.length) ?? [...areas.values()].find((i) => !i.detail?.files?.length);
    const item = direct[0]?.item
      ?? (supply ? whole : null)
      ?? placed.find((i) => cited.some((c) => c.file === i.file))
      ?? cited.flatMap((c) => loading(c.file))[0]
      ?? [...areas.values()].find((i) => i.detail?.files?.some((f) => cited.some((c) => c.file === f)))
      ?? whole ?? items[0] ?? null;
    const area = kind ?? (item?.areas ?? []).find((a) => AREAS.includes(a)) ?? 'access-control';
    const also = new Map(direct.slice(1).filter((x) => x.item !== item).map((x) => [x.item.id, { item: x.item.id, citation: x.token }]));
    return { item: item?.id ?? null, area, alsoAffects: [...also.values()].slice(0, MAX_ALSO) };
  };
}

const MOCKED = /\b(?:mock|doMock|unstable_mockModule|mockModule|setMock)\s*(?:<[^>]*>)?\(\s*(['"`])([^'"`]+)\1/g;
const LITERAL = /(['"`])([^'"`\n]*\/[^'"`\n]*)\1/g;
const ENDINGS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '/index.ts', '/index.tsx', '/index.js', '/route.ts', '/page.tsx'];

/**
 * What a test really runs, worked out by VSG instead of asked: { drives, target }. `citations` are the tokens of the finding. A file that
 * the test only replaces with a stand-in does not count.
 */
export function drivenBy(repo, proof, citations) {
  const files = Object.keys(pinTest(repo, { ...proof, drives: 'stand_in' })?.files ?? {});
  const source = files.map((f) => readProjectText(repo, f) ?? '').join('\n');
  const works = (drives, target) => (drivesProblem(repo, { ...proof, drives, target }, files) === null ? { drives, target } : null);
  const cited = [...new Set(citations.map((t) => checkCitation(repo, t).file).filter(Boolean))];
  for (const sql of cited.filter((f) => /\.sql$/i.test(f))) { const got = works('real_database', sql); if (got) return got; }
  // a rule that lives only in the database is not shown by app code that talks to a stand-in for that database
  if (cited.length && cited.every((f) => /\.sql$/i.test(f))) return { drives: 'stand_in' };
  const mocked = new Set([...source.matchAll(MOCKED)].map((m) => m[2]));
  const named = [...source.matchAll(LITERAL)].map((m) => m[2]).filter((s) => !mocked.has(s) && !/^(?:https?:|node:)/.test(s));
  const found = new Set();
  for (const s of named) {
    const tries = s.startsWith('.') ? files.map((f) => path.posix.join(path.posix.dirname(f), s)).concat(s) : [s.replace(/^[@~]\//, ''), `src/${s.replace(/^[@~]\//, '')}`];
    for (const t of tries) for (const end of ENDINGS) {
      const file = path.posix.normalize(`${t}${end}`).replace(/^(?:\.\.\/)+/, '');
      if (!file.startsWith('/') && /\.[cm]?[jt]sx?$/.test(file) && !isTestFile(file) && readProjectText(repo, file) !== null) found.add(file);
    }
  }
  for (const f of [...cited.filter((x) => found.has(x)), ...found]) { const got = works('app_code', f); if (got) return got; }
  for (const f of cited.filter((x) => !/\.sql$/i.test(x))) { const got = works('running_copy', f); if (got) return got; }
  const replaced = [...mocked].map((m) => m.replace(/^(?:\.\.?\/|[@~]\/)+/, '').replace(/\.[^./]+$/, ''));
  for (const f of cited) if (!replaced.some((m) => f.replace(/\.[^./]+$/, '').endsWith(m))) { const got = works('app_code', f); if (got) return got; }
  return { drives: 'stand_in' };
}
