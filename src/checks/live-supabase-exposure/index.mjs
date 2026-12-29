// live-supabase-exposure (docs/live-contract.md, section 4): can someone who is not signed in read rows from this project's tables?
// One GET with limit=0 per table (and, when a whole row is refused, one per column), so no row content is asked for.
// Nothing is asked until the site is shown to use the project the files name, and a table is only "refused" when every column the
// project files name was asked: anything else is "could not verify".
import { projectFiles, skippedReads } from '../_lib/source.mjs';
import { databaseItems, extraDataItems } from '../../inventory/database.mjs';
import { isReferenceCopy, migrationStates } from '../supabase-static/index.mjs';
import { readEarlierRun } from '../../core/compare.mjs';
import { earlierRun } from '../../live/earlier.mjs';
import { retestSentence } from '../../live/retest.mjs';
import { hiddenMark, sealFinding } from '../../live/resources.mjs';
import { MAX_REQUESTS } from '../../live/session.mjs';
import { supabaseRefs } from '../../live/secrets.mjs';
import { findKey, findProject, mentionsSupabase } from '../../live/supabase-source.mjs';
import { ormColumns } from './columns.mjs';

export const id = 'live-supabase-exposure';
export const title = 'Live database: can a visitor who is not signed in read your tables';
export const modes = ['url', 'release'];
export const requiredIn = [];
export const requiredIfApplied = true; // required once an active run meets a Supabase project
export const phase = 1;
export const timeoutSec = 900;

export function applies(ctx) {
  if (!ctx.live?.active) return { applies: false, reason: 'The database exposure test was not run. It needs a proven site: vsg release --url <url> --active.' };
  if (ctx.detection?.supabase || mentionsSupabase(ctx)) return true;
  // vsg url without --repo has no project to read, which looks the same as a project without Supabase
  return { applies: false, reason: ctx.flags?.noReview
    ? 'The database exposure test was not run: no project folder was given. If your app uses Supabase, add --repo <your project folder>.'
    : 'Supabase was not found in this repository, so the database exposure test was not run.' };
}

export const MAX_COLUMNS = 100; // per table; the run's request limit usually decides first
const NAME = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const PRIVATE_FIRST = /mail|phone|ssn|passw|secret|token|key|card|birth|dob|salary|iban|tax|address|stripe|medical|diagnos|credit|balance/i;
// the command comes last, so that copying to the end of the line takes nothing else
const verifyOf = (ctx) => `Apply the change to the live database. The finding is listed as fixed when the database refuses a visitor for the whole table and for every column VSG asks. ${retestSentence(ctx, 'Then run').verify}`;
const INTERNAL_SCHEMA = /^(?:auth|storage|extensions|vault|net|cron|realtime|information_schema|pg_.*)$/;

export const MEANING = {
  readable: 'a visitor who is not signed in can read rows',
  public: 'a visitor can read rows, and vsg.config.json says this table is meant to be public',
  refused: 'the database refused a visitor who is not signed in',
  'no-rows': 'no rows visible to a visitor; an empty table looks the same, so VSG cannot tell whether row level security hides the rows or there are none. Put a test row in the table and run again',
  unverified: 'could not verify',
};

/**
 * { tables: ["schema.name"], columns: Map("schema.name" -> { columns, complete }), views: Set, closed: ["schema.name"] } from the SQL
 * under supabase/ and from Prisma or Drizzle. A schema counts when the API serves it or the SQL grants visitors access to it;
 * `closed` are the tables of other schemas, which are not asked.
 */
function listTables(ctx) {
  const files = projectFiles(ctx);
  const data = databaseItems(ctx, files, () => false);
  const extra = extraDataItems(ctx, files, () => false, data).filter((i) => ['prisma', 'drizzle'].includes(i.detail?.source));
  const items = [...data, ...extra].filter((i) => i.kind === 'table');
  const bare = (name) => name.replace(/ @.*$/, '');
  const names = new Set(items.map((i) => bare(i.name)));
  const views = new Set(items.filter((i) => i.detail?.view).map((i) => bare(i.name)));
  const columns = new Map();
  const learn = (key, list, complete) => {
    const known = columns.get(key) ?? { columns: [], complete: false };
    columns.set(key, { columns: [...new Set([...known.columns, ...list])], complete: known.complete || complete });
  };
  const closed = new Set();
  for (const { dir, state } of migrationStates(ctx.repo, files)) {
    for (const [key, table] of state.tables) {
      learn(key, [...table.columns.keys()], table.columnsKnown);
      if (isReferenceCopy(dir) || names.has(key) || INTERNAL_SCHEMA.test(table.schema)) continue;
      if (state.grantedSchemas.has(table.schema)) names.add(key); else closed.add(key);
    }
    for (const [key, view] of state.views) {
      if (!isReferenceCopy(dir) && !INTERNAL_SCHEMA.test(view.schema) && state.grantedSchemas.has(view.schema) && view.privs.anon.size) { names.add(key); views.add(key); }
    }
  }
  for (const [key, known] of ormColumns(ctx, files)) learn(key, known.columns, known.complete);
  // storage.objects is not served by the table address, so it is listed under what this test does not look at
  return { tables: [...names].filter((n) => n !== 'storage.objects').sort(), columns, views, closed: [...closed].filter((n) => !names.has(n)).sort() };
}

const escaped = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Whether the site is shown to use the project the files name: its own page and scripts name that one project and no other, or the
 * builder named the host for this site in targets.json. { linked, confirmed, others: [host], why }.
 */
async function projectLink(session, active, address) {
  const { host, origin } = new URL(address);
  const confirmed = active.confirmsDatabase(address);
  let why = null;
  let refs = [];
  let named = false;
  try {
    const page = await session.page();
    if (page.status >= 300 && page.status < 400) why = `the site's address answers with a redirect (HTTP ${page.status}), so its scripts were not read`;
    else {
      const { items, failed, capped } = await session.scripts();
      const texts = [page, ...items].map((s) => s.body.toString('utf8'));
      refs = [...new Set(texts.flatMap((t) => supabaseRefs(t)))].sort();
      const own = /^([a-z0-9]{20})\.supabase\.co$/.exec(host)?.[1];
      // another host has no shape that says "Supabase project": only the bare address in quotes, as a client is given it, names it.
      // A link, a script's source or any longer URL on that host does not.
      const literal = new RegExp(`(?<!\\b(?:href|src|action)\\s*=\\s*)(["'\`])${escaped(origin)}/?\\1`, 'i');
      named = own ? refs.includes(own) : texts.some((t) => literal.test(t));
      refs = refs.filter((ref) => ref !== own);
      if (named && refs.length) why = `the site's scripts name more than one Supabase project`;
      else if (!named && refs.length) why = `the site uses one Supabase project and the repository names another`;
      else if (!named) why = `the site's own scripts do not name it (the address may be loaded while the app runs, sit in a script from another site, or be put together in code)`;
      else if (failed.length || capped || items.some((s) => s.truncated)) why = 'not every script of the site could be read, so another project may be named in one of them';
    }
  } catch { why = 'the site\'s page and scripts could not be read'; }
  return { linked: why === null, confirmed, others: refs.map((r) => `${r}.supabase.co`), why };
}

/** What a visitor gets from one table. `info` is what the project files say about its columns; `limit` how many may be asked. */
async function judge(active, schema, table, info, key, limit, first = []) {
  const whole = await active.askTable(schema, table, null, key);
  const rows = (r) => r.status >= 200 && r.status < 300 && r.count !== null;
  // permission denied by the database itself: only a table that exists answers this way
  const denied = (r) => (r.status === 401 || r.status === 403) && r.code === '42501';
  const unsure = (why) => ({ status: whole.status, count: null, outcome: 'unverified', unsure: why });
  if (rows(whole)) return { status: whole.status, count: whole.count, outcome: whole.count ? 'readable' : 'no-rows', exists: true, readableColumns: info.complete && info.columns.length ? info.columns.length : null };
  if (whole.status === 404) return unsure('The live database has no such table.');
  // a successful answer shows the table exists, even when it says nothing about rows
  if (whole.status >= 200 && whole.status < 300) return { ...unsure('The answer did not say how many rows there are.'), exists: true };
  if (!denied(whole)) return unsure(`The database answered HTTP ${whole.status}${/^(?:PGRST\d{2,3}|\d{2}[0-9A-Z]{3})$/.test(whole.code) ? ` (code ${whole.code})` : ''}, which is neither rows nor a clear refusal.`);
  // the column an earlier run found readable is asked first, even when the files no longer name it
  const columns = [...new Set([...first, ...info.columns])];
  const rank = (c) => (first.includes(c) ? 2 : Number(PRIVATE_FIRST.test(c)));
  const ordered = [...columns].sort((a, b) => rank(b) - rank(a));
  const asked = ordered.filter((c) => NAME.test(c)).slice(0, Math.max(0, Math.min(MAX_COLUMNS, limit)));
  const notes = { columnsAsked: asked.length, columnsKnown: columns.length, ...(asked.length < columns.length ? { cut: true } : {}) };
  let open = 0;
  let count = 0;
  let readable = null;
  const gone = [];
  for (const column of asked) {
    const r = await active.askTable(schema, table, column, key);
    if (rows(r)) { open++; count = Math.max(count, r.count); readable ??= column; } else if (r.status === 400 && r.code === '42703') gone.push(column);
    else if (!denied(r)) return { ...unsure(`The whole row is refused, but asking for the column ${column} got HTTP ${r.status}.`), ...notes, exists: true };
  }
  const missed = !info.complete || !info.columns.length ? 'VSG does not know all of its columns from the project files'
    : notes.cut ? `only ${asked.length} of its ${columns.length} columns were asked (the request limit of the run)`
      : gone.length ? `a column that was asked does not exist in the live database (${gone.join(', ')}), so the files and the database differ`
        : null;
  if (open && count) return { status: whole.status, count, column: readable, outcome: 'readable', exists: true, readableColumns: open, ...notes, ...(missed ? { partial: true } : {}) };
  if (missed) return { ...unsure(`The whole row is refused, but ${missed}, so a column may still be readable.`), ...notes, exists: true };
  if (open) return { status: whole.status, count, column: readable, outcome: 'no-rows', exists: true, ...notes };
  return { status: whole.status, count: null, outcome: 'refused', exists: true, ...notes };
}

/** What an earlier run (--compare) reported readable: Map(subject -> [column, when only one was]). */
function readBefore(ctx) {
  const out = new Map();
  if (!ctx.flags?.compare) return out;
  let previous;
  try { previous = readEarlierRun(ctx.flags.compare); } catch { return out; }
  for (const f of previous.findings) {
    if (f.check !== id || f.ruleId === 'live-table-unverified' || typeof f.subject !== 'string') continue;
    const column = /for the column ([A-Za-z_][A-Za-z0-9_$]{0,62})\b/.exec(f.evidence ?? '')?.[1];
    out.set(f.subject, [...(out.get(f.subject) ?? []), ...(column ? [column] : [])]);
  }
  return out;
}

// A name from the project's files is printed on the terminal, where a long one with spaces could wrap into a line of its own.
const writtenName = (full) => {
  const dot = full.indexOf('.');
  const part = (s) => (NAME.test(s) ? s : `(unusual-name-${hiddenMark(s)})`);
  return `${part(full.slice(0, dot))}.${part(full.slice(dot + 1))}`;
};
const sqlName = (full) => full.split('.').map((p) => (/^[a-z_][a-z0-9_$]*$/.test(p) ? p : `"${p}"`)).join('.');

export async function run(ctx) {
  const session = ctx.live;
  const active = session?.active;
  if (!active) return { status: 'not_run', reason: 'This was not an active run.' };
  const project = findProject(ctx);
  if (!project.ok) return { status: 'not_run', reason: project.reason };
  const key = findKey(ctx, active.anonKey, project.url);
  if (!key.ok) return { status: 'not_run', reason: key.reason };
  const { tables, columns, views, closed } = listTables(ctx);
  if (!tables.length) return { status: 'not_run', reason: `No table was found in the SQL under supabase/ or in Prisma or Drizzle files, so there was nothing to ask for.${closed.length ? ` (${closed.length} table(s) are in schemas the SQL never opens to visitors.)` : ''} Save your schema (supabase db pull) and run again.` };
  let database;
  const didNotRun = (why) => ({ status: 'not_run', reason: `The database exposure test did not run: ${why}.` });
  try { database = active.declareDatabase(project.url); } catch (e) { return didNotRun(e.message); }
  // a repository that points at a development project would be judged while the live one stays open
  const host = new URL(project.url).host.toLowerCase();
  const link = await projectLink(session, active, project.url);
  if (!link.linked && !link.confirmed) {
    return didNotRun(`no database request was sent, because it is not shown that this site uses the project your files name (${host}, from ${project.source}): ${link.why}.${link.others.length ? ` The site's scripts name ${link.others.join(', ')}.` : ''} If ${host} really is the database of this site, confirm it: add "supabaseHosts": ["${host}"] to this site's entry in ~/.vsg/targets.json (add the site there if it is only in vsg.config.json). If not, point your settings at the live project`);
  }
  // a dead key or the wrong project would refuse every table, which looks exactly like a protected database
  try {
    const { status } = await active.checkKey(key.key);
    if (status !== 200) return didNotRun(`the key or project address looks wrong (the project's sign-in settings answered HTTP ${status}). Check them against your live site`);
  } catch (e) { return didNotRun(`the key or project address could not be checked (${active.scrub(e.message)})`); }

  const publicTables = new Set((ctx.config?.publicTables ?? []).map((s) => s.toLowerCase()));
  const results = [];
  const untested = [];
  const before = readBefore(ctx);
  // a table an earlier run found readable is asked again even when the project files no longer name it
  for (const subject of before.keys()) {
    const [, schema, table] = /^live-table:([^.]+)\.(.+)$/.exec(subject) ?? [];
    if (schema && NAME.test(schema) && NAME.test(table) && !tables.includes(`${schema}.${table}`)) tables.push(`${schema}.${table}`);
  }
  // requests kept back for the cross-account test, which shares the run's limit
  const reserve = active.hasAccount('A') && active.hasAccount('B') ? (active.resources?.items.length ?? 0) * 3 + 12 : 0;
  for (const [index, full] of tables.entries()) {
    const dot = full.indexOf('.');
    const schema = full.slice(0, dot);
    const table = full.slice(dot + 1);
    if (!NAME.test(schema) || !NAME.test(table)) { results.push({ full, outcome: 'unverified', unsure: 'The table name has characters VSG will not put in a request address.' }); continue; }
    try {
      const limit = MAX_REQUESTS - (session.used ?? 0) - reserve - (tables.length - index);
      const r = await judge(active, schema, table, columns.get(full) ?? { columns: [], complete: false }, key.key, limit, before.get(`live-table:${full}`));
      if (r.outcome === 'readable' && (publicTables.has(full.toLowerCase()) || publicTables.has(table.toLowerCase()))) r.outcome = 'public';
      results.push({ full, ...r });
    } catch (e) {
      if (e.kind === 'cap' || e.kind === 'time') {
        untested.push(...tables.slice(index).map((t) => ({ table: t, why: e.message })));
        break;
      }
      results.push({ full, outcome: 'unverified', failed: true, unsure: active.scrub(e.message) });
    }
  }
  if (!results.length) return { status: 'not_run', reason: `No table was tested: ${untested[0]?.why ?? 'nothing was sent'}.` };
  if (!results.some((r) => r.exists)) {
    const saw = [...new Set(results.map((r) => r.status).filter(Boolean))].map((s) => `HTTP ${s}`).join(', ') || 'no answer';
    return didNotRun(`not one of the ${results.length} table(s) was shown to exist in the database at ${host} (${saw}). Likely causes: this is the wrong project, the tables are in a schema the API does not expose, or the schema in the repository is not the live one`);
  }

  for (const r of results) r.name = writtenName(r.full);
  const addressOf = (full) => { const name = writtenName(full); return `${database}/rest/v1/${encodeURIComponent(name.slice(name.indexOf('.') + 1))}`; };
  const earlier = earlierRun(ctx, id, results.map((r) => addressOf(r.full)));
  let unconfirmed = 0;

  const findings = [];
  const subjects = [];
  for (const r of results) {
    const subject = `live-table:${r.name}`;
    const url = addressOf(r.full);
    const base = { tool: 'vsg-live', subject, location: { url }, refs: ['https://supabase.com/docs/guides/database/postgres/row-level-security'], verify: verifyOf(ctx) };
    // "safe" means fixed to a later comparison, so only a refusal of everything asked for is safe
    let state = r.outcome === 'refused' || (r.outcome === 'public' && !r.partial) ? 'safe' : 'unverified';
    if (r.outcome === 'unverified') {
      findings.push({ ...base, category: 'supabase', severity: 'medium', confidence: 'low', unverified: true, ruleId: 'live-table-unverified', key: `live-table-unverified:${subject}`,
        title: `Could not verify: whether a visitor can read the table ${r.name}`, description: r.unsure,
        fix: `In the Supabase SQL editor, check that the table ${r.name} exists and that row level security is on for it, and read its grants and policies. If visitors should not read it at all, "revoke select on ${sqlName(r.name)} from anon, public;" also takes away grants on single columns.`, evidence: r.status ? `GET answered HTTP ${r.status}.` : 'No answer.' });
    } else if (r.outcome === 'readable' || r.outcome === 'public') {
      const listed = r.outcome === 'public';
      if (!listed) state = 'vulnerable';
      const what = r.column ? `the column ${r.column}${r.columnsAsked > 1 ? ' (and possibly others)' : ''} of ` : '';
      const view = views.has(r.full);
      // said in words, because a setting in a project file is what keeps this from blocking
      const shown = r.readableColumns == null ? 'every column (their number is not known from the project files)'
        : `${r.readableColumns}${r.partial ? ' or more' : ''} readable column${r.readableColumns === 1 && !r.partial ? '' : 's'}`;
      const declared = `Anyone can read the table ${r.name} (${r.count} row${r.count === 1 ? '' : 's'}, ${shown}); declared public in your settings`;
      const on = sqlName(r.name);
      const fix = view
        ? `In the Supabase SQL editor, run: revoke select on ${on} from anon, public; VSG does not know the columns of a view, so a retest will say "cannot be verified": check it by hand.`
        : `In the Supabase SQL editor, run both: alter table ${on} enable row level security; revoke select on ${on} from anon, public; The revoke is for a table that visitors should not read at all, and it also takes away grants on single columns. A retest then sees the database refuse, and lists this as fixed. Row level security on its own is not enough for a retest to say so: the database still gives a visitor a normal answer with zero rows, which looks the same as an empty table, so it reads "cannot be verified". If visitors must read some rows, keep the grant, write a policy that allows only those rows, and check them by hand.`;
      findings.push({ ...base, category: 'supabase', severity: listed ? 'info' : 'high', confidence: 'confirmed', ruleId: 'live-table-readable-anon', key: `live-table-readable-anon:${subject}`, cwe: ['CWE-862'],
        title: listed ? declared : `Anyone on the internet can read ${what}${r.count} row${r.count === 1 ? '' : 's'} of ${r.name}`,
        // "unverified" puts the line right under the result: that this table is meant to be public is the builder's word
        ...(listed ? { unverified: true } : {}),
        description: `VSG asked the live database how many rows of ${r.name} a visitor who is not signed in can see, using the public anon key. No row content was requested.`,
        impact: 'The public key is in your site\'s code, so anyone can use it to download these rows.',
        fix: listed ? 'This is your declaration in publicTables in vsg.config.json, not something VSG checked. Keep it only if every row and column of this table is meant for anyone on the internet. If not, remove it from publicTables and fix its row level security.' : fix,
        evidence: `GET answered HTTP ${r.status}${r.column ? ` for the whole row, and 2xx for the column ${r.column}` : ''}; the database reported ${r.count} row(s).` });
    }
    if (state === 'safe' && earlier.unconfirmed.has(subject)) { state = 'unverified'; unconfirmed++; }
    subjects.push({ id: subject, file: null, state });
  }

  const unread = skippedReads(ctx).filter((s) => /(^|\/)supabase\/.*\.sql$/i.test(s.file));
  const undecided = results.filter((r) => r.outcome === 'unverified' || r.partial).length;
  const gaps = [];
  if (untested.length) gaps.push(`${untested.length} table(s) did not run (${untested[0].why})`);
  if (undecided) gaps.push(`${undecided} table(s) could not be verified`);
  if (unread.length) gaps.push(`${unread.length} SQL file(s) were not read, so tables may be missing`);
  const degraded = gaps.length > 0;
  if (unconfirmed) gaps.push('the earlier run asked another database, so some tables are not confirmed fixed');
  const empty = results.filter((r) => r.outcome === 'no-rows').length;
  if (empty) gaps.push(`${empty} table(s) showed no rows to a visitor (an empty table looks the same as a protected one)`);
  const cut = results.filter((r) => r.cut).map((r) => r.name);
  if (cut.length) gaps.push(`not every column of ${cut.join(', ')} was asked for (the request limit of the run)`);
  if (!link.linked && link.confirmed) gaps.push(`the project ${host} was tested because you confirmed it in targets.json, although ${link.why}`);
  // said with the results, so that a pass is never read as "every table of the database"
  const unasked = [
    { table: '(any other table)', why: `only the tables found in the project files were asked (${results.length}); a table or column made in the Supabase dashboard is not seen${link.linked ? '' : `. That ${host} is this site's database rests on your word in targets.json: ${link.why}`}` },
    ...(closed.length ? [{ table: closed.map(writtenName).join(', '), why: 'the SQL never opens this schema to visitors' }] : []),
  ];
  return {
    status: 'ran', degraded, reason: `${degraded ? 'degraded: ' : ''}${gaps.join('. ')}`, findings: findings.map((f) => sealFinding(id, f)), subjects,
    evidence: {
      'summary.json': {
        project: database,
        tables: results.map((r) => ({
          table: r.name, status: r.status ?? null, rowsVisibleToVisitor: r.count ?? null, outcome: r.outcome, meaning: r.unsure ? `${MEANING.unverified}: ${r.unsure}` : MEANING[r.outcome],
          ...(r.columnsAsked !== undefined ? { columnsAsked: r.columnsAsked, columnsKnown: r.columnsKnown } : {}),
        })),
        notRun: [...untested.map((u) => ({ ...u, table: writtenName(u.table) })), ...unasked],
      },
    },
  };
}

export default { id, title, modes, requiredIn, requiredIfApplied, phase, timeoutSec, applies, run };
