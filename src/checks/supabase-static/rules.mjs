// The rules: what the final state of one Supabase folder lets a visitor do. Every finding names one subject (a table, view,
// function, bucket or policy); every subject examined is listed with its state so a retest can prove a fix.
import { bucketOnly, callsIn, isTrueExpr, namesCaller, reach } from './expr.mjs';
import { analyzeBody } from './plpgsql.mjs';
import { rlsStatus } from './project.mjs';
import { ROLES, functionsNamed, keyOf, openRoles } from './statements.mjs';
import { P, W, bare, clean, isName, qname, tokenize } from './tokenizer.mjs';

export const EXPOSED_SCHEMAS = new Set(['public', 'graphql_public']);

const qi = (n) => (/^[a-z_][a-z0-9_$]*$/.test(n) ? n : `"${String(n).replace(/"/g, '""')}"`);
const qt = (schema, name) => `${qi(schema)}.${qi(name)}`;
const lit = (s) => `'${String(s).replace(/'/g, "''")}'`;
const list = (names) => names.map((n) => `"${n}"`).join(', ');
const evidenceOf = (o) => `${o.file}:${o.line}: ${o.text}`;

const DOCS = 'https://supabase.com/docs/guides/database/postgres/row-level-security';
const BUCKET_DOCS = 'https://supabase.com/docs/guides/storage/buckets/fundamentals';
const FUNCTION_DOCS = 'https://supabase.com/docs/guides/database/database-advisors?lint=0011_function_search_path_mutable';
const VIEW_DOCS = 'https://supabase.com/docs/guides/database/database-advisors?lint=0010_security_definer_view';
const RERUN = 'Then run VSG again and confirm this item is gone.';
const APPLY = 'Put the SQL in a new file in supabase/migrations and apply it to your database.';
const CHECK_SQL = "select tablename, rowsecurity from pg_tables where schemaname = 'public';";

const OWNER_COLUMNS = ['user_id', 'owner_id', 'author_id', 'created_by', 'profile_id', 'account_id', 'member_id', 'customer_id', 'uid', 'sender_id', 'recipient_id', 'receiver_id'];
const TENANT_COLUMNS = ['org_id', 'organization_id', 'team_id', 'workspace_id', 'tenant_id', 'company_id', 'clinic_id', 'project_id', 'account_id'];
const SENSITIVE_COLUMNS = ['role', 'is_admin', 'plan', 'tier', 'credits', 'balance'];
const PRIVATE_BUCKET = /private|invoice|receipt|document|doc|contract|upload|attachment|medical|patient|id-|passport|kyc|backup|export|report|user-/i;
const PUBLIC_BUCKET = new Set(['avatars', 'public', 'images', 'logos', 'assets']);
/** Column and table names that say the rows are about particular people or hold secrets. */
const PRIVATE_COLUMN = /^(?:e_?mail(?:_address)?|phone(?:_number)?|ssn|password(?:_hash)?|secret|token|api_key|.+_(?:secret|token|password)|card_.+|date_of_birth|birth_?date|dob|salary|iban|tax_id|home_address|stripe_(?:customer|subscription)_id|medical_.+|diagnosis|credits|balance)$/i;
const PRIVATE_TABLE = /^(?:customers?|patients?|invoices?|payments?|payment_methods?|secrets?|api_keys?|credentials?|medical_records?)$/;
/** Logs often record what particular people did, but a public changelog is a log too: an open read is "could not verify". */
const LOG_TABLE = /^(?:.+_)?(?:logs|audit_?logs?|activity_?logs?)$|^.+_log$/;
/** Prisma and Drizzle often write userId and ApiKey: names are compared as user_id and api_key. */
const snake = (name) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
const PROFILE_TABLE = /^(?:public_)?profiles$/i;

/** Builds a raw finding. `also` lists further subjects (the policies) that take the finding's state. */
function finding(rule, subject, at, fields, also = []) {
  const unverified = rule.endsWith('-unverified');
  return {
    category: 'supabase', severity: unverified ? 'medium' : 'high', confidence: unverified ? 'low' : 'high', tool: 'vsg', ruleId: rule,
    subject, key: `${rule}:${subject}`, ...(unverified ? { unverified: true } : {}),
    location: { file: at.file, line: at.line }, evidence: evidenceOf(at), ...fields, also,
  };
}

// ---- tables ----
const rlsFix = (tbl) => `alter table ${tbl} enable row level security;\n-- Then add the policies the app needs (with RLS on and no policy, access is denied), for example:\n-- create policy "Users read own rows" on ${tbl} for select to authenticated using ((select auth.uid()) = user_id);`;

function rlsDisabled(t, subject) {
  const tbl = qt(t.schema, t.name);
  const unread = t.dynamic ? ` VSG also saw SQL that is built while it runs (${t.dynamic.source ?? 'DO block'} at ${t.dynamic.file}:${t.dynamic.line}) and could not read which tables it changes. An explicit "alter table ... enable row level security" statement for this table settles it.` : '';
  return finding('supabase-rls-disabled', subject, t, {
    cwe: ['CWE-862'], refs: [DOCS],
    title: `Table ${tbl} has row level security disabled`,
    description: `Row level security (RLS) is the database rule that decides which rows each visitor may see or change. After all migrations, it is off for ${tbl}. Supabase makes every table in ${t.schema === 'public' ? 'the public schema' : `an exposed schema such as ${t.schema}`} reachable through its web API.${unread}`,
    impact: `Anyone who has the public (anon) key, which your app sends to every browser, can read, change and delete every row of ${tbl}.`,
    fix: rlsFix(tbl),
    verify: `${APPLY} In the Supabase SQL editor, run: ${CHECK_SQL} and check that rowsecurity is true for this table. ${RERUN}`,
  });
}

function rlsUnverified(t, subject) {
  const tbl = qt(t.schema, t.name);
  const off = t.rls;
  const seen = t.unsure.map((u) => `${u.source} at ${u.file}:${u.line} mentions row level security`).join('; ');
  return finding('supabase-rls-unverified', subject, t, {
    cwe: ['CWE-862'], refs: [DOCS],
    title: `Could not verify: row level security on table ${tbl}`,
    description: `${off ? `A plain statement turns on row level security (RLS) for ${tbl}, but it may be turned off again` : `No plain statement turns on row level security (RLS) for ${tbl}`}: a ${seen}. VSG does not run SQL, so it cannot tell what that leaves for this table.`,
    impact: `If the table is not protected, anyone who has the public (anon) key can read, change and delete every row of ${tbl}.`,
    fix: `Check the live database first. To make the protection visible and certain, add this to a new migration:\n${rlsFix(tbl)}`,
    verify: `In the Supabase SQL editor, run: ${CHECK_SQL} and check that rowsecurity is true for ${tbl}. After adding the plain statement to a migration, run VSG again and confirm this item is gone.`,
  });
}

/** RLS is off, but something VSG cannot see decides whether visitors can reach the table. */
function rlsDoubt(t, subject, why) {
  const tbl = qt(t.schema, t.name);
  return finding('supabase-rls-unverified', subject, t, {
    cwe: ['CWE-862'], refs: [DOCS],
    title: `Could not verify: row level security on table ${tbl}`,
    description: `No statement turns on row level security (RLS) for ${tbl}, and ${why}.`,
    impact: `If visitors can reach this table, anyone who has the public (anon) key can read, change and delete every row of ${tbl}.`,
    fix: rlsFix(tbl),
    verify: `In the Supabase SQL editor, run: select schemaname, tablename, rowsecurity from pg_tables where tablename = ${lit(t.name)}; ${RERUN}`,
  });
}

function columnsOf(t) {
  const names = t ? [...t.columns.keys()] : [];
  const idOwner = t && (t.name === 'profiles' || t.name === 'users') && t.pk.length === 1 && /^uuid\b/.test(t.columns.get(t.pk[0]) ?? '');
  return {
    owner: idOwner ? t.pk[0] : names.find((c) => OWNER_COLUMNS.includes(snake(c))) ?? null,
    tenant: names.find((c) => TENANT_COLUMNS.includes(snake(c))) ?? null,
    sensitive: names.filter((c) => SENSITIVE_COLUMNS.includes(snake(c))),
    known: !!t?.columnsKnown,
  };
}

const bodies = new WeakMap();
const bodyTokens = (f) => {
  if (!bodies.has(f)) bodies.set(f, bare(tokenize(f.body)));
  return bodies.get(f);
};

/** Does a condition name the caller, directly or through a function from these files? */
function refersToCaller(state, toks, seen = new Set()) {
  if (namesCaller(toks)) return true;
  return callsIn(toks).some((c) => functionsNamed(state, c.schema, c.name).some((f) => {
    if (seen.has(f) || seen.size > 20) return false;
    seen.add(f);
    return refersToCaller(state, bodyTokens(f), seen);
  }));
}

const anonLike = (p) => p.roles.length === 0 || p.roles.includes('public') || p.roles.includes('anon');
const authLike = (p) => anonLike(p) || p.roles.includes('authenticated');
const CMD_WORDS = { select: 'read', insert: 'add', update: 'change', delete: 'delete', all: 'read, add, change and delete' };

/** Names of columns that should not be readable by everyone. */
const privateColumns = (table) => (table ? [...table.columns.keys()].filter((c) => PRIVATE_COLUMN.test(snake(c))) : []);

const applies = (p, cmd) => p.cmd === 'all' || p.cmd === cmd;

/** Is a permissive hit narrowed by a restrictive policy that checks who is asking? */
function narrowed(state, policies, p) {
  return policies.some((r) => r.restrictive && (r.cmd === 'all' || r.cmd === p.cmd) && (anonLike(r) || r.roles.some((x) => p.roles.includes(x)))
    && [r.usingToks, r.checkToks].some((e) => e && refersToCaller(state, e)));
}

/** A condition that depends on the request (a setting or header), which VSG cannot judge. */
const readsRequest = (toks) => toks.some((x) => W(x, 'current_setting') || W(x, 'current_user') || W(x, 'session_user'));

/** Findings for the policies of one table in an exposed schema. */
function policyFindings(state, key, policies, table, subject, listed) {
  const first = policies[0] ?? null;
  const schema = table?.schema ?? first.schema;
  const name = table?.name ?? first.tableName;
  const tbl = qt(schema, name);
  const cols = columnsOf(table);
  const owned = !!(cols.owner || cols.tenant);
  const hidden = privateColumns(table);
  const looksPrivate = owned || hidden.length > 0 || PRIVATE_TABLE.test(snake(name));
  const permissive = policies.filter((p) => !p.restrictive && authLike(p));
  const readable = permissive.some((p) => p.cmd !== 'insert');
  const open = []; // allows everyone
  const signedIn = []; // any signed-in user
  const unsure = []; // { policy, why }
  const publicReads = []; // a profiles table anyone may read, on purpose
  let metadata = false;

  const report = (p, list) => {
    if (p.conditional) unsure.push({ p, why: `policy "${p.name}" may or may not exist: it is created or removed by SQL that only runs under a condition` });
    else if (narrowed(state, policies, p)) unsure.push({ p, why: `policy "${p.name}" has a wide condition, and a restrictive policy narrows it; VSG cannot tell whether what is left is safe` });
    else list.push(p);
  };

  for (const p of permissive) {
    const roles = ROLES.filter((r) => p.roles.length === 0 || p.roles.includes('public') || p.roles.includes(r));
    const privileges = p.cmd === 'all' ? [null] : [p.cmd];
    if (table && !privileges.some((c) => openRoles(table.privs, c).some((r) => roles.includes(r)))) continue; // revoked
    const anon = anonLike(p);
    // "for insert" is judged by WITH CHECK; "for all" without one uses USING for new rows too
    const using = p.cmd === 'insert' ? null : p.usingToks;
    const added = p.cmd === 'insert' || p.cmd === 'all' ? p.checkToks ?? (p.cmd === 'all' ? p.usingToks : null) : null;
    const useWho = using ? reach(using) : 'other';
    const addWho = added ? reach(added) : 'other';
    const wide = (who) => who === 'everyone' || who === 'signed-in' || who === 'metadata';
    const audience = (who) => (who === 'everyone' && anon ? open : signedIn);
    if (useWho === 'metadata' || addWho === 'metadata') metadata = true;

    if (p.cmd === 'select' && wide(useWho)) {
      const who = audience(useWho);
      if (listed) continue;
      if (useWho !== 'metadata' && PROFILE_TABLE.test(name) && cols.known && !hidden.length) { publicReads.push(p); continue; }
      if (useWho !== 'metadata' && !looksPrivate) {
        if (LOG_TABLE.test(snake(name))) unsure.push({ p, why: `policy "${p.name}" shows every row of a log table to ${who === open ? 'every visitor' : 'every signed-in user'}, and logs often record what particular people did` });
        else if (who === open && !cols.known) unsure.push({ p, why: `policy "${p.name}" lets every visitor read, and VSG did not see the table's columns, so it cannot tell whether the rows belong to users` });
        continue; // public catalog or shared data
      }
      report(p, who);
      continue;
    }
    if ((p.cmd === 'update' || p.cmd === 'delete' || p.cmd === 'all') && wide(useWho)) { report(p, audience(useWho)); continue; }
    if ((p.cmd === 'insert' || p.cmd === 'all') && wide(addWho)) {
      // a contact or waitlist form: nobody can read the rows back
      if (!readable || listed) continue;
      if (owned || addWho === 'metadata' || (anon && addWho === 'everyone')) report(p.cmd === 'all' ? { ...p, addsOnly: true } : p, audience(addWho));
      else unsure.push({ p, why: `policy "${p.name}" lets every signed-in user add any row to a table they can also read` });
      continue;
    }
    // a visitor who is not signed in may change or delete rows picked by a condition that never asks who they are
    if (anon && p.cmd !== 'insert' && p.cmd !== 'select' && p.usingToks && useWho === 'other' && !refersToCaller(state, p.usingToks)
      && !readsRequest(p.usingToks) && !callsIn(p.usingToks).length) { report({ ...p, someRows: true }, open); continue; }

    const exprs = [p.usingToks, p.checkToks].filter(Boolean);
    const caller = exprs.some((e) => refersToCaller(state, e));
    if (p.cmd === 'update' && cols.owner && caller && p.checkToks && wide(reach(p.checkToks))) {
      unsure.push({ p, why: `policy "${p.name}" accepts any new values, so a user may be able to hand their rows to someone else` });
      continue;
    }
    if (!owned) continue;
    const unknown = exprs.flatMap(callsIn).find((c) => !functionsNamed(state, c.schema, c.name).length);
    if (!caller && unknown) unsure.push({ p, why: `policy "${p.name}" relies on the function ${unknown.schema}.${unknown.name}, which is not defined in the migrations, so VSG cannot tell whether it checks who is asking` });
    else if (p.cmd === 'update' && cols.owner && !p.checkToks && caller && (cols.sensitive.length || cols.tenant)) {
      const risky = [...new Set([...cols.sensitive, ...(cols.tenant ? [cols.tenant] : [])])].join(', ');
      unsure.push({ p, why: `policy "${p.name}" lets users update their own row and has no WITH CHECK, so they may be able to change ${risky} themselves` });
    }
  }
  for (const d of state.dynamicPolicies) {
    if (d.table === key || (d.table === null && owned)) unsure.push({ p: null, at: d, why: `SQL built while it runs (${d.file}:${d.line}) creates a policy whose condition VSG cannot read` });
  }

  const ownerCondition = cols.owner ? `(select auth.uid()) = ${qi(cols.owner)}` : null;
  const condition = ownerCondition ?? (cols.tenant ? `${qi(cols.tenant)} in (select ${qi(cols.tenant)} from public.your_memberships where user_id = (select auth.uid()))`
    : "(select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'");
  const replace = (p) => {
    const clause = p.cmd === 'insert' ? `with check (${condition})` : p.cmd === 'select' || p.cmd === 'delete' ? `using (${condition})` : `using (${condition}) with check (${condition})`;
    return `drop policy ${qi(p.name)} on ${tbl};\ncreate policy ${qi(p.name)} on ${tbl} for ${p.cmd} to authenticated ${clause};`;
  };
  const note = owned ? '' : '\n-- This example lets only admins through. app_metadata can be set only by your server, never by the user.';
  const editable = metadata ? ' The condition reads user_metadata, which every user can change for their own account, so anyone can give themselves that value.' : '';
  const subjects = (ps) => ps.map((p) => ({ id: `policy:${schema}.${name}/${p.name}`, file: p.file }));
  const commands = (ps) => (ps.some((p) => p.cmd === 'all' && !p.addsOnly) ? CMD_WORDS.all : [...new Set(ps.map((p) => CMD_WORDS[p.addsOnly ? 'insert' : p.cmd]))].sort().join(', '));
  const rowsOf = (ps) => (ps.every((p) => p.someRows) ? 'rows' : 'every row');
  const out = [];
  if (open.length) {
    out.push(finding('supabase-policy-allows-everyone', subject, open[0], {
      cwe: ['CWE-862'], refs: [DOCS],
      title: `Policy ${list(open.map((p) => p.name))} on ${tbl} lets everyone ${commands(open)} ${rowsOf(open)}`,
      description: `A policy is the database rule that limits which rows a visitor can use. The condition here never asks who the visitor is and applies to visitors who are not signed in.${editable}${listed ? ` ${tbl} is listed in publicTables, which covers only open reading and adding, not changing or deleting.` : ` ${tbl} is not listed in publicTables in vsg.config.json.`}`,
      impact: `Anyone who has the public (anon) key can ${commands(open)} rows of ${tbl}, including rows that belong to other people.`,
      fix: `${open.map(replace).join('\n')}${note}${listed || open.some((p) => p.cmd !== 'select' && p.cmd !== 'insert') ? '' : `\n-- If ${tbl} is really meant to be open to everyone, list it in publicTables in vsg.config.json.`}`,
      verify: `${APPLY} Without signing in, try the same request with the anon key and confirm it is refused. ${RERUN}`,
    }, subjects(open)));
  }
  if (signedIn.length) {
    out.push(finding('supabase-policy-any-signed-in-user', subject, signedIn[0], {
      cwe: ['CWE-639'], refs: [DOCS],
      title: `Policy ${list(signedIn.map((p) => p.name))} on ${tbl} lets any signed-in user ${commands(signedIn)} every row`,
      description: `${owned ? `${tbl} holds rows that belong to particular users or teams (column ${cols.owner ?? cols.tenant}), but` : `Creating an account is usually open to anyone, and`} the condition only asks whether someone is signed in, not who.${editable}`,
      impact: `Anyone who creates an account can ${commands(signedIn)} other people's rows in ${tbl}.`,
      fix: `${signedIn.map(replace).join('\n')}${note}`,
      verify: `${APPLY} Sign in as a second test user and confirm the first user's rows in ${tbl} cannot be reached. ${RERUN}`,
    }, subjects(signedIn)));
  }
  if (publicReads.length) {
    const columns = [...table.columns.keys()].join(', ');
    out.push({
      ...finding('supabase-policy-public-profile', subject, publicReads[0], {
        cwe: ['CWE-200'], refs: [DOCS],
        title: `For your information: everyone can read ${tbl}`,
        description: `Policy ${list(publicReads.map((p) => p.name))} shows every row to every visitor. Public profiles are a common choice, so this does not block. Everyone can read these columns: ${columns}.`,
        impact: `Anyone can list every profile with these columns: ${columns}.`,
        fix: `If profiles should be private, use:\n${publicReads.map(replace).join('\n')}`,
        verify: 'Check that every one of these columns is meant to be public. Before adding a private column (email, phone and the like), limit this policy to the owner.',
      }, subjects(publicReads)),
      severity: 'info',
    });
  }
  if (unsure.length) {
    const at = unsure[0].p ?? { ...unsure[0].at, text: 'policy created by SQL built at run time' };
    const seen = unsure.map((u) => u.p).filter(Boolean);
    out.push(finding('supabase-policy-unverified', subject, at, {
      cwe: ['CWE-639'], refs: [DOCS],
      title: `Could not verify: who the policies on ${tbl} let in`,
      description: `${[...new Set(unsure.map((u) => u.why))].join('. ')}.`,
      impact: `If the rule is looser than intended, people can read or change rows of ${tbl} that are not theirs.`,
      fix: `In the Supabase SQL editor, run: select policyname, cmd, roles, qual, with_check from pg_policies where tablename = ${lit(name)}; Check that each condition limits rows to the caller, for example using (${condition}) with check (${condition}).`,
      verify: 'Sign in as a second test user and try to read and change the first user\'s rows, including columns they should not control. Then run VSG again.',
    }, subjects(seen)));
  }
  return out;
}

// ---- views ----
/** True when the policies already show every row to every visitor, so a view over the table gives nothing away. */
function readByEveryone(state, key) {
  // only for shared data: on a table that looks private the open read is itself reported, and the view repeats it
  const table = state.tables.get(key);
  const cols = columnsOf(table);
  if (!cols.known || cols.owner || cols.tenant || privateColumns(table).length || PRIVATE_TABLE.test(snake(table.name)) || LOG_TABLE.test(snake(table.name))) return false;
  const policies = state.policies.filter((p) => p.table === key);
  return !policies.some((p) => p.restrictive && (p.cmd === 'all' || p.cmd === 'select'))
    && policies.some((p) => !p.restrictive && !p.conditional && anonLike(p) && applies(p, 'select') && p.usingToks && reach(p.usingToks) === 'everyone');
}

/** What a view reads in the end: { protectedBy: [names], unclear: [reasons] }. */
function viewReads(state, view, seen = new Set()) {
  const out = { protectedBy: [], unclear: view.unreadable ? ['VSG cannot read which tables it selects from'] : [] };
  seen.add(view);
  for (const ref of view.refs) {
    const key = keyOf(ref.schema, ref.name);
    const object = ref.object ?? state.tables.get(key) ?? state.views.get(key) ?? null;
    if (object?.refs) {
      if (seen.has(object)) continue;
      const inner = viewReads(state, object, seen);
      out.protectedBy.push(...inner.protectedBy);
      out.unclear.push(...inner.unclear);
    } else if (object) {
      const status = rlsStatus(object);
      if (status === 'enabled') { if (!readByEveryone(state, key)) out.protectedBy.push(key); }
      else if (status === 'unknown') out.unclear.push(`VSG cannot tell whether ${key} has row level security`);
    } else if (ref.schema === 'auth' || ref.schema === 'storage' || state.external.get(key)?.rls) out.protectedBy.push(key);
    else if (ref.schema !== 'pg_catalog' && ref.schema !== 'information_schema' && !ref.name.startsWith('pg_')) {
      out.unclear.push(`${key} is not created in these files, so VSG cannot tell whether it has row level security`);
    }
  }
  return out;
}

function viewFinding(state, v, subject, exposed) {
  if (!exposed.has(v.schema) || v.invoker || !openRoles(v.privs, 'select').length) return null;
  const { protectedBy, unclear } = viewReads(state, v);
  const view = qt(v.schema, v.name);
  // a view meant to be read by everyone shows nothing once the table's rules apply, so who should read it is the owner's to say
  const writable = !v.materialized && ['insert', 'update', 'delete'].some((what) => openRoles(v.privs, what).length);
  const writes = `revoke insert, update, delete, truncate on ${view} from anon, authenticated;`;
  const fix = v.materialized
    ? `-- Decide who may read these rows. If only your server: revoke all on ${view} from anon, authenticated; (pages that read it with the public key then get nothing).\n-- If everyone, on purpose: keep it, check which columns and rows it holds, and record this item as an accepted risk. Either way take away writing:\n${writes}`
    : [
      '-- First decide: is everyone meant to read what this view selects (a public page, say)?',
      `-- YES: keep reading, and take away writing, which a simple view passes on to the table without its rules:\n${writes}`,
      `-- Then check the columns and rows it selects, since anyone can read them, and record this item as an accepted risk.`,
      `-- NO, each user should see only what the table's policies allow (roles the policies refuse will see nothing):\nalter view ${view} set (security_invoker = true);`,
      `-- NO, only your server reads it (pages that use the public key will get nothing):\nrevoke all on ${view} from anon, authenticated;`,
    ].join('\n');
  const verify = `${APPLY} Query the view as a test user and confirm only permitted rows come back. ${RERUN}`;
  if (protectedBy.length) {
    const tables = [...new Set(protectedBy)].sort().join(', ');
    return finding('supabase-view-bypasses-rls', subject, v, {
      cwe: ['CWE-863'], refs: [VIEW_DOCS],
      title: `View ${view} bypasses row level security`,
      description: `The view reads ${tables}, which has row level security. A ${v.materialized ? 'materialized view stores a copy of the rows that no policy protects' : 'view runs with its owner\'s rights unless security_invoker is set, so those rules are not applied'}.`,
      impact: `Anyone who can query ${view} can read rows from ${tables} that the table itself would refuse to show them.${writable ? ` Visitors are also allowed to write to ${view}, and a simple view passes a change on to the table with the same rules skipped.` : ''}`,
      fix, verify,
    });
  }
  if (!unclear.length) return null;
  return finding('supabase-view-unverified', subject, v, {
    cwe: ['CWE-863'], refs: [VIEW_DOCS],
    title: `Could not verify: whether view ${view} exposes protected rows`,
    description: `The view runs with its owner's rights, and ${[...new Set(unclear)].join('; ')}.`,
    impact: 'If the view reads a protected table, anyone who can query it can read rows the table would refuse to show them.',
    fix, verify,
  });
}

// ---- storage ----
function bucketFinding(b, subject) {
  if (b.public === false) return null;
  const name = lit(b.id);
  // making it private breaks every page that shows these files by their public address
  const fix = `-- First decide: may anyone who has the address see every file in this bucket?\n-- YES (pictures on a public page): keep it public, or those pictures stop loading. Put nothing private in it, and record this item as an accepted risk.\n-- NO: run the line below. Public addresses stop working at once, so change the app to use signed URLs (createSignedUrl) or storage.objects policies limited to the owner.\nupdate storage.buckets set public = false where id = ${name};`;
  const verify = `${APPLY} Open an old public file address in a private browser window and confirm it no longer downloads. ${RERUN}`;
  if (b.public && !b.unknownId && PUBLIC_BUCKET.has(b.id)) return null;
  if (b.public && !b.unknownId && PRIVATE_BUCKET.test(b.id)) {
    return finding('supabase-public-bucket', subject, b, {
      cwe: ['CWE-552'], refs: [BUCKET_DOCS],
      title: `Storage bucket ${name} is public and its name suggests private files`,
      description: 'Anyone with a file address can download from a public bucket without signing in, and file names are easy to guess or list.',
      impact: 'Anyone who gets or guesses a file address can download the file without signing in.',
      fix, verify,
    });
  }
  return finding('supabase-bucket-unverified', subject, b, {
    cwe: ['CWE-552'], refs: [BUCKET_DOCS],
    title: `Could not verify: whether storage bucket ${name} should be public`,
    description: b.public === null || b.unknownId ? 'VSG cannot read from the SQL which bucket this is or whether it ends up public.' : 'The bucket is public: anyone with a file address can download from it. Its name does not say whether the files are meant for everyone.',
    impact: 'If the files are private, anyone who gets or guesses a file address can download them without signing in.',
    fix,
    verify: 'Look at what the bucket holds. If every file may be seen by anyone, accept this item; otherwise make the bucket private and run VSG again.',
  });
}

function storagePolicyFinding(state, p, subject) {
  const who = p.roles.length ? p.roles.join(', ') : 'everyone (no TO clause means public)';
  if (p.restrictive || !authLike(p)) return null;
  const literal = (p.usingToks && isTrueExpr(p.usingToks)) || (p.checkToks && isTrueExpr(p.checkToks));
  // USING picks the files that are already there, WITH CHECK the ones being added; an update is limited by USING
  const conditions = (p.cmd === 'insert' ? [p.checkToks ?? p.usingToks] : p.cmd === 'all' ? [p.usingToks, p.checkToks] : [p.usingToks ?? p.checkToks]).filter(Boolean);
  const wide = conditions.map((c) => reach(c)).find((r) => r === 'everyone' || r === 'signed-in' || r === 'metadata');
  const picked = wide ? null : conditions.map((c) => bucketOnly(c)).find(Boolean);
  if (!wide && !picked) return null;
  const writes = p.cmd !== 'select';
  const fix = `drop policy ${qi(p.name)} on storage.objects;\ncreate policy ${qi(p.name)} on storage.objects for ${p.cmd === 'all' ? 'select' : p.cmd} to authenticated using (bucket_id = 'your-bucket' and (select auth.uid())::text = (storage.foldername(name))[1]);`;
  const docs = { cwe: ['CWE-862'], refs: ['https://supabase.com/docs/guides/storage/security/access-control'] };
  const verify = `${APPLY} Try to open another user's file while signed in as a test user and confirm it is refused. ${RERUN}`;
  const make = (rule, severity, title, description, fixText = fix) => ({ ...finding(rule, subject, p, { ...docs, title, description, impact: 'The people named in the policy can use stored files that are not theirs.', verify, fix: fixText }), severity });
  if (wide) {
    const title = `${p.conditional ? 'Could not verify: whether storage' : 'Storage'} policy "${p.name}" gives ${who} access to every object in every bucket`;
    const description = 'This policy on storage.objects does not restrict by bucket or owner.';
    if (p.conditional) return make('supabase-policy-unverified', 'medium', title, description);
    // reading everything is reported; adding, replacing or deleting every file blocks
    return make('supabase-storage-policy-open', writes && literal ? 'high' : 'medium', title, description);
  }
  // a condition that only names the bucket opens every file in it
  const buckets = picked.buckets.filter((id) => state.buckets.get(id)?.public !== true || writes);
  const secret = buckets.filter((id) => PRIVATE_BUCKET.test(id) && !PUBLIC_BUCKET.has(id));
  const audience = picked.who === 'everyone' && anonLike(p) ? 'everyone' : 'every signed-in user';
  const verbs = CMD_WORDS[p.cmd];
  const insertOnly = p.cmd === 'insert';
  // uploading into a bucket that is meant for everyone, or by a signed-in user, is the usual starter setup
  if (insertOnly && (audience !== 'everyone' || buckets.every((id) => PUBLIC_BUCKET.has(id)))) return null;
  if (!buckets.length || (p.cmd === 'select' && buckets.every((id) => PUBLIC_BUCKET.has(id)))) return null;
  const names = list(secret.length ? secret : buckets);
  const description = `Policy "${p.name}" on storage.objects only checks which bucket a file is in, not whose file it is. It lets ${audience} ${verbs} every file in ${names}.`;
  if (secret.length && !p.conditional) return make('supabase-storage-policy-open', 'high', `Storage policy "${p.name}" lets ${audience} ${verbs} every file in ${names}`, description);
  return make('supabase-policy-unverified', 'medium', `Could not verify: whether ${audience} should be able to ${verbs} every file in ${names}`, description);
}

// ---- functions ----
const isTrigger = (f) => /^(?:pg_catalog \. )?(?:event_)?trigger\b/.test(f.returns);

/** A trigger that only adds rows about the new row itself, such as the usual handle_new_user(). Nobody can call it directly. */
function isNewRowTrigger(f) {
  if (!isTrigger(f)) return false;
  const { items } = analyzeBody(f.body);
  return items.length > 0 && items.every((item) => item.kind === 'sql' && W(item.toks[0], 'insert') && !item.toks.some((t) => W(t, 'select'))
    && item.toks.some((t, k) => W(t, 'new') && P(item.toks[k + 1], '.') && item.toks[k + 2]?.v === 'id'));
}

function definerFinding(overloads, subject, exposed) {
  const bad = overloads.filter((f) => f.definer && !f.searchPath && f.exec.size > 0);
  if (!exposed.has(overloads[0].schema) || !bad.length) return null;
  const f = bad[0];
  const name = qt(f.schema, f.name);
  const trigger = bad.every(isNewRowTrigger);
  const item = finding('supabase-definer-search-path', subject, f, {
    cwe: ['CWE-427'], refs: [FUNCTION_DOCS],
    title: `security definer function ${name} has no fixed search_path`,
    description: trigger
      ? 'A security definer function runs with its owner\'s rights instead of the caller\'s. This one is a trigger (the database runs it by itself when a row is added, visitors cannot call it), so this does not block. A fixed search_path still keeps names inside it from being looked up in unexpected places.'
      : 'A security definer function runs with its owner\'s rights instead of the caller\'s, and visitors can call it. Without a fixed search_path, names inside it are looked up in places the caller can influence.',
    impact: 'Someone who can create objects in the database could make this function run their own code with the owner\'s rights.',
    fix: `${bad.map((x) => `alter function ${name}(${x.args}) set search_path = '';`).join('\n')}\n-- Then write every table, function and operator in the body with its schema (public.my_table).\n-- If visitors should not call it: revoke execute on function ${name}(${f.args}) from public, anon, authenticated;`,
    verify: `${APPLY} Call the function once to confirm it still works. ${RERUN}`,
  });
  return trigger ? { ...item, severity: 'medium' } : item;
}

const CHECKS_ROLE = (toks) => toks.some((x, i) => (W(x, 'auth') && P(toks[i + 1], '.') && toks[i + 2]?.v === 'role') || W(x, 'session_user') || W(x, 'current_user')
  || (W(x, 'current_setting') && toks[i + 2]?.k === 's' && /^(?:request\.|role$)/.test(toks[i + 2].v)));

/** What a function body does with tables: { auth: reads auth.*, writes: [{ verb, schema, name, columns }], reads: [names] }. */
function bodyAccess(toks) {
  const out = { auth: false, writes: [], reads: [] };
  for (let i = 0; i < toks.length; i++) {
    let j = -1;
    let verb = '';
    if (W(toks[i], 'delete') && W(toks[i + 1], 'from')) { verb = 'delete'; j = i + 2; }
    else if (W(toks[i], 'insert') && W(toks[i + 1], 'into')) { verb = 'insert'; j = i + 2; }
    else if (W(toks[i], 'update') && !W(toks[i - 1], 'for') && !W(toks[i - 1], 'do')) { verb = 'update'; j = i + 1; }
    else if ((W(toks[i], 'from') && !W(toks[i - 1], 'delete')) || W(toks[i], 'join')) { verb = 'read'; j = i + 1; }
    else continue;
    if (W(toks[j], 'only')) j++;
    const q = qname(toks, j);
    if (!q) continue;
    if (verb === 'read') {
      if (q.schema === 'auth' && q.name === 'users') out.auth = true;
      else out.reads.push(keyOf(q.schema, q.name));
    } else {
      const end = toks.findIndex((x, k) => k > i && (P(x, ';') || W(x, 'where')));
      const columns = verb === 'update' ? toks.slice(q.next, end === -1 ? toks.length : end).filter((x, k, a) => isName(x) && P(a[k + 1], '=')).map((x) => x.v) : [];
      out.writes.push({ verb, schema: q.schema, name: q.name, columns });
    }
  }
  return out;
}

/** A security definer function that visitors can call and that never looks at who is calling. */
function callerFinding(state, overloads, subject, exposed) {
  if (!exposed.has(overloads[0].schema)) return null;
  for (const f of overloads) {
    if (!f.definer || !f.exec.size || isTrigger(f)) continue;
    const toks = bodyTokens(f);
    if (refersToCaller(state, toks) || CHECKS_ROLE(toks)) continue;
    const { auth, writes, reads } = bodyAccess(toks);
    const params = (f.params ?? []).filter(Boolean);
    const takesInput = toks.some((t) => (isName(t) && params.includes(t.v)) || (t.k === 'n' && t.v.startsWith('$')));
    const returnsRows = /^(?:setof|table|json|jsonb|record)\b|auth \. users/.test(f.returns);
    const usersOut = auth && returnsRows;
    const harm = takesInput && writes.find((w) => w.verb === 'delete' || w.schema === 'auth' || w.columns.some((c) => SENSITIVE_COLUMNS.includes(snake(c))));
    const tableRead = returnsRows && reads.some((key) => state.tables.get(key)?.rls);
    if (!usersOut && !harm && !writes.length && !tableRead) continue;
    const name = qt(f.schema, f.name);
    const sure = usersOut || !!harm;
    const does = usersOut ? 'returns rows from auth.users, the table of every account' : harm ? `can ${harm.verb} rows of ${qt(harm.schema, harm.name)} that the caller chooses`
      : writes.length ? `writes to ${[...new Set(writes.map((w) => qt(w.schema, w.name)))].join(', ')}` : 'returns rows from a protected table';
    return finding(sure ? 'supabase-definer-no-caller-check' : 'supabase-definer-unverified', subject, f, {
      cwe: ['CWE-862'], refs: [FUNCTION_DOCS],
      title: sure ? `Anyone can call function ${name}, which ${does}` : `Could not verify: whether anyone should be able to call function ${name}`,
      description: `${name} is a security definer function: it runs with its owner's rights, so row level security does not apply inside it. It ${does}, and it never checks who is calling.`,
      impact: `Anyone who has the public (anon) key can call it through the API (supabase.rpc('${f.name}')) and use it on any row.`,
      fix: `If only your server should call it:\nrevoke execute on function ${name}(${f.args}) from public, anon, authenticated;\n-- Otherwise check the caller inside it, for example: if (select auth.uid()) is distinct from the_owner_id then raise exception 'not allowed'; end if;`,
      verify: `${APPLY} Call the function with the anon key and confirm it is refused. ${RERUN}`,
    });
  }
  return null;
}

/**
 * Returns { findings, subjects } for one state. publicTables holds lowercase names with or without schema. Subjects are
 * { id, file, state }.
 */
export function analyzeState(state, publicTables, { exposed = EXPOSED_SCHEMAS, orm = new Set() } = {}) {
  const findings = [];
  const subjects = new Map();
  const listed = (schema, name) => publicTables.has(name.toLowerCase()) || publicTables.has(`${schema}.${name}`.toLowerCase());
  const RANK = { safe: 0, unverified: 1, vulnerable: 2 };
  const subject = (id, file, value = 'safe') => {
    const old = subjects.get(id);
    if (!old) subjects.set(id, { id, file, state: value });
    else if (RANK[value] > RANK[old.state]) old.state = value;
  };
  const add = (f) => {
    if (!f) return;
    const value = f.unverified ? 'unverified' : f.severity === 'info' ? 'safe' : 'vulnerable';
    subject(f.subject, f.location.file, value);
    for (const s of f.also) subject(s.id, s.file, value);
    delete f.also;
    findings.push(f);
  };

  for (const [key, t] of state.tables) {
    const id = `table:${key}`;
    subject(id, t.file);
    if (!exposed.has(t.schema) || (!t.anonOpen && !t.authOpen)) continue;
    const status = rlsStatus(t);
    // a table of another schema is only reachable once the API roles are granted access to it
    const doubt = !EXPOSED_SCHEMAS.has(t.schema) && !state.grantedSchemas.has(t.schema) ? `the SQL never grants visitors access to schema ${t.schema}`
      : orm.has(t.file) ? 'VSG cannot tell whether these Drizzle or Prisma migrations are applied to the Supabase database' : null;
    if (status === 'disabled' && doubt) add(rlsDoubt(t, id, doubt));
    else if (status === 'disabled') add(rlsDisabled(t, id));
    else if (status === 'unknown') add(rlsUnverified(t, id));
  }
  for (const [key, t] of state.external) {
    subject(`table:${key}`, t.file);
    if (exposed.has(t.schema) && !t.rls) add(rlsDisabled(t, `table:${key}`));
  }

  const byTable = new Map();
  for (const p of state.policies) {
    subject(`policy:${p.schema}.${p.tableName}/${p.name}`, p.file);
    if (p.schema === 'storage' && p.tableName === 'objects') add(storagePolicyFinding(state, p, `policy:storage.objects/${p.name}`));
    else if (exposed.has(p.schema)) {
      if (!byTable.has(p.table)) byTable.set(p.table, []);
      byTable.get(p.table).push(p);
    }
  }
  // tables with policies, then tables that only get policies from SQL built at run time
  for (const key of new Set([...byTable.keys(), ...(state.dynamicPolicies.length ? state.tables.keys() : [])])) {
    const table = state.tables.get(key) ?? null;
    const policies = byTable.get(key) ?? [];
    const schema = table?.schema ?? policies[0]?.schema;
    if (!exposed.has(schema)) continue;
    // with row level security off the table is already open and policies change nothing
    if (table ? rlsStatus(table) === 'disabled' || (!table.anonOpen && !table.authOpen) : state.external.get(key)?.rls === false) continue;
    subject(`table:${key}`, table?.file ?? policies[0].file);
    policyFindings(state, key, policies, table, `table:${key}`, listed(schema, table?.name ?? policies[0].tableName)).forEach(add);
  }

  for (const [key, v] of state.views) {
    subject(`view:${key}`, v.file);
    add(viewFinding(state, v, `view:${key}`, exposed));
  }
  const functions = new Map();
  for (const f of state.functions.values()) {
    const key = keyOf(f.schema, f.name);
    if (!functions.has(key)) functions.set(key, []);
    functions.get(key).push(f);
  }
  for (const [key, overloads] of functions) {
    subject(`function:${key}`, overloads[0].file);
    add(definerFinding(overloads, `function:${key}`, exposed));
    add(callerFinding(state, overloads, `function:${key}`, exposed));
  }
  for (const b of state.buckets.values()) {
    const id = `bucket:${clean(b.id)}`;
    subject(id, b.file);
    add(bucketFinding(b, id));
  }
  return { findings, subjects: [...subjects.values()] };
}
