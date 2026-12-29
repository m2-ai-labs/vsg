// How serious is a handler or action that anyone can call? Shared by route-auth and server-action-auth.
//
// "No sign-in check was seen" is not enough to block: tracking addresses, embeds, checkouts and request forms are open on purpose.
// It blocks only with a second sign that strangers must not do this. Everything else is something to decide and to limit.
const PRIVILEGED = /^(?:admin|admins|superadmin|superuser|internal|staff|ops|backoffice|moderator|moderation|sudo|cron)$/;
const PRIVILEGED_NAME = /^(?:admin|admins|superadmin|superuser|staff|moderator)$/;

const wordsOf = (text) => String(text ?? '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).filter(Boolean);
const tableKey = (table) => String(table ?? '').toLowerCase().replace(/^public\./, '').replace(/[^a-z0-9]/g, '').replace(/s$/, '');

const ACCOUNTS = /(?:^|\.)auth\.admin\.(?:delete|update|generate)|^clerk(?:Client)?\.\w+\.(?:delete|update|ban|lock|revoke)/i;
const MONEY = /(?:^|\.)(?:refunds|transfers|payouts|charges)\.create$|(?:^|\.)subscriptions\.(?:update|cancel|del)$|(?:^|\.)paymentIntents\.(?:capture|confirm|cancel)$/;
const DELETES = /delete|remove|destroy|truncate|drop|^blob del$|^knex del$/i;
const deletes = (w) => (w.op !== 'kv' && w.op !== 'clerk' && DELETES.test(`${w.op}`)) || (['storage', 'firestore', 'raw', 'http'].includes(w.op) && DELETES.test(w.label));
const onlyAdds = (w) => w.op === 'insert' || w.op === 'mail';
const VALUE_NAME = /credit|balance|wallet/i;
const VALUE_FIELD = /^(?:is_?)?(?:paid|credits?|balance|plan|tier|role|admin|approved)$/i;
const RETIRED_FIELD = /^(?:is_?)?(?:cancell?ed|deleted|archived|disabled|banned|suspended|revoked)(?:_?at)?$/i;

/** The writes a stranger reaches for sure. */
export const reachable = (writes) => writes.filter((w) => w.certainty === 'sure' && w.st.level === 0 && !w.uses && !w.signup);

/** Words of a file path that could mark a privileged area, without the folders every project has. */
export const privilegedPlace = (file) => file.replace(/\.[^.\/]+$/, '').split('/').some((part) => PRIVILEGED.test(part.replace(/^\((.*)\)$/, '$1').toLowerCase()));
export const privilegedName = (name) => wordsOf(name).some((word) => PRIVILEGED_NAME.test(word));

/** The first fixed part of a route's address, after "api": the handlers that share it work on the same kind of thing. */
export function routeArea(file) {
  const parts = file.split('/');
  const root = parts.findIndex((p) => p === 'app' || p === 'pages');
  const rest = parts.slice(root + 1, -1).concat(parts.at(-1).startsWith('route.') ? [] : [parts.at(-1).replace(/\.[^.]+$/, '')])
    .filter((p) => !/^\(.*\)$|^@/.test(p));
  const first = rest.filter((p) => !p.startsWith('['))[rest[0] === 'api' ? 1 : 0];
  return `${parts.slice(0, root + 1).join('/')}/${first ?? ''}`;
}

/**
 * What the handlers of one check protect. entries: [{ area, checks, open, writes }], where checks says the handler tests who is calling
 * and open says a stranger reaches its change.
 */
export function protection(entries) {
  const tables = new Set();
  const areas = new Map();
  for (const e of entries) {
    for (const w of e.writes) if ((w.st.level === 2 || e.guarded) && w.table) tables.add(tableKey(w.table));
    const tally = areas.get(e.area) ?? { checks: 0, open: 0 };
    if (e.checks) tally.checks += 1;
    else if (e.open) tally.open += 1;
    areas.set(e.area, tally);
  }
  return { tables, areas };
}

/**
 * The second sign that makes an open change block, as a sentence, or null. entry: { area, writes, privileged, looked, name }.
 * known: what protection() found in the project.
 */
export function strongSignal(entry, known) {
  const open = reachable(entry.writes);
  if (!open.length) return null;
  if (entry.privileged) return 'Its path or name marks it as something only your own people or systems should use.';
  if (open.some((w) => ACCOUNTS.test(w.label) || w.grantsRole)) return 'It manages user accounts, or sets what a user is allowed to do.';
  if (open.some((w) => MONEY.test(w.label) || w.charges)) return 'It moves money: it charges, refunds, pays out or cancels.';
  const changes = open.filter((w) => !onlyAdds(w) && !w.stampOnly && !w.byToken);
  if (entry.looked && changes.some((w) => !/^stripe\./.test(w.label))) return 'It asks who is signed in and then changes data whatever the answer is, so the check that was meant is not there.';
  if (changes.some((w) => VALUE_NAME.test(w.label) || w.fields?.some((f) => VALUE_FIELD.test(f)))) return 'It sets what somebody has paid for, holds or is allowed to do.';
  if (changes.some((w) => w.fields?.some((f) => RETIRED_FIELD.test(f)))) return 'It cancels, archives or switches off records.';
  if (changes.some((w) => w.wholesale)) return 'It overwrites a record with whatever fields the caller sends.';
  if (/invit/i.test(`${entry.name} ${open.map((w) => w.table ?? '').join(' ')}`) && open.some((w) => w.op === 'mail' && !w.fixed && !w.byToken)) return 'It sends invitations to an address the caller chooses.';
  if (changes.some((w) => w.byId && w.skipsRules)) return 'It changes a record chosen by an id from the request, with a key that skips your database\'s access rules.';
  if (open.some((w) => w.relay)) return 'It sends a message whose address and words the caller chooses, so anyone can send mail in your name.';
  if (open.some((w) => deletes(w) && !w.byToken)) return 'It deletes records, and asks for no key, token or sign-in of any kind.';
  if (open.some((w) => !onlyAdds(w) && w.byId && !w.byToken && !w.stampOnly && w.table && known.tables.has(tableKey(w.table)))) {
    return 'It changes a record chosen by an id from the request, in a table that other parts of your app only change after checking who is calling.';
  }
  const area = known.areas.get(entry.area);
  // the handler itself is one of the open ones, and is not counted as a neighbour that checks
  const others = (area?.checks ?? 0) - (entry.checks ? 1 : 0);
  if (open.some((w) => !onlyAdds(w) && !w.byToken && !w.stampOnly) && others > 0 && others >= area.open) return 'The other handlers beside it check who is calling, and this one does not.';
  return null;
}

/** The repair for something that may be meant to be open. Never "ask for a sign-in". */
export const DECIDE = 'First decide whether this has to work for somebody who is not signed in. If it does, keep it open and limit it: allow only a few calls per address and per target in a given time, '
  + 'ask for proof that a person is there (such as a captcha the server checks) where a robot could do harm, or require a signed or one-time token. '
  + 'If there is a limit already, check that the caller cannot start it again by changing what it is counted by. '
  + 'Then check that any id it acts on cannot be guessed, or belongs to the caller.';

/**
 * The repair when it blocks. Sign-in is one answer of several: the people who use it may have no account (a buyer following a link, a
 * visitor). signedIn: how to check a signed-in caller with the library this project uses.
 */
export const whoMayCall = (signedIn) => 'First decide who may call it. '
  + `If only signed-in users: check the caller on the server, and that the record belongs to them. ${signedIn} `
  + 'If people without an account must use it on one record of theirs (someone following a link, say), do not ask them to sign in: require an unguessable token tied to that record, or a signed link, in place of the id. '
  + 'If anyone at all may use it (a contact form, a sign-up), keep it open and write only the fields you expect. '
  + 'If only another system or a scheduled job calls it, require a secret or a signature that it sends, and compare it with a server environment variable. '
  + 'In every case refuse when the check fails, and limit how many attempts are allowed.';
export const VERIFY_CALLER = 'Send the same request without signing in, and without any token or secret you now require: it must be refused and change nothing. '
  + 'Then try it on a record that is not yours: that must be refused too. Run VSG again.';

/**
 * The title of one VSG could not settle. Only a High finding says that data is changed without a check: below that, what is true is that
 * it works, or may work, for anyone. onPurpose: what it does, or its name, says it is meant for people who are not signed in.
 */
export const unsettledTitle = (where, onPurpose) => (onPurpose
  ? `Could not verify: ${where} works for anyone: check that is meant, and that it is limited.`
  : `Could not verify: ${where} may work for anyone: check who can use it.`);

/** Open to anyone, with no second sign that it must not be. `where` names it at the start of a sentence. */
export const openFinding = ({ where, reached, file, line, ...it }) => ({
  category: 'code', severity: 'medium', confidence: 'medium', cwe: ['CWE-862'], tool: 'vsg', location: { file, line }, ...it,
  title: `${where} works for anyone: check that is meant, and that it is limited.`,
  description: `It ${reached}, and VSG saw no check of who is calling before that. Many addresses are open on purpose (tracking, embeds, checkouts, request forms), and nothing VSG saw says this one must not be. A server action or route handler can be called by anyone on the internet.`,
  impact: 'If nothing limits it, one person can call it thousands of times. If it acts on an id that can be guessed, they can reach records that are not theirs.',
  fix: `${DECIDE} The code is in ${file}.`,
  verify: 'If it is meant to be open, sign out and use it once: it must still work, and many calls in a row must start to be refused. If it is not, the same call must now be refused. Then run VSG again.',
});

/** The reasons that mean "something that may well be a guard is there, and VSG cannot read whom it lets through". Those are named in the check's note and are not findings. */
export const COULD_NOT_TELL = new Set(['wrapper', 'unknown', 'compare', 'token', 'middleware', 'untraced', 'rpc-auth']);

const MAX_NAMED = 10;
/** The coverage note for those: said in the check's result, without lowering its coverage or changing the verdict. */
export function couldNotTell(names, what) {
  if (!names.length) return '';
  const list = [...names].sort();
  return `guarded, not traced: ${list.length === 1 ? `this ${what}` : `these ${list.length} ${what}s`}: ${list.slice(0, MAX_NAMED).join(', ')}${list.length > MAX_NAMED ? `, and ${list.length - MAX_NAMED} more` : ''}`;
}
