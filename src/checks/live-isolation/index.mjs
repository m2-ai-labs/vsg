// live-isolation (docs/live-contract.md, section 5): can account B, or a visitor who is not signed in, read something that belongs to
// account A? Sends only through the live session, which never returns a response body to this file.
//
// The content decides. First A's answer has to be shown to be A's own (it is not what a visitor or a made-up address gets, and it holds
// something distinctive). Then every other answer, whatever its status or format, is searched for those values. A refusal of account B
// only counts once B has been shown able to read something of its own.
import crypto from 'node:crypto';
import { loadAcceptances } from '../../core/accept.mjs';
import { addressId, showsRecordOf, shownToBeOwners } from './shows.mjs';
import { siblingOf } from './sibling.mjs';
import { earlierRun } from '../../live/earlier.mjs';
import { anotherOwnersRecord, kindOf } from '../../live/record.mjs';
import { retestSentence } from '../../live/retest.mjs';
import { looksLikeItChangesSomething, sealFinding } from '../../live/resources.mjs';
import { MAX_REQUESTS } from '../../live/session.mjs';

export const id = 'live-isolation';
export const title = 'Live site: can another account or a visitor read your data';
export const modes = ['url', 'release'];
export const requiredIn = [];
export const requiredIfApplied = true; // required once an active run has test accounts
export const phase = 1; // after the passive checks
export const timeoutSec = 900; // longer than the session's own 10 minute limit, so that limit is the one that stops it

const NOT_SHOWN = 'An earlier run found a leak at this address. This run could not show that what account A got here is account A\'s own record, so it is not counted as fixed. Check that account A still has this record, or check the address by hand.';
const HOW_ACCOUNTS = 'Create two test accounts in your app and set VSG_ACCOUNT_A_COOKIE and VSG_ACCOUNT_B_COOKIE (or VSG_ACCOUNT_A_AUTHORIZATION and VSG_ACCOUNT_B_AUTHORIZATION). See docs/live.md.';

export function applies(ctx) {
  const active = ctx.live?.active;
  if (!active) return { applies: false, reason: 'The cross-account test was not run. It needs a proven site: vsg release --url <url> --active.' };
  if (!active.hasAccount('A') && !active.hasAccount('B')) return { applies: false, code: 'no-test-accounts', reason: `The cross-account test was not run: no test accounts were provided. ${HOW_ACCOUNTS}` };
  return true;
}

const ok = (s) => s.status >= 200 && s.status < 300;
const BUSY = new Set([429, 502, 503, 504]); // the question was not answered: neither a refusal nor the data
const busyWords = (s) => (s.status === 429 ? 'the site asked VSG to slow down (HTTP 429)' : `the site was not available (HTTP ${s.status})`);
const describe = (s) => {
  const fields = !s.fields ? '' : s.fields.list ? ', a JSON list' : `, JSON fields: ${s.fields.names.join(', ') || 'none shown'}${s.fields.withheld ? ` (${s.fields.withheld} more not shown)` : ''}`;
  return `HTTP ${s.status}, ${s.type}, ${s.truncated ? 'over 1 MiB' : `${s.length} bytes`}${fields}`;
};
const answer = (s) => (s?.error ? `no answer (${s.error})` : `${describe(s)}${s.hops ? ` after ${s.hops} redirect(s)` : ''}${s.unfollowed ? `, ${s.unfollowed} that was not followed` : ''}`);
const signInPage = (s) => s.signIn || s.signInForm || s.challenge;
/** The redirects in front of an answer carried these of the values (in a Location, a header or a body). */
const holdsAll = (s, list) => {
  const values = [...list]; // an iterator can be read only once
  return [...new Set([s.record, ...(s.earlier ?? [])].flatMap((r) => r.holds(values)))];
};
const unread = (s) => `could not verify: the answer was ${s.unfollowed}`;
/** What was seen instead of the data, without saying why. */
const seen = (s) => (s.challenge ? `HTTP ${s.status} and a challenge page` : !ok(s) ? `HTTP ${s.status}` : signInPage(s) ? `HTTP ${s.status} and a sign-in page` : 'an answer without the data it showed before');
const signedIn = (s) => !s.error && ok(s) && !signInPage(s);
const RECHECK_AFTER = 5; // refusals of account B in a row before the sign-ins are checked again
const HOW_SESSION = 'Add "sessionCheck": "/api/me" to vsg.live.json, using an address that any signed-in account can read and a visitor cannot.';
const HOW_OWN = 'Add "own": { "B": "/api/invoices/inv_456" } to vsg.live.json, using an address that holds account B\'s own data and that nobody else should read.';

const WHO = {
  B: { ruleId: 'live-cross-account-read', severity: 'high', name: 'account B', Name: 'Account B', title: 'A second account can read something that belongs to account A', cwe: 'CWE-639',
    impact: 'Any signed-up user can read other customers\' data by asking for its address.', fix: 'In the code that answers this address, check that the signed-in user owns the record before returning it (or filter the database query by the user\'s id, or add a row level security policy). Answer 404 or 403 when they do not own it.' },
  anon: { ruleId: 'live-anonymous-read', severity: 'critical', name: 'a visitor who is not signed in', Name: 'A visitor who is not signed in', title: 'Anyone on the internet can read something that belongs to account A', cwe: 'CWE-862',
    impact: 'No account is needed: anyone who has or guesses the address can read it.', fix: 'Require a signed-in user in the code that answers this address, then check that the user owns the record before returning it. Also make sure no cache serves one user\'s answer to another.' },
};
const VERIFY_BY_HAND = 'Check it by hand. A later run can only settle this when VSG can decide what the address answers.';
const SAME_COMPANY = 'If your two test accounts belong to the same company or team, shared details will look like a leak. Use accounts in different organisations, or add an "own" address for B that shows them.';
const NOTHING = 'Nothing here identifies account A';
const OWN_ADDRESS = 'List an address that returns something only account A has, such as one of its invoices.';

const sentence = (text) => String(text).trim().replace(/[.\s]+$/, '');

/**
 * A's distinctive values when its answer can hold A's own data, or the reason it cannot. What a visitor gets at this address does
 * not count against them: the builder listed it as private to A, so a visitor with the same values is a leak.
 */
function ownValues(r, control, ownIds) {
  const { a, anon } = r;
  if (a.error) return { why: `Account A got ${answer(a)}.`, noAnswer: true };
  if (a.unfollowed) return { why: `${NOTHING}: account A got ${a.unfollowed}, which VSG does not follow.`, noAnswer: true };
  if (!ok(a) || a.signIn) return { why: `Account A itself got ${describe(a)}, so VSG cannot tell what a leak would look like. ${a.signIn ? 'It was sent to a sign-in page, so its sign-in may have ended. ' : ''}Check that the address is right and that account A's sign-in is still valid.` };
  if (a.record.blank) return { why: `${NOTHING}: its answer is empty. ${OWN_ADDRESS}` };
  if (a.truncated) return { why: 'The answer is larger than 1 MiB, so VSG cannot compare it.' };
  if (control.error) return { why: 'VSG could not read its control address, so it cannot rule out a page that looks the same for everyone.', noAnswer: true };
  if (a.challenge) return { why: `${NOTHING}: the site answered account A with a challenge page instead of the data.` };
  const signInWords = `${NOTHING}: account A was shown a sign-in page instead of the data. Sign in again, copy the new value and rerun.`;
  if (a.signInForm && !anon.error && anon.signInForm) return { why: signInWords };
  const all = a.record.values();
  if (a.hash === control.hash || (all.size > 0 && control.record.holds(all.keys()).length === all.size)) {
    return { why: a.signInForm ? signInWords : `${NOTHING}: this address answers the same as a made-up address, so it is probably a page shell and the data arrives from somewhere else. List the API address that returns the data.` };
  }
  const values = new Map([...all].filter(([v]) => !control.record.has(v) && !(!anon.error && anon.signInForm && anon.record.has(v))));
  // a long number that is one of A's ids, as the builder's own addresses give it, names A's record
  for (const v of values.keys()) if (/^\d{6,}$/.test(v) && ownIds.has(v)) values.set(v, { identifying: true });
  if (!values.size) return { why: a.signInForm ? signInWords : `${NOTHING} (an empty list, default settings or a page with no data of its own). ${OWN_ADDRESS}` };
  return { values };
}

/** True when an answer carries a record's values: enough of them, one identifying. */
const carries = (s, values) => {
  const found = s.record.holds(values.keys());
  return found.length >= 2 && found.some((v) => values.get(v).identifying);
};

/**
 * A value that others get elsewhere is not A's alone (a shared support address, a status word): takes it out of each result's values.
 * The sources are account B's own answer and what a visitor gets at any other address.  * A visitor's answer that itself holds A's
 * data is no evidence of that: it names A's id or email, holds every value of a record, or is a listed address leaking to the
 * visitor. B's own answer counts unless it holds every value of one of A's records: two test accounts may well share a detail.
 * When it names A's id or email, `r.accounts` keeps what is needed to say so (see `sharedAccounts`).
 */
/**
 * Tells whether an answer holds A's data and so is no evidence of what is shared: it names A's id or email, or holds every value of
 * one of A's records.
 */
const identitiesOf = (r) => [...r.a.record.identity().values()].flatMap((set) => [...set]).filter((v) => v.length >= 8 || (v.length >= 4 && /[\d@]/.test(v)));
const wholeRecord = (known, s) => known.some((r) => r.mine.values.size >= 2 && holdsAll(s, r.mine.values.keys()).length === r.mine.values.size);
function dataTest(known) {
  const identities = known.flatMap(identitiesOf);
  return (s) => identities.some((v) => s.record.has(v)) || wholeRecord(known, s);
}

/** The kinds of A's id and email that B's own answer holds too, or null when it holds neither. Never the values. */
function sharedAccounts(known, own) {
  const ids = [...new Set(known.flatMap(identitiesOf))].filter((v) => own.record.has(v));
  // an answer that is not JSON names no fields, so there any email address of A's answer counts as A's email
  const emails = known.filter((r) => !identitiesOf(r).length).flatMap((r) => [...r.mine.values.keys()]).filter((v) => kindOf(v) === 'an email address' && own.record.has(v));
  const kinds = [...new Set([...ids.map((v) => (kindOf(v) === 'an email address' ? 'an email address' : 'an id')), ...emails.map(kindOf)])];
  return kinds.length ? kinds : null;
}
const SAME_TEAM = "If account A invited account B, or both belong to the same team, B's own pages will show A's details. Use two accounts that have nothing to do with each other.";
const accountsShare = (kinds) => `The two test accounts share details (${kinds.join(' and ')}), so VSG cannot tell a leak from shared data. Use test accounts with separate data.`;

/**
 * What the answer to a sibling address (a made-up id) says about a result: { furniture: values that are the route's standard text }
 * or { record: true } when the made-up id returned A's record. An answer of another owner's record is neither.
 */
function readSibling(r, s, holdsData) {
  const found = s.record.holds(r.mine.values.keys());
  const other = anotherOwnersRecord(r.a.record, s.record);
  // the same fields as A's JSON answer is a record, not a page's standard text, even with A's id and email masked
  const shaped = ok(s) && !other && found.length >= 2 && r.a.fields?.names?.length && String(s.fields?.names) === String(r.a.fields.names);
  if (holdsData(s) || shaped) return { record: !other && carries(s, r.mine.values) };
  return { furniture: found };
}

/** A's records as showsRecordOf reads them, without the values that anyone is given elsewhere. */
function recordsOfA(known, accountIds, isPublic) {
  return known.map((r) => {
    const asked = addressId(r.path, r.id);
    const ids = new Set([...r.a.record.ownIds(), ...accountIds, ...(asked ? [asked] : [])]);
    return { values: new Map([...r.mine.values].filter(([v]) => !isPublic(v))), ids };
  });
}

/** 'leak', 'unsure' or null for one answer against several records. */
function showsAny(s, owners) {
  const found = owners.map((o) => showsRecordOf(s.record, o));
  return found.includes('leak') ? 'leak' : found.includes('unsure') ? 'unsure' : null;
}

/**
 * Removes from A's values what others are given too, after judging the answers at the "own" addresses: one of those that shows a
 * record of A's is never used to remove anything. `ownAnswers` is a list of { s } and gets `shows` set on each.
 */
function dropShared(results, extra, own, ownAnswers, accountIds) {
  const known = results.filter((r) => r.mine.values);
  const holdsData = dataTest(known);
  const usable = (s) => s && !s.error && !holdsData(s);
  const elsewhere = results.filter((r) => usable(r.anon) && !(r.mine.values && (r.anon.hash === r.a.hash || carries(r.anon, r.mine.values))));
  const atOwn = new Set(ownAnswers.map((o) => o.s));
  const given = [...extra.filter((s) => !atOwn.has(s) && usable(s)), ...elsewhere.map((o) => o.anon)];
  const owners = recordsOfA(known, accountIds, (v) => given.some((s) => s.record.has(v)));
  for (const o of ownAnswers) o.shows = showsAny(o.s, owners);
  const showing = new Set(ownAnswers.filter((o) => o.shows).map((o) => o.s));
  extra = extra.filter((s) => !showing.has(s));
  if (showing.has(own)) own = null;
  const ownCounts = own && !wholeRecord(known, own);
  const kinds = ownCounts ? sharedAccounts(known, own) : null;
  const always = [...extra.filter((s) => s !== own && usable(s)), ...(ownCounts ? [own] : [])];
  for (const r of known) {
    const sources = [...always, ...elsewhere.filter((o) => o !== r).map((o) => o.anon)];
    // what the values would be had B's own answer not been used
    if (kinds) r.accounts = { kinds, values: new Map([...r.mine.values].filter(([v]) => !sources.some((s) => s !== own && s.record.has(v)))) };
    r.shared = new Map([...r.mine.values].filter(([v]) => sources.some((s) => s.record.has(v))));
  }
  for (const r of known) r.mine = { values: new Map([...r.mine.values].filter(([v]) => !r.shared.has(v))), shared: r.shared.size };
}

/**
 * Why a leak that only the made-up address's answer would take away stays "could not verify": a sibling answer can lower a finding,
 * never clear it. Standard text and a record handed out for any id look the same from outside.
 */
function sameForAnyRecord(removed) {
  const kinds = [...new Set(removed.map(kindOf))];
  const list = kinds.length > 1 ? `${kinds.slice(0, -1).join(', ')} and ${kinds.at(-1)}` : kinds[0];
  return `This address shows the same details of account A whatever record is asked for (${list}). If they are your site's own standard text (a company name, a support address), record that you checked by hand; if they belong to account A, it is a leak.`;
}

/** What one answer (the visitor's or account B's) means: { outcome: 'leak' | 'refused' | 'unsure', why, same, count }. */
function judge(a, s, values, who) {
  const { Name } = WHO[who];
  if (s.error) return { outcome: 'unsure', why: `${Name} got ${answer(s)}.`, noAnswer: true };
  const found = holdsAll(s, values.keys());
  const same = !s.truncated && s.hash === a.hash;
  const enough = values.size >= 2;
  // two of A's values, one of which names A; or A's very answer, when something in it names A
  const names = (list) => list.some((v) => values.get(v).identifying);
  // only names among what names A: a shared company or team looks like this
  const onlyNames = (list) => list.filter((v) => values.get(v).identifying).every((v) => values.get(v).name);
  if (enough && ((same && names([...values.keys()])) || (found.length >= 2 && names(found)))) {
    if (!same && ok(s) && anotherOwnersRecord(a.record, s.record)) return { outcome: 'unsure', why: `${Name} got what looks like its own record of the same kind, which shares ${found.length} value(s) with account A's. Check by hand that nothing of account A's is in it.` };
    return { outcome: 'leak', same, count: found.length, onlyNames: onlyNames(same ? [...values.keys()] : found) };
  }
  if (same || found.length) return { outcome: 'unsure', why: `${Name} got an answer holding ${found.length} of account A's ${values.size} distinctive value(s), which is not enough to say whether it is account A's data.` };
  if (s.unfollowed) return { outcome: 'unsure', why: `${Name}: ${unread(s)}.` };
  if (s.challenge) return { outcome: 'unsure', why: `${Name} got a challenge page instead of an answer.`, noAnswer: true };
  if (s.truncated) return { outcome: 'unsure', why: `${Name} got an answer larger than 1 MiB, so VSG cannot search all of it.` };
  if (BUSY.has(s.status)) return { outcome: 'unsure', why: `${Name} got no answer to the question: ${busyWords(s)}. Wait a few minutes and run again.` };
  // s.signIn is only set when a redirect led to a sign-in page
  if (!ok(s) || s.record.blank || s.signIn) return { outcome: 'refused' };
  if (!enough) return { outcome: 'unsure', why: `${Name} got a successful answer, and account A's answer has too little that is distinctive to tell whether any of it is account A's.` };
  return { outcome: 'refused' };
}

export async function run(ctx) {
  const session = ctx.live;
  const active = session?.active;
  if (!active) return { status: 'not_run', reason: 'This was not an active run.' };
  // the reason goes into the "Active tests" part too, so that the part is there when the test did not run
  const didNotRun = (reason) => ({ status: 'not_run', reason, evidence: { 'summary.json': { resources: [], notRun: [], didNotRun: reason } } });
  if (!active.hasAccount('A') || !active.hasAccount('B')) return didNotRun(`Only one test account was provided, so the cross-account test did not run. ${HOW_ACCOUNTS}`);
  if (active.sameAccounts) return didNotRun('Account A and account B were given the same sign-in, so the test would prove nothing. Sign in as a second account and copy its value.');
  const list = active.resources;
  if (!list?.items.length) {
    const left = list?.skipped.length ? ` ${list.skipped.length} listed address(es) were left out: ${list.skipped[0].why}.` : '';
    return didNotRun(`No address to test. List things that belong to account A in vsg.live.json, for example { "resources": [ { "url": "/api/invoices/inv_123" } ] }, or pass --resources <file>.${left}`);
  }

  const ask = async (who, path) => {
    try { return await active.request({ who, path }); } catch (e) {
      if (e.kind === 'cap' || e.kind === 'time') throw e;
      return { error: active.scrub(e.message) };
    }
  };
  let control = null; // one made-up address shows what the site answers for anything, such as a page shell that is the same for everyone
  const controlAnswer = async () => (control ??= await ask('B', `/vsg-control-${crypto.randomBytes(8).toString('hex')}`));

  const check = list.sessionCheck;
  const own = list.own ?? {};
  const stop = (why) => didNotRun(`The cross-account test did not run: ${why}`);
  // addresses that show a sign-in still works: asked again after refusals and at the end. `expect` are values the answer must still hold.
  const alive = [];
  const others = []; // answers beside the listed ones that show what is not A's alone
  let ownAnswer = null; // what account B got at its own address
  const ownAnswers = []; // { who, at, s }: every answer at an "own" address that someone else than its owner may have to be judged for
  let bAtOwn = null; // { at, s, values }: account B's signed-in answer at its own address, with the values that are not everyone's
  const sessionIds = { A: new Set(), B: new Set() }; // the ids and emails the sign-in check gives for each account
  let ownARecord = null; // account A's own address as one more of A's records
  let ownB = null; // why account B has not been shown to read anything of its own; null once it has
  try {
    if (check) {
      const { path, label } = check;
      const [a, b, visitor] = [await ask('A', path), await ask('B', path), await ask('anon', path)];
      if (visitor.error) return stop(`the sessionCheck address GET ${label} gave a visitor no answer (${visitor.error}).`);
      if (visitor.unfollowed) return stop(`at the sessionCheck address GET ${label} a visitor got ${visitor.unfollowed}, so VSG cannot tell that it needs a sign-in.`);
      const busy = [a, b, visitor].find((s) => !s.error && BUSY.has(s.status));
      if (busy) return stop(`${busyWords(busy)} at the sessionCheck address GET ${label}. Wait a few minutes and run again.`);
      if (ok(visitor) && !signInPage(visitor)) return stop(`the sessionCheck address GET ${label} can be read without signing in, so it proves nothing. Use an address that only signed-in accounts can read.`);
      const dead = [['A', a], ['B', b]].filter(([, s]) => !signedIn(s));
      const challenged = dead.find(([, s]) => s.challenge);
      if (challenged) return stop(`the site answered account ${challenged[0]} with a challenge page instead of the data at GET ${label}. A firewall or bot check may be stopping VSG's requests: allow them, or try later.`);
      if (dead.length) return stop(`${dead.map(([who, s]) => `the sign-in for account ${who} is not working (GET ${label} answered ${s.error ? 'nothing' : `HTTP ${s.status}`})`).join(' and ')}. The cookie or token has probably expired: sign in again and copy the new value.`);
      alive.push({ who: 'A', path }, { who: 'B', path });
      others.push(visitor);
      sessionIds.A = a.record.ownIds();
      sessionIds.B = b.record.ownIds();
      if (own.B?.path === path) ownAnswers.push({ who: 'B', at: own.B, s: b });
    }
    if (own.A) {
      const s = await ask('A', own.A.path);
      const expect = signedIn(s) ? [...s.record.values().keys()] : [];
      if (!expect.length) return stop(`account A's "own" address GET ${own.A.label} did not show data of account A (${answer(s)}). Sign in again, or use an address that holds account A's data.`);
      alive.push({ who: 'A', path: own.A.path, expect });
      const [visitor, made] = [await ask('anon', own.A.path), await controlAnswer()];
      const values = new Map([...s.record.values()].filter(([v]) => made.error || !made.record.has(v)));
      ownARecord = { path: own.A.path, id: null, a: s, mine: { values } };
      if (!visitor.error && ok(visitor) && !signInPage(visitor)) ownAnswers.push({ who: 'anon', at: own.A, s: visitor });
    }
    if (!own.B) ownB = 'there is no "own" address for account B';
    else if (check && own.B.path === check.path) ownB = 'the "own" address for account B is the sessionCheck address, which shows that a sign-in answers, not that account B can read data';
    else {
      const [s, visitor, made] = [await ask('B', own.B.path), await ask('anon', own.B.path), await controlAnswer()];
      const where = `account B's own address GET ${own.B.label}`;
      const values = signedIn(s) ? [...s.record.values().keys()].filter((v) => (made.error || !made.record.has(v)) && (visitor.error || !visitor.record.has(v))) : [];
      if (s.error) ownB = `${where} gave no answer`;
      else if (!ok(s) || signInPage(s)) ownB = `${where} answered ${!ok(s) ? `HTTP ${s.status}` : 'with a sign-in page'}`;
      else if (visitor.error) ownB = `${where} could not be compared with what a visitor gets`;
      else if (ok(visitor) && visitor.hash === s.hash) ownB = `${where} can be read without signing in`;
      else if (!values.length) ownB = `${where} holds nothing that identifies account B`;
      else { alive.push({ who: 'B', path: own.B.path, expect: values }); others.push(s); ownAnswer = s; }
      if (!visitor.error) others.push(visitor);
      // what B and a visitor get there is judged record by record, whatever was concluded above
      if (signedIn(s)) {
        const mine = new Map([...s.record.values()].filter(([v]) => made.error || !made.record.has(v)));
        ownAnswers.push({ who: 'B', at: own.B, s });
        bAtOwn = { at: own.B, s, values: mine };
        if (!visitor.error && ok(visitor) && !signInPage(visitor)) ownAnswers.push({ who: 'anon', at: own.B, s: visitor });
      }
    }
  } catch (e) { return didNotRun(`No address was tested: ${sentence(e.message)}.`); }

  const ownIds = new Set([...list.items.map((i) => i.path), own.A?.path ?? ''].flatMap((p) => p.match(/\d{6,}/g) ?? []));
  const results = [];
  const untested = [...list.skipped];
  let stopped = null;
  let lost = null; // what a sign-in check was answered with when it was asked again and did not show the data
  let unchecked = null; // why the sign-ins could not be asked for again
  let sinceGood = []; // judged since the sign-ins were last shown to work
  let refusals = 0; // refusals of account B in a row
  const probe = async ({ who, path, expect }) => {
    let s;
    try { s = await ask(who, path); } catch (e) { return { unknown: sentence(e.message) }; }
    if (s.error) return { unknown: s.error };
    if (BUSY.has(s.status)) return { unknown: busyWords(s) };
    return signedIn(s) && (!expect || s.record.holds(expect).length > 0) ? {} : { lost: `the site answered account ${who}'s check with ${seen(s)}` };
  };
  const recheck = async () => {
    refusals = 0;
    let unknown = null;
    if (!lost) {
      for (const p of alive) {
        const r = await probe(p);
        if (r.lost) { lost = r.lost; break; }
        unknown ??= r.unknown ?? null;
      }
    }
    if (lost) { for (const r of sinceGood) r.lost = true; sinceGood = []; }
    else if (!unknown) sinceGood = [];
    unchecked = unknown;
  };
  for (const [index, item] of list.items.entries()) {
    try {
      const a = await ask('A', item.path);
      const result = { ...item, a };
      if (!a.error && ok(a) && !a.record.blank) {
        await controlAnswer();
        result.anon = await ask('anon', item.path);
        result.B = await ask('B', item.path);
      }
      result.mine = ownValues(result, control, ownIds);
      // a first reading, for counting refusals: the verdict is given when every address has been asked
      const first = result.mine.values ? judge(a, result.B, result.mine.values, 'B') : null;
      results.push(result);
      sinceGood.push(result);
      if (alive.length && first) {
        refusals = first.outcome === 'refused' ? refusals + 1 : 0;
        if (refusals >= RECHECK_AFTER) await recheck();
      }
    } catch (e) {
      stopped = sentence(e.message);
      for (const rest of list.items.slice(index)) untested.push({ label: rest.label, why: stopped });
      break;
    }
  }
  if (!results.length) return didNotRun(`No address was tested: ${stopped ?? 'nothing was sent'}.`);
  // account A's records include what A's own address shows
  const extraRecords = ownARecord?.mine.values.size ? [ownARecord] : [];
  dropShared([...results, ...extraRecords], others, ownAnswer, ownAnswers, sessionIds.A);
  // a visitor who is given account B's records at B's own address is a leak too
  const visitorAtB = bAtOwn && ownAnswers.find((o) => o.who === 'anon' && o.at === bAtOwn.at);
  if (visitorAtB) {
    const ids = new Set([...bAtOwn.s.record.ownIds(), ...sessionIds.B]);
    if (showsRecordOf(visitorAtB.s.record, { values: bAtOwn.values, ids }) === 'leak') visitorAtB.showsB = true;
  }
  // each address again with a made-up id, while there is room for it and for the last sign-in check
  const holdsData = dataTest(results.filter((r) => r.mine.values));
  let siblingRequests = 0;
  const sibling = async (who, r) => {
    const path = siblingOf(r.path, r.id);
    if (!path || (!r.confirmed && looksLikeItChangesSomething(path)) || session.used + alive.length >= MAX_REQUESTS) return null;
    try {
      const s = await ask(who, path);
      siblingRequests++;
      return s.error || s.truncated || s.challenge || BUSY.has(s.status) ? null : readSibling(r, s, holdsData);
    } catch { return null; } // the request cap or the time limit: the address is judged without it
  };
  for (const r of results) {
    if (!r.mine.values?.size) continue;
    r.sibling = { B: await sibling('B', r) };
    if (judge(r.a, r.anon, r.mine.values, 'anon').outcome === 'leak') r.sibling.anon = await sibling('anon', r);
  }
  if (alive.length && sinceGood.length) await recheck();
  if (!lost && unchecked) for (const r of sinceGood) r.unchecked = unchecked;

  for (const r of results) {
    const { mine } = r;
    r.why = mine.why ?? (mine.values.size ? null : `${NOTHING}: what its answer holds is also in account B's own data or in what a visitor gets elsewhere. ${OWN_ADDRESS}`);
    if (r.accounts && !mine.values?.size) r.why = accountsShare(r.accounts.kinds);
    r.noAnswer = mine.noAnswer ? 1 : 0;
    r.distinct = mine.values?.size ?? 0;
    r.verdicts = {};
    if (!mine.values?.size) continue;
    for (const who of ['anon', 'B']) {
      const furniture = new Set(r.sibling?.[who]?.furniture ?? []);
      const values = new Map([...mine.values].filter(([v]) => !furniture.has(v)));
      r.verdicts[who] = judge(r.a, r[who], values, who);
      if (furniture.size && r.verdicts[who].outcome !== 'leak' && judge(r.a, r[who], mine.values, who).outcome === 'leak') {
        r.verdicts[who] = { outcome: 'unsure', why: sameForAnyRecord(r[who].record.holds(furniture)) };
      }
      // the made-up id got A's record: the address hands it out whatever is asked for
      if (r.sibling?.[who]?.record) r.verdicts[who] = { ...(r.verdicts[who].outcome === 'leak' ? r.verdicts[who] : { outcome: 'leak', count: values.size }), anyId: true };
      // a leak only through values the accounts share: neither a leak nor safe
      if (r.accounts && r.verdicts[who].outcome !== 'leak' && judge(r.a, r[who], r.accounts.values, who).outcome === 'leak') {
        r.verdicts[who] = { outcome: 'unsure', why: accountsShare(r.accounts.kinds) };
      }
      if (r.verdicts[who].noAnswer) r.noAnswer++;
    }
  }

  const ownPlaces = [own.A, own.B].filter(Boolean);
  const earlier = earlierRun(ctx, id, [session.origin, ...[...results, ...ownPlaces].map((r) => `${session.origin}${r.label}`)]);
  const hidden = [...list.hidden, ...(own.hidden ?? [])].map((h) => `live-hidden:${h}`);
  // a mark stands for one value on one machine, so a mark the earlier run never held means another address was asked
  const otherValue = (label) => ctx.flags?.compare && [...label.matchAll(/\[hidden-(k[0-9a-f]{8})\]/g)].some(([, mark]) => !earlier.seen.has(`live-hidden:${mark}`));
  let unconfirmed = 0;
  let acceptances = [];
  try { acceptances = loadAcceptances(ctx.repo).valid.filter((x) => !x.expired); } catch { /* no project, or a file the run itself refuses */ }

  const findings = [];
  /** Adds the "could not verify" item of an address; returns the hand-check record that covers it, or null. */
  const couldNotVerify = (subject, label, unsure, evidence) => {
    const finding = {
      category: 'live', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg-live', ruleId: 'live-isolation-unverified', subject, key: `live-isolation-unverified:GET ${label}`, location: { url: `${session.origin}${label}` }, refs: [],
      title: `Could not verify: who can read GET ${label}`,
      description: [...new Set(unsure)].join(' '),
      fix: 'Open this address by hand as account B and in a private window, and confirm neither shows account A\'s data.',
      verify: VERIFY_BY_HAND, evidence,
    };
    // the same entry in vsg.accept.json as for any other finding. It is this "could not verify" item only, so it can never cover a leak.
    const { fingerprint } = ctx.makeFinding(finding, id);
    const byHand = acceptances.find((x) => x.fingerprint === fingerprint) ?? null;
    finding.fix += byHand ? ` Recorded as checked by hand by ${byHand.approvedBy} on ${byHand.approvedAt}, until ${byHand.expires}: ${byHand.reason}`
      : ` To record that you did, add this to vsg.accept.json in your project (at most 90 days): { "fingerprint": "${fingerprint}", "reason": "what you saw", "approvedBy": "your name", "approvedAt": "YYYY-MM-DD", "expires": "YYYY-MM-DD" }`;
    findings.push(finding);
    return byHand;
  };
  const examined = new Map(); // addresses that differ only in a query string share a subject, and the worst answer speaks for it
  const RANK = { safe: 0, unverified: 1, vulnerable: 2 };
  const merge = (subject, state) => { if (!examined.has(subject) || RANK[state] > RANK[examined.get(subject)]) examined.set(subject, state); };
  const rows = [];
  let failed = 0;
  let undecided = 0;
  let anyLost = false;
  let anyUnchecked = null;
  for (const r of results) {
    const subject = `live-resource:GET ${r.subject}`;
    const url = `${session.origin}${r.label}`;
    const unsure = r.why ? [r.why] : [];
    let leaks = [];
    const outcomes = {};
    for (const [who, v] of Object.entries(r.verdicts)) {
      if (v.outcome === 'leak') { leaks.push({ who, ...v }); outcomes[who] = 'got account A\'s data'; continue; }
      outcomes[who] = v.outcome === 'refused' ? 'refused' : 'could not verify';
      if (v.why) unsure.push(v.why);
      if (v.outcome !== 'refused') continue;
      if (who === 'B' && ownB) unsure.push(`Account B was refused, but nothing shows that account B can read anything of its own (${ownB}), so this may be a blocked account or an expired sign-in. ${HOW_OWN}${check ? '' : ` ${HOW_SESSION}`}`);
      else if (who === 'B' && r.unchecked) unsure.push(`Account B was refused, but the sign-ins could not be checked again afterwards: ${r.unchecked}.`);
      else continue;
      outcomes[who] = 'could not verify';
    }
    if (r.lost) {
      anyLost = true;
      unsure.push(leaks.length ? `The answer held account A's data, but later ${lost} instead of the data, so VSG does not count it. Sign in again and rerun.`
        : `Later in the run ${lost} instead of the data, so this answer proves nothing. Sign in again and rerun.`);
      leaks = [];
      for (const who of Object.keys(outcomes)) outcomes[who] = 'could not verify';
    }
    if (r.unchecked && outcomes.B) anyUnchecked = r.unchecked;
    const summaries = [`account A: ${answer(r.a)}`, ...(r.anon ? [`not signed in: ${answer(r.anon)}`] : []), ...(r.B ? [`account B: ${answer(r.B)}`] : [])].join('; ');
    for (const { who, same, count, anyId, onlyNames } of leaks) {
      const w = WHO[who];
      findings.push({
        category: 'live', severity: w.severity, confidence: 'confirmed', tool: 'vsg-live', ruleId: w.ruleId, subject, key: `${w.ruleId}:${subject}`, location: { url }, cwe: [w.cwe], refs: [],
        title: `${w.title}: GET ${r.label}`,
        description: `VSG asked for GET ${r.label} as account A, then as ${w.name}. ${same ? 'Both got exactly the same content.' : `The answer to ${w.name} holds ${count} of the ${r.distinct} distinctive values in account A's answer.`}${anyId ? ' This address returns account A\'s record whatever id is asked: a made-up id got it too.' : ''} If this address is meant to be public, take it off the list.${onlyNames ? ` ${SAME_COMPANY}` : ''}`,
        impact: w.impact, fix: w.fix, ...retestSentence(ctx), evidence: summaries,
      });
    }
    // "Fixed" needs account A's own record to have been read here, not only a refusal
    if (!leaks.length && !unsure.length && earlier.leaked.has(subject) && !shownToBeOwners(r.a, r.mine.values, r.path, r.id, sessionIds.A)) unsure.push(NOT_SHOWN);
    const state = leaks.length ? 'vulnerable' : unsure.length ? 'unverified' : 'safe';
    const byHand = !leaks.length && unsure.length ? couldNotVerify(subject, r.label, unsure, summaries) : null;
    if (unsure.length && !byHand) { undecided++; failed += r.noAnswer; }
    const held = state === 'safe' && (earlier.unconfirmed.has(subject) || otherValue(r.label));
    if (held) unconfirmed++;
    merge(subject, held ? 'unverified' : state);
    rows.push({
      resource: r.label, accountA: r.a.status ?? null, visitor: r.anon?.status ?? null, accountB: r.B?.status ?? null, outcome: held ? 'unverified' : state,
      visitorOutcome: outcomes.anon ?? 'could not verify', accountBOutcome: outcomes.B ?? 'could not verify',
      ...(byHand ? { acceptedByHand: { by: byHand.approvedBy, on: byHand.approvedAt, until: byHand.expires, reason: byHand.reason } } : {}),
    });
  }
  // the "own" addresses: what they show to someone who is not their owner
  const owned = new Map(); // subject -> { at, leaks: [{ who, whose }], unsure: [], summaries }
  const ownEntry = (at) => {
    const subject = `live-resource:GET ${at.subject}`;
    if (!owned.has(subject)) owned.set(subject, { at, leaks: [], unsure: [], summaries: [] });
    return owned.get(subject);
  };
  for (const o of ownAnswers) {
    const at = ownEntry(o.at);
    at.summaries.push(`${o.who === 'B' ? 'account B' : 'not signed in'}: ${answer(o.s)}`);
    // B's own address is A's own address only when the two sign-ins are the same, which stopped the run earlier
    if (o.shows === 'leak') at.leaks.push({ who: o.who, whose: 'A' });
    if (o.showsB) at.leaks.push({ who: o.who, whose: 'B' });
    if (o.shows === 'unsure') at.unsure.push(`${WHO[o.who].Name} got records at this address that hold details naming account A, and nothing in them says whose they are. Open it by hand.`);
  }
  for (const [subject, at] of owned) {
    const { label, path } = at.at;
    for (const { who, whose } of at.leaks) {
      const w = WHO[who];
      const theirs = whose === 'B' ? 'the address you gave as account B\'s own shows account B\'s records to a visitor' : `the address you gave as account ${at.at === own.A ? 'A' : 'B'}'s own shows account A's records`;
      if (findings.some((f) => f.ruleId === w.ruleId && f.subject === subject)) continue;
      findings.push({
        category: 'live', severity: w.severity, confidence: 'confirmed', tool: 'vsg-live', ruleId: w.ruleId, subject, key: `${w.ruleId}:own:${subject}`, location: { url: `${session.origin}${label}` }, cwe: [w.cwe], refs: [],
        title: `${theirs[0].toUpperCase()}${theirs.slice(1)}: GET ${label}`,
        description: `VSG asked for GET ${label} as ${w.name}, and ${theirs}. An address that lists records must list only the records of the account that asks.`,
        impact: w.impact, fix: whose === 'A' && at.at === own.B ? `${w.fix} ${SAME_TEAM}` : w.fix, ...retestSentence(ctx), evidence: at.summaries.join('; '),
      });
    }
    // a leak found here before is only gone when the owner's record was read here again
    if (!at.leaks.length && !at.unsure.length && earlier.leaked.has(subject)) {
      const aboutB = earlier.leaked.get(subject).every((t) => /account B's records to a visitor/.test(t));
      if (!aboutB) {
        let a = null;
        try { a = await ask('A', path); } catch { /* the request cap or the time limit: not read */ }
        const values = a && signedIn(a) ? a.record.values() : null;
        if (!values || !shownToBeOwners(a, values, path, null, sessionIds.A)) at.unsure.push(NOT_SHOWN);
      }
    }
    const state = at.leaks.length ? 'vulnerable' : at.unsure.length ? 'unverified' : 'safe';
    if (state === 'safe' && !earlier.leaked.has(subject)) continue;
    if (!at.leaks.length && at.unsure.length && !couldNotVerify(subject, label, at.unsure, at.summaries.join('; '))) undecided++;
    merge(subject, state);
    rows.push({ resource: label, accountA: null, visitor: ownAnswers.find((o) => o.at === at.at && o.who === 'anon')?.s.status ?? null, accountB: ownAnswers.find((o) => o.at === at.at && o.who === 'B')?.s.status ?? null, outcome: state,
      visitorOutcome: at.leaks.some((l) => l.who === 'anon') ? 'got private data' : 'no leak seen', accountBOutcome: at.leaks.some((l) => l.who === 'B') ? 'got account A\'s data' : 'its own address' });
  }
  for (const h of hidden) merge(h, 'safe');

  const gaps = [];
  if (untested.length) gaps.push(`${untested.length} address(es) did not run (${[...new Set(untested.map((u) => sentence(u.why)))].join('; ')})`);
  if (failed) gaps.push(`${failed} request(s) got no usable answer`);
  if (undecided) gaps.push(`${undecided} address(es) could not be verified`);
  if (ownB) {
    const everywhere = !results.some((r) => r.B && !r.B.error && ok(r.B) && !r.B.record.blank);
    gaps.push(`${everywhere ? 'account B was refused everywhere' : 'account B was never shown reading anything of its own'}; VSG cannot tell an owner check from a blocked account (${ownB}). ${HOW_OWN}`);
    if (!check) gaps.push(`there is no sessionCheck address, so a refusal of account B proves nothing. ${HOW_SESSION}`);
  }
  if (anyLost) gaps.push(`during the run ${lost} instead of the data, so nothing since the last good check counts. Sign in again and rerun`);
  if (anyUnchecked) gaps.push(`the sign-ins could not be checked again after the last answers (${anyUnchecked}), so the refusals since the last good check do not count`);
  const degraded = gaps.length > 0;
  if (unconfirmed) gaps.push('the earlier run tested another site, address or list, so some items are not confirmed fixed');
  const subjects = [...examined].map(([subject, state]) => ({ id: subject, file: null, state })).sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
  return {
    status: 'ran', degraded, reason: `${degraded ? 'degraded: ' : ''}${[...gaps, ...list.notes].map(sentence).join('. ')}`, findings: findings.map((f) => sealFinding(id, f)), subjects,
    evidence: { 'summary.json': { resources: rows, notRun: untested, requestsInRun: session.used, siblingRequests } },
  };
}

export default { id, title, modes, requiredIn, requiredIfApplied, phase, timeoutSec, applies, run };
