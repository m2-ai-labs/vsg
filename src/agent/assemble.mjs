// Puts the answers of all passes of `vsg review` together into one review file (docs/review-contract.md). The assistant never writes that
// file itself: it reports problems, and this module works out what each inventory item's entry has to say from the findings, from VSG's
// own open findings, from the record of what was read and from the second look. ingest.mjs then checks the file like any other.
import { ABOUTS, AGENT_SEVERITIES, agreedBy, FOUND_BY, identityOf, MAX_CITATIONS, MAX_DISPOSITION_CITATIONS, MAX_LINKS, REVIEW_SCHEMA_VERSION } from './schema.mjs';
import { aboutItem } from './relate.mjs';

export const tokenFile = (token) => String(token).split(':').slice(3).join(':');
const uniq = (list) => [...new Set(list)];
const worse = (a, b) => (AGENT_SEVERITIES.indexOf(a) <= AGENT_SEVERITIES.indexOf(b) ? a : b);
const note = (s, fallback) => { const t = String(s ?? '').trim(); return (t.length >= 20 ? t : fallback).slice(0, 1000); };

const disputeNote = (findings, because) => note(`One part of the review reported a problem (${findings.map((f) => f.title).join('; ')}). The second look says the code prevents it: ${because.map((c) => c.reason).join(' ')}`, 'One part of the review reported a problem, and the second look says the code prevents it.');

/** What a finding said, kept whole under the finding that answers for it: its place, rating, repair and test. */
const asRepeat = ({ id, area, item, weakness, nth, severity, rating, about, title, fix, warning, citations, alsoAffects, reproduction, carried }) => (
  { id, area, item, weakness, ...(nth ? { nth } : {}), severity, ...(rating ? { rating } : {}), ...(about ? { about } : {}), title, fix, ...(warning ? { warning } : {}), citations, ...(alsoAffects ? { alsoAffects } : {}), reproduction, ...(carried ? { carried } : {}) });

/** Lets `keep` answer for everything `gone` answered for. Nothing of `gone` is dropped: it is listed under `keep` (sameProblem). */
function absorb(keep, gone, basis) {
  // the firmer rule stands for both: a guess about this business must not hide that the flaw also breaks a rule that is known
  if (basis(gone.rule) > basis(keep.rule)) keep.rule = gone.rule;
  keep.sameProblem = [...(keep.sameProblem ?? []), asRepeat(gone), ...(gone.sameProblem ?? [])].slice(0, MAX_LINKS);
  // a problem is not made a side matter, or a question, by a repeat that sees it that way
  const about = ABOUTS.find((x) => x === (keep.about ?? 'security') || x === (gone.about ?? 'security'));
  if (about === 'security') delete keep.about; else keep.about = about;
  if (gone.warning && !keep.warning?.includes(gone.warning)) keep.warning = [keep.warning, gone.warning].filter(Boolean).join(' ').slice(0, 1000);
  if (gone.noLimit && !keep.noLimit) keep.noLimit = gone.noLimit;
  if (worse(keep.severity, gone.severity) !== keep.severity) {
    keep.severity = gone.severity;
    for (const k of ['rating', 'attacker', 'unstated']) if (gone[k] !== undefined) keep[k] = gone[k]; else delete keep[k];
  } else if (gone.attacker && !keep.attacker) { keep.attacker = gone.attacker; delete keep.unstated; }
  keep.citations = uniq([...keep.citations, ...gone.citations]).slice(0, MAX_CITATIONS);
  if (gone.covers) keep.covers = uniq([...(keep.covers ?? []), ...gone.covers]).slice(0, MAX_LINKS);
  if (keep.foundBy || gone.foundBy) keep.foundBy = FOUND_BY.filter((x) => keep.foundBy?.includes(x) || gone.foundBy?.includes(x));
}

const lineOf = (token) => { const [, range, , ...file] = String(token).split(':'); const [start, end] = range.split('-').map(Number); return { file: file.join(':'), start, end }; };
const sameLines = (a, b) => a.citations.map(lineOf).some((x) => b.citations.map(lineOf).some((y) => x.file === y.file && x.start <= y.end && y.start <= x.end));

/**
 * Decides which findings of one kind in one place are one problem before anybody is asked: two reviewers who point at the same lines mean
 * the same one, and everything else gets a number of its own (`nth`). `lists` are the findings of each reviewer, an earlier review's first.
 */
export function numberApart(lists) {
  const groups = new Map(); // kind and place -> [{ nth, found, from: Set }]
  lists.forEach((findings, from) => {
    for (const f of findings) {
      const key = identityOf({ ...f, nth: 1 });
      const all = groups.get(key) ?? groups.set(key, []).get(key);
      const same = f.carried || f.earlier ? all.find((g) => g.nth === (f.nth ?? 1)) : all.find((g) => !g.from.has(from) && g.found.some((x) => sameLines(x, f)));
      const group = same ?? { nth: f.carried || f.earlier ? f.nth ?? 1 : Math.max(0, ...all.map((g) => g.nth)) + 1, found: [], from: new Set() };
      if (!same) all.push(group);
      group.found.push(f);
      group.from.add(from);
      if (group.nth > 1) f.nth = group.nth; else delete f.nth;
    }
  });
}


/** Every other place a finding and its repeats name: items they are about, and lines they cite. */
const itemsOf = (f) => [f, ...(f.sameProblem ?? [])].flatMap((x) => [x.item, ...(x.alsoAffects ?? []).map((a) => a.item)]);
const citedBy = (f) => uniq([...f.citations, ...(f.sameProblem ?? []).flatMap((x) => x.citations)]);

export const NOT_LOOKED = 'one of the two is from your earlier review, the code it is about changed since, and nobody has looked at it again yet';

/**
 * `merged` are repeats that were sorted out before anything was proved; `duplicates` are the ones the second look named.
 * `parts` are results of readReview (or of an earlier review, carry.mjs): { findings, items, observations }. An item with the answer "read" says that VSG's record shows it was opened.
 * `proofs`: Map finding id -> reproduction. `challenges` and `duplicates` come from readChallenges. `proven(id)` says whether VSG saw the
 * finding's test show it. `own` are VSG's own findings of this run. `pending` are earlier findings nobody has looked at again.
 * `packages` are the answers of package-pass.mjs.
 */
export function assembleReview({ inventory, own = [], parts, notChecked = [], takenBack = [], proofs = new Map(), challenges = [], merged = [], duplicates = [], pending = [], unfinished = [], packages = [], rules = [], agent, method, carried, proven: tested = () => false, refused }) {
  // a test the second look calls a copy proves nothing about the app
  const copies = new Set(challenges.filter((c) => c.proof === 'stand_in').map((c) => c.target));
  const proven = (id) => tested(id) && !copies.has(id);
  const alias = new Map();
  const known = new Map([...rules, ...parts.flatMap((p) => p.rules ?? [])].map((r) => [r.id, r]));
  const basis = (id) => { const r = known.get(id); return !id ? -1 : id === 'general' ? 4 : !r || r.provenance === 'documented' ? 3 : r.kind === 'common' ? 2 : 0; };
  const real = (id) => { let x = id; for (let n = 0; alias.has(x) && n < 50; n++) x = alias.get(x); return x; };
  const findings = [];
  const byIdentity = new Map();
  const isEarlier = (f) => pending.includes(f);
  for (const f of [...parts.flatMap((p) => p.findings), ...pending]) {
    const same = byIdentity.get(identityOf(f));
    if (same) { if (!isEarlier(f)) absorb(same, f, basis); alias.set(f.id, same.id); continue; }
    const { why, ...rest } = proofs.get(f.id) ?? f.reproduction;
    const proof = why && rest.type === 'none' ? { ...rest, why } : rest;
    const { earlier, ...plain } = structuredClone(f); // which earlier problem it is, needed only while the review runs
    const entry = { ...plain, reproduction: proof };
    findings.push(entry);
    byIdentity.set(identityOf(f), entry);
  }
  for (const d of [...merged, ...duplicates]) {
    const gone = findings.find((f) => f.id === real(d.target));
    const keep = findings.find((f) => f.id === real(d.of));
    if (!gone || !keep || gone === keep) continue;
    // an earlier finding that nobody has looked at again stays on its own: folding it in would make it read as checked
    if ([gone, keep].some((f) => pending.some((p) => p.id === f.id))) { refused?.push({ target: d.target, of: d.of, title: gone.title, reason: NOT_LOOKED }); continue; }
    // the best proven one is the entry, then the one the second look did not argue against, then the one the sorting named
    const strength = (f) => (proven(f.id) ? 2 : challenges.some((c) => c.target === f.id && (c.outcome === 'refuted' || c.outcome === 'rerated')) ? 0 : 1);
    const [stays, goes] = strength(gone) > strength(keep) ? [gone, keep] : [keep, gone];
    absorb(stays, goes, basis);
    alias.set(goes.id, stays.id);
    findings.splice(findings.indexOf(goes), 1);
  }
  const ids = new Set(findings.map((f) => f.id));
  // a text that names a repeat has to name the finding the reader can see
  const told = (s) => String(s ?? '').replace(/\bF\d{1,6}\b/g, real);
  if (alias.size) for (const f of findings) for (const k of ['scenario', 'impact', 'fix', 'verify']) f[k] = told(f[k]);
  const second = challenges.filter((c) => (c.target.startsWith('VSG-') ? own.some((o) => o.id === c.target) : ids.has(c.target)));
  const refuted = new Map(second.filter((c) => c.outcome === 'refuted' && !c.onPurpose).map((c) => [c.target, c]));
  // what the second look takes off the list for good; a proven or Critical finding stays (challenge.mjs)
  const gone = (f) => refuted.has(f.id) && f.severity !== 'critical' && !proven(f.id) && agreedBy(f) < 2;
  const open = findings.filter((f) => !gone(f) && !isEarlier(pending.find((p) => p.id === f.id)));
  const names = (f, item) => itemsOf(f).includes(item);
  const live = own.filter((o) => o.status !== 'accepted' && !refuted.has(o.id));

  const dispositions = [];
  const waiting = new Set(findings.filter((f) => pending.some((p) => p.id === f.id)).map((f) => f.item));
  const given = new Map(parts.flatMap((p) => p.items).map((x) => [x.item, x]));
  for (const item of inventory.items.filter((i) => i.review)) {
    const x = given.get(item.id);
    const mine = open.filter((f) => names(f, item.id));
    if (!x && !mine.length) continue;
    const vsg = live.filter((o) => aboutItem(item, o, inventory.items));
    const tokens = x?.tokens ?? [];
    const listed = (x?.findings ?? []).map(real);
    const entry = (status, list) => dispositions.push({ item: item.id, status, findings: uniq(list), ...(tokens.length ? { citations: tokens.slice(0, MAX_DISPOSITION_CITATIONS) } : {}) });
    if (x?.answer === 'read') {
      const files = item.detail?.files ?? [];
      const inFiles = item.kind === 'area' ? open.filter((f) => citedBy(f).some((t) => files.includes(tokenFile(t)))) : [];
      // reading it is no answer to a problem that one part reported and another one refuted
      const doubted = mine.length ? [] : findings.filter((f) => gone(f) && names(f, item.id));
      if (doubted.length) {
        const because = doubted.map((f) => refuted.get(f.id));
        dispositions.push({ item: item.id, status: 'disputed', citations: uniq([...because.flatMap((c) => c.citations ?? []), ...doubted.flatMap((f) => f.citations)]).slice(0, MAX_DISPOSITION_CITATIONS), reason: disputeNote(doubted, because) });
        continue;
      }
      const all = uniq([...listed.filter((id) => open.some((f) => f.id === id)), ...[...mine, ...inFiles].map((f) => f.id), ...vsg.map((o) => o.id)]);
      dispositions.push({ item: item.id, status: 'read', ...(all.length ? { findings: all } : {}) });
      continue;
    }
    if (item.kind === 'area') {
      if (mine.length) { entry('finding', [...mine.map((f) => f.id), ...vsg.map((o) => o.id)]); continue; }
      const files = item.detail?.files ?? [];
      const inFiles = open.filter((f) => citedBy(f).some((t) => files.includes(tokenFile(t))));
      const elsewhere = [...listed.filter((id) => open.some((f) => f.id === id) || live.some((o) => o.id === id)), ...inFiles.map((f) => f.id), ...vsg.map((o) => o.id)];
      if (elsewhere.length) { entry('has_findings', elsewhere); continue; }
    } else if (mine.length || vsg.length) { entry('finding', [...mine.map((f) => f.id), ...vsg.map((o) => o.id)]); continue; }
    if (x.answer === 'not_applicable' || x.answer === 'not_checkable') { dispositions.push({ item: item.id, status: x.answer, reason: note(told(x.note), 'Your assistant gave no further reason for this answer.'), ...(tokens.length ? { citations: tokens } : {}) }); continue; }
    // "safe", or a problem that the second look refuted: then one part of the review speaks for the problem and one against it
    const because = listed.map((id) => refuted.get(id)).filter(Boolean);
    const from = findings.filter((f) => listed.includes(f.id));
    const cite = uniq([...tokens, ...because.flatMap((c) => c.citations ?? []), ...from.flatMap((f) => [...f.citations, ...(f.alsoAffects ?? []).filter((a) => a.item === item.id).map((a) => a.citation)])]).slice(0, MAX_DISPOSITION_CITATIONS);
    if (x.answer === 'problem' && !because.length) continue; // a problem without any finding left answers nothing
    if (x.answer === 'safe') { dispositions.push({ item: item.id, status: 'protected', citations: cite, note: note(told(x.note), 'Your assistant judged this safe and gave no further reason.') }); continue; }
    // Taking a report back is not the same as showing that the item is safe: nobody looked at the rest of it for that. Only one of VSG's own
    // open questions, which never claimed a problem, is settled by the code that answers it.
    if (from.length) dispositions.push({ item: item.id, status: 'disputed', citations: cite, reason: disputeNote(from, because) });
    else dispositions.push({ item: item.id, status: 'protected', citations: cite, note: note(`VSG could not decide this and your assistant did: ${because.map((c) => c.reason).join(' ')}`, '') });
  }

  return {
    schemaVersion: REVIEW_SCHEMA_VERSION, agent,
    dispositions: dispositions.filter((d) => !(waiting.has(d.item) && d.status === 'protected' && !given.has(d.item))),
    findings, observations: parts.flatMap((p) => p.observations ?? []).slice(0, 200), challenges: second,
    ...(rules.length || parts.some((p) => p.rules?.length) ? { rules: usedRules([...rules, ...parts.flatMap((p) => p.rules ?? [])], findings, rules) } : {}),
    ...(takenBack.length ? { takenBack: uniq(takenBack) } : {}), ...(notChecked.length ? { notChecked: uniq(notChecked) } : {}), ...(packages.length ? { packages } : {}), ...(unfinished.length ? { unfinished } : {}), ...(carried ? { carried } : {}), ...(method ? { method } : {}),
  };
}

/** The map's rules, and of the others those that a finding rests on. */
function usedRules(all, findings, map) {
  const wanted = new Set([...map.map((r) => r.id), ...findings.map((f) => f.rule)]);
  return [...new Map(all.map((r) => [r.id, r])).values()].filter((r) => wanted.has(r.id));
}

/**
 * The same review with the repeats folded together. `check(doc)` returns the problems VSG has with a file. A merge is left out only when
 * applying it would leave VSG unable to accept something it accepts now, and then it is named in `refused` with the reason.
 * Returns { doc, merged, duplicates, refused }.
 */
export async function assembleChecked(input, check) {
  const all = { merged: input.merged ?? [], duplicates: input.duplicates ?? [] };
  const refused = [];
  const titles = new Map([...input.parts.flatMap((p) => p.findings), ...(input.pending ?? [])].map((f) => [f.id, f.title]));
  const build = (merged, duplicates, said) => assembleReview({ ...input, merged, duplicates, refused: said });
  if (!all.merged.length && !all.duplicates.length) return { doc: build([], []), ...all, refused };
  const before = await check(build([], []));
  const kept = { merged: [], duplicates: [] };
  const whole = await check(build(all.merged, all.duplicates));
  if (whole.length <= before.length) Object.assign(kept, all);
  else {
    let count = before.length;
    let seen = new Set(before.map((p) => `${p.at}|${p.why}`));
    for (const key of ['merged', 'duplicates']) {
      for (const m of all[key]) {
        let problems = null;
        // the other way round, the finding that stays may be the one VSG accepts
        for (const way of [m, { ...m, target: m.of, of: m.target }]) {
          const next = { ...kept, [key]: [...kept[key], way] };
          const found = await check(build(next.merged, next.duplicates));
          if (found.length <= count) { kept[key] = next[key]; count = found.length; seen = new Set(found.map((p) => `${p.at}|${p.why}`)); problems = null; break; }
          problems ??= found;
        }
        if (!problems) continue;
        const lost = problems.find((p) => !seen.has(`${p.at}|${p.why}`)) ?? problems.at(-1);
        refused.push({ target: m.target, of: m.of, title: titles.get(m.target) ?? m.target, reason: `folded into one, VSG could no longer accept part of the review (${lost.at}: ${lost.why})`.slice(0, 500) });
      }
    }
  }
  const doc = build(kept.merged, kept.duplicates, refused);
  return { doc, ...kept, refused };
}

