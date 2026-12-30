// report.md: what the owner has to read, and nothing else. First what holds the release back, whole. Then what is serious and nobody attacks,
// short; what is worth fixing, one line each, by who can do it; the questions only the owner can answer; and the small ones. The long text of every finding is in report-details.md (report.mjs, renderDetails)
// and in findings.json. Nothing is left out without a count and the place where it can be read.
import { ASIDE_HEADING, notAcceptedOf, readingLine, refusalWords, spentLine } from '../agent/judged.mjs';
import { isBusiness } from '../agent/rating.mjs';
import { ruleLine } from '../agent/rules.mjs';
import { codeSpan } from '../agent/text.mjs';
import { criticalForDevelopment } from '../checks/_lib/reach.mjs';
import { activeLines, activeTests, builderName } from '../live/active-summary.mjs';
import { declaredPublic } from './compare.mjs';
import { cleanLine, scrubText, scrubUrl, severityRank } from './findings.mjs';
import { closedByRule, coverageGaps, evidenceStrength, fixFirstOrder, headline, headlineDetails, isDegraded, isReviewEntry, levelOf, losesMoney, needsDecision, onePerPackage, remarks, seriousBusiness, settingsLines, smallQuestion, unverifiedLines } from './gate.mjs';
import { limitLines, limitsOf } from './limits.mjs';
import { assumedLines, bareTitle, byHand, decisionLine, DETAILS, fixFirst, fixLines, labelOf, LATER_WHY, laterFirst, md, notCheckedLines, OFFLINE_LINE, proofCommand, shortReason, skippedAdvisories, unreadFiles, UNREAD_ACTION, UNREAD_WHY, updateWhenYouCan, warningOf, whereOf } from './report.mjs';
import { shownOnce } from './twins.mjs';

const SEV = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const LISTED = 20;
/** With more Medium entries than this, each keeps its line and leaves its repair to the long version. */
const WITH_REPAIR = 15;
/** With more entries than this holding the release back, the report is long: each keeps what it is and the first steps, the rest is in the long version. */
const MANY = 8;
const STEPS_SHOWN = 2;

/**
 * A text in at most about `max` characters, never cut in the middle of what it says: whole sentences, or whole items of a list, and then a
 * note where the rest is. A single sentence that is longer stays whole.
 */
export function whole(text, max = 400) {
  const line = String(text).replace(/\s+/g, ' ').trim();
  if (line.length <= max) return line;
  const head = line.slice(0, max);
  const stop = [...head.matchAll(/[.!?](?=\s+[A-Z0-9`"'(])/g)].filter((m) => !/\b(?:e\.g|i\.e|etc|vs)$/.test(head.slice(0, m.index))).at(-1);
  if (stop && stop.index >= 40) return `${line.slice(0, stop.index + 1)} The rest is in ${DETAILS}.`;
  const comma = head.lastIndexOf(', ');
  // only a list of names (routes, packages) may end between two of them: a sentence with commas is kept whole
  const parts = line.split(', ').slice(1);
  if (parts.length > 2 && parts.filter((p) => !p.includes(' ')).length > parts.length / 2 && comma >= 40) return `${line.slice(0, comma)}, and more (all of them are in ${DETAILS}).`;
  const next = line.slice(max).search(/[.!?]\s+[A-Z0-9`"'(]/);
  return next < 0 ? line : `${line.slice(0, max + next + 1)} The rest is in ${DETAILS}.`;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const dot = (s) => (/[.!?]["')]?$/.test(String(s).trim()) ? String(s).trim() : `${String(s).trim()}.`);
const parse = (v) => { try { return typeof v === 'string' ? JSON.parse(v) : v ?? null; } catch { return null; } };
const byKey = (list, key) => { const m = new Map(); for (const x of list) m.set(key(x), [...(m.get(key(x)) ?? []), x]); return m; };
/** At most `max` lines, and how many more there are and where. */
const capped = (lines, max, what) => (lines.length <= max ? lines : [...lines.slice(0, max), `- And ${plural(lines.length - max, what)} more, in ${DETAILS}.`]);

/** Every place one entry is about, the first one first. */
function placesOf(f) {
  const all = [whereOf(f), ...(f.review?.alsoAffects ?? []).map((x) => x.where), ...(f.review?.sameProblem ?? []).flatMap((x) => x.where ?? [])].filter(Boolean).map((w) => cleanLine(w));
  return [...new Set(all)];
}
const placeText = (places, max) => `${places.slice(0, max).map(codeSpan).join(', ')}${places.length > max ? ` and ${places.length - max} more` : ''}`;

/** Who, what they need and what is lost: the attacker's side when the review states it, else what the check says. */
function harmLines(f) {
  const a = f.review?.attacker;
  if (!a) return f.impact ? [`   - Why it matters: ${md(dot(f.impact))}`] : [];
  const first = /^(?:nothing|none|no\b)/i.test(a.before) ? 'nothing.' : dot(a.before);
  return [`   - Who: ${md(dot(a.who))} What it takes: ${md(first)}`, `   - What is lost: ${md(dot(a.gets))}`];
}
const EVIDENCE = { 0: 'a test showed it', 1: 'found by a VSG check', 1.5: 'a test showed it on a copy, not on the app', 2: 'read in the code, no test showed it', 3: 'a pattern or a package version' };
const evidenceOf = (f) => (f.evidenceType === 'live-test' ? 'seen on the live site' : EVIDENCE[evidenceStrength(f)]);

/** A repair in prose as short numbered steps. Commands and SQL on further lines stay as they are. */
export function stepsOf(fix) {
  const [first] = String(fix).split('\n');
  const steps = [];
  const line = cleanLine(first);
  const numbered = /(?:^|\s)\(?1[.)]\s/.test(line) && /\s\(?2[.)]\s/.test(line);
  for (const part of numbered ? line.split(/(?:^|\s+)\(?\d{1,2}[.)]\s+/).filter(Boolean) : line.split(/(?<=[a-z0-9`)"'\]][.;])\s+(?=[A-Z`"])/)) {
    // a scrap such as "Yes." or a sentence after "e.g." stays with what it belongs to
    if (!numbered && steps.length && (part.length < 25 || /\b(?:e\.g|i\.e|etc|vs)\.$/.test(steps.at(-1)))) steps[steps.length - 1] += ` ${part}`; else steps.push(part);
  }
  return steps.map((x) => x.replace(/^(?:\(?\d{1,2}[.)]|[-*])\s+/, ''));
}
function repairLines(f, short = false) {
  const steps = stepsOf(f.fix);
  const word = f.blocking ? 'Fix' : 'Repair';
  if (String(f.fix).includes('\n') || steps.length < 2) return fixLines(word, f.fix);
  const shown = short && steps.length > STEPS_SHOWN + 1 ? steps.slice(0, STEPS_SHOWN) : steps;
  const left = steps.length - shown.length;
  return [`   - ${word}:`, ...shown.map((x, i) => `     ${i + 1}. ${md(dot(x.replace(/;$/, '')))}`), ...(left ? [`     ${shown.length + 1}. Then ${left} more steps, in ${DETAILS}. Do all of them.`] : [])];
}

/** One serious entry, whole: what, where, who and how, what is lost, the repair, how it is known and how to see it. */
function entry(f, n, others, short = false) {
  if (f.holes) return packageLine(f, `${n}. **${labelOf(f)}, ${SEV[f.severity]}**: `);
  const places = placesOf(f);
  const L = [`${n}. **${labelOf(f)}, ${SEV[f.severity]}**: ${md(bareTitle(f))} (${md(f.id)})`];
  if (places.length) L.push(`   - Where: ${placeText(places, 1)}`);
  L.push(...harmLines(f));
  if (f.fix) L.push(...repairLines(f, short));
  if (warningOf(f)) L.push(`   - Take care: ${md(warningOf(f))}`);
  const related = f.review?.relatedTo && others.find((x) => x.id === f.review.relatedTo);
  L.push(...assumedLines(f.review?.holds));
  L.push(`   - Evidence: ${evidenceOf(f)}${related ? `. Relates to ${md(related.id)}` : ''}.`);
  const hand = byHand(f);
  if (hand) L.push(`   - Not yet shown on your app: ${md(whole(hand.why, 250))} ${short ? `How to see it by hand is in ${DETAILS}.` : `See it by hand: ${md(whole(hand.steps, 900))}`}`);
  return L.join('\n');
}

/** A serious problem nobody attacks: what, where, what is lost and the repair in short. */
function shortEntry(f, n) {
  const places = placesOf(f);
  const lost = f.review?.attacker?.gets ?? f.impact;
  return [`${n}. **${SEV[f.severity]}**: ${md(bareTitle(f))} (${md(f.id)}${places.length ? `, ${placeText(places, 1)}` : ''})`,
    ...(lost ? [`   - What is lost: ${md(whole(dot(lost), 300))}`] : []), ...(f.fix ? [`   - Repair: ${md(whole(dot(cleanLine(f.fix)), 450))}`] : []), ...(warningOf(f) ? [`   - Take care: ${md(whole(dot(warningOf(f)), 250))}`] : [])].join('\n');
}

/** The groups under "Worth fixing", worst first. */
const GROUPS = { stranger: 'What a stranger can do', account: 'What a signed-in person can do', money: 'Money', broken: 'Things that do not work', sturdier: 'Hardening and housekeeping' };
/** What VSG's own checks see in the code, in database rules, in the open and on a live site is within reach of a visitor; the rest is housekeeping. */
const IN_REACH = new Set(['code', 'supabase', 'secret', 'live']);
export function groupOf(f) {
  const r = f.review?.rating;
  if (!r) return f.evidenceType === 'live-test' || (!f.review && IN_REACH.has(f.category)) ? 'stranger' : f.review?.about === 'money' ? 'money' : f.review?.about === 'broken' ? 'broken' : 'sturdier';
  if (r.gets === 'hardening' || r.gets === 'flood' || r.who === 'others_mistake' || f.review.about === 'operations') return 'sturdier';
  if (isBusiness(r)) return losesMoney(f) ? 'money' : 'broken';
  return r.who === 'any_account' || r.who === 'certain_account' ? 'account' : 'stranger';
}
const WORST = ['run_code', 'takeover', 'others_data', 'paid_goods', 'own_rights', 'owner_money', 'money_lost', 'core_broken', 'outage', 'shared_limit', 'own_words', 'app_messages', 'wrong_result', 'flood', 'hardening', 'small'];
const REACH = ['everybody', 'some', 'little'];
/** Entries of one level, the one that does most harm first. */
const byHarm = (a, b) => { const at = (f) => { const r = f.review?.rating; return r ? WORST.indexOf(r.gets) * 3 + REACH.indexOf(r.much) : 99; }; return at(a) - at(b) || fixFirstOrder(a, b); };
/** Nobody has to be told the title of a small thing that is no matter of security. */
const isSecurity = (f) => (f.review ? !['money', 'broken', 'question', 'operations'].includes(f.review.about) && !isBusiness(f.review.rating) : true);

/** Known holes: one line for each package, however many it has. */
function packageLine(f, start = '- ') {
  const holes = f.holes ?? [f];
  const used = holes.some((x) => x.exploited?.kev) ? ', and attackers are using one of them' : '';
  const what = `${codeSpan(cleanLine(`${f.location.package}${f.location.version ? `@${f.location.version}` : ''}`))}: ${plural(holes.length, 'known hole')}, the worst is ${SEV[f.severity]}${used}.`;
  return `${start}${start.startsWith('-') ? '' : 'Update '}${what} ${md(whole(dot(String(f.fix ?? '').split('\n')[0] || 'Update it.'), 220))} (${md(f.id)}${holes.length > 1 ? ` and ${holes.length - 1} more` : ''})`;
}

/** Packages that do not block: a line each with its repair, or, when there are many, their names together. */
function packageList(list) {
  if (list.length <= MANY) return list.map((f) => packageLine(f));
  const named = list.slice(0, LISTED).map((f) => `${codeSpan(cleanLine(`${f.location.package}${f.location.version ? `@${f.location.version}` : ''}`))} (${SEV[f.severity]}${(f.holes ?? [f]).some((x) => x.exploited?.kev) ? ', used by attackers' : ''})`);
  return [`${named.join(', ')}${list.length > LISTED ? `, and ${list.length - LISTED} packages more` : ''}. How to update each one is in ${DETAILS}.`];
}

/** One line for each finding of the review, and one for several of the same kind from one of VSG's own rules. */
function oneLiners(list, { repair = false } = {}) {
  const out = [];
  for (const group of byKey(list, (f) => (f.evidenceType === 'assistant-review' ? f.id : `${f.check}|${f.sources?.[0]?.ruleId ?? ''}|${f.category}`)).values()) {
    const same = group.length >= 3;
    for (const f of same ? group.slice(0, 1) : group) {
      const places = [...new Set((same ? group : [f]).flatMap(placesOf))];
      const more = labelOf(f) === 'Decide' ? ` ${md(whole(decisionLine(f), 300))}` : repair && f.fix ? ` Repair: ${md(whole(dot(stepsOf(f.fix)[0]), 150))}` : '';
      out.push(`${md(whole(dot(bareTitle(f)), 200))}${same ? ` And ${group.length - 1} more of the same kind.` : ''}${more} (${md(f.id)}${places.length ? `, ${placeText(places, same ? 3 : 1)}` : ''})`);
    }
  }
  return out;
}

/** The part of a title that tells it apart from others of its kind: names, paths and code. */
const kindOf = (title) => cleanLine(title).replace(/`[^`]*`|"[^"]*"|\S*[/\\[\]_#@.]\S+|\b[A-Z]{3,}\b|\d+/g, '*');
/** Several that say the same of different places are one line. */
function together(list, start, titleOf, idOf, reasonOf = () => '') {
  return [...byKey(list, (x) => kindOf(titleOf(x))).values()].map((same) => {
    const title = md(whole(cleanLine(titleOf(same[0])).replace(/^(?:Could not verify:\s*)+/i, '').replace(/\.$/, ''), 160));
    const ids = same.map(idOf).filter(Boolean);
    return `- ${start(same[0])}: ${title}${same.length > 1 ? `, and ${same.length - 1} more of the same kind` : ''}${ids.length ? ` (${ids.slice(0, 6).map((id) => codeSpan(cleanLine(id))).join(', ')}${ids.length > 6 ? ` and ${ids.length - 6} more` : ''})` : ''}${same.length === 1 && reasonOf(same[0]) ? `. ${md(whole(dot(cleanLine(reasonOf(same[0]))), 160))}` : ''}`;
  });
}
/** What does not count, by its title: the reasons are in the long version. */
function asideLines(findings, record) {
  return [
    ...together(record?.lifted ?? [], (r) => (r.kind === 'no_problem' ? 'No problem' : 'Open to everybody on purpose'), (r) => r.title, (r) => r.id, (r) => r.reason),
    ...together(record?.withdrawn ?? [], (r) => `Prevented by the code (was ${md(r.from)})`, (r) => r.title, () => ''),
    ...together(record?.refutedOwn ?? [], () => 'Not a problem', (r) => r.title, (r) => r.id),
    ...(record?.takenBack?.length ? [`- ${plural(record.takenBack.length, 'entry', 'entries')} the reviewer took back itself.`] : []),
    ...closedByRule(findings).map((f) => `- Closed by your own rule: ${md(f.title)} (${md(f.id)}). ${md(ruleLine(f.review.rule))}`),
    ...findings.filter((f) => f.status === 'accepted' && !f.closedByRule).map((f) => `- Accepted: ${md(f.title)} (${md(f.id)}).`),
  ];
}

function comparisonLines(comparison) {
  const c = comparison.counts;
  const TITLE = { fixed: 'Fixed', still_present: 'Still present', new: 'New', cannot_verify: 'Cannot verify', accepted: 'Accepted or checked by hand' };
  const out = ['## Since the earlier run', '', `Fixed: ${c.fixed}. Still present: ${c.still_present}. New: ${c.new}. Cannot verify: ${c.cannot_verify}.${c.accepted ? ` Accepted or checked by hand: ${c.accepted}.` : ''} Every one is in ${DETAILS}, with the reason.`, ''];
  for (const n of comparison.notes) out.push(`Note: ${md(n)}`, '');
  const serious = comparison.items.filter((i) => { const f = i.current ?? i.previous; return f.blocking || severityRank(f.severity) >= severityRank('high'); });
  const lines = ['fixed', 'accepted', 'still_present', 'new', 'cannot_verify'].flatMap((state) => serious.filter((i) => i.state === state).map((i) => { const f = i.current ?? i.previous; return `- ${TITLE[state]}: ${md(f.title)} (${md(f.id)}). ${md(whole(i.reason, 200))}`; }));
  if (lines.length) out.push(...capped(lines, LISTED, 'serious one'), '');
  return out;
}

function coverageSection(run, findings, record) {
  const { coverage, detection, judged } = run;
  const out = ['## What this result covers', ''];
  if (record?.method) {
    const m = record.method;
    const refusal = refusalWords(m);
    if (refusal) out.push(`- ${md(refusal.said)} ${refusal.then}.`);
    out.push(`- The review was done by ${md(m.assistant)}, model ${md(m.model)}. VSG checked that the lines it cites exist, and not that its judgment is right. VSG itself uses no AI. ${spentLine(m)}`.trim());
  }
  if (judged?.reading) out.push(`- ${md(readingLine(judged.reading))}`);
  for (const u of record?.unfinished ?? []) out.push(`- Not finished: ${md(u.title)}: ${md(dot(cleanLine(u.reason)))}`);
  const active = activeTests(run);

  const unread = unreadFiles(detection, coverage);
  for (const c of coverage.filter((x) => x.status === 'not_run')) out.push(`- ${md(builderName(c.id))}: did not run${c.required ? ' (required, so the verdict cannot be PASS)' : ''}. ${md(c.reason)}`);
  for (const c of coverage.filter(isDegraded)) out.push(`- ${md(builderName(c.id))}: ran, but ${md(`with reduced coverage: ${shortReason(c.reason, unread)}`)}${c.required ? ' (required, so the verdict cannot be PASS)' : ''}`);
  for (const c of remarks(coverage)) out.push(`- ${md(builderName(c.id))}: ${md(dot(whole(c.reason, 300)))}`);
  if (judged) out.push(...limitLines(run.limits ?? limitsOf(run)).map((l) => `- ${md(l)}`));
  out.push(...notCheckedLines(run).map((l) => `- ${md(l)}`), '');
  if (active) out.push('### Active tests', '', ...activeLines(active).map((l) => `- ${md(l)}`), ...active.notTested.map((l) => `- Never looked at: ${md(l)}`), '');
  if (unread.length) out.push('### Files VSG could not read', '', `${UNREAD_WHY} ${UNREAD_ACTION}`, '', ...capped(unread.map((f) => `- ${md(f)}`), LISTED, 'file'), '');

  const unsure = findings.filter((f) => f.unverified && f.status !== 'accepted' && !declaredPublic(f));
  if (unsure.length) out.push('### Could not be decided', '', `VSG saw these ${plural(unsure.length, 'thing')} and could not tell either way. They are not counted as problems and do not block.`, '', ...capped(oneLiners(unsure).map((l) => `- ${l}`), 8, 'kind'), '');
  if (judged?.noDatabaseRules?.length) out.push('### Look at these in your database dashboard', '', 'No Supabase SQL in this project creates these tables or buckets, so their rules cannot be seen from the code:', '', placeText(judged.noDatabaseRules.map((i) => cleanLine(i.item)), 40), '');
  if (record?.notChecked?.length) out.push('### What the reviewer could not judge', '', ...capped(record.notChecked.map((x) => `- ${md(whole(dot(cleanLine(x)), 180))}`), 6, 'point'), '');
  const notRead = detection.notLookedAt ?? [];
  if (notRead.length) out.push('### Not looked at', '', 'This result says nothing about what is in these. (Installed packages, tool caches, images, fonts and other media are never read either.)', '', ...capped(notRead.map((u) => `- ${md(u.path)}: ${md(u.why)}`), LISTED, 'path'), '');
  const refused = notAcceptedOf(run.raw?.['agent-review']?.['ingest.json']);
  if (refused.length) out.push('### Parts of the review file VSG did not accept', '', ...capped(refused.map((l) => `- ${md(whole(l, 300))}`), LISTED, 'part'), '');
  const notes = [
    ...findings.filter((f) => f.status === 'expired-acceptance').map((f) => `Acceptance expired, finding is open again: ${f.title} (${f.id}).`),
    ...run.acceptances.invalid.map((a) => `Ignored invalid acceptance (${a.problem}); it suppresses nothing.`),
    ...(run.removedChecks ?? []).map((r) => `Required check "${builderName(r.id)}" was removed by vsg.config.json: ${r.reason}`),
    ...run.review.map((r) => `For human review: ${r}`),
  ];
  if (notes.length) out.push('### Notes', '', ...capped(notes.map((l) => `- ${md(l)}`), LISTED, 'note'), '');
  return out;
}

// The review's own texts name other problems by the numbers or ids of the assistant's list, which the owner never sees. Each such name is
// put aside while the report is built, and then written as the number the problem has here.
const OPEN = '\u27e6';
const CLOSE = '\u27e7';
/** The first number of the list a review id belongs to, less one: "problem 2" there means id base + 2. Null when that cannot be told. */
const baseOf = (id) => { const n = Number(/^F(\d+)$/.exec(id ?? '')?.[1]); if (!n) return 100; return n < 1000 ? 100 : n < 200_000 ? 100_000 : n < 300_000 ? 200_000 + Math.floor((n - 200_001) / 10_000) * 10_000 : null; };
// "problem 2" (the second of the reviewer's list), "F103" or "Problem F103" (an id). One pass, so that a name put aside is not read again.
const NAMED_PROBLEM = /\b([Pp])roblems? (\d{1,3})\b(?![.,]?\d)|\b(?:([Pp])(?:roblem|inding) )?F(\d{3,6})\b/g;
function marked(text, base) {
  if (typeof text !== 'string') return text;
  return text.replace(NAMED_PROBLEM, (m, p, k, word, id) => {
    if (id) return `${OPEN}${word ?? 'p'}:F${id}${CLOSE}`;
    return base === null ? m : `${OPEN}${p}:F${base + Number(k)}${CLOSE}`;
  });
}
function readyToRefer(f) {
  const base = baseOf(f.review?.id);
  const m = (t) => marked(t, base);
  const all = (o, keys) => (o ? { ...o, ...Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, m(o[k])])) } : o);
  const out = all(f, ['title', 'description', 'impact', 'fix', 'warning', 'verify']);
  if (f.review) out.review = { ...all(f.review, ['warning', 'noTest']), ...(f.review.attacker ? { attacker: all(f.review.attacker, ['who', 'before', 'gets']) } : {}), ...(f.review.holds ? { holds: all(f.review.holds, ['limits', 'assumed', 'check', 'confirm']) } : {}) };
  return out;
}
/** Writes each name put aside as "problem 7", the number in this report, or by the problem's title when it has no number here. */
function referred(text, findings, record) {
  const numbers = new Map([...text.matchAll(/^(\d+)\. (.*)$/gm)].flatMap(([, n, line]) => { const id = [...line.matchAll(/\((VSG-[\w-]+)/g)].at(-1)?.[1]; return id ? [[id, n]] : []; }));
  const joined = new Map((record?.method?.merged ?? []).map((x) => [x.from, x.into]));
  const byId = new Map(findings.map((f) => [f.id, f]));
  const find = (ref) => { const f = findings.find((x) => x.review?.id === (joined.get(ref) ?? ref)); return f?.sameAs ? byId.get(f.sameAs) : f; };
  return text.replace(new RegExp(`${OPEN}([Pp]):(F\\d+)${CLOSE}`, 'g'), (m, p, ref) => {
    const f = find(ref);
    const word = `${p}roblem`;
    if (f && numbers.has(f.id)) return `${word} ${numbers.get(f.id)}`;
    return f ? `the ${p === 'P' ? 'Problem' : 'problem'} "${md(cleanLine(f.title).replace(/\u27e6[^\u27e7]*\u27e7/g, 'another one').replace(/\.$/, ''))}" (in ${DETAILS})` : `another ${word.toLowerCase()} in ${DETAILS}`;
  });
}

export function renderReport(run) {
  const { verdict, counts, coverage, mode, target } = run;
  const findings = shownOnce(run.findings).map(readyToRefer);
  const record = parse(run.raw?.['agent-review']?.['ingest.json']);
  const shownTarget = /^https?:\/\//i.test(String(target)) ? scrubUrl(target) : String(target);
  const noAdvisories = skippedAdvisories(mode, run.offline, coverage);
  const said = [verdict, counts, coverage, mode, { advisoriesSkipped: noAdvisories }];
  // a table declared public is named at the top whatever the verdict, and a pass says at once what it could not decide
  const publicTables = unverifiedLines(findings.filter(declaredPublic)).map((l) => `- ${md(l)}`);
  const undecidable = verdict === 'PASS' ? unverifiedLines(findings.filter((f) => !declaredPublic(f))) : [];
  const notVerified = [...publicTables, ...undecidable.slice(0, 3).map((l) => `- ${md(whole(l, 300))}`), ...(undecidable.length > 3 ? [`- And ${undecidable.length - 3} more that could not be verified, under "What this result covers".`] : [])];
  const out = [`# ${headline(...said)}`, '', ...headlineDetails(...said).flatMap((l) => [md(l), '']), ...(notVerified.length ? [...notVerified, ''] : []), ...(noAdvisories ? [OFFLINE_LINE, ''] : []),
    `Level: ${levelOf(mode).name}`, '', `Mode: ${mode}. Target: ${md(shownTarget, { links: true })}. Finished: ${run.finishedAt}.`, ...(run.authorization ? [`Authorized by: ${md(scrubText(run.authorization), { links: true })}`] : []), '',
    `The full text of every finding, every place and every reason is in ${DETAILS} beside this file.`, ''];
  if (run.detection.limitedCoverage) out.push(md(run.detection.limitedCoverage), '');
  const settingNotes = settingsLines(run.settings, findings);
  if (settingNotes.length) out.push('## Settings that change this result', '', ...settingNotes.map((l) => `- ${md(l)}`), '');

  // ---- what to do ----
  const later = updateWhenYouCan(findings);
  const open = findings.filter((f) => f.status !== 'accepted' && !f.lifted && !f.unverified && !later.includes(f));
  const first = fixFirst(findings);
  const holding = first.filter((f) => f.blocking);
  const taken = new Set(holding.flatMap((f) => [f.id, ...(f.holes ?? []).map((x) => x.id)]));
  const rest = open.filter((f) => !taken.has(f.id));
  const isSerious = (f) => severityRank(f.severity) >= severityRank('high');
  const questions = rest.filter((f) => needsDecision(f) || (smallQuestion(f) && severityRank(f.severity) >= severityRank('medium'))).sort(fixFirstOrder);
  const business = rest.filter((f) => seriousBusiness(f) && !questions.includes(f)).sort((a, b) => Number(losesMoney(b)) - Number(losesMoney(a)) || byHarm(a, b));
  const unshown = onePerPackage(rest.filter((f) => isSerious(f) && !questions.includes(f) && !business.includes(f)));
  const medium = rest.filter((f) => f.severity === 'medium' && !questions.includes(f));
  if (findings.some((f) => f.review?.reproduction === 'reproduced' && f.review.test)) out.push(`See a flaw for yourself: open a terminal in the project folder and run ${codeSpan(proofCommand(run))}, or add the id of one entry. Run it again after a repair.`, '');
  if (run.comparison) out.push(...comparisonLines(run.comparison));

  let n = 0;
  out.push('## Must fix before release', '');
  if (!holding.length) out.push('Nothing blocks this release.', '');
  else out.push(`${holding.length === 1 ? 'This entry holds' : `These ${holding.length} entries hold`} the release back. ${holding.length === 1 ? 'It has' : 'Each has'} a repair brief in ${DETAILS} that you can copy into your coding assistant.`, '');
  const short = holding.length > MANY;
  for (const f of holding) out.push(entry(f, ++n, findings, short), '');
  if (unshown.length) {
    out.push('## Serious, and nobody has shown it yet', '', '**Verify** means: prove it with a test, repair it, or have the owner accept it in vsg.accept.json.', '');
    for (const f of unshown) out.push(entry(f, ++n, findings, short), '');
  }
  const gaps = coverageGaps(coverage);
  if (gaps.length) out.push(`Unfinished work${verdict === 'BLOCKED' ? ' also' : ''} keeps this result from being a pass:`, '', ...capped(gaps.map((c) => `- ${isReviewEntry(c) ? 'The expert review' : md(builderName(c.id))}: ${md(whole(dot(shortReason(c.reason || 'It did not finish', unreadFiles(run.detection, coverage))), 260))}`), LISTED, 'gap'), '');
  if (business.length) {
    out.push('## Serious, though nobody attacks', '', 'These cost real money or do not work in ordinary use. They do not change the security verdict. Repair them before launch all the same.', '');
    for (const f of business) out.push(shortEntry(f, ++n), '');
  }
  if (medium.length) {
    out.push(`## Worth fixing (${medium.length} Medium)`, '', 'None of these holds the release back. The worst come first.', '');
    const groups = byKey([...medium].sort(byHarm), groupOf);
    for (const [key, title] of Object.entries(GROUPS)) if (groups.has(key)) out.push(`### ${title}`, '', ...oneLiners(groups.get(key), { repair: medium.length <= WITH_REPAIR }).map((l) => `${++n}. ${l}`), '');
  }
  if (questions.length) out.push('## Questions for you', '', `Only you know whether these are meant so. Run ${codeSpan('vsg rules')} to answer.${questions.some(needsDecision) ? ' Until the serious ones are answered, the result cannot be a pass.' : ' None of them holds the release back.'}`, '', ...questions.map((f) => `${++n}. **${labelOf(f)}, ${SEV[f.severity]}**: ${oneLiners([f])[0]}`), '');
  const low = rest.filter((f) => f.severity === 'low');
  // a small security weakness, or a small loss of money, is named by its title
  const small = low.filter((f) => isSecurity(f) || (f.review && f.review.about !== 'question' && losesMoney(f)));
  const others = [low.length - small.length ? `${low.length - small.length}${small.length ? ' other' : ''} Low` : '', ((i) => (i ? `${i} Info` : ''))(rest.filter((f) => f.severity === 'info').length)].filter(Boolean).join(' and ');
  if (small.length || others) out.push('## Low', '', ...oneLiners(small).map((l) => `- ${l}`), ...(small.length && others ? [''] : []), ...(others ? [`${small.length ? 'Not listed here' : 'There are'}: ${others}. They are in ${DETAILS}.`] : []), '');
  if (later.length) {
    const dev = later.filter(criticalForDevelopment).length;
    out.push('## Update when you can', '', `${LATER_WHY}${laterFirst(later)}${dev ? ` ${plural(dev, 'is', 'are')} rated Critical in something only used for development, so start there.` : ''}`, '', ...packageList(onePerPackage(later, { keepOrder: true })), '');
  }
  if (run.observations) out.push(`Your assistant also made ${plural(run.observations.items.length + (run.observations.more ?? 0), 'suggestion')} that ${run.observations.items.length === 1 ? 'is' : 'are'} not counted as findings. See ${DETAILS}.`, '');

  const aside = asideLines(findings, record);
  if (aside.length) out.push(`## ${ASIDE_HEADING}`, '', `None of these counts as a problem. VSG did not check the reasons. They are in ${DETAILS}.`, '', ...aside, '');
  out.push(...coverageSection(run, findings, record));
  out.push(`Checked with vsg ${run.vsgVersion}. The version and the time of every check are in ${DETAILS}.`);
  return referred(`${out.join('\n')}\n`, run.findings, record);
}
