// The parts of report-details.md that tell how the review was done and what the second look said. They are added to what the core wrote.
// Everything here is the assistant's judgment and is worded that way: VSG checked that the cited lines exist and nothing more.
import fs from 'node:fs';
import { ASIDE_HEADING, JUDGED_HEADING, READING_HEADING, minutes, refusalWords, spentLine } from './judged.mjs';
import { md } from '../core/report.mjs';
import { codeSpan } from './text.mjs';

const BEFORE = [`## ${READING_HEADING}`, `## ${JUDGED_HEADING}`, '## Acceptances and review items'];
export const REFUTED_HEADING = 'Checked by your assistant, not a problem';
const MESSAGE = { first: 'the first reading', again: 'looking again for what it missed', questions: 'the fixed questions', record: 'writing the list down', rest: 'the check that nothing is missing', time: 'a stop because the time was up', repair: 'corrections to the list' };
const p = (s) => md(String(s ?? ''));
const parse = (v) => { try { return typeof v === 'string' ? JSON.parse(v) : v ?? null; } catch { return null; } };
const where = (list) => (list?.length ? ` Code it cites: ${list.map(codeSpan).join(', ')}.` : '');
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const dot = (s) => (/[.!?]["')]?$/.test(s) ? s : `${s}.`);

/** One line when a single assistant and model did everything, else who did which parts. */
function assistantLines(m) {
  const by = new Map();
  for (const x of m.passes ?? []) if (x.assistant) { const key = `${x.assistant} ${x.version}, model ${x.model}`; by.set(key, [...(by.get(key) ?? []), x.title]); }
  if (by.size < 2) return [`- Assistant: ${p(m.assistant)} ${p(m.version)}, model ${p(m.model)}. VSG itself uses no AI.`];
  return ['- More than one assistant or model did this review. VSG itself uses no AI.', ...[...by].map(([who, titles]) => `  - ${p(who)}: ${p(titles.join('; '))}`)];
}

/** The lines for one ingest record. `judged` is how many answers rest on the assistant (gate counts), when known. */
export function reviewSections(record, judged = null) {
  const m = record.method;
  if (!m) return [];
  const L = ['## Who did the review', '',
    ...assistantLines(m),
    `- ${judged ? `${count(judged, 'answer')} in this result ${judged === 1 ? 'is' : 'are'} this assistant's own opinion. ` : ''}VSG checked that the lines it cites exist. VSG did not check that the judgment is right.`];
  const refusal = refusalWords(m);
  if (refusal) L.push(`- ${p(refusal.said)} ${refusal.then}.`);
  const read = (m.passes ?? []).some((x) => x.id === 'lead' && x.messages);
  if (!read) { /* nobody got as far as an answer */ } else if (m.reviewers > 1) L.push(`- ${m.reviewers === 2 ? 'Two' : m.reviewers} reviewers read the whole app without knowing what the other found.`);
  else if (m.reviewers) L.push('- One reviewer read the whole app.');
  if (m.messages) L.push(`- ${m.messages > 3 ? 'After the first reading it looked again for what it had missed, answered fixed questions about this app, and wrote its list down' : m.messages > 2 ? 'After the first reading it looked again for what it had missed, and wrote its list down' : 'It did not get through all of its messages'}.`);
  if (m.driver) {
    const failed = m.passes.filter((x) => x.status !== 'done' && x.status !== 'kept').length;
    const parts = m.passes.find((x) => x.id === 'lead')?.parts ?? [];
    if (parts.length) L.push(`- Its messages: ${parts.map((x) => `${MESSAGE[x.message] ?? 'another message'} ${minutes(x.ms)}${x.cost === undefined ? '' : `, ${x.cost.toFixed(2)} US dollars`}${x.turns ? `, ${count(x.turns, 'turn')}` : ''}`).join('; ')}.`);
    L.push(`- Run by \`${m.driver}\` in ${count(m.passes.length, 'part')}${failed ? `, ${failed} of them not finished` : ''}. ${spentLine(m)}`);
  }
  L.push(`- For comparing results: review file version ${m.reviewSchemaVersion}, brief version ${m.briefSchemaVersion}, playbooks ${codeSpan(m.playbookDigest)}.`, '');

  const words = m.said ?? [];
  if (words.length) L.push('## What the reviewer had said when it was stopped', '', 'VSG could not turn this into findings, so it is here in the reviewer\'s own words. VSG did not check it.', '', ...words.flatMap((t) => [...t.split('\n').map((l) => `> ${p(l)}`), '']));

  if (m.merged?.length) {
    const problems = new Set(m.merged.map((x) => x.into)).size;
    L.push(`Some problems were reported more than once. ${count(m.merged.length, 'repeat is', 'repeats are')} listed under ${count(problems, 'problem')}, with what they add to it.`, '',
      '<details><summary>The repeats</summary>', '', ...m.merged.map((x) => `- ${p(x.title)} (${p(x.from)}, under ${p(x.into)})`), '', '</details>', '');
  }
  if (m.refused?.length) {
    L.push(`${count(m.refused.length, 'proposed merge of repeats was', 'proposed merges of repeats were')} not applied, so ${m.refused.length === 1 ? 'that finding is' : 'those findings are'} shown separately:`, '',
      ...m.refused.map((x) => `- ${p(x.title)} (${p(x.from)}, not folded into ${p(x.into)}): ${dot(p(x.reason))}`), '');
  }
  if (record.unfinished?.length) {
    L.push('## Parts of the review that did not finish', '', ...record.unfinished.map((u) => `- ${p(u.title)}: ${dot(p(u.reason))}`), '');
  }
  if (record.carried) {
    L.push('## Kept from your earlier review', '',
      `What the earlier review says about ${count(record.carried.kept, 'item')} still holds, because that code did not change. ${count(record.carried.again, 'item')} needed a new look.`, '');
  }
  if (record.refutedOwn?.length) {
    L.push(`## ${REFUTED_HEADING}`, '',
      'VSG\'s own checks could not decide these. Your assistant read the code and says they are not a problem. VSG did not check that, and does not count them as checked.', '',
      ...record.refutedOwn.map((r) => `- ${p(r.title)} (${codeSpan(r.id)}${r.where ? `, ${codeSpan(r.where)}` : ''}): not a problem, because: ${dot(p(r.reason))}${where(r.cited)}`), '');
  }
  if (record.lifted?.length) {
    L.push(`## ${ASIDE_HEADING}`, '', 'VSG\'s own checks would have held the release back for these. The reviewer and a second reader both read the code and say that they are no problem, or that everybody is meant to get in. VSG did not check that. Read these, because only you know what you meant:', '',
      ...record.lifted.map((r) => `- ${r.kind === 'no_problem' ? 'No problem' : 'Open to everybody on purpose'}: ${p(r.title)} (${codeSpan(r.id)}${r.where ? `, ${codeSpan(r.where)}` : ''}): ${dot(p(r.reason))}${where(r.cited)}`), '');
  }
  const second = record.secondLook ?? [];
  if (second.length || record.withdrawn?.length) {
    L.push('## The second look', '', 'A fresh run of your assistant tried to show that findings are wrong. It spent its time on serious ones that one reviewer alone reported and no test showed, and compared all ratings and repairs. For each Critical and High it asked what an attacker gets today.', '');
    const upheld = second.filter((c) => c.outcome === 'upheld' && !c.target.startsWith('VSG-')).length;
    if (upheld) L.push(`- ${count(upheld, 'finding')} ${upheld === 1 ? 'stands' : 'stand'}.`);
    const ownOpen = second.filter((c) => c.target.startsWith('VSG-') && !c.decided).length;
    if (ownOpen) L.push(`- ${count(ownOpen, 'open question')} of VSG's own ${ownOpen === 1 ? 'stays' : 'stay'} open.`);
    for (const c of second.filter((x) => x.decided && (x.outcome === 'unsure' || x.fix || x.to))) L.push(`- ${p(c.title)} (${c.target}, found by VSG's own check): ${c.to ? `rated ${p(c.to)} and not ${p(c.from)}. Reason given: ${dot(p(c.reason))}${where(c.where)}${c.fix ? ' ' : ''}` : ''}${c.outcome === 'unsure' ? `the second look doubts it. It still counts, because VSG decided it from the code. Reason given: ${dot(p(c.reason))}${where(c.where)}` : ''}${c.fix ? `${c.outcome === 'unsure' ? ' ' : ''}It has a better repair for it, which is the one shown.` : ''}`);
    for (const c of second.filter((x) => (x.outcome !== 'upheld' || x.fix) && !x.target.startsWith('VSG-') && !record.withdrawn?.some((w) => w.target === x.target))) L.push(`- ${p(c.title)} (${c.target}): ${dot(p(c.effect))} Reason given: ${dot(p(c.reason))}${where(c.where)}`);
    L.push('');
    if (record.withdrawn?.length) {
      L.push('Taken off the list, because the second look says the code already prevents them. That does not show that the places they were about are safe, so those are marked "disputed". Read these if you want to be sure:', '',
        ...record.withdrawn.map((c) => `- ${p(c.title)} (was ${p(c.from)}, ${codeSpan(c.item)}): ${dot(p(c.reason))}${where(c.where)}`), '');
    }
  }
  if (record.takenBack?.length) {
    L.push('## Taken back by the reviewer', '', 'The reviewer reported these first. On looking again it found that they are not true, or they are about known holes in packages, which VSG looks up itself. Read them if you want to be sure:', '', ...record.takenBack.map((x) => `- ${dot(p(x))}`), '');
  }
  if (record.notChecked?.length) {
    L.push('## What the reviewers could not judge', '', 'Look at these yourself, because the code does not answer them:', '', ...record.notChecked.map((x) => `- ${dot(p(x))}`), '');
  }
  return L;
}

/** Adds the sections to the report file, before the part that lists what the assistant judged. Does nothing when there was no review. */
export function addReviewSections(reportPath, run) {
  const record = parse(run.raw?.['agent-review']?.['ingest.json']);
  if (!record) return;
  const lines = reviewSections(record, run.counts?.judged ?? null);
  if (!lines.length) return;
  const text = fs.readFileSync(reportPath, 'utf8');
  const at = BEFORE.map((h) => text.search(new RegExp(`^${h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'm'))).find((i) => i >= 0) ?? text.length;
  fs.writeFileSync(reportPath, `${text.slice(0, at)}${at === text.length ? '\n' : ''}${lines.join('\n')}\n${text.slice(at)}`);
}
