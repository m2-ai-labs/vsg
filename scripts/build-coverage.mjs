#!/usr/bin/env node
// Writes docs/coverage.md from each check's exported metadata, the gate table and each check's README.
//
//   node scripts/build-coverage.mjs           write the page
//   node scripts/build-coverage.mjs --check   write nothing; exit 1 when the page is out of date
//
// No check is run. The output depends only on the files, so it is the same on every system.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { discoverChecks } from '../src/core/checks.mjs';
import { REQUIRED_CHECKS } from '../src/core/gate.mjs';
import { defaultChecksDir, packageRoot } from '../src/core/paths.mjs';
import { CHECKS, NOT_COVERED, REVIEW_ENTRY, TEST_FILES, TOPICS } from './coverage-data.mjs';

const PAGE = path.join(packageRoot, 'docs', 'coverage.md');
const REVIEW = 'agent-review';

const FINDS = /^(what it finds|what it reports|results)$/i;
const UNVERIFIED = /^(ambiguous\b.*|what it treats as ambiguous|could not verify\b.*)$/i;
const LIMITS = /^(limits|not covered yet)$/i;
// Says when a check runs, not what it finds.
const APPLIES = /^Applies\b/;
const STACK_OF = { supabase: 'Supabase', stripe: 'Stripe', nextjs: 'Next.js', workflows: 'GitHub Actions workflows', lockfiles: 'a lockfile' };

// ---- README reading ----

/** Splits Markdown into blocks: { type: 'para' | 'bullet' | 'row', text | cells }. */
function blocksOf(lines) {
  const blocks = [];
  let open = null;
  let header = null;
  for (const line of lines) {
    if (/^\s*\|/.test(line)) {
      const cells = line.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((c) => c.trim());
      if (!header) header = cells;
      else if (!cells.every((c) => /^:?-+:?$/.test(c))) blocks.push({ type: 'row', header, cells });
      open = null;
      continue;
    }
    header = null;
    if (!line.trim()) { open = null; continue; }
    const bullet = /^\s*(?:[-*]|\d+\.)\s+(.*)$/.exec(line);
    if (bullet) blocks.push(open = { type: 'bullet', text: bullet[1].trim() });
    else if (open) open.text += ` ${line.trim()}`;
    else blocks.push(open = { type: 'para', text: line.trim() });
  }
  return blocks;
}

const sentences = (text) => text.split(/(?<=[.!?])\s+(?=[A-Z`"(*])/);
const capital = (s) => s.replace(/^[a-z]/, (c) => c.toUpperCase());

// Sentences written for people working on VSG: they point at specs, source files or field names in the results file.
const INTERNAL = /`(?:docs|src)\/|^Category `|^See "Limits"|`subjects`|\bsubject `|\.mjs`/;

/** README text made fit for the page: no pointers to spec or source files, and no relative README paths. */
function clean(text) {
  const plain = text.replace(/`\.\.\/([\w-]+)\/README\.md`/g, 'the `$1` check')
    .replace(/the lists in the spec/g, 'fixed lists').replace(/,? and the other cases in the spec/g, ', and similar cases');
  const kept = sentences(plain).filter((s) => !INTERNAL.test(s)).join(' ');
  return capital(kept.replace(/^In short: /, '').trim());
}

/** One table row of a "finds" section as a sentence: the rule id column is dropped, the gate column goes in brackets. */
function rowText({ header, cells }) {
  let gate = '';
  const words = [];
  header.forEach((name, i) => {
    const cell = cells[i] ?? '';
    if (/^rule$/i.test(name)) return;
    if (/^(gate|blocks)$/i.test(name)) gate = /^(yes|blocks)/i.test(cell) ? 'blocks' : 'does not block';
    else words.push(cell);
  });
  const text = clean(words.join(' '));
  return gate ? `${text.replace(/\.$/, '')} (${gate}).` : text;
}

// A row of a results table ("Result | Rule | Gate"): it says what the check finds.
const resultRow = (b) => b.header.some((n) => /^rule$/i.test(n)) && b.header.some((n) => /^(gate|blocks)$/i.test(n));
const unverifiedRow = (b) => b.type === 'row' && b.header.some((n, i) => /^rule$/i.test(n) && /-unverified/.test(b.cells[i] ?? ''));

/** { summary, finds, unverified, limits } of a README. */
export function readReadme(text) {
  const lines = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  const intro = [];
  const sections = [];
  for (const line of lines) {
    const heading = /^##\s+(.*)$/.exec(line);
    if (heading) sections.push({ name: heading[1].trim(), lines: [] });
    else if (/^#\s/.test(line)) continue;
    else (sections.at(-1)?.lines ?? intro).push(line);
  }
  const out = { summary: '', finds: [], unverified: [], limits: [] };
  const spareRows = [];

  // the introduction, and READMEs without headings that label their bullets "Vulnerable:", "Limits:" and so on
  const about = [];
  for (const b of blocksOf(intro)) {
    if (b.type === 'row') { if (unverifiedRow(b)) spareRows.push(rowText(b)); else if (resultRow(b)) out.finds.push(rowText(b)); continue; }
    const label = b.type === 'bullet' ? /^(Vulnerable|Safe|Limits|Could not verify|Subject)\b[^:]*:\s*(.*)$/i.exec(b.text) : null;
    if (!label) { if (b.type === 'para') about.push(clean(b.text)); continue; }
    const kind = label[1].toLowerCase();
    const body = clean(label[2]);
    if (kind === 'vulnerable') out.finds.push(body);
    else if (kind === 'limits') out.limits.push(body);
    else if (kind === 'could not verify') out.unverified.push(body);
  }

  for (const section of sections) {
    const blocks = blocksOf(section.lines);
    if (FINDS.test(section.name)) {
      const listed = blocks.some((b) => b.type !== 'para');
      for (const b of blocks) {
        if (b.type === 'row') (unverifiedRow(b) ? spareRows : out.finds).push(rowText(b));
        else if (b.type === 'bullet' || !listed || b.text.startsWith('With `--extended`')) out.finds.push(clean(b.text));
      }
    } else if (UNVERIFIED.test(section.name)) {
      out.unverified.push(...blocks.filter((b) => b.type !== 'row').map((b) => clean(b.text)));
    } else if (LIMITS.test(section.name)) {
      out.limits.push(...blocks.filter((b) => b.type !== 'row').map((b) => clean(b.text)));
    }
  }
  // the "could not decide" row of a results table is used only when the README says nothing more about it
  if (!out.unverified.length) out.unverified.push(...spareRows.filter((s) => !/^(VSG )?could not decide\b/i.test(s)));
  for (const key of ['finds', 'unverified', 'limits']) out[key] = out[key].filter(Boolean);
  out.limits = out.limits.filter((l) => !/^Never prints/.test(l)); // a promise about the output, not a gap
  const first = about.find(Boolean) ?? out.finds[0] ?? '';
  out.summary = sentences(first)[0] ?? '';
  // the rest of the introduction says what is looked at, when there is no section that does
  const withoutApplies = (text) => sentences(text).filter((s) => !APPLIES.test(s)).join(' ');
  if (!out.finds.length) out.finds = [sentences(first).slice(1).join(' '), ...about.filter(Boolean).slice(1)].map(withoutApplies).filter(Boolean);
  // a summary that itself starts "Finds ..." is the list when the README lists nothing else
  if (!out.finds.length && /^Finds\b/.test(out.summary)) out.finds = [out.summary];
  // do not say the summary of the introduction a second time, unless that would leave nothing
  else if (about.some(Boolean)) out.finds = out.finds.map((f) => (out.summary && f.startsWith(out.summary) ? f.slice(out.summary.length).trim() : f)).filter(Boolean);
  return out;
}

// ---- the page ----

/** The gate condition under which a check is required, or null. */
function gateStack(id) {
  const row = Object.values(REQUIRED_CHECKS).flat().find((r) => typeof r === 'object' && r.id === id);
  return STACK_OF[row?.when] ?? null;
}

const isLive = (c) => c.modes.includes('url') && !c.modes.includes('scan');
const needsOf = (id) => ('needs' in CHECKS[id] ? CHECKS[id].needs : gateStack(id));

const GROUPS = [
  { title: 'Quick (`vsg scan`)', has: (c) => !isLive(c) && !c.extended && c.modes.includes('scan') && !needsOf(c.id) },
  { title: 'Quick, only when your project uses something in particular', has: (c) => !isLive(c) && !c.extended && c.modes.includes('scan') && needsOf(c.id) },
  { title: 'Deep (`vsg deep`, then `vsg report`)', has: (c) => !isLive(c) && !c.extended && !c.modes.includes('scan') },
  { title: 'Optional checks that need `--extended`', has: (c) => !isLive(c) && c.extended },
  { title: 'Live checks of your running site', has: isLive },
];

function runWith(c) {
  const flag = CHECKS[c.id].live ? ` ${CHECKS[c.id].live}` : '';
  if (isLive(c)) return c.extended ? `\`vsg release --url <address> --extended\`` : `\`vsg url <address>${flag}\``;
  const command = c.modes.includes('scan') ? 'vsg scan' : c.modes.includes('deep') ? 'vsg deep' : 'vsg release';
  return `\`${command}${c.extended ? ' --extended' : ''}\``;
}

const cell = (s) => String(s).replace(/\|/g, '\\|');
const bullets = (items) => items.map((i) => `- ${i}`);
const sameAs = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

function atAGlance(checks, docs) {
  const out = ['## At a glance', '', '"Can block" means that some of what the check finds stops a PASS with the result `BLOCKED`.', ''];
  for (const group of GROUPS) {
    const rows = checks.filter(group.has);
    if (!rows.length) continue;
    out.push(`### ${group.title}`, '', '| Check | What it looks for | Your project needs | Can block | Run with |', '| --- | --- | --- | --- | --- |');
    for (const c of rows) out.push(`| \`${c.id}\` | ${cell(docs.get(c.id).summary)} | ${cell(needsOf(c.id) ?? 'nothing special')} | ${CHECKS[c.id].block} | ${runWith(c)} |`);
    out.push('');
  }
  return out;
}

/** Every limit once, under its topic, naming the checks it comes from. */
function notChecked(checks, docs) {
  const out = ['## What VSG does not check', '', '### Not covered by any check', '', ...bullets(NOT_COVERED), '', 'The rest of this section collects what each check says it misses. The name in brackets is the check. A limit of one check may be covered by another.', ''];
  const seen = new Map(); // normalised text -> { text, topic, ids }
  for (const c of checks) {
    for (const text of docs.get(c.id).limits) {
      if (/warnings\b.*never block/i.test(text)) continue; // the table already says which checks cannot block
      const key = sameAs(text);
      if (!seen.has(key)) seen.set(key, { text, topic: CHECKS[c.id].topic, ids: [] });
      if (!seen.get(key).ids.includes(c.id)) seen.get(key).ids.push(c.id);
    }
  }
  for (const [topic, title] of Object.entries(TOPICS)) {
    const items = [...seen.values()].filter((i) => i.topic === topic);
    if (items.length) out.push(`### ${title}`, '', ...bullets(items.map((i) => `${i.text} (${i.ids.map((id) => `\`${id}\``).join(', ')})`)), '');
  }
  return out;
}

function perCheck(checks, titles, docs) {
  const out = ['## Per check', ''];
  for (const c of checks) {
    const doc = docs.get(c.id);
    out.push(`### ${titles.get(c.id)} (\`${c.id}\`)`, '', doc.summary, '');
    for (const [label, items] of [['Finds', doc.finds], ['Could not verify (never blocks)', doc.unverified], ['Does not cover', doc.limits]]) {
      if (items.length) out.push(`**${label}**`, '', ...bullets(items), '');
    }
  }
  return out;
}

const OPENING = `# What VSG checks, and what it does not

<!-- Generated by scripts/build-coverage.mjs. Do not edit this file: edit a check's README, then run npm run coverage. -->

This page helps you decide how far to trust a \`PASS\`. A \`PASS\` means VSG found none of the problems it knows how to look for, in the checks that ran. It is not a guarantee that your app is secure. Some checks run only when your project uses a certain tool, or when you ask for them. Before you rely on a \`PASS\`, read [what VSG does not check](#what-vsg-does-not-check).

## Words used on this page

- **Blocks**: the result is \`BLOCKED\`, meaning there is something to fix before you launch.
- **Could not verify**: VSG saw something it could not judge either way. It is listed for you to look at and never blocks.
- **\`--extended\`**: an option that adds checks using outside tools. Run \`vsg setup\` once to download them.
- **Lockfile**: the file that records the exact version of every package your app installs.
- **Route and server action**: the addresses and functions of your app that anyone on the internet can call.
- **RLS (row level security)**: database rules that decide which rows each user may see or change.
- **Degraded**: a check ran but could not read everything.
`;

/** Returns the page, or throws with every reason it cannot be written. */
export async function buildPage() {
  const found = await discoverChecks([defaultChecksDir]);
  const problems = [];
  const docs = new Map();
  const titles = new Map();
  for (const c of found) {
    titles.set(c.id, c.title);
    if (!CHECKS[c.id]) problems.push(`${c.id}: add it to CHECKS in scripts/coverage-data.mjs.`);
    if (c.id === REVIEW) { docs.set(c.id, REVIEW_ENTRY); continue; }
    const file = path.join(defaultChecksDir, c.id, 'README.md');
    if (!fs.existsSync(file)) { problems.push(`${c.id}: src/checks/${c.id}/README.md is missing. Write it, with a "## Limits" section that says what the check does not cover.`); continue; }
    const doc = readReadme(fs.readFileSync(file, 'utf8'));
    if (!doc.summary) problems.push(`${c.id}: its README needs a one-sentence summary under the title.`);
    if (!doc.finds.length) problems.push(`${c.id}: its README does not say what the check finds. Add a "## What it finds" section.`);
    if (!doc.limits.length) problems.push(`${c.id}: its README does not say what the check does not cover. Add a "## Limits" section.`);
    docs.set(c.id, doc);
  }
  for (const row of Object.values(REQUIRED_CHECKS).flat()) {
    if (typeof row === 'object' && !titles.has(row.id)) problems.push(`${row.id}: the gate table names it, but there is no such check.`);
  }
  if (problems.length) throw new Error(problems.join('\n'));
  const lines = [...atAGlance(found, docs), ...notChecked(found, docs), `## ${TEST_FILES.title}`, '', ...TEST_FILES.paragraphs.flatMap((t) => [t, '']), ...perCheck(found, titles, docs)];
  return { page: `${OPENING}\n${lines.join('\n').trimEnd()}\n`, ids: found.map((c) => c.id) };
}

/** The lines of a page that belong to one check: its table row, its limits and its own section. */
function partOf(page, id) {
  const tag = `\`${id}\``;
  const section = page.split(/\n(?=###? )/).find((s) => s.split('\n')[0].endsWith(`(${tag})`)) ?? '';
  return `${page.split('\n').filter((l) => l.includes(tag)).join('\n')}\n${section}`;
}

async function main(argv) {
  const check = argv.includes('--check');
  let built;
  try { built = await buildPage(); } catch (e) {
    console.error(`Cannot build docs/coverage.md:\n${e.message}`);
    return 1;
  }
  if (!check) {
    fs.writeFileSync(PAGE, built.page);
    console.log(`Wrote docs/coverage.md (${built.ids.length} checks).`);
    return 0;
  }
  const current = fs.existsSync(PAGE) ? fs.readFileSync(PAGE, 'utf8').replace(/\r\n/g, '\n') : '';
  if (current === built.page) {
    console.log('docs/coverage.md is current.');
    return 0;
  }
  const differ = built.ids.filter((id) => partOf(current, id) !== partOf(built.page, id));
  console.error(`docs/coverage.md is out of date. ${differ.length ? `Checks that differ: ${differ.join(', ')}.` : 'The difference is outside the per-check text.'} Run npm run coverage.`);
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main(process.argv.slice(2));
