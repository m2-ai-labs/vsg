// Portfolio runner: runs each registered product through the same pipeline, one after another, and writes a summary.
import fs from 'node:fs';
import path from 'node:path';
import { UsageError } from '../core/errors.mjs';
import { scrubText, scrubUrl } from '../core/findings.mjs';
import { EXIT_CODES } from '../core/gate.mjs';
import { runPipeline } from '../core/pipeline.mjs';
import { decodeText } from '../core/scope.mjs';

export const KEEP_DAYS = 90;
const RANK = { PASS: 0, INCOMPLETE: 1, BLOCKED: 2 };
const DAY_MS = 24 * 60 * 60 * 1000;
export const worst = (verdicts) => verdicts.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'PASS');

/** Reads and validates portfolio.json. Relative product paths resolve against the config file's folder. */
export function loadPortfolio(file) {
  let data;
  try { data = JSON.parse(decodeText(fs.readFileSync(file)) ?? ''); } catch (e) {
    throw new UsageError(e.code === 'ENOENT' ? `${file} does not exist. Create it as { "schemaVersion": 1, "products": [{ "name", "path", "url"?, "mode": "scan"|"deep" }] }.` : `${file} is not valid JSON (${e.message}). Fix it and rerun.`);
  }
  if (data?.schemaVersion !== 1 || !Array.isArray(data.products)) throw new UsageError(`${file} must be { "schemaVersion": 1, "products": [...] }.`);
  const names = new Set();
  return data.products.map((p, i) => {
    const where = `${file} product ${i + 1}`;
    if (!p || typeof p !== 'object') throw new UsageError(`${where} must be an object.`);
    if (typeof p.name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(p.name)) throw new UsageError(`${where} needs a "name" of letters, digits, dot, dash or underscore (it becomes a folder name).`);
    if (names.has(p.name.toLowerCase())) throw new UsageError(`${where}: duplicate name "${p.name}".`);
    names.add(p.name.toLowerCase());
    if (typeof p.path !== 'string' || !p.path.trim()) throw new UsageError(`${where} ("${p.name}") needs a "path".`);
    if (!['scan', 'deep'].includes(p.mode)) throw new UsageError(`${where} ("${p.name}") needs "mode" set to scan or deep.`);
    if (p.url !== undefined && typeof p.url !== 'string') throw new UsageError(`${where} ("${p.name}"): "url" must be a string.`);
    return { name: p.name, path: path.resolve(path.dirname(file), p.path), url: p.url, mode: p.mode };
  });
}

const inside = (child, parent) => { const r = path.relative(parent, child); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };

/** Removes dated folders (YYYY-MM-DD) older than KEEP_DAYS. Returns the removed names. */
export function prune(root, now) {
  const removed = [];
  let entries;
  try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return removed; }
  for (const e of entries) {
    if (!e.isDirectory() || !/^\d{4}-\d{2}-\d{2}$/.test(e.name)) continue;
    const t = Date.parse(`${e.name}T00:00:00Z`);
    if (!Number.isNaN(t) && now - t > KEEP_DAYS * DAY_MS) { fs.rmSync(path.join(root, e.name), { recursive: true, force: true }); removed.push(e.name); }
  }
  return removed;
}

const fromResult = (r) => ({ verdict: r.verdict, mustFix: r.counts.mustFix ?? r.counts.blocking, notRun: r.coverage.filter((c) => c.status === 'not_run').map((c) => c.id), report: r.outputs.report });

/**
 * Runs every product. deps: { home, checks, registry, now, progress, prepareLive } where prepareLive(url, repo) authorizes a url
 * (throwing on an unregistered origin) and returns { flags, info }.
 */
export async function runPortfolio(products, { home, checks, registry, offline = false, now = () => new Date(), progress = () => {}, prepareLive }) {
  const date = now().toISOString().slice(0, 10);
  const root = path.join(home, 'portfolio');
  const dir = path.join(root, date);
  fs.mkdirSync(dir, { recursive: true });
  const rows = [];
  for (const p of products) {
    const out = path.join(dir, p.name);
    const row = { name: p.name, path: p.path, mode: p.mode, verdict: 'INCOMPLETE', mustFix: 0, notRun: [], report: null, url: null, error: null };
    try {
      if (!fs.existsSync(p.path) || !fs.statSync(p.path).isDirectory()) throw new Error(`path "${p.path}" is not a directory`);
      if (inside(out, p.path)) throw new Error(`the output folder ${out} is inside the product; set VSG_HOME outside the repository`);
      progress(`${p.name}: ${p.mode}`);
      const r = await runPipeline({ mode: p.mode, repo: p.path, out, checks, registry, now, progress, flags: { offline } });
      Object.assign(row, fromResult(r));
      if (p.url) {
        let live = null;
        try { live = prepareLive(p.url, p.path); } catch (e) {
          row.url = { status: 'not run', reason: scrubText(e.message) };
          row.verdict = worst([row.verdict, 'INCOMPLETE']);
        }
        if (live) {
          progress(`${p.name}: url ${live.info?.target ?? scrubUrl(p.url)}`);
          try {
            const u = await runPipeline({ mode: 'url', repo: p.path, out: path.join(out, 'url'), checks, registry, now, progress,
              flags: { ...live.flags, target: live.info.target, authorization: live.info.authorization } });
            const x = fromResult(u);
            row.url = { status: 'ran', ...x };
            row.verdict = worst([row.verdict, x.verdict]);
            row.mustFix += x.mustFix;
            row.notRun.push(...x.notRun.map((id) => `url:${id}`));
          } catch (e) { row.url = { status: 'failed', reason: e.message }; row.verdict = worst([row.verdict, 'INCOMPLETE']); }
        }
      }
    } catch (e) {
      row.verdict = 'INCOMPLETE';
      row.error = e.message;
    }
    rows.push(row);
  }
  const verdict = worst(rows.map((r) => r.verdict));
  const summary = { schemaVersion: 1, date, verdict, exitCode: EXIT_CODES[verdict], products: rows };
  fs.writeFileSync(path.join(dir, 'summary.json'), `${JSON.stringify(summary, null, 2)}\n`);
  fs.writeFileSync(path.join(dir, 'summary.md'), summaryMarkdown(summary));
  const pruned = prune(root, now().getTime());
  return { summary, dir, pruned, exitCode: summary.exitCode };
}

// Markdown reads a backslash before punctuation as an escape, so those are doubled, before the pipes are escaped. Any other
// backslash is plain text and stays single, so a Windows path reads as it was.
const ESCAPABLE = /[!-/:-@[-`{-~]/;
const cell = (s) => String(s)
  .replace(/\\/g, (slash, at, all) => (ESCAPABLE.test(all.charAt(at + 1)) ? '\\\\' : slash))
  .replace(/\|/g, '\\|')
  .replace(/\r?\n/g, ' ');

export function summaryMarkdown(s) {
  const lines = [`# Portfolio ${s.verdict}: ${s.date}`, '', `${s.products.length} product(s). Exit code ${s.exitCode}.`, '',
    '| Product | Mode | Verdict | Must fix | Checks not run | Report |', '| --- | --- | --- | --- | --- | --- |'];
  for (const p of s.products) {
    const notRun = p.error ? `run failed: ${p.error}` : p.notRun.length ? `${p.notRun.length}: ${p.notRun.join(', ')}` : 'none';
    lines.push(`| ${cell(p.name)} | ${p.mode} | ${p.verdict} | ${p.mustFix} | ${cell(notRun)} | ${cell(p.report ?? 'none')} |`);
  }
  const urlNotes = s.products.filter((p) => p.url && p.url.status !== 'ran');
  if (urlNotes.length) lines.push('', '## Live checks that did not run', '', ...urlNotes.map((p) => `- ${p.name}: ${p.url.status}: ${p.url.reason}`));
  return `${lines.join('\n')}\n`;
}
