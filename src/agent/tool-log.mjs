// The assistant's own record of what it did (docs/review.md, "What was read"). Claude Code prints every tool call and its answer as one JSON
// line each; Codex prints every command and its output. From that VSG works out which lines of which files the assistant was shown. Only
// lines it was really shown count: a refused call, an error or a name in a search result does not. Lines that only a search showed are kept
// apart (`searched`): two lines that match a word are not a file somebody read. The calls of its helpers (subagents) are
// in the same log and count the same. Where the log names a file and does not show what was printed, the file is "unclear": nobody may say
// that it was left out.
import fs from 'node:fs';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { listFiles } from '../core/detect.mjs';
import { cleanLine } from '../core/findings.mjs';

const MAX_LINE = 64 * 1024 * 1024;
const MAX_EVENTS = 4000;
const parse = (text) => { try { return JSON.parse(text); } catch { return null; } };
/** Commands that print files. What they printed is compared with the files they name. */
const READS = /\b(?:cat|sed|head|tail|nl|less|more|awk|bat|type|Get-Content|gc|cut|sort|uniq|tac|diff|strings|git\s+(?:show|diff|blame|log)|xargs)\b/;
const SEARCHES = /\b(?:rg|grep|Select-String|findstr|ls|dir|find|Get-ChildItem)\b/;
const GREPS = /\b(?:rg|[ef]?grep|Select-String|findstr)\b/;
/** The steps of a command, each { text, search }. A step is a search when a search program decides which lines it prints ("grep x a.js | head", "cat a.js | grep x"). */
function stepsOf(command) {
  const inner = /^\S*(?:bash|zsh|sh|pwsh|powershell)(?:\.exe)?"?\s+(?:-\w+\s+)+(["'])([\s\S]*)\1\s*$/i.exec(command.trim())?.[2] ?? command;
  return (inner.replace(/\d?>&\d|&>/g, ' ').match(/(?:"[^"]*"|'[^']*'|[^;&\n"']|["'])+/g) ?? []).map((text) => {
    const stages = text.replace(/"[^"]*"|'[^']*'/g, 'x').split('|');
    const last = stages.findLastIndex((s) => GREPS.test(s));
    return { text, search: last >= 0 && !stages.slice(last + 1).some((s) => /\bxargs\b/.test(s)) };
  });
}
const isTest = (command) => /vsg-proofs/.test(command) && /\b(?:node|npx|pnpm|yarn|bunx?)\b/.test(command);
const list = (v) => (Array.isArray(v) ? v : []);
const textOf = (content) => (typeof content === 'string' ? content : list(content).map((c) => (typeof c?.text === 'string' ? c.text : '')).join('\n'));

/** Adds the lines from..to of a file to `opened` (Map file -> [[from, to]], sorted and without overlaps). */
export function addLines(opened, file, from, to) {
  const ranges = [...(opened.get(file) ?? []), [from, to]].sort((a, b) => a[0] - b[0]);
  const out = [];
  for (const [a, b] of ranges) {
    const last = out.at(-1);
    if (last && a <= last[1] + 1) last[1] = Math.max(last[1], b);
    else out.push([a, b]);
  }
  opened.set(file, out);
}

/** Lines given one by one, as few ranges. A gap of one or two lines (blank ones, a lone bracket) is closed. */
function addNumbers(opened, file, numbers) {
  let start = null;
  let last = null;
  for (const n of [...numbers].sort((a, b) => a - b)) {
    if (start !== null && n > last + 3) { addLines(opened, file, start, last); start = null; }
    start ??= n;
    last = n;
  }
  if (start !== null) addLines(opened, file, start, last);
}

/**
 * Reads the output of one run as it comes. `kind` is claude or codex, `base` the folder relative names start from, `isTest(path)` says
 * whether a command names a proof test. `onEvent({ kind, text })` is called for each thing the assistant does, for the progress line.
 * `onResult` is called when Claude Code has finished one answer. Returns { feed(chunk), end(), opened, searched, unclear, state, stats, events, answer } where `answer` is what read() of the assistant needs.
 */
export function toolLog({ kind, repo, base = repo, onEvent = () => {}, onResult = () => {}, now = Date.now }) {
  const root = fs.realpathSync(repo);
  const started = now();
  const opened = new Map();
  const searched = new Map(); // the lines only a search showed
  const unclear = new Set(); // files a command named, of which the log does not show enough
  const state = { blind: false }; // a helper worked and its own calls are not in the log
  const stats = { read: 0, searched: 0, tests: 0, wrote: 0 };
  const events = [];
  const answer = { result: null, model: null, session: null, messages: [], blocked: 0, failed: null, plain: '' };
  const waiting = new Map(); // tool call id -> call
  const contents = new Map();
  const helpers = new Set(); // ids of the calls that started a helper whose own calls were seen
  const places = new Map(); // who (null for the assistant itself) -> the folders it changed to
  const saved = new Map(); // a large output the assistant kept in a file of its own -> the project files it came from
  const linesOf = (rel) => {
    if (!contents.has(rel)) { let t = ''; try { t = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { /* gone */ } contents.set(rel, t.replace(/\r?\n$/, '').split(/\r?\n/)); }
    return contents.get(rel);
  };
  /** A name from the log as a path inside the project, or null. */
  const inProject = (name, from = base) => {
    if (typeof name !== 'string' || !name) return null;
    // Git Bash writes D:\x as /d/x
    const given = process.platform === 'win32' ? name.replace(/^\/([A-Za-z])\//, '$1:/') : name;
    let abs = path.resolve(from, given);
    try { abs = fs.realpathSync(abs); if (!fs.statSync(abs).isFile()) return null; } catch { return null; }
    const rel = path.relative(root, abs);
    return rel && !rel.startsWith('..') && !path.isAbsolute(rel) ? rel.split(path.sep).join('/') : null;
  };
  const event = (type, text) => {
    const e = { at: now() - started, kind: type, text: cleanLine(String(text ?? '')).slice(0, 300) };
    if (events.length < MAX_EVENTS) events.push(e);
    onEvent(e);
  };
  const mark = (rel, numbers, into = opened) => { const total = linesOf(rel).length; addNumbers(into, rel, [...numbers].filter((n) => n >= 1 && n <= total)); };

  /** Lines such as "src/a.ts:12:text" (a match) or "src/a.ts-13-text" (a line around it) in the output of a search. */
  const searchLines = (text, only, from) => {
    const found = new Map();
    const add = (rel, n) => { if (!found.has(rel)) found.set(rel, new Set()); found.get(rel).add(n); };
    const names = new Map();
    const fileAt = (name) => { if (!names.has(name)) names.set(name, inProject(name, from)); return names.get(name); };
    for (const line of text.split('\n')) {
      if (only) { const m = /^(\d+)[:-]/.exec(line); if (m) { add(only, Number(m[1])); continue; } }
      for (const m of line.matchAll(/([:-])(\d+)\1/g)) {
        const rel = m.index ? fileAt(line.slice(0, m.index)) : null;
        if (rel) { add(rel, Number(m[2])); break; }
        if (m[1] === ':') break;
      }
    }
    for (const [rel, numbers] of found) mark(rel, numbers, searched);
  };

  let all = null;
  /** Every file of the project, for names with * in them. */
  const every = () => (all ??= listFiles(root));
  const matching = (pattern, from) => {
    // the folder as it really is: the project may be reached through a link (on a Mac, the temporary folder is one)
    let folder = path.resolve(from, pattern.replace(/[^/\\]*[*?[{].*$/, '.'));
    try { folder = fs.realpathSync(folder); } catch { /* not there: nothing will match */ }
    const start = path.relative(root, folder).split(path.sep).join('/');
    if (start.startsWith('..')) return [];
    const tail = /[^/\\]*[*?[{].*$/.exec(pattern)[0];
    // {a,b} becomes (a|b), as the shell reads it
    const text = tail.replace(/[.+^$()[\]|\\]/g, '\\$&').replace(/\*\*\/?/g, '\0').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\0/g, '.*').replace(/\{([^{}]*)\}/g, (_, x) => `(?:${x.split(',').join('|')})`);
    let re;
    try { re = new RegExp(`^${text}$`); } catch { return []; }
    const base2 = start ? `${start}/` : '';
    return every().filter((f) => f.startsWith(base2) && re.test(f.slice(base2.length)));
  };
  /** The project files a command names, tried from each folder it may have run in. */
  const namedIn = (command, from) => {
    const found = new Set();
    // a name in quotes is one name; brackets and round brackets are part of many route folders
    const words = new Set([...command.matchAll(/"([^"\n]+)"|'([^'\n]+)'/g)].map((m) => m[1] ?? m[2]).concat(command.split(/[\s'"`;|&<>]+/)).map((w) => w.replace(/\\([()[\] ])/g, '$1').replace(/^HEAD:/, '')));
    for (const word of words) {
      if (!word || word.length > 400 || word.startsWith('-')) continue;
      for (const dir of from) {
        const rel = inProject(word, dir) ?? inProject(word.replace(/^\(+|\)+$/g, ''), dir);
        if (rel) { found.add(rel); break; }
        const some = /[*?{]/.test(word) && !/\s/.test(word) ? matching(word, dir) : [];
        for (const one of some) found.add(one);
        if (some.length) break;
      }
    }
    return found;
  };
  /** Marks the lines of `files` that the output really holds. A file of which it holds nothing is unclear. */
  const showed = (files, output, into = opened) => {
    const lines = output.split(/\r?\n/);
    const shown = new Set(lines.flatMap((l) => [l.replace(/^\s*\d+[\t:\- ]/, '').trim(), l.replace(/^[+-]/, '').trim(), l.trim()]).filter((l) => /\w.*\w.*\w/.test(l)));
    for (const rel of files) {
      const numbers = linesOf(rel).flatMap((l, n) => (shown.has(l.trim()) ? [n + 1] : []));
      if (numbers.length) { mark(rel, numbers, into); event(into === opened ? 'read' : 'search', rel); } else if (into === opened && shown.size && !opened.has(rel)) unclear.add(rel);
    }
  };
  /** A shell command and what it printed: the same for both assistants. */
  const shellAnswer = (command, output, from) => {
    if (isTest(command)) { stats.tests++; return; }
    if (!output.trim()) return;
    const steps = stepsOf(command);
    const reads = steps.some((s) => !s.search && READS.test(s.text));
    const searches = SEARCHES.test(command);
    // counting, listing and asking for the state of the project shows nobody any code
    const known = reads || searches || /^\s*(?:cd\b[^&;]*(?:&&|;)\s*)?(?:echo|pwd|git|wc|mkdir|which)\b/.test(command);
    if (known && !reads && !searches) return;
    if (searches && !reads) stats.searched++; else stats.read++;
    const files = namedIn(command, from);
    // the names a list handed to the next command are not in the command
    if (!files.size && /\bxargs\b/.test(command)) for (const rel of every()) if (output.includes(linesOf(rel).find((l) => l.trim().length > 20)?.trim() ?? '\0')) files.add(rel);
    // a large output is kept in a file, and the log shows only its beginning
    const kept = /(?:saved to|written to): ?([^\r\n]+)/.exec(output)?.[1]?.trim();
    const whole = !kept && !/<persisted-output>|\btruncated\b/.test(output);
    if (kept) saved.set(path.basename(kept), files);
    for (const name of namedIn2(command)) for (const rel of saved.get(name) ?? []) files.add(rel);
    // what only a search step names was searched, whatever another step of the same command read
    const elsewhere = namedIn(steps.filter((s) => !s.search).map((s) => s.text).join('\n'), from);
    const only = new Set(reads || !searches ? [...namedIn(steps.filter((s) => s.search).map((s) => s.text).join('\n'), from)].filter((rel) => !elsewhere.has(rel)) : files);
    showed([...files].filter((rel) => !only.has(rel)), output);
    showed([...only].filter((rel) => linesOf(rel).some((l) => l.trim().length > 8 && output.includes(l.trim()))), output, searched);
    // a program of the assistant's own may print anything
    if (!whole || !known) for (const rel of files) if (!only.has(rel)) unclear.add(rel);
    for (const dir of from) searchLines(output, null, dir);
  };
  const namedIn2 = (command) => command.split(/[\s'"`;|&()<>\\/]+/).filter((w) => saved.has(w));

  const claudeCall = (c, by) => {
    const i = c.input ?? {};
    waiting.set(c.id, { ...c, by });
    if (c.name === 'Read') event('read', inProject(i.file_path) ?? 'a file');
    else if (c.name === 'Grep' || c.name === 'Glob') event('search', i.pattern);
    else if (c.name === 'Bash') event(isTest(String(i.command ?? '')) ? 'test' : 'command', i.command);
    else if (c.name === 'Write' || c.name === 'Edit') event('write', path.basename(String(i.file_path ?? '')));
    else if (c.name === 'Agent' || c.name === 'Task') event('helper', i.description);
    else event('other', c.name);
  };
  const claudeAnswer = (r) => {
    const c = waiting.get(r.tool_use_id);
    waiting.delete(r.tool_use_id);
    if (!c) return;
    if (c.name === 'Agent' || c.name === 'Task') { if (r.is_error !== true && !helpers.has(c.id)) state.blind = true; return; }
    if (r.is_error === true) return;
    const i = c.input ?? {};
    const text = textOf(r.content);
    if (c.name === 'Read') {
      const rel = inProject(i.file_path);
      const from = saved.get(path.basename(String(i.file_path ?? '')));
      if (!rel && from) { showed([...from], text); return; }
      if (!rel) return;
      stats.read++;
      const numbers = [...text.matchAll(/^\s*(\d+)(?:\u2192|\t)/gm)].map((m) => Number(m[1]));
      if (numbers.length) { mark(rel, numbers); return; }
      // no numbers in the answer (an empty file, another version of the tool): what was asked for
      const start = Number.isInteger(i.offset) && i.offset > 0 ? i.offset : 1;
      if (text.trim()) addLines(opened, rel, start, Math.min(linesOf(rel).length, start + (Number.isInteger(i.limit) ? i.limit : text.split('\n').length) - 1));
    } else if (c.name === 'Grep') {
      stats.searched++;
      if (i.output_mode === 'content') searchLines(text, inProject(i.path), base);
    } else if (c.name === 'Glob') stats.searched++;
    else if (c.name === 'Bash') {
      const command = String(i.command ?? '');
      const been = places.get(c.by) ?? [base];
      for (const m of command.matchAll(/(?:^|[;&|(]\s*)cd\s+("[^"]+"|'[^']+'|[^\s;&|)]+)/g)) {
        const to = m[1].replace(/^["']|["']$/g, '');
        const abs = path.resolve(been.at(-1), process.platform === 'win32' ? to.replace(/^\/([A-Za-z])\//, '$1:/') : to);
        if (!been.includes(abs)) been.push(abs);
      }
      places.set(c.by, been.slice(-6));
      shellAnswer(command, text, [...new Set([base, ...been].reverse())]);
    } else if (c.name === 'Write' || c.name === 'Edit') stats.wrote++;
  };

  /** Codex reads with shell commands. The project is some folders up in a run that may write, so a name is tried from both places. */
  const codexCommand = (item) => {
    if (item.status === 'declined') { answer.blocked++; return; }
    shellAnswer(String(item.command ?? ''), String(item.aggregated_output ?? ''), [...new Set([typeof item.cwd === 'string' ? item.cwd : base, root])]);
  };

  const line = (text) => {
    if (!text.trim()) return;
    const doc = parse(text);
    if (!doc || typeof doc !== 'object') { answer.plain = `${answer.plain}${text}\n`.slice(-20_000); return; }
    if (kind === 'claude') {
      for (const x of Array.isArray(doc) ? doc : [doc]) {
        if (typeof x?.session_id === 'string') answer.session ??= x.session_id;
        if (typeof x?.thread_id === 'string') answer.session ??= x.thread_id;
        const by = x?.parent_tool_use_id ?? null;
        if (by) helpers.add(by);
        if (x?.type === 'system' && typeof x.model === 'string') answer.model = x.model;
        else if (x?.type === 'result') { answer.result = x; onResult(x); }
        else if (x?.type === 'assistant') for (const c of list(x.message?.content)) { if (c?.type === 'tool_use') claudeCall(c, by); else if (c?.type === 'text' && !by) answer.messages.push(String(c.text ?? '')); }
        if (x?.type === 'user') for (const c of list(x.message?.content)) if (c?.type === 'tool_result') claudeAnswer(c);
      }
      return;
    }
    const item = doc.item ?? {};
    if (doc.type === 'item.started' && item.type === 'command_execution') event(isTest(item.command) ? 'test' : 'command', item.command);
    else if (doc.type === 'item.completed' && item.type === 'command_execution') codexCommand(item);
    else if (doc.type === 'item.completed' && item.type === 'agent_message') answer.messages.push(String(item.text ?? ''));
    else if (doc.type === 'item.completed' && item.type === 'file_change') { stats.wrote++; event('write', path.basename(String(item.changes?.[0]?.path ?? ''))); }
    else if (doc.type === 'turn.failed' || doc.type === 'error') answer.failed = String(doc.error?.message ?? doc.message ?? 'it reported an error');
  };

  const decoder = new StringDecoder('utf8');
  let rest = '';
  const feed = (chunk) => {
    rest += typeof chunk === 'string' ? chunk : decoder.write(chunk);
    let at;
    while ((at = rest.indexOf('\n')) >= 0) { line(rest.slice(0, at)); rest = rest.slice(at + 1); }
    if (rest.length > MAX_LINE) rest = '';
  };
  return { unclear, state, feed, end() { feed(decoder.end()); if (rest) line(rest); rest = ''; }, opened, searched, stats, events, answer };
}
