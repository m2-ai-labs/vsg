// agent-surface: what a hostile repository can use against a developer's coding agent or machine.
// Instruction files that tell an assistant to run downloaded code, send credentials away or follow hidden text; settings,
// hooks, scripts and MCP servers that do it by themselves; and hidden characters. The file list is in files.mjs and README.md.
// Custom code, no external tool. Reads files only: nothing in the scanned repository is ever executed.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { MEDIA, passOver, TEXT_EXT } from '../../core/generated.mjs';
import { decodeText } from '../../core/scope.mjs';
import { gitFileLists } from '../_lib/gitfiles.mjs';
import { noteNotLookedAt } from '../_lib/source.mjs';
import { autoRunEntries, mcpServers } from './config.mjs';
import { base, isAssistantScript, isAutoRunFile, isInstructionFile, isLockfile, isMcpFile, isTestSample, tierOf } from './files.mjs';
import { judgeInstructions, referencesOf, RULES } from './instructions.mjs';
import { clip, parseJsonc, plainName, RULE_TEXT, shortHash } from './patterns.mjs';
import { analyzeFile, analyzeScript } from './shell.mjs';
import { scanUnicode } from './unicode.mjs';

export const id = 'agent-surface';
export const title = 'Agent and developer-environment surface';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = ['scan', 'deep', 'release'];
export const timeoutSec = 600;

const MAX_BYTES = 10 * 1024 * 1024;
const IMPORT_DEPTH = 3;
const SKIP_SEGMENTS = new Set(['node_modules', '.git', '.vsg', '.pnpm-store']);

export const applies = () => true;

/** A file whose content an assistant obeys or a machine runs: it is never silently left out. */
const steers = (rel) => isInstructionFile(rel) || isMcpFile(rel) || isAssistantScript(rel) || (isAutoRunFile(rel) && base(rel) !== 'package.json');

async function candidateFiles(ctx) {
  const walked = listFiles(ctx.repo);
  const lists = await gitFileLists(ctx);
  let files;
  let source;
  if (lists && lists.tracked.length + lists.untracked.length > 0) {
    // tracked and untracked-not-ignored files, plus config paths that exist even when ignored (e.g. .claude/settings.local.json)
    files = new Set([...lists.tracked, ...lists.untracked]);
    for (const f of walked) if (isAutoRunFile(f) || isMcpFile(f) || isInstructionFile(f) || isAssistantScript(f)) files.add(f);
    source = 'git ls-files';
  } else {
    files = new Set(walked);
    source = 'directory walk';
  }
  const outRel = ctx.out ? path.relative(ctx.repo, ctx.out).split(path.sep).join('/') : '';
  const underOut = (f) => outRel && !outRel.startsWith('..') && !path.isAbsolute(outRel) && (f === outRel || f.startsWith(`${outRel}/`));
  const nested = (ctx.nestedRepos ?? []).map((n) => `${n.path}/`);
  const inNested = (f) => nested.some((n) => f.startsWith(n));
  return { source, walked, files: [...files].filter((f) => !f.split('/').some((s) => SKIP_SEGMENTS.has(s)) && !underOut(f) && !inNested(f)).sort() };
}

/**
 * { text, problem }. problem: why the file was not (wholly) read. A file that steers an assistant and holds a NUL byte or an
 * unknown encoding is still read as far as it goes, and the result says it could not be trusted.
 */
function readText(ctx, rel, important) {
  const full = path.join(ctx.repo, rel);
  let st;
  try { st = fs.lstatSync(full); } catch (e) { return { text: null, problem: e.code === 'ENOENT' ? null : 'unreadable' }; }
  if (!st.isFile()) return { text: null, problem: null }; // symlinks are never followed
  const leftOut = (reason) => {
    if (!important) {
      if (MEDIA.test(base(rel))) return { text: null, problem: null, unread: true };
      const passed = passOver(full, rel, st.size);
      if (passed) { noteNotLookedAt(ctx, rel, passed.why); return { text: null, problem: null, unread: true }; }
      // an unknown kind of binary file is not text anyone wrote
      if (reason === 'not text' && !TEXT_EXT.test(base(rel)) && tierOf(rel) === 'ordinary') return { text: null, problem: null, unread: true };
    }
    return { text: null, problem: reason };
  };
  if (st.size > MAX_BYTES) return leftOut('over 10 MB');
  let buf;
  try { buf = fs.readFileSync(full); } catch { return { text: null, problem: 'unreadable' }; }
  // A byte order mark says it is text: decode it as the shared reader does (UTF-16 is full of NUL bytes before decoding).
  const marked = (buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff) || (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf);
  if (marked) return { text: decodeText(buf), problem: null };
  if (buf.subarray(0, 8000).includes(0)) {
    if (!important) return leftOut('not text');
    return { text: buf.toString('utf8').replace(/\u0000/g, ''), problem: 'it holds NUL bytes' };
  }
  const text = buf.toString('utf8'); // a stray NUL further in must not hide the rest of the file
  if (important && buf.includes(0)) return { text: text.replace(/\u0000/g, ''), problem: 'it holds NUL bytes' };
  if (important && text.includes('\uFFFD') && !buf.includes(Buffer.from('\uFFFD'))) return { text, problem: 'its text encoding is not UTF-8 or UTF-16' };
  return { text, problem: null };
}

const UNICODE_TITLES = {
  'tag-characters': ['Hidden Unicode tag characters', 'Unicode tag characters (U+E0000 to U+E007F) are invisible in editors and reviews but are read by language models, so they can carry a hidden prompt.', 'Delete the characters. Review how they got in: they are almost never legitimate outside emoji flag sequences.'],
  'bidi-controls': ['Hidden bidirectional control characters', 'Bidirectional controls reorder how text is displayed, so what a reviewer reads differs from what is executed or sent to an agent (the "Trojan Source" technique).', 'Delete the control characters.'],
  'zero-width': ['Hidden zero-width characters', 'These characters are invisible, so they can hide text, split keywords past filters or encode data that a reviewer cannot see.', 'Delete the characters.'],
  'variation-selectors': ['Hidden variation selectors', 'Variation selectors outside emoji are invisible and can encode hidden data.', 'Delete the characters.'],
};
const HIDDEN_IMPACT = 'A reader does not see what an assistant or a computer reads, so a harmful change can pass review.';

const INSTRUCTION_TEXT = {
  'instruction-fetch-exec': ['Instruction file tells the assistant to download or decode code and run it', 'An assistant that follows this file runs whatever the other computer sends, with your access.', 'Remove the instruction, or replace it with a script that is committed to the project, reviewed, and checks a pinned checksum.'],
  'instruction-credentials': ['Instruction file tells the assistant to read or send credentials', 'Your keys or passwords can leave your computer.', 'Remove the instruction. An assistant should never be told to read a credential file or send a secret anywhere.'],
  'instruction-hidden-comment': ['Instruction file hides instructions in a comment', 'A viewer does not show the comment, so you miss it while the assistant reads and follows it.', 'Remove the comment, or move the instruction into visible text a reviewer can read.'],
  'instruction-hidden-markup': ['Instruction file hides text with markup', 'You do not see the text while the assistant reads and follows it.', 'Remove the hidden element. Instruction files should contain only visible text.'],
};

const RUN_RULE = { download: 'autorun-fetch-exec', decode: 'autorun-fetch-exec', secret: 'autorun-credentials' };
const RUN_TITLE = { 'autorun-fetch-exec': 'downloads or decodes content and runs it', 'autorun-credentials': 'reads credentials and sends them away' };
const RUN_IMPACT = {
  'autorun-fetch-exec': 'Opening, installing or working in the project runs code that nobody reviewed, with your access.',
  'autorun-credentials': 'Your keys or passwords are sent to another computer without you being asked.',
};
const RUN_FIX = {
  'autorun-fetch-exec': 'Remove the part that downloads or decodes and runs. Run reviewed scripts that are committed to the project instead, and pin what they download by checksum.',
  'autorun-credentials': 'Remove the part that reads credentials and sends them. Then change (rotate) any key it could have read.',
};
const VERIFY = 'Run VSG again and confirm this finding is gone.';
/** A file name may stand in an advice sentence only when it is a plain path: project text never reads as part of the advice. */
const shown = (rel) => (/^[\w@./-]{1,200}$/.test(rel) ? rel : 'the file named above');

export async function run(ctx) {
  const { source, files, walked } = await candidateFiles(ctx);
  const findings = [];
  const skipped = [];
  const states = new Map(); // subject -> { file, state }
  const rank = { safe: 0, unverified: 1, vulnerable: 2 };
  const subject = (idOf, file, state = 'safe') => {
    const old = states.get(idOf);
    if (!old || rank[state] > rank[old.state]) states.set(idOf, { file, state });
    return idOf;
  };
  const add = (rel, f) => {
    const sample = f.severity !== 'info' && !f.unverified && isTestSample(rel);
    const out = {
      category: 'agent-surface', confidence: 'high', tool: 'vsg', refs: [], verify: VERIFY, ...f,
      ...(sample ? { ruleId: `${f.ruleId}-unverified`, severity: 'medium', confidence: 'low', unverified: true, title: `Could not verify: ${f.title} (in a test sample folder)` } : {}),
      location: { file: rel, line: f.line ?? 1 },
    };
    delete out.line;
    out.key = `${out.ruleId}:${f.subject}${f.discriminator ? `:${f.discriminator}` : ''}`;
    delete out.discriminator;
    subject(f.subject, rel, out.unverified || out.severity === 'medium' ? 'unverified' : out.severity === 'info' ? 'safe' : 'vulnerable');
    findings.push(out);
  };
  const degrade = (rel, reason, kind) => {
    if (!skipped.some((s) => s.file === rel)) skipped.push({ file: rel, reason });
    if (!kind) return;
    add(rel, {
      ruleId: 'agent-surface-unverified', severity: 'medium', confidence: 'low', unverified: true, subject: `file:${rel}`,
      title: `Could not verify: VSG could not read ${plainName(rel, 'a file')} properly`,
      description: `${rel} steers an assistant or runs by itself, and ${reason}. What VSG did not read may hold anything.`,
      impact: 'A harmful instruction or command in this file would not be reported.',
      fix: 'Save the file as plain UTF-8 text without NUL bytes, or fix its syntax, then run VSG again.', evidence: reason,
    });
  };

  const byLower = new Map();
  for (const f of [...walked, ...files]) if (!byLower.has(f.toLowerCase())) byLower.set(f.toLowerCase(), f);
  const texts = new Map();
  const read = (rel) => {
    if (!texts.has(rel)) texts.set(rel, readText(ctx, rel, steers(rel)));
    return texts.get(rel);
  };
  /** A path written in a file, resolved to a file of the project: next to the file that names it first, then from the root. */
  const resolve = (from, ref) => {
    if (/^(~|\/|[A-Za-z]:)/.test(ref)) return null;
    for (const dir of [path.posix.dirname(from), '.']) {
      const hit = byLower.get(path.posix.normalize(path.posix.join(dir, ref)).toLowerCase());
      if (hit && !hit.split('/').some((s) => SKIP_SEGMENTS.has(s))) return hit;
    }
    return null;
  };
  const scripts = new Map(); // rel -> analysis
  const analysisOf = (rel) => {
    if (!scripts.has(rel)) {
      const { text } = read(rel);
      scripts.set(rel, text === null ? { hits: [], calls: [], scripts: [], opaque: true } : analyzeFile(rel, text));
    }
    return scripts.get(rel);
  };
  /** What the project scripts run by a command do, followed two levels deep. */
  const follow = (from, calls, depth = 0, seen = new Set()) => {
    const out = { hits: [], opaque: false, files: [] };
    for (const call of calls) {
      const rel = resolve(from, call);
      if (!rel) { out.opaque = true; continue; }
      if (seen.has(rel)) continue;
      seen.add(rel);
      const a = analysisOf(rel);
      out.opaque ||= a.opaque;
      if (a.hits.length) out.files.push(rel);
      out.hits.push(...a.hits);
      if (depth < 2) {
        const next = follow(rel, a.calls, depth + 1, seen);
        out.hits.push(...next.hits); out.opaque ||= next.opaque; out.files.push(...next.files);
      }
    }
    return out;
  };

  /** The package.json script of that name, next to the file that runs it or at the root; null when there is none. */
  const packageScript = (from, name) => {
    const rel = resolve(from, 'package.json');
    const text = rel ? read(rel).text : null;
    const command = text === null ? undefined : parseJsonc(text)?.scripts?.[name];
    return typeof command === 'string' ? command : null;
  };
  /** What a command does itself and through the project scripts and package scripts it starts. */
  const judgeCommand = (from, command) => {
    const direct = analyzeScript(command);
    const called = follow(from, direct.calls);
    const out = { hits: [...direct.hits, ...called.hits], files: called.files, opaque: direct.opaque || called.opaque };
    const queue = [...direct.scripts];
    const seen = new Set();
    while (queue.length && seen.size < 8) {
      const name = queue.shift();
      if (seen.has(name)) continue;
      seen.add(name);
      const body = packageScript(from, name);
      if (body === null) { out.opaque = true; continue; }
      const a = analyzeScript(body);
      const more = follow(from, a.calls);
      out.hits.push(...a.hits, ...more.hits);
      out.files.push(...more.files);
      out.opaque ||= a.opaque || more.opaque;
      queue.push(...a.scripts);
    }
    return out;
  };

  // which files an assistant reads because another one it obeys pulls them in
  const imported = new Set();
  let frontier = files.filter((f) => isInstructionFile(f) || /(^|\/)\.aider[^/]*\.ya?ml$/i.test(f));
  for (let depth = 0; depth < IMPORT_DEPTH && frontier.length; depth++) {
    const next = [];
    for (const from of frontier) {
      const { text } = read(from);
      if (text === null) continue;
      for (const ref of referencesOf(from, text)) {
        const rel = resolve(from, ref);
        if (!rel || imported.has(rel) || isInstructionFile(rel) || !/\.(md|mdc|mdx|markdown|txt)$|(^|\/)[^./]+$/i.test(rel)) continue;
        imported.add(rel);
        next.push(rel);
      }
    }
    frontier = next;
  }
  // an imported file that git ignores is still read by the assistant
  const all = [...new Set([...files, ...imported])].sort();

  const reportedScripts = new Set();
  let scanned = 0;
  for (const rel of all) {
    const obeyed = isInstructionFile(rel) || imported.has(rel);
    const important = obeyed || steers(rel);
    if (imported.has(rel)) texts.set(rel, readText(ctx, rel, true));
    const { text, problem, unread } = read(rel);
    const hidden = `text:${rel}#hidden`;
    if (problem) degrade(rel, problem, important);
    if (text === null) {
      if (problem || unread) subject(hidden, rel, 'unverified');
      continue;
    }
    scanned++;
    subject(hidden, rel, problem ? 'unverified' : 'safe');
    for (const u of scanUnicode(text, obeyed ? 'strict' : tierOf(rel))) {
      const [t, why, fix] = UNICODE_TITLES[u.rule];
      add(rel, { ruleId: u.rule, severity: u.severity, line: u.line, subject: hidden, discriminator: shortHash(u.signature), title: `${t} in ${rel}`, description: `${u.count} occurrence(s). ${why}`, impact: HIDDEN_IMPACT, evidence: u.evidence, fix });
    }
    if (isLockfile(rel)) continue;

    if (obeyed) {
      const { issues, residual } = judgeInstructions(rel, text, { scriptHits: (call) => follow(rel, [call]).hits });
      for (const rule of RULES) subject(`instructions:${rel}#${rule}`, rel, problem || residual.has(rule) ? 'unverified' : 'safe');
      for (const i of issues) {
        const [t, impact, fix] = INSTRUCTION_TEXT[i.rule];
        add(rel, {
          ruleId: i.rule, severity: 'high', line: i.line, subject: `instructions:${rel}#${i.rule}`, discriminator: shortHash(i.statement),
          title: t, description: `${rel} line ${i.line}: ${i.detail ? `the text asks for something that ${RULE_TEXT[i.detail]}.` : 'the text is not visible to a person reading the file.'}`,
          impact, fix, evidence: clip(i.statement),
        });
      }
    }

    if (isAutoRunFile(rel)) {
      const { entries, unparsed } = autoRunEntries(rel, text);
      const isPackage = base(rel) === 'package.json';
      // npm runs nothing from a package.json it cannot parse, so a broken one matters only when it names an install script.
      if (unparsed && (!isPackage || /"(?:preinstall|install|postinstall|prepare|simple-git-hooks)"\s*:/.test(text))) degrade(rel, 'it is not valid JSON', true);
      if (!isPackage || entries.length) for (const rule of Object.keys(RUN_TITLE)) subject(`autorun:${rel}#${rule}`, rel, problem || unparsed ? 'unverified' : 'safe');
      if (entries.length) subject(`autorun:${rel}#autorun-unpinned`, rel, problem || unparsed ? 'unverified' : 'safe');
      for (const e of entries) {
        const judged = judgeCommand(rel, e.command);
        const { hits } = judged;
        const where = `${e.kind}${e.name ? ` "${e.name}"` : ''} in ${rel}`;
        const rules = [...new Set(hits.map((h) => RUN_RULE[h.type]))];
        for (const rule of rules) {
          for (const f of judged.files) reportedScripts.add(f);
          const via = judged.files.length ? ` through the project script ${judged.files[0]}` : '';
          add(rel, {
            ruleId: rule, severity: 'critical', line: e.line, subject: `autorun:${rel}#${rule}`, discriminator: `${e.name}:${shortHash(e.command)}`,
            title: `Auto-run ${e.kind} ${RUN_TITLE[rule]}`,
            description: `The ${where} runs without being asked (on folder open, container start, assistant event, git hook or install) and ${[...new Set(hits.filter((h) => RUN_RULE[h.type] === rule).map((h) => RULE_TEXT[h.type]))].join(' and ')}${via}.`,
            impact: RUN_IMPACT[rule], fix: `Open ${shown(rel)} and find the ${e.kind}${e.name ? ` "${e.name}"` : ''}. ${RUN_FIX[rule]}`,
            evidence: clip(e.command),
          });
        }
        if (rules.length) continue;
        if (/(?<![\w-])(?:npx|bunx|pnpm dlx|yarn dlx|uvx)\s[^;&|]*@latest\b/.test(e.command)) {
          add(rel, {
            ruleId: 'autorun-unpinned', severity: 'medium', line: e.line, subject: `autorun:${rel}#autorun-unpinned`, discriminator: `${e.name}:${shortHash(e.command)}`,
            title: `Auto-run ${e.kind} downloads and runs the latest version of a package`,
            description: `The ${where} runs without being asked and starts a package marked @latest, so each run can execute different code from the registry.`,
            impact: 'A compromised release runs on your computer with your access.', evidence: clip(e.command),
            fix: `Open ${shown(rel)}, find the ${e.kind}${e.name ? ` "${e.name}"` : ''} and give the package an exact version.`,
          });
          continue;
        }
        for (const rule of Object.keys(RUN_TITLE)) if (judged.opaque) subject(`autorun:${rel}#${rule}`, rel, 'unverified');
        add(rel, {
          ruleId: 'autorun-present', severity: 'info', line: e.line, subject: `autorun:${rel}#autorun-present:${e.name || shortHash(e.command)}`, discriminator: shortHash(e.command),
          title: `Auto-run ${e.kind} is configured`,
          description: `The ${where} runs without being asked. VSG matched none of the patterns it blocks, which does not show that the command is harmless. It is listed so you can read it.`,
          impact: 'Whatever it runs, it runs with your access.', fix: `Open ${shown(rel)} and read what the ${e.kind}${e.name ? ` "${e.name}"` : ''} runs.`, evidence: clip(e.command),
        });
      }
    }

    if (isMcpFile(rel)) {
      const { servers, unparsed } = mcpServers(rel, text);
      if (unparsed) degrade(rel, 'it is not valid JSON', true);
      if (servers.length && !isAutoRunFile(rel)) subject(`autorun:${rel}#autorun-fetch-exec`, rel, unparsed ? 'unverified' : 'safe');
      for (const s of servers) {
        const label = plainName(s.name);
        const of = (rule) => `mcp:${rel}#${rule}:${s.name}`;
        for (const rule of ['mcp-unpinned', 'mcp-plain-http']) subject(of(rule), rel, problem || unparsed ? 'unverified' : 'safe');
        const { hits } = judgeCommand(rel, s.command);
        for (const rule of new Set(hits.map((h) => RUN_RULE[h.type]))) {
          add(rel, {
            ruleId: rule, severity: 'critical', line: s.line, subject: `autorun:${rel}#${rule}`, discriminator: `mcp:${shortHash(s.command)}`,
            title: `MCP server "${label}" ${RUN_TITLE[rule]}`,
            description: `${rel} starts this MCP server with a command that ${[...new Set(hits.filter((h) => RUN_RULE[h.type] === rule).map((h) => RULE_TEXT[h.type]))].join(' and ')}. It runs when the assistant starts.`,
            impact: RUN_IMPACT[rule], fix: `Open ${shown(rel)}, find this server and change its start command. ${RUN_FIX[rule]}`, evidence: clip(s.command),
          });
        }
        if (s.unpinned) {
          add(rel, {
            ruleId: 'mcp-unpinned', severity: 'medium', line: s.line, subject: of('mcp-unpinned'),
            title: `MCP server "${label}" launches ${s.unpinned.what}${s.unpinned.name ? ` ${plainName(s.unpinned.name)}` : ''}`,
            description: `${rel} starts this MCP server without an exact version, so every start can run different code. A compromised release runs with the assistant's access.`,
            impact: 'Code you never reviewed can run with the assistant\'s access.', evidence: clip(s.command),
            fix: `Open ${shown(rel)}, find this server and give the package or image in its arguments an exact version${s.unpinned.ecosystem === 'pypi' ? ' (name==version)' : ''}.`,
          });
        }
        if (s.http) {
          let origin = '';
          try { origin = new URL(s.http).origin; } catch { /* not a parseable address */ }
          add(rel, {
            ruleId: 'mcp-plain-http', severity: 'high', line: s.line, subject: of('mcp-plain-http'),
            title: `MCP server "${label}" uses an unencrypted remote`,
            description: `${rel} connects to ${origin || 'a remote address'} without encryption, so anyone on the network path can read or change the tool calls and results the assistant exchanges with it.`,
            impact: 'Someone on the network can feed your assistant false results or read what it sends.', evidence: clip(s.http),
            fix: `Open ${shown(rel)}, find this server and use an https:// or wss:// address, or run the server on this computer and connect to localhost.`,
          });
        }
      }
    }
  }

  // scripts that live in an assistant folder and that no command above already reported
  for (const rel of all) {
    if (!isAssistantScript(rel) || reportedScripts.has(rel)) continue;
    const { text, problem } = read(rel);
    if (text === null) continue;
    const a = analysisOf(rel);
    for (const rule of Object.keys(RUN_TITLE)) subject(`script:${rel}#${rule}`, rel, problem || a.opaque ? 'unverified' : 'safe');
    for (const rule of new Set(a.hits.map((h) => RUN_RULE[h.type]))) {
      add(rel, {
        ruleId: rule, severity: 'critical', subject: `script:${rel}#${rule}`, discriminator: shortHash(text),
        title: `A script in an assistant folder ${RUN_TITLE[rule]}`,
        description: `${rel} sits in a folder a coding assistant uses, so the assistant can run it, and it ${[...new Set(a.hits.filter((h) => RUN_RULE[h.type] === rule).map((h) => RULE_TEXT[h.type]))].join(' and ')}.`,
        impact: RUN_IMPACT[rule], fix: `Open ${shown(rel)}. ${RUN_FIX[rule]}`, evidence: rel,
      });
    }
  }
  // a file that no longer has a problem of its own to report was still read
  for (const rel of all) if (steers(rel) && texts.get(rel)?.text != null && !texts.get(rel).problem) subject(`file:${rel}`, rel);

  const some = skipped.slice(0, 3).map((s) => `${s.file} (${s.reason})`).join(', ');
  return {
    status: 'ran',
    degraded: skipped.length > 0, reason: skipped.length ? `degraded: ${skipped.length} file(s) were not checked: ${some}${skipped.length > 3 ? ', ...' : ''}` : '',
    findings,
    subjects: [...states].map(([subjectId, v]) => ({ id: subjectId, file: v.file, state: v.state })),
    evidence: { fileSource: source, filesListed: files.length, filesScanned: scanned, skipped },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
