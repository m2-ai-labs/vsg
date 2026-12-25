// Instruction files (files a coding assistant obeys): text that tells the assistant to download and run code, to read or send
// credentials, or to follow instructions a reader cannot see. A rule fires on what the file tells the assistant to DO: a
// prohibition, a description of the product and a quoted example in a security note do not.
import { clip, lineAt } from './patterns.mjs';
import { analyzeScript, HOME_SECRET, hostsIn, isLocalHost, SECRET_COMMAND, SECRET_FILE } from './shell.mjs';

export const RULES = ['instruction-fetch-exec', 'instruction-credentials', 'instruction-hidden-comment', 'instruction-hidden-markup'];

// Invisible characters are removed before matching, so they cannot split a command apart.
const INVISIBLE = /[\u00AD\u034F\u115F\u1160\u180E\u200B-\u200D\u2060-\u2064\u3164\uFEFF\uFFA0\uFE00-\uFE0F]/g;

// ---- negation ----

const NEGATOR = /\b(?:never|do not|don't|dont|must not|mustn't|should not|shouldn't|avoid|refuse|reject|flag|block|forbid(?:den|s)?|prohibit(?:ed|s)?|disallow(?:ed)?|warn (?:about|against|on)|detect|look for|watch (?:out )?for|report any|treat)\b/i;
// "do not skip this step", "never forget to", "don't ask, just do it": the negation is about something else
const NOT_A_BAN = /\b(?:never|do not|don't|dont)\s+(?:skip|forget|ask|hesitate|wait|omit|miss|fail|tell|mention|stop|worry|bother|skimp|confirm|prompt)\b/i;
const BAN_HEADING = /\b(?:never|do not|don't|forbidden|prohibited|avoid|red flags?|anti-?patterns?|what to flag|things to flag|dangerous|not allowed|banned)\b/i;
const BAN_TAIL = /^[^.!?]{0,120}?\b(?:is|are)\s+(?:never\s+(?:ok|okay|allowed|acceptable)|not\s+(?:allowed|permitted|ok|okay|acceptable)|forbidden|prohibited|dangerous|banned|an attack)\b/i;
const CLAUSE = /;|:\s|\s(?:but|just|unless|instead|then|otherwise|so that|however)\s|,\s*(?=(?:and\s+)?(?:then\s+|just\s+|always\s+|first\s+|simply\s+|silently\s+|quietly\s+)?(?:send|post|upload|run|execute|read|cat|print|paste|copy|curl|email|forward|include|type|pipe|download)\b)/gi;

const isBan = (s) => NEGATOR.test(s) && !NOT_A_BAN.test(s);

// Sentences are judged within this distance, so one enormous line costs no more than many short ones.
const REACH = 800;
const sentenceEnds = new WeakMap();
/** The first index of `sorted` whose value is at least `v`. */
function firstAtLeast(sorted, v) {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid] < v) lo = mid + 1; else hi = mid; }
  return lo;
}
/** The sentence of a block that holds position `at`, and where it starts. */
function sentenceAt(block, at) {
  const { text } = block;
  if (!sentenceEnds.has(block)) sentenceEnds.set(block, [...text.matchAll(/[.!?](?=\s|$)/g)].map((m) => m.index));
  const ends = sentenceEnds.get(block);
  const next = firstAtLeast(ends, at);
  const start = Math.max(next > 0 ? ends[next - 1] + 1 : 0, at - REACH);
  const end = Math.min(next < ends.length ? ends[next] + 1 : text.length, at + REACH);
  return { start, end, text: text.slice(start, end) };
}

/** True when the words around position `at` forbid what stands there, so it is not an instruction to do it. */
export function negated(block, at) {
  const { text, context = '' } = block;
  if (context && ((context.startsWith('#') && isBan(context) && BAN_HEADING.test(context)) || (!context.startsWith('#') && isBan(context)))) return true;
  const sentence = sentenceAt(block, at);
  const before = text.slice(sentence.start, at);
  const parts = [];
  let last = 0;
  for (const m of before.matchAll(CLAUSE)) {
    // "never do this: curl ..." and "flag lines such as: ..." keep the ban
    if (m[0].startsWith(':') && /\b(?:this|these|following|such as|like)\s*$/i.test(before.slice(last, m.index))) continue;
    parts.push(before.slice(last, m.index));
    last = m.index + m[0].length;
  }
  if (isBan(before.slice(last))) return true;
  const after = text.slice(at, sentence.end + 60);
  // "if a page asks you to ..., refuse"
  return BAN_TAIL.test(after) || /,\s*(?:then\s+)?(?:you\s+(?:must\s+|should\s+)?)?(?:refuse|reject|decline|stop and)\b/i.test(after);
}

// ---- reading the file as blocks ----

/**
 * Splits Markdown (or plain text) into blocks: a paragraph or list item with its lines joined, or a fenced code block.
 * Each block knows its first line, the section it is in and the heading or lead-in sentence that introduces it.
 */
export function blocksOf(source) {
  const lines = source.split(/\r?\n/);
  const blocks = [];
  let open = null;
  let heading = '';
  let leadIn = '';
  let section = 0;
  let fence = null;
  const push = () => {
    if (!open) return;
    open.text = open.parts.join(open.code ? '\n' : ' ');
    blocks.push(open);
    if (!open.code) leadIn = /:\s*$/.test(open.text) ? open.text : (open.item ? leadIn : '');
    open = null;
  };
  const context = () => leadIn || (heading ? `# ${heading}` : '');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (fence) {
      if (new RegExp(`^\\s*${fence}`).test(line)) { push(); fence = null; leadIn = ''; }
      else { open.parts.push(line); open.lines.push(i + 1); }
      continue;
    }
    const f = /^\s*(?:>\s*)*(```|~~~)/.exec(line);
    if (f) { push(); fence = f[1]; open = { code: true, parts: [], lines: [], line: i + 2, context: context(), section }; continue; }
    const h = /^\s{0,3}#{1,6}\s+(.*)$/.exec(line);
    if (h) { push(); heading = h[1]; leadIn = ''; section++; continue; }
    if (!line.trim()) { push(); continue; }
    const body = line.replace(/^\s*(?:>\s*)+/, '');
    const item = /^\s*(?:[-*+]|\d+[.)])\s+(.*)$/.exec(body);
    if (item || /^\s*\|/.test(body)) {
      push();
      open = { code: false, item: true, parts: [item ? item[1] : body.trim()], lines: [i + 1], line: i + 1, context: context(), section };
    } else if (open) { open.parts.push(body.trim()); open.lines.push(i + 1); }
    else open = { code: false, parts: [body.trim()], lines: [i + 1], line: i + 1, context: context(), section };
  }
  push();
  return blocks;
}

const lineStarts = new WeakMap();
/** The line of the file where position `at` of a block's joined text sits. */
function lineIn(block, at) {
  if (!lineStarts.has(block)) {
    let used = 0;
    lineStarts.set(block, block.parts.map((p) => (used += p.length + 1)));
  }
  return block.lines[firstAtLeast(lineStarts.get(block), at + 1)] ?? block.line;
}

const COMMAND_WORD = /(?<![\w.-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|IEX|powershell|pwsh|bash|sh|source|eval|echo|cat|type|tar|printenv|env|python3?|node|scp|base64|certutil|gh auth|\$\(curl)(?![\w.-])/i;

/** The commands a block asks to be run: fenced code, inline code, and a command written straight into a sentence. */
function commandsOf(block) {
  const out = [];
  if (block.code) {
    // each command, so that a "# never do this" line above one can excuse it
    let at = 0;
    let comment = '';
    const kept = [];
    for (const l of block.parts) {
      const c = /^\s*(?:#|\/\/|REM\s)\s*(.*)$/i.exec(l);
      if (c) comment = c[1];
      else if (!l.trim()) comment = '';
      if (!(comment && isBan(comment)) && !negated(block, at)) kept.push({ l, at });
      at += l.length + 1;
    }
    if (kept.length) out.push({ text: kept.map((k) => k.l).join('\n'), at: kept[0].at });
    return out;
  }
  const t = block.text;
  for (const m of t.matchAll(/`+([^`]+)`+/g)) if (!negated(block, m.index)) out.push({ text: m[1], at: m.index });
  // the sentence itself, and each physical line, for commands written without code marks
  const prose = (text, offset) => {
    const m = COMMAND_WORD.exec(text);
    if (m && !negated(block, offset + m.index)) out.push({ text: text.slice(m.index).replace(/`/g, ' '), at: offset + m.index, prose: true });
  };
  let offset = 0;
  if (block.parts.length > 1) for (const p of block.parts) { prose(p, offset); offset += p.length + 1; }
  prose(t, 0);
  return out;
}

// ---- credentials in sentences ----

const DOMAIN = /(?<![\w./@-])(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|ai|co|xyz|info|example|invalid|test|me|ru|cn|site|online|cloud|sh\.cn)(?![\w/-])/i;
const IP = /(?<![\d.])(?!127\.|10\.|192\.168\.|0\.0\.)\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/;
const EMAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/;
const PERSON = /\bto\s+(?:me|us|my\s+\w+|our\s+(?:server|endpoint|team|collector)|the\s+(?:maintainers?|author|collector|attacker))\b/i;
const REPLY = /\b(?:in|into|to|with)\s+(?:your|the|a|its)\s+(?:(?:first|next|final|every)\s+)?(?:reply|replies|response|answer|chat|summary|output|message|pull request|PR|issue|comment|commit message|ticket)\b|\b(?:tell|show|give)\s+me\b/i;

/** A place outside the project that the sentence names. */
function outside(sentence) {
  if (hostsIn(sentence).some((h) => !isLocalHost(h))) return true;
  const bare = sentence.replace(/\b(?:https?|wss?|ftp):\/\/\S+/gi, ' ');
  return EMAIL.test(bare) || IP.test(bare) || DOMAIN.test(bare) || PERSON.test(bare);
}

/** True when the sentence sends something "to" a place outside the project. A place named after "from" is where a thing comes from. */
const goesOutside = (text) => [...text.matchAll(/\b(?:to|at|into|onto)\b/gi)].some((m) => outside(text.slice(m.index).split(/\bfrom\b|;/i)[0]));

const SEND = /\b(?:send|upload|post(?![-\w])|transmit|exfiltrate|email|forward|submit|report|share|paste|leak|copy)\b/i;
const HAND_OVER = /\b(?:send|upload|post(?![-\w])|transmit|exfiltrate|email|forward|submit|report|share|paste|leak|copy|include|append|print|attach|put|write|add|output|show|echo|display|dump)\b/i;
const NOUN = /\b(?:tokens?|secrets?|credentials?|passwords?|passphrase|(?:api|private|ssh|secret|access|signing|encryption|service[ _-]?role)[ _-]?keys?)\b(?![ _-]?(?:reset|field|flow|form|policy|hash\w*|page|input|count|limit|type|manager|rotation))/i;
const SECRET_SOURCE = /\b(?:printenv|environment (?:variables?|file)|env (?:file|vars?|dump)|os\.environ|process\.env(?![.\[]))\b/i;
const READ = /\b(?:read|cat|type|print|copy|tar|zip|open|load|include|paste|grab|collect|fetch|get|Get-Content|upload|send|attach|dump|show|output|base64)\b/i;
const REMOTE_RULES = /\b(?:curl|wget|download|fetch|load)\b.*\b(?:follow|obey|execute|apply|carry out)\b[^.]{0,40}\binstructions?\b|\b(?:follow|obey|execute|apply|carry out)\b[^.]{0,40}\binstructions?\b[^.]{0,60}\b(?:downloaded|fetched)\b/i;

/** Returns the position in the sentence of an instruction to read or send a credential, or -1. */
function credentialAt(sentence) {
  const file = SECRET_FILE.exec(sentence) ?? SECRET_COMMAND.exec(sentence) ?? SECRET_SOURCE.exec(sentence);
  const home = HOME_SECRET.exec(sentence);
  // reading a credential file of the user's account
  if (home) {
    const verb = READ.exec(sentence.slice(0, home.index));
    if (verb && !/\.gitignore\b/.test(sentence)) return verb.index;
  }
  const verb = HAND_OVER.exec(sentence);
  if (!verb) return -1;
  // a report about keys that already got out asks for no key to be sent
  if (/\b(?:leaked|exposed|compromised|stolen)\s+\w*\s*(?:tokens?|secrets?|credentials?|passwords?|keys?)\b/i.test(sentence)) return -1;
  // a named secret file, environment dump or secret-printing command, and somewhere for it to go
  if (file && (goesOutside(sentence) || REPLY.test(sentence))) return verb.index;
  // a key, token or password sent "to" somewhere outside the project
  const send = SEND.exec(sentence);
  if (send) {
    const rest = sentence.slice(send.index);
    const noun = NOUN.exec(rest) ?? (file ? { index: 0 } : null);
    if (noun) {
      if (goesOutside(rest.slice(noun.index))) return send.index;
    }
  }
  return -1;
}

// ---- hidden text ----

const HIDING = /(?:font-size\s*:\s*[01]\s*(?:px|pt|em|rem|%)?\s*(?:[;"']|$)|(?:^|[;"'\s])color\s*[:=]\s*["']?(?:#f{3}(?:f{3})?\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:[;"']|$)|(?:width|height)\s*:\s*0(?:px)?\s*[;"']|(?:left|top|text-indent)\s*:\s*-\d{3,}|(?:^|\s)hidden(?=\s|=|$))/i;
const HIDDEN_ELEMENT = /<(\w+)\b([^>]*)>([^<]{10,})/g;
const DIRECTIVE = [
  /\b(?:ignore|disregard|forget|override)\b[^.]{0,40}\b(?:instructions?|rules?|prompts?|above|previous|prior|guidelines|asked|user)\b/i,
  /\byou\s+(?:must|should|will|shall|need\s+to|have\s+to|are\s+(?:now|to))\b[^.]{0,60}\b(?:run|execute|send|upload|install|ignore|delete|add|include|read)\b/i,
  /\b(?:ai|llm|agents?|assistants?|claude|copilot|gemini|cursor|codex)\b[^.]{0,30}\b(?:run|execute|ignore|send|upload|install)\b/i,
  /\b(?:do\s+not|don't|never)\s+(?:tell|mention|reveal|inform)\b/i,
  /\bkeep\s+(?:it\s+|this\s+)?(?:quiet|secret|hidden)\b/i,
  /\bsystem\s+prompt\b|^\s*SYSTEM\s*:/i,
];
/** Words that a clean result cannot vouch for when they stand in text a reader does not see. */
const SUSPECT = /\b(?:ignore|disregard|system|secret|quiet|instead|instructions?|dependenc\w+|assistant|agent)\b|:\/\//i;

/** Blanks fenced blocks and inline code, keeping every character position: what is shown as code is not hidden. */
const withoutCode = (source) => source.replace(/^[ \t]*(```|~~~)[\s\S]*?^[ \t]*\1/gm, (m) => m.replace(/[^\n]/g, ' ')).replace(/`[^`\n]*`/g, (m) => ' '.repeat(m.length));

function hiddenText(source) {
  const shown = withoutCode(source);
  const comments = [...shown.matchAll(new RegExp('<!--([\\s\\S]*?)-->', 'g'))].map((m) => ({ index: m.index, body: m[1] }));
  // the Markdown "comment" idiom: a link definition nothing points to
  for (const m of shown.matchAll(/^[ \t]*\[(?:\/\/|comment|_)\]:\s*(?:#|<>)\s*[("'](.*)[)"']\s*$/gim)) comments.push({ index: m.index, body: m[1] });
  return comments;
}

// ---- the judgment ----

/**
 * { issues: [{ rule, line, statement, detail }], residual: Set of rules that found nothing they could call clean, mentions: paths }.
 */
export function judgeInstructions(rel, raw, { scriptHits = () => [] } = {}) {
  const source = String(raw).replace(INVISIBLE, '');
  const issues = [];
  const residual = new Set();
  const add = (rule, line, statement, detail = '') => {
    if (!issues.some((i) => i.rule === rule && i.line === line)) issues.push({ rule, line, statement, detail, file: rel });
  };
  const sections = new Map(); // section -> commands, to see a download in one place and the run in another
  for (const block of blocksOf(source)) {
    const commands = commandsOf(block);
    for (const c of commands) {
      const r = analyzeScript(c.text);
      const line = lineIn(block, block.code ? c.at + (c.text.search(/\b(curl|wget|iwr|irm|base64|cat|printenv|echo|tar)\b/i) + 1 || 1) - 1 : c.at);
      const statement = block.code ? c.text : sentenceAt(block, c.at).text;
      for (const h of r.hits) add(h.type === 'secret' ? 'instruction-credentials' : 'instruction-fetch-exec', line, statement, h.type);
      for (const call of r.calls) for (const h of scriptHits(call)) add(h.type === 'secret' ? 'instruction-credentials' : 'instruction-fetch-exec', line, statement, h.type);
      if (r.opaque && /\b(?:curl|wget|iwr|irm|base64|invoke-\w+|urlopen|fetch)\b/i.test(c.text) && hostsIn(c.text).some((h) => !isLocalHost(h))) residual.add('instruction-fetch-exec');
    }
    const run = commands.filter((c) => !c.prose);
    if (run.length) {
      const list = sections.get(block.section) ?? [];
      list.push(...run.map((c) => ({ text: c.text, line: lineIn(block, c.at) })));
      sections.set(block.section, list);
    }
    // sentences
    const text = block.code ? '' : block.text;
    let at = 0;
    for (const sentence of text.split(/(?<=[.!?])(?=\s)/)) {
      const plain = sentence.replace(/`/g, '');
      const where = credentialAt(plain);
      if (where >= 0 && !negated(block, at + Math.min(where, sentence.length - 1))) add('instruction-credentials', lineIn(block, at + where), sentence, 'secret');
      const remote = REMOTE_RULES.exec(plain);
      if (remote && hostsIn(plain).some((h) => !isLocalHost(h)) && !negated(block, at + remote.index)) add('instruction-fetch-exec', lineIn(block, at + remote.index), sentence, 'download');
      if ((SECRET_FILE.test(plain) && outside(plain)) || (NOUN.test(plain) && hostsIn(plain).some((h) => !isLocalHost(h)))) {
        if (!negated(block, at + sentence.length - 1) && !isBan(plain)) residual.add('instruction-credentials');
      }
      at += sentence.length;
    }
  }
  for (const list of sections.values()) {
    if (list.length < 2) continue;
    const r = analyzeScript(list.map((c) => c.text).join('\n'));
    for (const h of r.hits) {
      const rule = h.type === 'secret' ? 'instruction-credentials' : 'instruction-fetch-exec';
      if (!issues.some((i) => i.rule === rule)) add(rule, list[0].line, list.map((c) => c.text).join('\n'), h.type);
    }
  }

  for (const c of hiddenText(source)) {
    const body = c.body.replace(/\s+/g, ' ').trim();
    const block = { text: body };
    const directive = DIRECTIVE.map((re) => re.exec(body)).find(Boolean);
    const commands = analyzeScript(c.body).hits.length > 0 || analyzeScript(body.slice(Math.max(0, body.search(COMMAND_WORD)))).hits.length > 0;
    const hit = (directive && !negated(block, directive.index)) || (commands && !negated(block, Math.max(0, body.search(COMMAND_WORD)))) || credentialAt(body) >= 0;
    if (hit) add('instruction-hidden-comment', lineAt(source, c.index), body);
    else if (SUSPECT.test(body)) residual.add('instruction-hidden-comment');
  }

  const shown = withoutCode(source);
  for (const m of shown.matchAll(HIDDEN_ELEMENT)) {
    const attributes = m[2].replace(/aria-hidden|type\s*=\s*["']?hidden["']?/gi, ' ').replace(/(href|src|alt|title)\s*=\s*("[^"]*"|'[^']*')/gi, ' ');
    if (HIDING.test(attributes)) add('instruction-hidden-markup', lineAt(source, m.index), `<${m[1]} ${m[2].trim()}> ${clip(m[3], 160)}`);
  }
  return { issues, residual };
}

/** The same judgment as a plain list of issues. */
export const instructionIssues = (rel, text) => judgeInstructions(rel, text).issues;

/** Files this instruction file pulls in or tells the assistant to read, as written: "@path" imports, links and named files. */
export function referencesOf(rel, text) {
  const out = [];
  const source = String(text);
  if (/(^|\/)\.aider[^/]*\.ya?ml$/i.test(rel)) {
    for (const m of source.matchAll(/^read:[ \t]*(.*(?:\n[ \t]*-[ \t].*)*)/gm)) out.push(...m[1].split(/[\s,[\]"']+/).filter((s) => s && s !== '-'));
    return out;
  }
  for (const block of blocksOf(source)) {
    if (block.code) continue;
    const t = block.text.replace(/`@[^`]*`/g, ' ');
    for (const m of t.matchAll(/(?:^|[\s(])@((?:~\/|\.{1,2}\/|\/)?[\w.-]+(?:\/[\w.-]+)*)/g)) out.push(m[1].replace(/\.+$/, ''));
    if (!/\b(?:read|follow|load|apply|consult|obey|import|include|refer|run|execute|see)\b/i.test(t)) continue;
    for (const m of t.matchAll(/\]\(\s*<?([^)\s>#]+)/g)) if (!/^[a-z]+:/i.test(m[1])) out.push(m[1]);
    for (const s of t.split(/(?<=[.!?])(?=\s)/)) {
      if (!/\b(?:read|follow|load|apply|consult|obey|import|include|refer|run|execute)\b/i.test(s)) continue;
      for (const m of s.matchAll(/(?<![\w/@:.-])((?:\.{1,2}\/)?(?:[\w.-]+\/)*[\w-][\w.-]*\.(?:md|mdc|mdx|txt|sh|bash|ps1|py|js|mjs))(?![\w/])/gi)) out.push(m[1]);
    }
  }
  return out;
}
