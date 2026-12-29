// The coding assistants `vsg review` can start: the builder's own Claude Code or Codex command line, already installed and signed in. VSG
// calls no model service and holds no key. Every option used here is in the assistants' official documentation (docs/review.md names the
// pages). None of them turns permission checks off: each part gets the few tools it needs and everything else is refused.
import fs from 'node:fs';
import path from 'node:path';
import { findOnPath } from '../checks/project-scripts/index.mjs';
import { cleanLine, scrubText } from '../core/findings.mjs';
import { COMMAND_LIMIT_MS, endLeftRunning, guardEnv } from './guard.mjs';
import { removeLeftovers } from './leftovers.mjs';
import { toolLog } from './tool-log.mjs';

const inside = (root, p) => { const r = path.relative(root, p); return r === '' || (r !== '..' && !r.startsWith(`..${path.sep}`) && !path.isAbsolute(r)); };
const NETWORK_ENV = ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'SHELL', 'USER', 'LOGNAME', 'USERNAME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS'];
const LIMIT = /usage limit|rate.?limit|hit your .{0,30}limit|limit (?:reached|will reset|resets)|quota|credit balance|insufficient (?:credit|funds)|\b429\b/i;
const SIGNIN = /not (?:logged|signed) in|please (?:run )?\W*(?:\/login|log ?in|sign ?in)|invalid api key|authentication(?:_error| failed| required)|oauth token (?:has )?expired|\b401\b|unauthori[sz]ed/i;

/** Files the assistant never needs for a review: secret values, and VSG's own settings. */
export const SECRET_FILES = ['.env', '.env.local', '.env.production', '.env.development', '.env.test', '.env.staging', '.env.*.local', '*.pem', '*.p12', 'id_rsa', 'id_ed25519'];
/**
 * Reading commands (cat, sed, rg and the like) need no permission in Claude Code. It applies the rules above to the files a command names,
 * but not to what a search through a folder turns up, or a name with * in it. These rules close those ways. They do not make it
 * airtight, and VSG says so before it starts: a key in a file with an ordinary name can be read.
 */
const FLAGS_BEFORE_R = ['', 'n', 'i', 'l', 'E', 'h', 'o', 'w', 'c', 'H', 's', 'F', 'P', 'I', 'in', 'ni', 'nE', 'En', 'iE', 'Ei', 'nw', 'li', 'il', 'lE', 'nH', 'Hn', 'niE', 'inE', 'nIE', 'nP'];
export const SHELL_DENY = [
  ...FLAGS_BEFORE_R.flatMap((x) => ['r', 'R'].flatMap((r) => [`Bash(grep -${x}${r}*)`, `Bash(grep * -${x}${r}*)`])), 'Bash(grep --recursive*)', 'Bash(grep * --recursive*)', 'Bash(grep * --dereference-recursive*)', 'Bash(grep --dereference-recursive*)',
  ...['-u*', '--hidden*', '--no-ignore*', '-.*'].flatMap((x) => [`Bash(rg ${x})`, `Bash(rg * ${x})`]),
  // names that begin with ".e", however they are written
  'Bash(* .e*)', 'Bash(*/.e*)', 'Bash(*:.e*)', 'Bash(*".e*)', "Bash(*'.e*)",
];

/** How Codex's log says that it did not run a command. */
const CODEX_BLOCKED = /exec_command failed|\bRejected\("|rejected: blocked by policy/;
/** How Codex says that the model cannot be used with this version or account. */
const CODEX_MODEL = /model_not_found|is not supported when using Codex with a ChatGPT account/i;

export const ASSISTANTS = {
  claude: {
    id: 'claude', name: 'Claude Code', program: 'claude', signIn: 'claude auth login',
    needs: ['--restricted', '--safe-mode', '--strict-mcp-config', '--tools', '--allowedTools', '--disallowedTools', '--permission-mode', '--no-session-persistence', '--output-format', '--input-format', '--verbose'],
    helpArgs: ['--help'], signedInArgs: ['auth', 'status'],
    envNames: ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_BASE_URL', 'ANTHROPIC_MODEL', 'CLAUDE_CONFIG_DIR', 'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY', 'CLAUDE_CODE_GIT_BASH_PATH', 'ANTHROPIC_VERTEX_PROJECT_ID', 'CLOUD_ML_REGION', 'AWS_REGION', 'AWS_PROFILE', 'GOOGLE_APPLICATION_CREDENTIALS'],
    /**
     * `write` is null for a part that only reads, or { folder, commands, closed, helpers } for one that writes tests: `folder` is the only
     * place it may write, `closed` are folders of others it may not look into, `helpers` lets it start subagents and keep a to-do list,
     * as it does when somebody works with it by hand. The JSON lines on its output are the tool log (tool-log.mjs).
     * `talk`: the briefs come one after another as JSON lines, and the program lives as long as its input is open (openSession). Nothing of
     * a conversation is saved, so it can only go on while that program runs.
     */
    talks: true,
    args({ model, write, talk = false }) {
      const deny = [...SECRET_FILES.map((f) => `Read(**/${f})`), ...(write?.closed ?? []).map((f) => `Read(${f}/**)`), 'Edit(**/vsg.accept.json)', 'Edit(**/vsg.config.json)', 'Edit(**/vsg.rules.json)', 'mcp__*', ...(write ? SHELL_DENY : [])];
      return ['-p', ...(talk ? ['--input-format', 'stream-json'] : []), '--output-format', 'stream-json', '--verbose', '--permission-mode', 'dontAsk', '--restricted', '--safe-mode', '--strict-mcp-config', '--no-session-persistence',
        ...(model ? ['--model', model] : []),
        '--tools', `Read,Grep,Glob${write ? ',Edit,Write,Bash' : ''}${write?.helpers ? ',Agent,Task,TodoWrite' : ''}`,
        ...(write ? ['--allowedTools', `Edit(${write.folder}/**)`, ...write.commands.map((c) => `Bash(${c} ${write.folder}/*)`), ...(write.helpers ? ['Agent', 'Task', 'TodoWrite'] : [])] : []),
        '--disallowedTools', ...deny];
    },
    cwd: ({ repo }) => repo,
    read({ log }) {
      const doc = log.answer.result;
      if (!doc) return { error: log.answer.plain.trim().split('\n').at(-1) || 'it gave no result that VSG can read', model: log.answer.model };
      const models = Object.entries(doc.modelUsage ?? {}).sort((a, b) => (b[1]?.outputTokens ?? 0) - (a[1]?.outputTokens ?? 0));
      const refused = (Array.isArray(doc.permission_denials) ? doc.permission_denials : []).map((d) => cleanLine(String(d?.tool_name ?? 'a tool')).slice(0, 60));
      const text = typeof doc.result === 'string' ? doc.result : '';
      // the cost is what the whole session has cost so far
      const used = { ...(Number.isFinite(doc.total_cost_usd) ? { cost: doc.total_cost_usd } : {}), ...(Number.isInteger(doc.num_turns) ? { turns: doc.num_turns } : {}) };
      return { text, model: models[0]?.[0] ?? log.answer.model, refused, used, ...(doc.stop_reason === 'refusal' ? { declined: true } : {}), ...(doc.is_error || (doc.subtype && doc.subtype !== 'success') ? { error: text || String(doc.subtype ?? 'it reported an error') } : {}) };
    },
  },
  codex: {
    id: 'codex', name: 'Codex', program: 'codex', signIn: 'codex login',
    needs: ['--sandbox', '--ephemeral', '--ignore-user-config', '--ignore-rules', '--output-last-message', '--skip-git-repo-check', '--color', '--cd', '--json'],
    helpArgs: ['exec', '--help'], signedInArgs: ['login', 'status'],
    envNames: ['CODEX_HOME', 'CODEX_API_KEY', 'OPENAI_BASE_URL'],
    args({ model, write, repo, answerFile }) {
      return ['exec', '--sandbox', write ? 'workspace-write' : 'read-only', '--ephemeral', '--ignore-user-config', '--ignore-rules', '--skip-git-repo-check', '--color', 'never', '--json',
        '-c', 'approval_policy="never"', '-c', 'web_search="disabled"', '-c', 'project_doc_max_bytes=0', '-c', 'features.apps=false', '-c', 'features.hooks=false', '-c', 'features.multi_agent=false',
        // for a proof test only the proof folder can be written: the working folder is that folder, and no temporary folder is added
        ...(write ? ['-c', 'sandbox_workspace_write.network_access=false', '-c', 'sandbox_workspace_write.exclude_slash_tmp=true', '-c', 'sandbox_workspace_write.exclude_tmpdir_env_var=true'] : []),
        // without this, a Codex that ignores the user's settings on Windows refuses every command and answers from nothing
        ...(process.platform === 'win32' ? ['-c', 'windows.sandbox="unelevated"'] : []),
        ...(model ? ['--model', model] : []),
        // "-": the brief comes on the input, which the driver then closes
        '--cd', write ? path.join(repo, write.folder) : repo, '--output-last-message', answerFile, '-'];
    },
    cwd: ({ repo }) => repo,
    /** Codex starts in the only folder it may write to, so the brief has to say where the project is. */
    note: (write) => `Read only the project folder on this computer. Do not read the project, or anything about it, through GitHub or any other connected service: that can be a different copy.\n\n${write ? `Your working folder is ${write.folder}, the only one you can write to. The project folder is ${write.folder.split('/').length} levels up (${write.folder.split('/').map(() => '..').join('/')}). Read files there, start every command from there, and write paths in your answer from there.${write.closed?.length ? ` Do not open ${write.closed.join(' or ')}: other reviewers work there, and your review counts because it does not lean on theirs.` : ''}\n\n` : ''}`,
    read({ log, stderr, answerFile }) {
      let text = '';
      try { text = fs.readFileSync(answerFile, 'utf8'); } catch { text = log.answer.messages.at(-1) ?? ''; }
      // a line of its own log, not words that a file it printed might hold
      const blocked = log.answer.blocked + stderr.split('\n').filter((l) => CODEX_BLOCKED.test(l)).length;
      return { text, model: /^model:\s*(\S+)/m.exec(stderr)?.[1] ?? null, refused: [], blocked, ...(log.answer.failed && !text.trim() ? { error: log.answer.failed } : {}) };
    },
  },
};

/** The program behind a name on PATH as { command, prefix }, without going through a shell, or null. A program inside the project never counts. */
export function locate(program, { repo, env = process.env }) {
  const found = findOnPath(program, env);
  if (!found) return null;
  let real = found;
  try { real = fs.realpathSync(found); } catch { /* keep the name */ }
  const root = fs.realpathSync(repo);
  if (inside(root, path.resolve(found)) || inside(root, real)) return null;
  if (!/\.(?:cmd|bat)$/i.test(found)) return { command: found, prefix: [] };
  // npm's starter file for Windows names the real program, which can be started directly
  let text = '';
  try { text = fs.readFileSync(found, 'utf8'); } catch { return null; }
  const target = [...text.matchAll(/%(?:~dp0|dp0%)\\?([^"%\r\n]+?\.(?:exe|c?js|mjs))"/gi)].map((m) => m[1]).find((t) => !/^node\.exe$/i.test(t));
  if (!target) return null;
  const file = path.join(path.dirname(found), target);
  if (!fs.existsSync(file) || inside(root, path.resolve(file))) return null;
  return /\.exe$/i.test(file) ? { command: file, prefix: [] } : { command: process.execPath, prefix: [file] };
}

const version = (text) => /\d+\.\d+\.\d+[^\s)]*/.exec(text)?.[0] ?? null;

/**
 * Looks for one assistant: { assistant, start, version } when it can be used, or { assistant, problem, missing } with a sentence for the
 * builder. Nothing the sign-in check prints is kept, because it can hold an email address.
 */
export async function detectAssistant(id, { repo, runProcess, env }) {
  const assistant = ASSISTANTS[id];
  const start = locate(assistant.program, { repo, env });
  if (!start) return { assistant, missing: true, problem: `${assistant.name} is not installed on this computer, or VSG cannot find its command (${assistant.program}).` };
  const run = (args) => runProcess({ command: start.command, args: [...start.prefix, ...args], cwd: repo, envNames: [...NETWORK_ENV, ...assistant.envNames], timeoutMs: 60_000 });
  const v = await run(['--version']);
  const found = v.status === 'ran' && v.exitCode === 0 ? version(v.stdout) : null;
  if (!found) return { assistant, problem: `${assistant.name} is installed but did not start (${assistant.program} --version gave no version).` };
  const help = await run(assistant.helpArgs);
  const words = new Set(`${help.stdout}\n${help.stderr}`.match(/--[A-Za-z][A-Za-z-]*/g) ?? []);
  const lacking = assistant.needs.filter((o) => !words.has(o));
  if (lacking.length) return { assistant, version: found, problem: `Your ${assistant.name} (${found}) is too old for this: it does not know ${lacking.join(', ')}. Update it, then try again.` };
  const signed = await run(assistant.signedInArgs);
  if (signed.status !== 'ran' || signed.exitCode !== 0) return { assistant, version: found, signin: true, problem: `${assistant.name} is installed but not signed in. Run ${assistant.signIn} first.` };
  return { assistant, start, version: found };
}

/**
 * `choice`: auto, claude or codex. Returns the one to use, or { problems: [...] } with what stood in the way. auto takes Codex only when
 * Claude Code is not installed: Codex cannot be kept from reading .env and key files, so it never steps in for a Claude Code that is
 * merely signed out or out of date.
 */
export async function chooseAssistant(choice, options) {
  const problems = [];
  for (const id of choice === 'auto' ? ['claude', 'codex'] : [choice]) {
    const found = await detectAssistant(id, options);
    if (found.start) return { ...found, problems };
    problems.push(found);
    if (choice === 'auto' && !found.missing) break;
  }
  return { problems };
}

/** How long an assistant gets to stop where it is before VSG ends its program. */
const INTERRUPT_MS = 15_000;
const clock = (ms) => `${String(Math.floor(ms / 60_000)).padStart(3)}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}`;

/** What runProcess needs to start an assistant, apart from what one run adds. */
function starting(found, { repo, args, write, running, extraEnv = {} }) {
  const { assistant, start } = found;
  const extraNames = (process.env.VSG_AGENT_ENV ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  // a command may not sit there for long, and nothing goes on in the background: Claude Code would end before such work reports
  const guard = assistant.id === 'claude' && write ? { CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: '1', CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: '1', BASH_DEFAULT_TIMEOUT_MS: String(COMMAND_LIMIT_MS), BASH_MAX_TIMEOUT_MS: String(COMMAND_LIMIT_MS) } : {};
  return { command: start.command, args: [...start.prefix, ...args], cwd: assistant.cwd({ repo }), envNames: [...NETWORK_ENV, ...assistant.envNames, ...extraNames], extraEnv: { ...guard, ...(write && running ? guardEnv({ running, assistant: start }) : {}), ...extraEnv }, endAll: true };
}
const SAYS_NO = /\b(?:I|we)(?:'m| am| are)? (?:can't|cannot|can not|won't|will not|must decline|have to decline|decline|not able|unable|not going|not comfortable|not willing|(?:don't|do not) feel comfortable)\b|\b(?:unable|not able) to (?:help|assist|comply|respond|do|carry|provide|perform|review)\b|\bcan't help with\b|\busage polic(?:y|ies)\b/i;
/**
 * The sentence with which an assistant declines the task, or null. It has to say so and to have looked at nothing: a reviewer that
 * worked and mentions something it could not do has not refused. After it looked, only a short answer that is nothing but a refusal counts.
 */
export function declineIn(text, looked) {
  const said = String(text ?? '').replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, ' ').trim();
  if (!said || /^(?:```(?:json)?\s*)?\{/.test(said) || (looked && !(said.length <= 300 && /^(?:I'm sorry|I am sorry|Sorry|I can't|I cannot|I won't|I'm unable|I'm not able)\b/i.test(said)))) return null;
  const at = said.split(/(?<=[.!?])\s+/).find((s) => SAYS_NO.test(s));
  return at ? cleanLine(scrubText(at)).slice(0, 240) : null;
}
/** How a provider's own safeguard reports that it stopped a session: an error in the log, not an answer of the assistant. */
const SAFEGUARD = /safeguards? (?:has |have )?(?:flagged|stopped|blocked)|flagged (?:this|your) (?:message|request|conversation)|\busage polic(?:y|ies)\b|unable to respond to this request/i;
const sentenceOf = (text) => { const said = cleanLine(scrubText(String(text ?? ''))).trim(); const at = said.split(/(?<=[.!?])\s+/).find((s) => SAFEGUARD.test(s)) ?? said; return at.slice(0, 240); };
const declined = (assistant, sentence) => ({ ok: false, kind: 'declined', quote: sentence, reason: `${assistant.name} declined to do this${sentence ? `. It said: "${sentence}"` : ''}` });
const safeguarded = (assistant, sentence) => ({ ok: false, kind: 'safeguard', quote: sentence, reason: `The safeguard of the model behind ${assistant.name} stopped the review part-way. It said: "${sentence}"` });
const failure = (kind, reason) => ({ ok: false, kind, reason: scrubText(cleanLine(reason)).slice(0, 400) });
const ranOut = (ms) => failure('timeout', `it did not finish within ${Math.max(1, Math.round(ms / 60_000))} ${ms < 90_000 ? 'minute' : 'minutes'}`);
/** The end of a process that was stopped or never started. */
const notRun = (r, timeoutMs) => (/^cancelled/.test(r.reason) ? failure('cancelled', 'it was stopped') : /^timed out/.test(r.reason) ? ranOut(timeoutMs) : failure('crash', r.reason));

/** What an answer, or the lack of one, means: { ok: true, text, model, refused } or { ok: false, kind, reason }. `r` is null while the program still runs. */
function judge(found, { log, r, model, answerFile = '' }) {
  const { assistant } = found;
  const stderr = r?.stderr ?? '';
  const exitCode = r?.exitCode ?? 0;
  const got = assistant.read({ log, stderr, answerFile });
  const looked = log.stats.read + log.stats.searched + log.opened.size + log.searched.size > 0;
  // an answer that arrived is not judged by the words in it: a review may well talk about usage policies
  const flagged = got.declined ? got.text || got.error || 'It gave no reason' : exitCode !== 0 || got.error ? [got.error, log.answer.failed, log.answer.plain, stderr].find((t) => SAFEGUARD.test(t ?? '')) : null;
  if (flagged) return { ...(looked ? safeguarded : declined)(assistant, sentenceOf(flagged)), model: got.model };
  const no = exitCode === 0 && !got.error ? declineIn(got.text, looked) : null;
  if (no !== null) return { ...declined(assistant, no), model: got.model };
  if (assistant.id === 'codex' && (exitCode !== 0 || !got.text?.trim()) && CODEX_MODEL.test(`${log.answer.failed ?? ''}\n${log.answer.plain}\n${stderr}`)) {
    return failure('model', `The installed Codex (${found.version}) is too old for ${model ? `the model ${model}` : 'the model it tried'}, or your account cannot use it. Update Codex (npm install -g @openai/codex), or pick another model with --model`);
  }
  // one refused command among many that worked is no reason to throw a long review away: what it was shown is known from the log
  if (got.blocked > log.stats.read + log.stats.searched) return { ...failure('refused', `Codex refused to run ${got.blocked} of its commands, so it could not read the project properly, and VSG does not accept what it answered`), model: got.model };
  if (exitCode !== 0 || got.error) {
    if (exitCode !== 0 && got.text === undefined) got.error = '';
    const said = `${got.error ?? ''}\n${log.answer.plain}\n${stderr}`;
    if (SIGNIN.test(said)) return failure('signin', `${assistant.name} is not signed in. Run ${assistant.signIn}`);
    if (LIMIT.test(said)) return failure('limit', `${assistant.name} says a usage limit was reached: ${(got.error || log.answer.plain.trim() || stderr).trim().split('\n').at(-1)}`);
    return failure('crash', got.error || `it stopped with exit code ${exitCode}: ${(stderr.trim().split('\n').findLast((l) => /error/i.test(l)) ?? stderr.trim().split('\n').at(-1) ?? '').trim()}`);
  }
  if (!got.text?.trim() && got.refused.length) return { ...failure('refused', `it was refused ${[...new Set(got.refused)].join(', ')} and gave no answer`), model: got.model };
  return { ok: true, text: got.text ?? '', model: got.model, refused: got.refused };
}
/** What a run reports about itself: { cost, turns, session }, each only when the assistant said it. `before` is what the session had cost before. */
const usedOf = (found, log, before = 0) => {
  const { cost, turns } = found.assistant.id === 'claude' && log.answer.result ? found.assistant.read({ log }).used ?? {} : {};
  return { ...(cost === undefined ? {} : { cost: Math.max(0, cost - before) }), ...(turns === undefined ? {} : { turns }), ...(log.answer.session ? { session: String(log.answer.session).slice(0, 80) } : {}) };
};
/** A program that has ended may still hold a file for a moment. What stays all the same is only named. */
const tidy = (found, log) => (found.assistant.id === 'claude' ? removeLeftovers(log.answer.session) : { removed: [], left: [] });
const didLines = (events) => events.map((e) => `${clock(e.at)} ${e.kind}: ${e.text}`).join('\n');

const seenIn = (log) => ({ opened: log.opened, searched: log.searched, unclear: log.unclear, blind: log.state.blind, stats: log.stats });

/**
 * One fresh run of the assistant on one brief. Returns { ok: true, text, model, refused, ms, log } or { ok: false, kind, reason, ms, log }
 * with kind signin, limit, model, timeout, cancelled, declined, safeguard, refused or crash. Both have `used` (cost, turns and session id as far as
 * the assistant reports them), `said` (everything it wrote) and `log` ({ opened, searched, unclear, blind, stats }): what it was shown, also when it
 * did not finish. `running` is the folder where the tests it starts leave their numbers (guard.mjs): what is left of them is ended. `logFile` gets one line for each thing it did, with the time, and its last words, with secrets taken out.
 */
export async function runAssistant(found, { repo, brief, model, write, timeoutMs, answerFile, logFile, runProcess, extraEnv, running, signal, onEvent }) {
  const { assistant } = found;
  fs.rmSync(answerFile, { force: true });
  const args = assistant.args({ model, write, repo, answerFile });
  const log = toolLog({ kind: assistant.id, repo, base: assistant.id === 'codex' && write ? path.join(repo, write.folder) : repo, onEvent });
  const r = await runProcess({ ...starting(found, { repo, args, write, running, extraEnv }), timeoutMs, input: `${assistant.note?.(write) ?? ''}${brief}`, signal, onStdout: log.feed });
  if (running) endLeftRunning(running);
  if (r.stdout) log.feed(r.stdout);
  log.end();
  fs.writeFileSync(logFile, scrubText(`$ ${assistant.program} ${args.join(' ')}\n${r.status}${r.exitCode === undefined ? '' : `, exit code ${r.exitCode}`}${r.reason ? `, ${r.reason}` : ''}, ${r.durationMs} ms\n\n--- what it did ---\n${didLines(log.events)}\n`));
  const seen = { ms: r.durationMs ?? 0, log: seenIn(log), used: usedOf(found, log), said: log.answer.messages.join('\n\n') };
  tidy(found, log);
  if (r.status !== 'ran') return { ...notRun(r, timeoutMs), ...seen };
  const got = judge(found, { log, r, model, answerFile });
  fs.appendFileSync(logFile, scrubText(`\n--- its last words ---\n${got.text ?? got.reason ?? ''}\n\n--- messages ---\n${r.stderr.slice(-100_000)}\n`));
  return { ...got, ...seen };
}

/**
 * One conversation: the assistant stays open between briefs and remembers what it read. Only for an assistant that `talks`.
 * Returns { ask(brief, { timeoutMs, logFile, onEvent }), end(), alive }. ask() answers like runAssistant; `log` holds everything the
 * conversation was shown so far. When an answer takes too long, the assistant is told to stop where it is, and the conversation can go
 * on: ask() then gives kind timeout with "alive" still true. When it does not stop, or the program ends, the conversation is over.
 */
export function openSession(found, { repo, model, write, runProcess, extraEnv, running, signal }) {
  const { assistant } = found;
  const args = assistant.args({ model, write, repo, talk: true });
  const own = new AbortController();
  let stdin = null;
  let answered = null; // called when one answer is complete
  let listener = null;
  let over = null; // how the program ended
  const log = toolLog({ kind: assistant.id, repo, onEvent: (e) => listener?.(e), onResult: () => answered?.() });
  let paid = 0; // what the session had cost before the answer that is awaited
  const done = runProcess({ ...starting(found, { repo, args, write, running, extraEnv }), timeoutMs: 6 * 60 * 60_000, signal: signal ? AbortSignal.any([signal, own.signal]) : own.signal, onStdout: log.feed, onStdin: (s) => { stdin = s; } })
    .then((r) => { log.end(); over = r; answered?.(); tidy(found, log); if (running) endLeftRunning(running); return r; });
  return {
    get alive() { return over === null && !own.signal.aborted; },
    async ask(brief, { timeoutMs, logFile, onEvent }) {
      const started = Date.now();
      const from = log.events.length;
      const words = log.answer.messages.length;
      listener = onEvent;
      log.answer.result = null;
      let timer;
      const how = await new Promise((resolve) => {
        answered = () => resolve('answered');
        timer = setTimeout(() => resolve('timeout'), timeoutMs);
        if (over) resolve('answered');
        else stdin?.write(`${JSON.stringify({ type: 'user', message: { role: 'user', content: [{ type: 'text', text: brief }] } })}\n`);
      });
      clearTimeout(timer);
      answered = null;
      listener = null;
      const stopped = how === 'timeout' && !over && await new Promise((resolve) => {
        const wait = setTimeout(() => resolve(false), INTERRUPT_MS);
        answered = () => { clearTimeout(wait); resolve(!over); };
        stdin?.write(`${JSON.stringify({ type: 'control_request', request_id: `vsg-${from}`, request: { subtype: 'interrupt' } })}\n`);
      });
      answered = null;
      if (how === 'timeout' && !stopped) { own.abort(); await done; }
      // a program that ended without an answer says why in its own way
      const got = how === 'timeout' ? ranOut(timeoutMs) : !log.answer.result && over && over.status !== 'ran' ? notRun(over, timeoutMs) : judge(found, { log, r: log.answer.result ? null : over, model });
      if (!got.ok && !stopped) { own.abort(); await done; }
      // a message that has its answer needs none of the tests it started
      if (running) endLeftRunning(running);
      const used = usedOf(found, log, paid);
      if (log.answer.result) paid += used.cost ?? 0;
      fs.writeFileSync(logFile, scrubText(`$ ${assistant.program} ${args.join(' ')}\n\n--- what it did ---\n${didLines(log.events.slice(from))}\n\n--- its last words ---\n${got.text ?? got.reason ?? ''}\n\n--- messages ---\n${over?.stderr?.slice(-100_000) ?? ''}\n`));
      return { ...got, ms: Date.now() - started, log: seenIn(log), used, said: log.answer.messages.slice(words).join('\n\n') };
    },
    /** Closes it. What it does not end by itself within a few seconds is ended, with everything it started. */
    async end() {
      if (!over) stdin?.end();
      const timer = setTimeout(() => own.abort(), 5000);
      await done;
      clearTimeout(timer);
    },
  };
}
