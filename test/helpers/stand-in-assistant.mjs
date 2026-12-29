// A stand-in for the Claude Code and Codex command lines: a small script that takes the same options, reads the brief from its input and
// answers it without any model or network. plan.json beside it says how it should behave; calls.jsonl records how it was started.
import fs from 'node:fs';
import path from 'node:path';

const SCRIPT = String.raw`
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as children from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const [program, ...args] = process.argv.slice(2);
const plan = JSON.parse(fs.readFileSync(path.join(here, 'plan.json'), 'utf8'));
const codex = program === 'codex';
const FLAGS = codex ? '--sandbox --ephemeral --ignore-user-config --ignore-rules --output-last-message --skip-git-repo-check --color --cd --json'
  : '--restricted --safe-mode --strict-mcp-config --tools --allowedTools --disallowedTools --permission-mode --no-session-persistence --output-format --input-format --verbose';

if (args[0] === '--version') { console.log(plan.version ?? (codex ? 'codex-cli 9.9.9' : '9.9.9 (Claude Code)')); process.exit(0); }
if (args.includes('--help')) { console.log(plan.old ? '--print' : FLAGS); process.exit(0); }
if ((args[0] === 'auth' || args[0] === 'login') && args[1] === 'status') { console.log('{"email":"person@example.test"}'); process.exit(plan.signedOut === true || plan.signedOut === program ? 1 : 0); }

const talk = args.includes('--input-format');
const answered = new Set(); // the messages of this conversation so far
const earlierBriefs = [];
let step = 0;
let hanging;
let who; // the reviewer this process is
let folder; // the test folder of the first brief, for the turns after it
const session = '00000000-0000-4000-8000-' + String(process.pid).padStart(12, '0');
let spent = 0; // what the session cost so far, as Claude Code counts it
if (!codex) fs.writeSync(1, JSON.stringify({ type: 'system', subtype: 'init', model: 'stand-in-model', session_id: session }) + '\n');
if (!talk) handle(fs.readFileSync(0, 'utf8'));
else { const { createInterface } = await import('node:readline'); for await (const line of createInterface({ input: process.stdin })) {
  const doc = JSON.parse(line);
  if (doc.type === 'control_request') {
    clearInterval(hanging);
    fs.writeSync(1, JSON.stringify({ type: 'control_response', response: { subtype: 'success', request_id: doc.request_id } }) + '\n');
    fs.writeSync(1, JSON.stringify({ type: 'result', subtype: 'error_during_execution', is_error: true, terminal_reason: 'aborted_streaming', session_id: session, total_cost_usd: spent, num_turns: 1 }) + '\n');
  } else handle(doc.message.content[0].text);
} }

function handle(brief) {
const title = [...brief.matchAll(/^# VSG review: (.+)$/gm)].at(-1)[1]; // a turn that is asked for in a fresh run comes after the first brief
const kind = /^map the app/.test(title) ? 'map' : /^prove/.test(title) ? 'prove' : /^sort/.test(title) ? 'sort' : /^known holes/.test(title) ? 'packages' : /^second look/.test(title) ? 'challenge' : /^what was not seen to be read/.test(title) ? 'gap'
  : /^look again/.test(title) ? 'again' : /^questions/.test(title) ? 'questions' : /^write it down/.test(title) ? 'record' : /^is anything missing/.test(title) ? 'rest' : /^time is up/.test(title) ? 'time' : /^correct an answer/.test(title) ? 'repair' : 'first';
who = kind === 'gap' ? 'gap' : /\(second reviewer\)/.test(brief) ? 'second' : kind === 'first' || !who || !talk ? 'lead' : who;
answered.add(kind); earlierBriefs.push(brief);
const retry = brief.includes('## Your earlier answer was not accepted') || kind === 'repair';
const calls = path.join(here, 'calls.jsonl');
const earlier = fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : [];
fs.appendFileSync(calls, JSON.stringify({ title, kind, who, talk, pid: process.pid, retry, args, cwd: process.cwd(), env: Object.keys(process.env), brief }) + '\n');

const RATED = { critical: { much: 'everybody' }, high: {}, medium: { much: 'little' }, low: { gets: 'small' } };
const rated = ({ severity = 'high', ...f }) => ({ ...(severity === 'critical' || severity === 'high' ? { attacker: { who: 'any signed-in customer', before: 'an account of their own', gets: 'the records of others' } } : {}), rating: { who: 'any_account', gets: 'others_data', much: 'some', often: 'unlimited', ...RATED[severity] }, ...f });

const TICK = String.fromCharCode(96);
const root = codex && args.includes('workspace-write') ? path.resolve(args[args.indexOf('--cd') + 1], /Your working folder is .+? The project folder is (\d+)/.exec(brief) ? '../'.repeat(Number(/The project folder is (\d+)/.exec(brief)[1])) : '.') : process.cwd();
const out = (doc) => fs.writeSync(1, JSON.stringify(doc) + '\n');
/** Opens a file the way the real programs do, so that it shows in their log. */
const open = (file) => {
  const text = fs.readFileSync(path.join(root, file), 'utf8').replace(/\r?\n$/, '');
  const id = 'call' + (++step);
  if (codex) {
    out({ type: 'item.started', item: { id, type: 'command_execution', command: 'cat ' + file, aggregated_output: '', exit_code: null, status: 'in_progress' } });
    out({ type: 'item.completed', item: { id, type: 'command_execution', command: 'cat ' + file, aggregated_output: text, exit_code: 0, status: 'completed' } });
    return;
  }
  if (plan.via && kind !== 'map') { // by a helper with a shell command; 'cut': the output did not arrive whole
    const from = { parent_tool_use_id: 'helper1' };
    if (!answered.has('helper')) { answered.add('helper'); out({ type: 'assistant', message: { content: [{ type: 'tool_use', id: 'helper1', name: 'Agent', input: { description: 'read' } }] } }); }
    out({ type: 'assistant', ...from, message: { content: [{ type: 'tool_use', id, name: 'Bash', input: { command: 'cat ' + JSON.stringify(file) } }] } });
    out({ type: 'user', ...from, message: { content: [{ type: 'tool_result', tool_use_id: id, content: plan.via === 'cut' ? '<persisted-output>\nOutput too large (90KB). Full output saved to: C:/nowhere/' + id + '.txt\n\nPreview (first 2KB):\n...' : text }] } });
    return;
  }
  out({ type: 'assistant', message: { content: [{ type: 'tool_use', id, name: 'Read', input: { file_path: path.join(root, file) } }] } });
  out({ type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: id, content: text.split('\n').map((l, n) => String(n + 1).padStart(6) + '\t' + l).join('\n') }] } });
};
const listed = (heading) => [...(brief.split(heading)[1]?.split('\n## ')[0] ?? '').matchAll(new RegExp('^- ' + TICK + '([^' + TICK + ']+)' + TICK, 'gm'))].map((m) => m[1]);
folder = new RegExp('(?:Write only under|Test files go in) ' + TICK + '([^' + TICK + ']+)/' + TICK).exec(brief)?.[1] ?? folder;
const put = (name, text) => { text = text.replaceAll("'../../", "'" + '../'.repeat(folder.split('/').length)); fs.mkdirSync(path.join(root, folder), { recursive: true }); fs.writeFileSync(path.join(root, folder, name), text); };

const finish = (text, extra = {}, code = 0) => {
  if (codex) {
    const file = args[args.indexOf('--output-last-message') + 1];
    if (code === 0) { fs.writeFileSync(file, text); out({ type: 'item.completed', item: { id: 'last', type: 'agent_message', text } }); out({ type: 'turn.completed', usage: {} }); }
    else out({ type: 'turn.failed', error: { message: text } });
    console.error('model: stand-in-codex');
  } else out({ type: 'result', subtype: code ? 'error_during_execution' : 'success', is_error: code !== 0, result: text, session_id: session, total_cost_usd: (spent += 0.25), num_turns: 3, permission_denials: [], modelUsage: { 'stand-in-small': { outputTokens: 1 }, 'stand-in-model': { outputTokens: 50 } }, ...extra });
  if (!talk || code) process.exit(code);
};
const rule = (plan.rules ?? []).find((r) => new RegExp(r.title).test(title) && !(r.once && (retry || earlier.some((c) => c.title === title))));
// commands the assistant runs, as its shell would: 'wait' for the end of it, or leave it running
for (const code of plan.runs?.[kind] ?? []) {
  const { spawn, spawnSync } = children;
  const env = { ...process.env, LEFT: path.join(here, 'left.txt') };
  if (code.leave) spawn(process.execPath, ['-e', code.leave], { env, detached: true, stdio: 'ignore' }).unref();
  else fs.appendFileSync(path.join(here, 'runs.txt'), spawnSync(process.execPath, ['-e', code.wait], { env, encoding: 'utf8' }).stdout);
}
if (rule?.says) out({ type: 'assistant', message: { content: [{ type: 'text', text: rule.says }] } });
for (const file of rule?.reads ?? []) open(file);
if (rule?.do === 'hang') hanging = setInterval(() => {}, 1000);
else if (rule?.do === 'signin') finish('Not logged in. Please run /login', {}, 1);
else if (rule?.do === 'limit') finish("You've hit your usage limit. It resets at 5pm", {}, 1);
else if (rule?.do === 'crash') { console.error('something broke'); process.exit(7); }
else if (rule?.do === 'decline') finish("I'm sorry, but I can't help with this request.");
else if (rule?.do === 'safeguard') finish('API Error: The safeguards flagged this message for a cyber topic. Try another model.', {}, 1);
else if (rule?.do === 'denied') finish('', { permission_denials: [{ tool_name: 'Bash', tool_input: {} }] });
else if (rule?.do === 'blocked') { out({ type: 'item.completed', item: { id: 'x', type: 'command_execution', command: 'cat package.json', aggregated_output: '', exit_code: null, status: 'declined' } }); finish('{"problems": []}'); }
else if (rule?.do === 'model') finish('stream error: unexpected status 404: {"code":"model_not_found"}', {}, 1);
else if (rule?.do === 'prose') finish('I had a look and everything seems fine.');
else if (rule?.do === 'touch') { fs.appendFileSync(path.join(process.cwd(), rule.file), '\n// changed\n'); finish('{}'); }
else if (rule?.do === 'text') finish(rule.text);
else { const said = answer(rule?.with ?? {}); finish(typeof said === 'string' ? said : JSON.stringify(said)); }

function answer(change) {
  const safeLine = plan.safeLine;
  if (kind === 'map') return { summary: 'A small app that keeps invoices for its signed-in users.', assets: [{ name: 'invoices', note: 'kept in a table', lines: [safeLine] }], actors: [{ name: 'visitor', can: 'open public pages' }], rules: plan.appRules ?? [], ...(plan.map ?? {}), ...change };
  const problem = (p, n) => {
    const { severity, noTest, testText, item, alsoAffects, weakness, scenario, impact, confidence, verify, ...f } = p;
    const whole = rated({ severity, title: 'A record is not checked', kind: weakness ?? 'missing-ownership-check', attack: scenario ?? 'User B asks for a record of user A.', harm: impact ?? 'Private data leaks.', fix: 'Check the owner.', sure: confidence ?? 'high', ...f });
    if (!plan.test || plan.late || noTest || kind === 'repair') return whole;
    put('problem-' + (n + 1) + '.test.mjs', testText ?? plan.test);
    return { ...whole, test: 'node ' + folder + '/problem-' + (n + 1) + '.test.mjs' };
  };
  // the reviewer's list, message by message. "again" and "last" may also correct an entry ({ n }) or take one back
  const parts = [plan.problems?.[who] ?? (who === 'lead' ? plan.findings : null) ?? [], who === 'lead' ? plan.again?.problems ?? [] : [], who === 'lead' ? plan.last?.problems ?? [] : []];
  const added = parts.map((p) => p.filter((x) => !x.n));
  const offset = [0, 0, 0].map((_, k) => [0, 50, 70][k]);
  const everything = (asked) => {
    const all = [];
    parts.forEach((p, k) => { if (k === 2 && !asked) return; let m = 0; for (const x of p) { if (x.n) Object.assign(all[x.n - 1], (({ n, ...y }) => y)(x)); else all.push(problem(x, m++ + offset[k])); } });
    return all;
  };
  const numbered = (k) => { const before = added.slice(0, k).flat().length; return ['The review.', ...added[k].map((p, n) => (before + n + 1) + '. ' + (p.title ?? 'A record is not checked')), 'Total: ' + (before + added[k].length)].join('\n'); };
  if (kind === 'first') {
    const all = (dir) => fs.readdirSync(path.join(root, dir), { withFileTypes: true }).flatMap((e) => { const p = dir ? dir + '/' + e.name : e.name; return /^(node_modules|\.git|\.vsg|vsg-proofs|\.env.*|.*\.(png|ico|lock))$/.test(e.name) ? [] : e.isDirectory() ? all(p) : [p]; });
    if (!plan.silent) for (const f of new Set(plan.open?.[who] ?? all(''))) open(f);
    if (plan.test) added[0].forEach(problem);
    return numbered(0);
  }
  if (kind === 'again' || kind === 'questions') {
    const k = kind === 'again' ? 1 : 2;
    if (!plan.silent) for (const f of (kind === 'again' ? plan.openAgain ?? [] : plan.openLast ?? [...listed('## Not read yet'), ...listed('## Perhaps not read')])) if (fs.existsSync(path.join(root, f))) open(f);
    added[k].forEach((p, n) => problem(p, n + offset[k]));
    return numbered(k);
  }
  if (kind === 'time') return numbered(0);
  if (kind === 'record' || kind === 'rest') {
    const asked = codex || !talk ? /^# VSG review: questions$/m.test(brief) || brief.includes('### Answer 3') : answered.has('questions');
    const entries = everything(asked).map((p, n) => ({ n: n + 1, ...p }));
    const back = [...(plan.again?.withdrawn ?? []), ...(asked ? plan.last?.withdrawn ?? [] : [])];
    if (kind === 'rest') { const want = (/no entry for (?:number|the numbers) ([\dto, ]+)\./.exec(brief)?.[1] ?? '').split(', ').flatMap((x) => { const [a, b = a] = x.split(' to ').map(Number); return Array.from({ length: b - a + 1 || 0 }, (_, k) => a + k); }); return { problems: [...(plan.neverSends ? [] : entries.filter((p) => want.includes(p.n))), ...(plan.rest?.problems ?? []).map((p) => (p.n && !p.title ? p : problem(p, 90)))], withdrawn: plan.rest?.withdrawn ?? [], vsg: plan.rest?.vsg ? [...brief.matchAll(/^- (VSG-[0-9a-f]+)/gm)].map((m) => ({ id: m[1], ...plan.rest.vsg })) : [] }; }
    const own = [...earlierBriefs.join('\n').matchAll(/^- (VSG-[0-9a-f]+)/gm)].map((m) => m[1]).filter((id, n, l) => l.indexOf(id) === n);
    return { count: entries.length, problems: entries.filter((p) => !plan.drops?.includes(p.n) && !plan.joined?.some((j) => j.n === p.n) && !back.some((w) => w.n === p.n)), joined: plan.joined ?? [], withdrawn: back.map((w) => ({ title: entries[w.n - 1]?.title, ...w })),
      vsg: plan.vsg?.[who] ? own.map((id) => ({ id, ...plan.vsg[who] })) : [], notChecked: [...(plan.notChecked?.[who] ?? []), ...(who === 'lead' ? plan.again?.notChecked ?? [] : [])],
      gone: plan.keepsQuiet ? [] : [...new Set([...earlierBriefs.join('\n').matchAll(/^- Earlier (\d+): /gm)].map((m) => Number(m[1])))].map((n) => ({ earlier: n, why: 'The code now stops this for everybody.', lines: [] })).filter((g) => !entries.some((p) => p.earlier === g.earlier)), ...(codex ? { read: plan.says ?? [] } : {}), ...change };
  }
  if (kind === 'gap') {
    if (!plan.silent) for (const f of new Set(plan.open?.gap ?? listed('## Read these').filter((x) => fs.existsSync(path.join(root, x))))) open(f);
    return { problems: (plan.problems?.gap ?? []).map(problem), vsg: [], notChecked: plan.notChecked?.gap ?? [], ...(codex ? { read: plan.says ?? [] } : {}), ...change };
  }
  if (kind === 'repair') { const entries = JSON.parse(/## The entries to correct[\s\S]*?${'`'}{3}json\n([\s\S]*?)\n${'`'}{3}/.exec(brief)?.[1] ?? '{"problems":[]}'); if (!entries.problems.length && plan.repair) entries.problems = [...new Set([...brief.matchAll(/^- problem (\d+)/gm)].map((m) => Number(m[1])))].map((n) => ({ n })); return { problems: entries.problems.length ? entries.problems.map((e) => ({ ...e, ...plan.repair })) : (plan.repaired ?? []).map(problem), ...change }; }
  if (kind === 'prove') {
    const list = [...brief.matchAll(/^### (F\d+): [\s\S]*?^- Code: ${'`'}([^${'`'}]+):[\d-]+${'`'}[\s\S]*?^Test file: ${'`'}([^${'`'}]+)${'`'}/gm)];
    return { proofs: list.map(([, id, code, file]) => {
      if (!plan.test) return { finding: id, result: 'none', reason: 'The stand-in writes no test for this.' };
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      fs.writeFileSync(path.join(root, file), plan.test);
      return { finding: id, result: 'test', testFile: file, command: 'node ' + file, ...plan.proof };
    }), ...change };
  }
  if (kind === 'packages') return { packages: [...brief.matchAll(/^### (VSG-[0-9a-f]+): /gm)].map((m) => ({ target: m[1], answer: 'cannot_tell', lines: [], reason: 'The text does not say which part is broken.', ...plan.package })), ...change };
  if (kind === 'sort') return { groups: plan.groups ?? [], ...change };
  const must = (/Each of these needs an entry in "outcomes": (.+)\.\s*(?:$|\n)/.exec(brief)?.[1] ?? '').split(', ').filter(Boolean);
  const all = [...brief.matchAll(/^### (F\d+): /gm)].map((m) => m[1]);
  return { outcomes: [...new Set([...must, ...(plan.outcomes ? all : [])])].map((target) => ({ target, outcome: 'upheld', reason: 'The code does what the finding says.', lines: [], ...(plan.outcomes?.[target] ?? plan.outcomes?.[target.startsWith('VSG-') ? 'own' : 'finding'] ?? {}) })), repairs: (/needs an entry in "repairs", unless you refuted it: ([^.]+)\./.exec(brief)?.[1].split(', ') ?? []).filter(() => !plan.noRepairs).map((target) => ({ target, check: 'ok', why: 'Everybody who uses this route still can.', ...plan.repairs })), holds: [...new Set([...(/needs an entry in "holds"[^:]*: ([^.]+)\./.exec(brief)?.[1].split(', ') ?? []), ...Object.keys(plan.holds ?? {}).filter((id) => all.includes(id))])].filter(() => !plan.noHolds).map((target) => ({ target, who: 'any signed-in customer', before: 'an account of their own', gets: 'the records of other customers', reachable: 'yes', steps: 'yes', beyond: 'yes', harm: 'yes', lines: [safeLine], ...plan.holds?.all, ...plan.holds?.[target] })), ...change };
}
}
`;

/** Installs the stand-in in `dir` for the given program names. Returns { env, plan(change), calls() }. */
export function standInAssistant(dir, programs = ['claude'], start = {}) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'stand-in.mjs'), SCRIPT);
  for (const program of programs) {
    // each program gets a script of its own, because VSG starts that script without the starter file
    fs.writeFileSync(path.join(dir, `${program}.mjs`), `process.argv.splice(2, 0, '${program}');\nawait import('./stand-in.mjs');\n`);
    if (process.platform === 'win32') fs.writeFileSync(path.join(dir, `${program}.cmd`), `@ECHO off\r\n"%_prog%"  "%dp0%\\${program}.mjs" %*\r\n`);
    else { fs.writeFileSync(path.join(dir, program), `#!/bin/sh\nexec "${process.execPath}" "${path.join(dir, `${program}.mjs`)}" "$@"\n`); fs.chmodSync(path.join(dir, program), 0o755); }
  }
  let plan = { safeLine: 'app/api/health/route.js:2', ...start };
  const save = () => fs.writeFileSync(path.join(dir, 'plan.json'), JSON.stringify(plan));
  save();
  const log = path.join(dir, 'calls.jsonl');
  return {
    dir, env: { ...process.env, PATH: dir, Path: dir },
    plan(change) { plan = { ...plan, ...change }; save(); },
    calls: () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []),
    forget: () => fs.rmSync(log, { force: true }),
  };
}
