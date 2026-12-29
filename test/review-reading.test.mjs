// What VSG knows about a reviewer's work without asking it: which lines the assistant's own log shows, which things on VSG's list those
// lines cover, what a test drives, and the lines that show the work while it goes on.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { drivenBy } from '../src/agent/filing.mjs';
import { readingLine } from '../src/agent/judged.mjs';
import { isWhole, joinOpened, joinSeen, openedItems, packOpened, packSeen, unpackOpened, unpackSeen } from '../src/agent/opened.mjs';
import { addLines, toolLog } from '../src/agent/tool-log.mjs';
import { createBoard } from '../src/cli/board.mjs';
import { cite } from './helpers/review.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-review-reading-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));
const write = (repo, files) => { for (const [f, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(repo, f)), { recursive: true }); fs.writeFileSync(path.join(repo, f), t); } return repo; };
const LINES = Array.from({ length: 40 }, (_, i) => `const line${i + 1} = work(${i + 1});`);
const repo = write(path.join(work, 'app'), {
  'src/a.ts': `${LINES.join('\n')}\n`, 'src/b.ts': 'export const alpha = 1;\nexport const beta = 2;\n',
  'app/api/x/route.js': "import { db } from '../../../lib/db.js';\n\nexport async function GET() {\n  const rows = await db.all();\n  return Response.json(rows);\n}\n\nexport async function POST(req) {\n  const body = await req.json();\n  await db.insert(body);\n  return new Response(null);\n}\n",
  'lib/db.js': 'export const db = { all: async () => [], insert: async () => {} };\n', 'supabase/migrations/1.sql': 'create table public.t (id int);\n',
});
const call = (id, name, input) => ({ type: 'assistant', message: { content: [{ type: 'tool_use', id, name, input }] } });
const answer = (id, content, over = {}) => ({ type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: id, content, ...over }] } });
const numbered = (from, to) => LINES.slice(from - 1, to).map((l, i) => `${String(from + i).padStart(6)}\t${l}`).join('\n');
const feed = (kind, docs, over = {}) => { const log = toolLog({ kind, repo, ...over }); log.feed(docs.map((d) => `${JSON.stringify(d)}\n`).join('')); log.end(); return log; };

test('only lines the assistant was really shown count as opened, and what a search showed is kept apart', () => {
  const log = feed('claude', [
    call('1', 'Read', { file_path: path.join(repo, 'src/a.ts'), offset: 5, limit: 6 }), answer('1', numbered(5, 10)),
    call('2', 'Read', { file_path: path.join(repo, 'src/b.ts') }), answer('2', 'Permission denied', { is_error: true }),
    call('3', 'Read', { file_path: path.join(repo, 'lib/db.js') }), // no answer came
    call('4', 'Read', { file_path: path.join(work, 'elsewhere.ts') }), answer('4', numbered(1, 3)),
    call('5', 'Grep', { pattern: 'line3', output_mode: 'content' }), answer('5', 'src/a.ts:30:const line30 = work(30);\nsrc/a.ts-31-const line31 = work(31);'),
    call('6', 'Grep', { pattern: 'alpha' }), answer('6', 'src/b.ts'),
    { type: 'result', subtype: 'success', result: 'done' },
  ]);
  assert.deepEqual(packOpened(log.opened), { 'src/a.ts': [[5, 10]] });
  assert.deepEqual(packOpened(log.searched), { 'src/a.ts': [[30, 31]] });
  assert.equal(log.stats.read, 1);
  assert.equal(log.answer.result.result, 'done');
  assert.deepEqual(log.events.map((e) => e.kind), ['read', 'read', 'read', 'read', 'search', 'search']);
});

test('Codex: a file counts for the lines its command really printed, and a refused command counts for nothing', () => {
  const ran = (command, aggregated_output, status = 'completed') => ({ type: 'item.completed', item: { type: 'command_execution', command, aggregated_output, status } });
  const log = feed('codex', [ran('sed -n 1,3p src/a.ts', LINES.slice(0, 3).join('\n')), ran('cat src/b.ts', '', 'declined'), ran('ls src', 'a.ts\nb.ts')]);
  assert.deepEqual(packOpened(log.opened), { 'src/a.ts': [[1, 3]] });
  assert.equal(log.answer.blocked, 1);
});

const said = (by, id, name, input) => ({ ...call(id, name, input), parent_tool_use_id: by });
const heard = (by, id, content, over) => ({ ...answer(id, content, over), parent_tool_use_id: by });
const text = (file) => fs.readFileSync(path.join(repo, file), 'utf8');

test('Claude: what a shell command prints counts for the lines it really held, whichever way the file was named', () => {
  write(repo, { 'app/(shop)/items/[id]/route.js': 'export async function GET(request) {\n  return loadItemForAnybody(request);\n}\n', 'src/deep/c.ts': 'export const gamma = makeGamma();\n', 'src/deep/d.ts': 'export const delta = makeDelta();\n' });
  const log = feed('claude', [
    call('1', 'Bash', { command: "sed -n '3,5p' src/a.ts" }), answer('1', LINES.slice(2, 5).join('\n')),
    call('2', 'Bash', { command: 'cd lib && cat db.js' }), answer('2', text('lib/db.js')),
    call('3', 'Bash', { command: 'cat "app/(shop)/items/[id]/route.js"' }), answer('3', text('app/(shop)/items/[id]/route.js')),
    call('4', 'Bash', { command: 'cat ../src/deep/*.ts | head -50' }), answer('4', text('src/deep/c.ts') + text('src/deep/d.ts')),
    call('5', 'Bash', { command: 'ls src && wc -l src/b.ts' }), answer('5', 'a.ts\nb.ts\n2 src/b.ts'),
    call('6', 'Bash', { command: 'cat supabase/migrations/1.sql' }), answer('6', 'refused', { is_error: true }),
  ]);
  assert.deepEqual(packOpened(log.opened), { 'app/(shop)/items/[id]/route.js': [[1, 2]], 'lib/db.js': [[1, 1]], 'src/a.ts': [[3, 5]], 'src/deep/c.ts': [[1, 1]], 'src/deep/d.ts': [[1, 1]] });
  assert.deepEqual([...log.unclear], [], 'a count and a refused command show nothing, and that is known');
  assert.equal(log.stats.tests, 0);
});

test('a name with a star counts the same when the project is reached through a linked folder', () => {
  const link = path.join(work, 'linked');
  fs.symlinkSync(repo, link, 'junction');
  const log = feed('claude', [call('1', 'Bash', { command: 'cat src/*.ts' }), answer('1', text('src/a.ts') + text('src/b.ts'))], { repo: link });
  assert.deepEqual(packOpened(log.opened), { 'src/a.ts': [[1, 40]], 'src/b.ts': [[1, 2]] });
});

test('a search is a search however it is written, and what another step of the command read still counts as read', () => {
  const log = feed('claude', [
    call('1', 'Bash', { command: "grep -n 'beta' src/b.ts | head -20" }), answer('1', '2:export const beta = 2;'),
    call('2', 'Bash', { command: 'cat src/a.ts | grep line3 2>&1' }), answer('2', LINES.slice(29, 40).join('\n')),
    call('3', 'Bash', { command: 'cat lib/db.js && grep -rn alpha src/b.ts' }), answer('3', `${text('lib/db.js')}\nsrc/b.ts:1:export const alpha = 1;`),
  ]);
  assert.deepEqual(packOpened(log.opened), { 'lib/db.js': [[1, 1]] });
  assert.deepEqual(Object.keys(packOpened(log.searched)), ['src/a.ts', 'src/b.ts']);
  const { state } = openedItems(repo);
  const area = (...files) => ({ id: `area:entry-points-${files[0]}`, kind: 'area', file: null, detail: { files } });
  const seen = joinSeen([{ ...log, blind: false }]);
  assert.equal(state(area('src/b.ts'), seen), 'searched');
  assert.equal(state(area('lib/db.js'), seen), 'opened');
  assert.deepEqual(packSeen(unpackSeen(packSeen(seen))), packSeen(seen));
  // Codex starts every command through a shell
  const codex = feed('codex', [{ type: 'item.completed', item: { type: 'command_execution', command: 'bash -lc "rg -n beta src/b.ts | sort"', aggregated_output: '2:export const beta = 2;', status: 'completed' } }]);
  assert.equal(codex.opened.size, 0);
  assert.equal(codex.searched.size, 1);
});

test('Claude: what a helper reads counts, and a helper whose work the log does not show leaves it open', () => {
  const seen = feed('claude', [
    call('h', 'Agent', { description: 'Read the library' }),
    said('h', '1', 'Read', { file_path: path.join(repo, 'src/b.ts') }), heard('h', '1', '     1\texport const alpha = 1;\n     2\texport const beta = 2;'),
    said('h', '2', 'Bash', { command: `cd "${repo.replaceAll('\\', '/')}" && cat lib/db.js` }), heard('h', '2', text('lib/db.js')),
    answer('h', 'It holds two constants.'),
  ]);
  assert.deepEqual(packOpened(seen.opened), { 'lib/db.js': [[1, 1]], 'src/b.ts': [[1, 2]] });
  assert.equal(seen.state.blind, false);
  assert.equal(feed('claude', [call('h', 'Agent', { description: 'x' }), answer('h', 'I read everything.')]).state.blind, true);
});

test('a file of which the log does not show enough is unclear, never left out', () => {
  const log = feed('claude', [
    call('1', 'Bash', { command: 'cat src/b.ts src/a.ts' }), answer('1', `<persisted-output>\nOutput too large (90KB). Full output saved to: /home/x/tool-results/b12.txt\n\nPreview (first 2KB):\n${text('src/b.ts')}`),
    call('2', 'Bash', { command: 'node test/count.mjs src/deep/c.ts' }), answer('2', 'It looks like three things are exported'),
  ]);
  assert.deepEqual([...log.unclear].sort(), ['src/a.ts', 'src/b.ts', 'src/deep/c.ts']);
  const state = openedItems(repo).state;
  const area = (...files) => ({ id: `area:entry-points-${files[0]}`, kind: 'area', file: null, detail: { files } });
  const seen = joinSeen([{ ...log, blind: false }]);
  assert.equal(state(area('src/b.ts'), seen), 'opened', 'the lines it did show count');
  assert.equal(state(area('src/a.ts'), seen), 'unclear');
  assert.equal(state(area('lib/db.js'), seen), 'unopened');
  assert.equal(state(area('lib/db.js'), { ...seen, blind: true }), 'unclear');
  // the rest of a large output, read from the file the assistant kept it in
  const rest = feed('claude', [
    call('1', 'Bash', { command: 'cat src/a.ts' }), answer('1', '<persisted-output>\nOutput too large (90KB). Full output saved to: /home/x/tool-results/b12.txt\n\nPreview (first 2KB):\n'),
    call('2', 'Read', { file_path: '/home/x/tool-results/b12.txt' }), answer('2', numbered(1, 40)),
  ]);
  assert.deepEqual(packOpened(rest.opened), { 'src/a.ts': [[1, 40]] });
  assert.deepEqual(packSeen(unpackSeen(packSeen(seen))), packSeen(seen));
});

test('the log is read as it comes, in pieces that end in the middle of a letter', () => {
  const seen = [];
  const log = toolLog({ kind: 'claude', repo, onEvent: (e) => seen.push(e.text) });
  const bytes = Buffer.from(`${JSON.stringify(call('1', 'Grep', { pattern: 'größe' }))}\n`);
  for (const b of bytes) log.feed(Buffer.from([b]));
  assert.deepEqual(seen, ['größe']);
});

test('a listed thing is opened when at least half of its own lines were shown', () => {
  const opened = openedItems(repo);
  const get = { id: 'route:GET /api/x', kind: 'route', name: 'GET /api/x', method: 'GET', file: 'app/api/x/route.js', line: 3, detail: {} };
  const post = { ...get, id: 'route:POST /api/x', name: 'POST /api/x', method: 'POST', line: 8 };
  const seen = (...ranges) => { const m = new Map(); for (const [a, b] of ranges) addLines(m, 'app/api/x/route.js', a, b); return m; };
  assert.equal(opened(get, seen([1, 6])), true);
  assert.equal(opened(post, seen([1, 6])), false, 'the handler beside it');
  assert.equal(opened(post, seen([8, 8])), false, 'one line that a search showed');
  assert.equal(opened(get, new Map()), false);
  const group = { id: 'area:entry-points', kind: 'area', file: null, detail: { files: ['src/a.ts', 'src/b.ts'] } };
  assert.equal(opened(group, unpackOpened({ 'src/a.ts': [[1, 40]] })), false, 'every file it names');
  assert.equal(opened(group, joinOpened([unpackOpened({ 'src/a.ts': [[1, 40]] }), unpackOpened({ 'src/b.ts': [[1, 2]] })])), true);
  assert.equal(isWhole({ kind: 'area', detail: {} }), true);
});

test('what was opened is said as a fact, with its basis', () => {
  assert.equal(readingLine({ listed: 0 }), '');
  assert.equal(readingLine({ basis: 'log', listed: 8, opened: 8, sentBack: 2 }), 'Your assistant read all 8 entry points and tables VSG lists. At first 2 were left out, and VSG sent them back.');
  assert.match(readingLine({ basis: 'log', listed: 8, opened: 5, searched: 2 }), / 2 more were only searched, not read\./);
  assert.match(readingLine({ basis: 'log', listed: 8, opened: 5, searched: 2, sentBack: 3 }), /^Your assistant read 5 of the 8 /);
  assert.equal(readingLine({ basis: 'log', listed: 8, opened: 5, unclear: 3, sentBack: 0 }), 'Your assistant read at least 5 of the 8 entry points and tables VSG lists. For 3 of them VSG could not tell from its log.');
  assert.match(readingLine({ basis: 'said', listed: 8, opened: 8, sentBack: 0 }), /^Your assistant says it read all 8 .*its log does not show which/);
});

test('VSG works out itself what a test drives', () => {
  const at = (name, text) => { write(repo, { [`test/vsg-proofs/${name}`]: text }); return { type: 'test', command: `node test/vsg-proofs/${name}`, testFile: `test/vsg-proofs/${name}` }; };
  const route = [cite(repo, 'app/api/x/route.js', 3, 6)];
  const sql = [cite(repo, 'supabase/migrations/1.sql', 1)];
  assert.deepEqual(drivenBy(repo, at('a.test.mjs', "const { GET } = await import('../../app/api/x/route.js');\n"), route), { drives: 'app_code', target: 'app/api/x/route.js' });
  assert.deepEqual(drivenBy(repo, at('b.test.mjs', 'const GET = async () => 200;\n'), route), { drives: 'stand_in' });
  assert.equal(drivenBy(repo, at('c.test.mjs', "import { PGlite } from '@electric-sql/pglite';\nload('supabase/migrations/1.sql');\n"), sql).drives, 'real_database');
  assert.deepEqual(drivenBy(repo, at('d.test.mjs', "const { GET } = await import('../../app/api/x/route.js');\n"), sql), { drives: 'stand_in' }, 'app code cannot show a rule of the database');
});

test('the work shows as one line for each part: in place at a terminal, now and then anywhere else', () => {
  let time = 0;
  const raw = [];
  const lines = [];
  const board = createBoard({ write: (s) => raw.push(s), print: (l) => lines.push(l), columns: () => 60, now: () => time });
  time = 1000;
  board.update('lead', { title: 'Lead reviewer', doing: 'reading src/a.ts', files: 3, tests: 1, problems: 2 });
  time = 62_000;
  board.update('lead', { doing: `reading ${'x'.repeat(200)}` });
  board.say('Second look: started.');
  board.close('lead');
  board.end();
  assert.match(raw[0], /Lead reviewer 0:00, 2 problems so far: reading src\/a\.ts/);
  for (const s of raw) assert.ok(s.replace(/\x1b\[[0-9]*[AJ]/g, '').trimEnd().length <= 59, s);
  assert.deepEqual(lines, ['Second look: started.']);
  const quiet = createBoard({ print: (l) => lines.push(l), now: () => time });
  quiet.update('lead', { title: 'Lead reviewer', doing: 'reading' });
  quiet.end();
  assert.equal(lines.length, 1, 'a log gets no line for every step');
});
