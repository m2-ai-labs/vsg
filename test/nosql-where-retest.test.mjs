// nosql-where after the stage 3 review: protection is judged by what the code does, and the retest says "fixed" only for a real repair.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, test } from 'node:test';
import * as check from '../src/checks/nosql-where/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, tmp } from './helpers/index.mjs';

process.env.VSG_OFFLINE = '1';
const work = tmp('vsg-nosql-retest-');
after(() => rm(work));
let n = 0;

const EX = { express: '^4.19.2', mongoose: '^8.4.0' };
const pkg = (deps = {}) => JSON.stringify({ dependencies: { ...EX, ...deps } });
const MODEL = "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('User', new mongoose.Schema({ email: String, password: String, resetToken: String }));\n";
const RAW = "const { email, password } = req.body;\nawait User.findOne({ email, password });";
const app = (body, { head = '', before = '', after: tail = '' } = {}) => `const express = require('express');
const User = require('./models/User');
${head}
const app = express();
app.use(express.json());
${before}
app.post('/login', async (req, res) => {
${body}
res.end();
});
${tail}
app.listen(3000);
`;
const project = (body = RAW, opts, deps) => ({ 'package.json': pkg(deps), 'models/User.js': MODEL, 'server.js': app(body, opts) });

function write(files) {
  const repo = path.join(work, `p${n++}`);
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
  return repo;
}
async function run(files) {
  const repo = write(files);
  return check.run({ repo, detection: detect(repo), config: {} });
}
const verdict = (r) => (r.findings.some((f) => !f.unverified) ? 'vulnerable' : r.findings.length ? 'unverified' : 'safe');
const expect = async (expected, files, what) => assert.equal(verdict(await run(files)), expected, what ?? Object.values(files).join('\n---\n'));

/** The states the retest gives the findings of the first run, after the files are replaced. */
async function retest(before, changed) {
  const checks = (await discoverChecks()).filter((c) => c.id === 'nosql-where');
  const repo = write(before);
  const flags = { offline: true, noReview: true };
  const first = `${repo}-first`;
  const a = await runPipeline({ mode: 'scan', repo, out: first, checks, flags });
  assert.ok(a.findings.some((f) => !f.unverified), 'the first run finds the hole');
  fs.rmSync(repo, { recursive: true, force: true });
  for (const [rel, text] of Object.entries(changed)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
  const b = await runPipeline({ mode: 'scan', repo, out: `${repo}-second`, checks, flags: { ...flags, compare: first } });
  return b.comparison.items.filter((i) => i.previous).map((i) => i.state);
}

const SANITIZE = "const mongoSanitize = require('express-mongo-sanitize');";
const SCHEMA = "const { z } = require('zod');\nconst Login = z.object({ email: z.string(), password: z.string() });";
const WITH_SANITIZER = { 'express-mongo-sanitize': '^2.2.0' };

test('retest: a change that repairs nothing is never "fixed"', async () => {
  const zod = { zod: '^3.23.0' };
  const changes = {
    'sanitizer after the route': project(RAW, { head: SANITIZE, after: 'app.use(mongoSanitize());' }, WITH_SANITIZER),
    'sanitizer commented out': project(RAW, { head: SANITIZE, before: '// app.use(mongoSanitize());' }, WITH_SANITIZER),
    'sanitizer on another router': project(RAW, { head: SANITIZE, before: 'const admin = express.Router();\nadmin.use(mongoSanitize());\napp.use(\'/admin\', admin);' }, WITH_SANITIZER),
    'sanitizer in dry-run mode': project(RAW, { head: SANITIZE, before: 'app.use(mongoSanitize({ dryRun: true }));' }, WITH_SANITIZER),
    '_.has() presence check': project(`if (!_.has(req.body, 'email') || !_.has(req.body, 'password')) return res.status(400).end();\n${RAW}`, { head: "const _ = require('lodash');" }, { lodash: '^4.17.21' }),
    'sanitizeFilter in a comment': project(RAW, { head: "// mongoose.set('sanitizeFilter', true)" }),
    'sanitizeFilter on another query': project(`await User.find({ resetToken: 'x' }, null, { sanitizeFilter: true });\n${RAW}`),
    'safeParse never looked at': project(`Login.safeParse(req.body);\n${RAW}`, { head: SCHEMA }, zod),
    'parse inside a try that only logs': project(`try { Login.parse(req.body); } catch (e) { console.error(e); }\n${RAW}`, { head: SCHEMA }, zod),
    'parse().catch() that only logs': project(`await Login.parseAsync(req.body).catch(console.error);\n${RAW}`, { head: SCHEMA }, zod),
    'parsed value unused, raw one queried after safeParse of another object': project(`const r = Login.safeParse(req.query);\nif (!r.success) return res.status(400).end();\n${RAW}`, { head: SCHEMA }, zod),
    'query parser set on another app': { ...project(), 'webhooks/server.js': "const express = require('express');\nconst hooks = express();\nhooks.set('query parser', 'simple');\n" },
    'only one field converted': project('const { password } = req.body;\nawait User.findOne({ email: String(req.body.email), password });'),
    'check after the query': project(`${RAW}\nif (typeof email !== 'string' || typeof password !== 'string') return;`),
  };
  for (const [what, changed] of Object.entries(changes)) assert.ok(!(await retest(project(), changed)).includes('fixed'), what);
});

test('retest: each repair the findings recommend is "fixed"', async () => {
  const repairs = {
    'String()': project('await User.findOne({ email: String(req.body.email), password: String(req.body.password) });'),
    'typeof guard': project(`if (typeof req.body.email !== 'string' || typeof req.body.password !== 'string') return res.status(400).end();\n${RAW}`),
    'schema parse and use of the result': project('const data = Login.parse(req.body);\nawait User.findOne({ email: data.email, password: data.password });', { head: SCHEMA }, { zod: '^3.23.0' }),
    'safeParse with its result checked': project('const r = Login.safeParse(req.body);\nif (!r.success) return res.status(400).end();\nawait User.findOne(r.data);', { head: SCHEMA }, { zod: '^3.23.0' }),
    'sanitizer before the route': project(RAW, { head: SANITIZE, before: 'app.use(mongoSanitize());' }, WITH_SANITIZER),
    'sanitizeFilter switched on': project(RAW, { head: "require('mongoose').set('sanitizeFilter', true);" }),
    'sanitizeFilter on the query itself': project('await User.findOne({ email: req.body.email, password: req.body.password }).setOptions({ sanitizeFilter: true });'),
  };
  for (const [what, changed] of Object.entries(repairs)) assert.deepEqual(await retest(project(), changed), ['fixed'], what);
  const where = project("await User.find({ $where: `this.email == '${req.body.email}'` });");
  assert.deepEqual(await retest(where, project('await User.find({ email: String(req.body.email) });')), ['fixed'], 'replace $where');
});

test('sanitizers and settings count only where they really run', async () => {
  const q = (head, before = '') => project(RAW, { head, before }, WITH_SANITIZER);
  await expect('safe', q(SANITIZE, 'app.use(mongoSanitize());'));
  await expect('unverified', q(SANITIZE, "if (process.env.CLEAN) app.use(mongoSanitize());"));
  await expect('unverified', q(SANITIZE, "app.use('/api', mongoSanitize());"));
  await expect('unverified', q("require('mongoose').set('sanitizeFilter', Boolean(process.env.X)) ;\nif (process.env.X) require('mongoose').set('sanitizeFilter', true);"));
  // The sanitizer cleans req.body and req.query, not a cookie that is parsed later.
  await expect('vulnerable', project('await User.findOne({ password: JSON.parse(req.cookies.auth).password });', { head: SANITIZE, before: 'app.use(mongoSanitize());' }, WITH_SANITIZER));
  // The simple query parser leaves query fields as text for its own app only.
  const reset = (set) => ({ 'package.json': pkg(), 'models/User.js': MODEL, 'server.js': `const express = require('express');\nconst User = require('./models/User');\nconst app = express();\n${set}\napp.get('/r', async (req, res) => { await User.findOne({ resetToken: req.query.t }); });\n` });
  await expect('safe', reset("app.set('query parser', 'simple');"));
  await expect('vulnerable', reset("// app.set('query parser', 'simple');"));
});

test('the Express version is that of the nearest package.json', async () => {
  const api = "const express = require('express');\nconst mongoose = require('mongoose');\nconst User = mongoose.model('U', {});\nconst app = express();\napp.get('/r', async (req, res) => { await User.findOne({ resetToken: req.query.t }); });\n";
  const files = (v) => ({ 'package.json': '{}', 'api/package.json': pkg({ express: v }), 'api/server.js': api, 'web/package.json': pkg({ express: '^5.0.0' }) });
  await expect('vulnerable', files('^4.19.2'));
  await expect('safe', files('^5.0.0'));
});

test('a Prisma client is found by following the import, whatever it is called', async () => {
  const files = {
    'package.json': JSON.stringify({ dependencies: { next: '15', '@prisma/client': '6' } }),
    'src/server/db.ts': "import { PrismaClient } from '@prisma/client';\nconst make = () => new PrismaClient();\nconst g = globalThis as any;\nexport const db = g.db ?? make();\n",
    'app/api/x/route.ts': "import { db } from '../../../src/server/db';\nexport async function POST(r: Request) {\nconst body = await r.json();\nawait db.user.deleteMany({ where: body.where });\n}\n",
  };
  await expect('vulnerable', files);
  const unknown = { ...files, 'app/api/x/route.ts': files['app/api/x/route.ts'].replace("'../../../src/server/db'", "'@acme/db'") };
  await expect('unverified', unknown);
});

test('a helper VSG does not follow into is "could not verify", not silence', async () => {
  const service = "const User = require('./models/User');\nfunction find(email) { return User.findOne({ email }); }\nmodule.exports = { find };\n";
  const call = (head, handler) => ({ 'package.json': pkg(), 'models/User.js': MODEL, 'users.js': service, 'server.js': `${head}\napp.post('/a', async ${handler} => {\nawait users.find(req.body.email);\n});\n` });
  await expect('unverified', call("const users = require('./users');", '(req, res)'));
  const destructured = call("const users = require('./users');", '({ body }, res)');
  destructured['server.js'] = destructured['server.js'].replace('req.body.email', 'body.email');
  await expect('unverified', destructured);
  const deep = {
    'package.json': pkg(), 'models/User.js': MODEL,
    'repo.js': "const User = require('./models/User');\nexports.byEmail = (email) => User.findOne({ email });\n",
    'service.js': "const repo = require('./repo');\nexports.find = (email) => repo.byEmail(email);\n",
    'controller.js': "const service = require('./service');\nexports.login = (email) => service.find(email);\n",
    'server.js': "const c = require('./controller');\napp.post('/a', (req, res) => { c.login(req.body.email); });\n",
  };
  await expect('unverified', deep);
});

test('a value that went through a map, or was only tested for presence, is not plain', async () => {
  await expect('unverified', project("const store = new Map();\nstore.set('e', req.body.email);\nawait User.findOne({ password: store.get('e') });"));
  await expect('vulnerable', project(`if (_.isNil(req.body.email) || _.isNil(req.body.password)) return;\n${RAW}`, { head: "const _ = require('lodash');" }));
  await expect('safe', project(`if (!_.isString(req.body.email) || !_.isString(req.body.password)) return;\n${RAW}`, { head: "const _ = require('lodash');" }));
});

test('files are skipped by the shared test rule, and what is left out is said', async () => {
  const route = "import User from '@/models/User';\nexport async function POST(request) {\nconst body = await request.json();\nawait User.findOne(body);\n}\n";
  await expect('vulnerable', { 'package.json': pkg(), 'app/api/tests/lookup/route.ts': route });
  const handler = "app.post('/a', (req) => User.findOne(req.body));\n";
  const loaded = await run({ 'package.json': pkg(), 'server.js': "require('./src/test/api');\n", 'src/test/api.js': handler });
  assert.equal(verdict(loaded), 'unverified');
  assert.match(loaded.findings[0].description, /loads it/);
  // a module called "test" is a part of the app, so it is judged like any other
  await expect('vulnerable', { 'package.json': pkg(), 'server.js': "require('./src/modules/test/api');\n", 'src/modules/test/api.js': handler });
  const astro = await run({ 'package.json': pkg(), 'src/pages/a.astro': '---\nawait User.findOne(await Astro.request.json());\n---\n' });
  assert.equal(verdict(astro), 'unverified');
  assert.doesNotMatch((await run({ 'package.json': pkg() })).reason, /checked 0/);
});

test('no advice text is blanked out by the secret filter', async () => {
  const checks = (await discoverChecks()).filter((c) => c.id === 'nosql-where');
  for (const body of [RAW, 'await User.find(req.body);', "await User.find({ $where: req.body.q });", 'await User.find({ name: req.body.q });']) {
    const repo = write(project(body));
    const r = await runPipeline({ mode: 'scan', repo, out: `${repo}-out`, checks, flags: { offline: true, noReview: true } });
    assert.ok(r.findings.length);
    assert.doesNotMatch(JSON.stringify(r.findings), /\[redacted/);
  }
});
