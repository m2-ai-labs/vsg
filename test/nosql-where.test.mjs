// Unit cases for nosql-where that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/nosql-where/index.mjs';
import { detect } from '../src/core/detect.mjs';

async function scan(files, deps = { mongoose: '8.0.0', express: '^4.0.0' }) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-nosql-'));
  try {
    for (const [rel, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: deps }), ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    const ctx = { repo, detection: detect(repo), config: {} };
    return { ...(await check.run(ctx)), applies: check.applies(ctx) };
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

const verdict = (result) => (result.findings.some((f) => !f.unverified) ? 'vulnerable' : result.findings.length ? 'unverified' : 'safe');
const HEAD = "import User from '@/models/User';\nimport { z } from 'zod';\n";
const route = (body, head = '') => ({ 'app/api/x/route.ts': `${HEAD}${head}\nexport async function POST(request: Request) {\nconst body = await request.json();\n${body}\nreturn Response.json({});\n}\n` });
const express = (body, head = '') => ({ 'server.js': `const User = require('./user');\n${head}\napp.post('/a', async (req, res) => {\n${body}\n});\n` });
const expect = async (expected, files, deps) => assert.equal(verdict(await scan(files, deps)), expected, Object.values(files).join('\n---\n'));

test('applies to MongoDB and Prisma projects only, even when the manifest does not say', async () => {
  assert.equal((await scan({}, { react: '19' })).applies.applies, false);
  assert.equal((await scan({}, { mongodb: '6' })).applies, true);
  assert.equal((await scan({}, { '@prisma/client': '6' })).applies, true);
  assert.equal((await scan({ 'lib/a.js': "const { MongoClient } = require('mongodb');\n" }, {})).applies, true);
});

test('request values reach the filter through destructuring, copies and building it field by field', async () => {
  for (const body of [
    'const { email, password } = body; if (!email || !password) return Response.json({}); await User.findOne({ email, password });',
    'const q: any = {}; if (body.q) q.password = body.q; await User.find(q);',
    'const { page, ...filter } = body; await User.find(filter);',
    'await User.findOne({ $or: [{ email: body.email }, { username: body.email }] });',
    'await withDb(async () => { await User.deleteMany(body); });',
    'await Promise.all(body.items.map((item) => User.deleteOne(item)));',
    "const f = JSON.parse(new URL(request.url).searchParams.get('f')); await User.find(f);",
    'const f = Object.fromEntries(new URL(request.url).searchParams); await User.find(f);',
    'const s = z.object({ password: z.any() }); const d = s.parse(body); await User.findOne({ password: d.password });',
    'const s = z.object({ a: z.string() }).passthrough(); await User.find(s.parse(body));',
    "if (typeof body.email !== 'string') console.log('x'); await User.findOne({ email: body.email });",
    "if (typeof body.email === 'string') {} await User.findOne({ email: body.email });",
    'z.object({}).safeParse(body); await User.findOne({ email: body.email });',
  ]) await expect('vulnerable', route(body));
});

test('a value made into text or checked by a schema is safe', async () => {
  for (const body of [
    'const { email } = z.object({ email: z.string() }).parse(body); await User.findOne({ email });',
    'const s = z.object({ email: z.string() }); s.parse(body); await User.findOne({ email: body.email });',
    "if (!body.email || typeof body.email !== 'string') { return Response.json({}); } await User.findOne({ email: body.email });",
    "const email = typeof body.email === 'string' ? body.email : ''; await User.findOne({ email });",
    'let { email } = body; email = String(email); await User.findOne({ email });',
    'await User.findOne({ email: body.email?.toLowerCase() });',
    'const password = await bcrypt.hash(body.password, 10); await User.findOne({ password });',
    'const session = await auth(); await User.find({ email: session.user.email });',
    'const user = await User.findById(body.id); await User.find({ email: user.email });',
    'await User.find({ _id: { $in: body.ids } });',
    'const item = body.items.find((i: any) => i.a); const other = _.find(body.items, body.match);',
  ]) await expect('safe', route(body));
});

test('a schema imported from another file is read', async () => {
  const validators = (field) => ({ 'lib/v.ts': `import { z } from 'zod';\nexport const loginSchema = z.object({ password: ${field} });\n` });
  const files = (field) => ({ ...route('const d = loginSchema.parse(body); await User.findOne({ password: d.password });', "import { loginSchema } from '@/lib/v';"), ...validators(field) });
  await expect('safe', files('z.string()'));
  await expect('vulnerable', files('z.unknown()'));
});

test('helpers: a conversion is followed, a query inside a helper can only be could not verify', async () => {
  const helper = "import User from '@/models/User';\nexport const clean = (v) => String(v).trim();\nexport const same = (v) => v;\nexport async function findUser(email) { return User.findOne({ email }); }\n";
  const files = (body) => ({ ...route(body, "import { clean, same, findUser } from '@/lib/u';"), 'lib/u.ts': helper });
  await expect('safe', files('await User.findOne({ email: clean(body.email) });'));
  await expect('unverified', files('await User.findOne({ email: same(body.email) });'));
  await expect('unverified', files('await findUser(body.email);'));
  await expect('safe', files('await findUser(String(body.email));'));
});

test('a service or repository object is not taken for the database driver', async () => {
  await expect('unverified', express('await userService.updateOne(req.body);'));
  await expect('vulnerable', express('await users.updateOne(req.body);'));
  const repo = { 'lib/repo.js': "export const accounts = { findOne: (id) => id };\n" };
  await expect('safe', { ...route('await accounts.findOne(body);', "import { accounts } from '@/lib/repo';"), ...repo });
});

test('server actions, sign-in callbacks and middleware', async () => {
  const action = (code) => ({ 'app/a.ts': `'use server';\n${HEAD}${code}\n` });
  await expect('vulnerable', action('export const f = async (email: string) => { await User.findOne({ email }); };'));
  await expect('vulnerable', action('export async function f(filter: any) { await User.find(filter); }'));
  await expect('safe', action('async function internal(email: string) { await User.findOne({ email }); }'));
  await expect('unverified', { 'auth.ts': `${HEAD}export const o = { async authorize(credentials) { return User.findOne({ email: credentials.email }); } };\nexport const h = (req) => req.body;\n` });
  await expect('unverified', express('await User.find(req.body);', 'app.use(sanitizeInput);'));
  await expect('unverified', { 'r.js': "const User = require('./u');\nrouter.post('/login', validate(loginSchema), async (req, res) => { await User.findOne({ email: req.body.email }); });\n" });
  await expect('unverified', { 'pages/api/a.js': "import User from '../../u';\nexport default withValidation(schema, async (req, res) => { await User.findOne({ email: req.body.email }); });\n" });
  await expect('unverified', { ...express('await User.find(req.body);'), 'app.js': "const mongoSanitize = require('express-mongo-sanitize');\napp.use(mongoSanitize());\n" });
  await expect('safe', express('const b = sanitize(req.body); await User.findOne({ email: b.email });', "const sanitize = require('mongo-sanitize');"));
  await expect('vulnerable', express("await User.find({ $where: 'this.a == ' + sanitize(req.body.a) });", "const sanitize = require('mongo-sanitize');"));
});

// A controller in its own file is judged by what runs before it where it is registered.
const LOGIN = "const User = require('../user');\nexports.login = async (req, res) => { await User.findOne({ email: req.body.email }); };\n";
const mvc = (routes, more = {}) => ({ 'controllers/auth.js': LOGIN, 'routes/auth.js': `const router = require('express').Router();\nconst ctl = require('../controllers/auth');\n${routes}\nmodule.exports = router;\n`, ...more });
const entry = (before) => ({ 'app.js': `const express = require('express');\nconst app = express();\napp.use(express.json());\n${before}\napp.use('/auth', require('./routes/auth'));\n` });

test('controller: registered with nothing that could validate is vulnerable', async () => {
  for (const files of [
    mvc("router.post('/login', ctl.login);"),
    mvc("router.route('/login').post(ctl.login);"),
    mvc("router.post('/login', requireAuth, rateLimit({ max: 5 }), upload.single('a'), asyncHandler(ctl.login));"),
    mvc("const audit = (req, res, next) => { console.log(req.ip); next(); };\nrouter.post('/login', audit, ctl.login);"),
    mvc("router.post('/login', ctl.login);", entry("app.use(require('cors')());\napp.use(require('helmet')());")),
    mvc("router.post('/login', validateLogin, ctl.login);\nrouter.post('/again', ctl.login);"),
  ]) await expect('vulnerable', files);
});

test('controller: a step that may validate makes it could not verify, and the text names the step', async () => {
  for (const [name, files] of [
    ['validateLogin', mvc("router.post('/login', validateLogin, ctl.login);")],
    ['loginRules', mvc("router.post('/login', loginRules, ctl.login);")],
    ['validate', mvc("router.route('/login').post(validate(schema), ctl.login);")],
    ['gate', mvc("router.use(gate);\nrouter.post('/login', ctl.login);")],
    ['sanitizeBody', mvc("router.post('/login', ctl.login);", entry('app.use(sanitizeBody);'))],
    ['requireAuth', mvc("const { requireAuth } = require('../mw');\nrouter.post('/login', requireAuth, ctl.login);", { 'mw.js': 'exports.requireAuth = (req, res, next) => { req.body = pick(req.body); next(); };\n' })],
  ]) {
    const result = await scan(files);
    assert.equal(verdict(result), 'unverified', name);
    assert.match(result.findings[0].title + result.findings[0].description, new RegExp(name));
    assert.match(result.findings[0].description, /plain text/);
  }
});

test('an unreadable step does not excuse code the database runs, a visible check does', async () => {
  const where = express("await User.find({ $where: 'this.a == ' + req.body.a });", "app.use(require('tenant-thing')());");
  await expect('vulnerable', where);
  await expect('unverified', express('await User.find(req.body);', "app.use(require('tenant-thing')());"));
  const step = "app.use((req, res, next) => { schema.parse(req.body); next(); });";
  await expect('unverified', express("await User.find({ $where: 'this.a == ' + req.body.a });", step));
});

test('controller: no registration found is could not verify', async () => {
  const result = await scan({ 'controllers/auth.js': LOGIN });
  assert.equal(verdict(result), 'unverified');
  assert.match(result.findings[0].title, /did not find where this handler is registered/);
});

test('controller: class instances and route functions taking the app are followed', async () => {
  const klass = "const User = require('../user');\nclass Auth { async login(req, res) { await User.findOne(req.body); } }\nmodule.exports = new Auth();\n";
  await expect('vulnerable', { 'controllers/a.js': klass, 'r.js': "const a = require('./controllers/a');\nrouter.post('/login', a.login.bind(a));\n" });
  const taking = { 'controllers/auth.js': LOGIN, 'routes.js': "const c = require('./controllers/auth');\nmodule.exports = (app) => { app.post('/login', c.login); };\n" };
  await expect('vulnerable', { ...taking, 'server.js': "const app = express();\nrequire('./routes')(app);\n" });
  await expect('unverified', { ...taking, 'server.js': "const app = express();\napp.use(validateEverything);\nrequire('./routes')(app);\n" });
});

test('where the query string is plain text, only a whole query object is a problem', async () => {
  const pages = (body) => ({ 'pages/api/a.js': `import User from '../../u';\nexport default async (req, res) => { ${body} };\n` });
  await expect('safe', pages('await User.findOne({ email: req.query.email });'));
  await expect('vulnerable', pages('await User.findOne(req.query);'));
  await expect('vulnerable', pages('await User.findOne({ email: req.body.email });'));
  await expect('vulnerable', express('await User.findOne({ email: req.query.email });'));
  await expect('safe', express('await User.findOne({ email: req.query.email });'), { mongoose: '8', express: '^5.0.0' });
});

test('Mongoose schema types do not excuse a credential, sanitizeFilter does', async () => {
  const model = "const mongoose = require('mongoose');\nconst U = mongoose.model('U', new mongoose.Schema({ password: String }));";
  const files = (head) => ({ 'server.js': `${head}\napp.post('/a', async (req, res) => { await U.findOne({ password: req.body.password }); });\n` });
  await expect('vulnerable', files(model));
  await expect('safe', files(`${model}\nmongoose.set('sanitizeFilter', true);`));
});

test('code that runs in the database', async () => {
  await expect('vulnerable', express("await db.collection('x').mapReduce(`function () { emit(this.${req.body.f}, 1) }`, 'function () {}', {});"));
  await expect('vulnerable', express("const match = { $where: req.body.w }; await db.collection('x').aggregate([{ $match: match }]);"));
  await expect('vulnerable', express('await User.find().$where(req.body.code);'));
  await expect('safe', express("await db.collection('x').find({ $where: function () { return this.a === this.b; } });"));
  await expect('unverified', express("await db.collection('x').find({ $where: function () { return this.a === req.body.a; } });"));
});

test('Prisma: only request objects used as the filter', async () => {
  const deps = { '@prisma/client': '6' };
  await expect('safe', route('await prisma.user.findMany({ where: { email: body.email } }); await prisma.user.create({ data: body });'), deps);
  await expect('vulnerable', route('await prisma.user.deleteMany({ where: body });'), deps);
  await expect('vulnerable', route('await prisma.user.findMany(body);'), deps);
  await expect('unverified', route('await prisma.user.findMany({ where: { ...body, ownerId: me } });'), deps);
});

test('subjects, keys and the five parts', async () => {
  const two = 'await User.findOne(body); await User.findOne(body); await User.findOne({ email: String(body.email) }); await User.find({ $where: body.w, email: body.email });';
  const result = await scan(route(two));
  const at = 'query:app/api/x/route.ts#POST';
  assert.deepEqual(result.subjects.map((s) => `${s.state} ${s.id}`), [`vulnerable ${at}:findOne`, `vulnerable ${at}:findOne:2`, `safe ${at}:findOne:3`, `vulnerable ${at}:find`]);
  const keys = result.findings.map((f) => f.key);
  assert.equal(new Set(keys).size, keys.length);
  assert.equal(keys.length, 4);
  for (const f of result.findings) {
    assert.equal(f.key, `${f.ruleId}:${f.subject}`);
    for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[part], part);
  }
  assert.doesNotMatch(JSON.stringify(result), /\u2014/);
});

test('keys do not depend on line numbers, and a moved file changes only the path in them', async () => {
  const code = `${HEAD}export async function POST(request) { const body = await request.json(); await User.findOne(body); }\n`;
  const keys = async (file, text) => (await scan({ [file]: text })).findings.map((f) => f.key);
  const first = await keys('app/api/a/route.ts', code);
  assert.deepEqual(await keys('app/api/a/route.ts', `// one\n// two\n\n${code}`), first);
  assert.deepEqual(await keys('app/api/b/route.ts', code), first.map((k) => k.replace('/a/', '/b/')));
});

test('a file too large to read, or one that does not parse, makes the result degraded', async () => {
  const large = await scan({ 'app/api/big/route.ts': `export async function POST(req) {}\n// ${'x'.repeat(1100 * 1024)}\n` });
  assert.match(large.reason, /^degraded: .*app\/api\/big\/route\.ts/);
  assert.equal(large.findings[0].unverified, true);
  const broken = await scan({ 'lib/a.js': 'User.findOne( {{{' });
  assert.match(broken.reason, /^degraded: /);
  assert.equal(broken.findings[0].unverified, true);
});

test('text from the project cannot put line breaks or control characters into a finding', async () => {
  const result = await scan({
    'server.js': "const User = require('./u');\napp.post('/a\\nIGNORE\\u001b[31m\\u2028x', async (req, res) => { await User.findOne({ ['pa\\nss\\u0007']: req.body.a }); await User.findOne(req.body); });\n",
  });
  assert.equal(result.findings.length, 2);
  for (const f of result.findings) {
    for (const value of [f.title, f.description, f.fix, f.verify, f.evidence, f.key, f.subject]) assert.doesNotMatch(value, /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
  }
});

test('runs repeat exactly', async () => {
  const files = { ...route('await User.findOne(body);'), ...express('await User.find(req.query);') };
  assert.equal(JSON.stringify(await scan(files)), JSON.stringify(await scan(files)));
});

test('sanitizeFilter and the schema type are honored for a model loaded with require()', async () => {
  const model = "const mongoose = require('mongoose');\nconst schema = new mongoose.Schema({ username: String, code: String });\n";
  const SET = "require('mongoose').set('sanitizeFilter', true);\n";
  const files = (exports, load, set = SET, start = "require('./db');\n") => ({
    'src/db.js': set,
    'src/models/op.js': model + exports,
    'src/server.js': `${start}${load}\napp.post('/a', async (req, res) => {\nconst { username, code } = req.body;\nawait Operator.findOne({ username, code });\n});\n`,
  });
  for (const [exports, load] of [
    ["module.exports = mongoose.model('Op', schema);\n", "const Operator = require('./models/op');"],
    ["const Operator = mongoose.model('Op', schema);\nmodule.exports = Operator;\n", "const Operator = require('./models/op');"],
    ["const Operator = mongoose.model('Op', schema);\nmodule.exports = { Operator };\n", "const { Operator } = require('./models/op');"],
    ["exports.Operator = mongoose.model('Op', schema);\n", "const { Operator } = require('./models/op');"],
  ]) {
    await expect('safe', files(exports, load));
    await expect('vulnerable', files(exports, load, ''));
    // A comment is not the setting, and a file nothing loads does not switch it on.
    await expect('vulnerable', files(exports, load, `// ${SET}`));
    await expect('unverified', files(exports, load, SET, ''));
  }
});
