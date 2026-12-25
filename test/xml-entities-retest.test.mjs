// xml-entities after the stage 3 review: request data is never "a constant", and the retest says "fixed" only for a real repair.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, test } from 'node:test';
import * as check from '../src/checks/xml-entities/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, tmp } from './helpers/index.mjs';

process.env.VSG_OFFLINE = '1';
const work = tmp('vsg-xml-retest-');
after(() => rm(work));
let n = 0;

const pkg = (deps = { libxmljs: '^1.0.11' }) => JSON.stringify({ dependencies: { express: '^4.19.2', ...deps } });
const server = (body, head = '') => `const express = require('express');
const libxmljs = require('libxmljs');
const fs = require('fs');
const path = require('path');
${head}
const app = express();
app.use(express.text({ type: 'application/xml' }));
app.post('/api/import', (req, res) => {
${body}
res.end();
});
`;
const BAD = 'libxmljs.parseXml(req.body, { noent: true });';
const project = (body = BAD, head, more = {}) => ({ 'package.json': pkg(), 'server.js': server(body, head), ...more });

function put(repo, files) {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
  return repo;
}
async function run(files) {
  const repo = put(path.join(work, `p${n++}`), files);
  return check.run({ repo, detection: detect(repo), config: {} });
}
const verdict = (r) => (r.findings.some((f) => !f.unverified) ? 'vulnerable' : r.findings.length ? 'unverified' : 'safe');
const expect = async (expected, files) => assert.equal(verdict(await run(files)), expected, Object.values(files).join('\n---\n'));

async function retest(before, changed) {
  const checks = (await discoverChecks()).filter((c) => c.id === 'xml-entities');
  const repo = put(path.join(work, `p${n++}`), before);
  const flags = { offline: true, noReview: true };
  const first = `${repo}-first`;
  const a = await runPipeline({ mode: 'scan', repo, out: first, checks, flags });
  assert.ok(a.findings.some((f) => !f.unverified), 'the first run finds the hole');
  fs.rmSync(repo, { recursive: true, force: true });
  put(repo, changed);
  const b = await runPipeline({ mode: 'scan', repo, out: `${repo}-second`, checks, flags: { ...flags, compare: first } });
  return b.comparison.items.filter((i) => i.previous).map((i) => i.state);
}

const XSLT = (body, head = '') => ({ 'package.json': pkg({ libxslt: '^0.10.2' }), 'styles/invoice.xsl': '<xsl/>\n',
  'server.js': `const libxslt = require('libxslt');\nconst path = require('path');\n${head}\napp.post('/render', (req, res) => {\n${body}\n});\n` });

test('retest: a change that repairs nothing is never "fixed"', async () => {
  const changes = {
    'flags list spelling': project('libxmljs.parseXml(req.body, { flags: [libxmljs.XMLParseFlags.XML_PARSE_NOENT] });'),
    'alias': project('parse(req.body, { noent: true });', 'const parse = libxmljs.parseXml;'),
    'temporary file': project("fs.writeFileSync('/tmp/in.xml', req.body);\nlibxmljs.parseXml(fs.readFileSync('/tmp/in.xml', 'utf8'), { noent: true });"),
    'in-memory store': project("pending.last = req.body;\nlibxmljs.parseXml(pending['last'], { noent: true });", 'const pending = {};'),
    'chunks read by hand': project("const chunks = [];\nreq.on('data', (c) => chunks.push(c));\nreq.on('end', () => libxmljs.parseXml(Buffer.concat(chunks).toString(), { noent: true }));"),
    'options moved to a file': project('libxmljs.parseXml(req.body, parseOptions);', "const { parseOptions } = require('./config/xml');", { 'config/xml.js': 'module.exports = { parseOptions: { noent: true } };\n' }),
    'environment flag': project("libxmljs.parseXml(req.body, { noent: process.env.X !== 'off' });"),
  };
  for (const [what, changed] of Object.entries(changes)) assert.ok(!(await retest(project(), changed)).includes('fixed'), what);
  const before = XSLT('libxslt.parse(req.body.xslt).apply(req.body.xml);');
  assert.ok(!(await retest(before, XSLT("sheets.current = req.body.xslt;\nlibxslt.parse(sheets['current']).apply(req.body.xml);", 'const sheets = {};'))).includes('fixed'), 'stylesheet store');
});

test('retest: each repair the findings recommend is "fixed"', async () => {
  const repairs = {
    'option removed': project('libxmljs.parseXml(req.body);'),
    'options false and nonet, written in the call': project('libxmljs.parseXml(req.body, { noent: false, dtdload: false, dtdvalid: false, nonet: true });'),
  };
  for (const [what, changed] of Object.entries(repairs)) assert.deepEqual(await retest(project(), changed), ['fixed'], what);
  const before = XSLT('libxslt.parse(req.body.xslt).apply(req.body.xml);');
  const fixed = XSLT("const file = SHEETS[req.body.kind];\nif (!file) return res.status(400).end();\nlibxslt.parseFile(file).apply(req.body.xml);", "const SHEETS = { invoice: 'styles/invoice.xsl' };");
  assert.deepEqual(await retest(before, fixed), ['fixed'], 'fixed list of stylesheets');
  const xmldom = { 'package.json': pkg({ xmldom: '^0.6.0' }), 'a.js': "const { DOMParser } = require('xmldom');\nexports.f = (req) => new DOMParser().parseFromString(req.body);\n" };
  assert.ok((await run(xmldom)).findings.every((f) => f.unverified), 'the old package is a note');
});

test('an allow-listed stylesheet and a file the operator chooses are not blocked', async () => {
  await expect('safe', XSLT("const kind = KINDS.includes(req.query.kind) ? req.query.kind : 'invoice';\nlibxslt.parse(fs.readFileSync(path.join(__dirname, 'styles', kind + '.xsl'), 'utf8'));", "const fs = require('fs');\nconst KINDS = ['invoice'];"));
  await expect('safe', XSLT("const kind = req.query.kind;\nif (!KINDS.has(kind)) return res.end();\nlibxslt.parseFile(path.join(__dirname, 'styles', `${kind}.xsl`));", "const KINDS = new Set(['invoice']);"));
  await expect('vulnerable', XSLT("if (!KINDS.includes(req.query.kind)) console.log('x');\nlibxslt.parseFile(req.query.kind);", "const KINDS = ['invoice'];"));
  await expect('safe', { 'package.json': pkg(), 'convert.js': "const libxmljs = require('libxmljs');\nconst fs = require('fs');\nlibxmljs.parseXml(fs.readFileSync(process.argv[2]), { noent: true });\n" });
});

test('request data is never a constant', async () => {
  await expect('vulnerable', project("const parts = [];\nparts.push(req.body);\nlibxmljs.parseXml(parts.join(''), { noent: true });"));
  await expect('vulnerable', project("const o = Object.assign({}, { x: req.body });\nlibxmljs.parseXml(o.x, { noent: true });"));
  await expect('vulnerable', project("const o = { a: '' };\no.a = req.body;\nlibxmljs.parseXml(o.a, { noent: true });"));
  await expect('vulnerable', project("const list = [];\nfill(list);\nlibxmljs.parseXml(list[0], { noent: true });"));
  await expect('vulnerable', { ...project("libxmljs.parseXml(fs.readFileSync('uploads/import.xml'), { noent: true });", "const multer = require('multer');\nconst up = multer({ storage: multer.diskStorage({ destination: 'uploads/', filename: (r, f, cb) => cb(null, 'import.xml') }) });"), 'uploads/import.xml': '<a/>' });
});

test('the parse function is recognised under other names', async () => {
  await expect('vulnerable', project('const parse = libxmljs.parseXml.bind(libxmljs);\nparse(req.body, { noent: true });'));
  await expect('vulnerable', project('const { parseXml: p } = libxmljs;\np(req.body, { noent: true });'));
  await expect('vulnerable', { 'package.json': pkg(), 'a.ts': "import libxmljs = require('libxmljs');\nexport const f = (req) => libxmljs.parseXml(req.body, { noent: true });\n" });
  await expect('vulnerable', { 'package.json': pkg(), 'a.js': "const libxmljs = require('libxmljs');\nclass S { constructor() { this.parser = libxmljs; } run(req) { return this.parser.parseXml(req.body, { noent: true }); } }\n" });
});

test('the finding says what is true about options it cannot read, and nothing is blanked out', async () => {
  const value = await run(project("libxmljs.parseXml(req.body, { noent: process.env.X !== 'off' });"));
  assert.match(value.findings[0].description, /written in the code/);
  assert.doesNotMatch(value.findings[0].title, /cannot be traced|cannot trace/);
});

test('files are skipped by the shared test rule, and what is left out is said', async () => {
  const route = "import libxmljs from 'libxmljs';\nexport async function POST(request) {\nlibxmljs.parseXml(await request.text(), { noent: true });\n}\n";
  await expect('vulnerable', { 'package.json': pkg(), 'app/api/tests/import/route.ts': route });
  const astro = await run({ 'package.json': pkg(), 'src/pages/a.astro': "---\nimport libxmljs from 'libxmljs';\nlibxmljs.parseXml(await Astro.request.text(), { noent: true });\n---\n" });
  assert.equal(verdict(astro), 'unverified');
  assert.doesNotMatch((await run({ 'package.json': pkg() })).reason, /checked 0/);
});
