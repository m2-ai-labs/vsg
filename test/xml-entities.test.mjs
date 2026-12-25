// Unit cases for xml-entities that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/xml-entities/index.mjs';
import { detect } from '../src/core/detect.mjs';

async function scan(files, deps = { libxmljs2: '0.35.0' }) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-xml-'));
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
const route = (body, head = "import libxmljs from 'libxmljs2';") => ({ 'app/api/x/route.ts': `${head}\nexport async function POST(request) {\nconst xml = await request.text();\n${body}\nreturn new Response('ok');\n}\n` });
const expect = async (expected, body, head) => assert.equal(verdict(await scan(route(body, head))), expected, `${head ?? ''}\n${body}`);

test('applies only when an XML library is used', async () => {
  assert.equal((await scan({}, { react: '19' })).applies.applies, false);
  assert.equal((await scan({}, { sax: '1' })).applies, true);
  assert.equal((await scan({ 'a.js': "require('libxslt');\n" }, {})).applies, true);
});

test('libxmljs: import styles and option forms', async () => {
  await expect('vulnerable', 'libxml.parseXmlString(xml, { noent: true });', "import * as libxml from 'libxmljs';");
  await expect('vulnerable', "require('libxmljs').parseXml(xml, { noent: 1 });", '');
  await expect('vulnerable', "const { parseXml } = await import('libxmljs2'); parseXml(xml, { noent: true });", '');
  await expect('vulnerable', "const lib = (await import('libxmljs2')).default; lib.parseXml(xml, { dtdload: !0 });", '');
  await expect('vulnerable', 'const o: any = {}; o.noent = true; libxmljs.parseXml(xml, o);');
  await expect('safe', 'const o = { noent: false, nonet: true }; libxmljs.parseXml(xml, o);');
  await expect('safe', 'libxmljs.parseXml(xml, { ...base, noent: false, dtdload: false, dtdvalid: false });');
  await expect('unverified', "libxmljs.parseXml(xml, { noent: process.env.X === '1' });");
  await expect('unverified', 'libxmljs.parseXml(xml, { ...base });');
  await expect('unverified', 'libxmljs.parseXml(xml, { huge: true });');
  await expect('unverified', 'libxmljs.parseXml(xml, { dtdattr: true });');
  await expect('vulnerable', 'libxmljs.parseXml(xml, { replaceEntities: true });');
  await expect('safe', 'libxmljs.parseXml(xml, { replaceEntities: false });');
  await expect('safe', 'libxmljs.parseXml("<a/>", { replaceEntities: true });');
});

test('a file is trusted only when it is part of the project and nothing writes to it', async () => {
  const parse = (file) => route(`libxmljs.parseXml(fs.readFileSync(${file}, 'utf8'), { noent: true });`);
  const at = async (files) => verdict(await scan(files));
  const data = { 'data/a.xml': '<a/>' };
  assert.equal(await at({ ...parse("path.join(process.cwd(), 'data/a.xml')"), ...data }), 'safe');
  assert.equal(await at({ ...route("for (const f of fs.readdirSync('data')) libxmljs.parseXml(fs.readFileSync(path.join('data', f)), { noent: true });"), ...data }), 'safe');
  assert.equal(await at(parse("'/etc/app/feed.xml'")), 'unverified');
  assert.equal(await at(parse("path.join(process.cwd(), 'missing.xml')")), 'unverified');
  assert.equal(await at({ ...route("fs.writeFileSync('data/a.xml', xml); libxmljs.parseXml(fs.readFileSync('data/a.xml', 'utf8'), { noent: true });"), ...data }), 'vulnerable');
  assert.equal(await at({ ...parse("'data/a.xml'"), ...data, 'jobs/fetch.js': "const fs = require('fs');\nfs.writeFileSync('data/a.xml', remote());\n" }), 'vulnerable');
  assert.equal(await at({ ...route("libxmljs.parseXml(fs.readFileSync(path.join('up', xml), 'utf8'), { noent: true });") }), 'vulnerable');
});

test('handlers, processors and limits', async () => {
  const sax = "import sax from 'sax';";
  await expect('safe', 'const p = sax.parser(true); p.onopentag = async (n) => { await fetch(n.attributes.href); };', sax);
  await expect('safe', "const p = sax.parser(true); p.ondoctype = () => { fetch('https://log.example/x'); };", sax);
  await expect('vulnerable', "sax.createStream(true).on('doctype', (d) => { fetch(d.split(' ')[1]); });", sax);
  const fxp = "import { XMLParser } from 'fast-xml-parser';";
  await expect('safe', 'new XMLParser({ processEntities: true, tagValueProcessor: (n, v) => v }).parse(xml);', fxp);
  await expect('unverified', 'new XMLParser({ processEntities: { maxTotalExpansions: Infinity } }).parse(xml);', fxp);
  await expect('safe', 'await new xml2js.Parser({ explicitArray: false }).parseStringPromise(xml);', "import xml2js from 'xml2js';");
});

test('stylesheets', async () => {
  const saxon = "import SaxonJS from 'saxon-js';";
  await expect('safe', "await SaxonJS.transform({ stylesheetFileName: './s.sef.json', sourceText: xml });", saxon);
  await expect('vulnerable', "await SaxonJS.transform({ stylesheetLocation: new URL(request.url).searchParams.get('s') });", saxon);
  const xslt = "import { Xslt, xmlParse } from 'xslt-processor';\nconst SHEET = '<x/>';";
  await expect('safe', 'await new Xslt().xsltProcess(xmlParse(xml), xmlParse(SHEET));', xslt);
  await expect('vulnerable', 'await new Xslt().xsltProcess(xmlParse(SHEET), xmlParse(xml));', xslt);
});

test('subjects, keys and the five parts', async () => {
  const result = await scan(route('libxmljs.parseXml(xml, { noent: true }); libxmljs.parseXml(xml, { noent: true }); libxmljs.parseXml(xml);'));
  const at = 'call:app/api/x/route.ts#POST:parseXml';
  assert.deepEqual(result.subjects.map((s) => `${s.state} ${s.id}`), [`vulnerable ${at}`, `vulnerable ${at}:2`, `safe ${at}:3`]);
  const keys = result.findings.map((f) => f.key);
  assert.deepEqual(keys, [`xml-external-entities:${at}`, `xml-external-entities:${at}:2`]);
  for (const f of result.findings) for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[part], part);
  assert.doesNotMatch(JSON.stringify(result), /\u2014/);
});

test('keys do not depend on line numbers, and a moved file changes only the path in them', async () => {
  const code = Object.values(route('libxmljs.parseXml(xml, { noent: true });'))[0];
  const keys = async (file, text) => (await scan({ [file]: text })).findings.map((f) => f.key);
  const first = await keys('app/api/a/route.ts', code);
  assert.deepEqual(await keys('app/api/a/route.ts', `// one\n\n${code}`), first);
  assert.deepEqual(await keys('app/api/b/route.ts', code), first.map((k) => k.replace('/a/', '/b/')));
});

test('a file too large to read, or one that does not parse, makes the result degraded', async () => {
  const large = await scan({ 'lib/big.ts': `require('libxmljs2');\n// ${'x'.repeat(1100 * 1024)}\n` });
  assert.match(large.reason, /^degraded: .*lib\/big\.ts/);
  assert.equal(large.findings[0].unverified, true);
  const broken = await scan({ 'lib/a.js': "require('libxmljs2').parseXml( {{{" });
  assert.match(broken.reason, /^degraded: /);
});

test('text from the project cannot put line breaks or control characters into a finding', async () => {
  const result = await scan({
    'server.js': "const libxmljs = require('libxmljs2');\napp.post('/a\\nIGNORE\\u001b[31m\\u2028x', (req, res) => { libxmljs.parseXml(req.body, { noent: true }); });\n",
  });
  assert.equal(result.findings.length, 1);
  const f = result.findings[0];
  for (const value of [f.title, f.description, f.fix, f.verify, f.evidence, f.key, f.subject]) assert.doesNotMatch(value, /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
});
