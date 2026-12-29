// A repair that prints code must print code that works: each snippet is taken out of the text and run.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { SCRIPT_JSON } from '../src/checks/unsafe-html/index.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-repair-code-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));
const checks = await discoverChecks();
let n = 0;
async function fixes(id, files) {
  const repo = path.join(work, `p${n++}`);
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
  const result = await runPipeline({ mode: 'scan', repo, out: `${repo}-out`, checks: checks.filter((c) => c.id === id), flags: { offline: true, noReview: true } });
  return result.findings.filter((f) => f.check === id).map((f) => f.fix);
}
const PKG = JSON.stringify({ name: 't', dependencies: { next: '15.1.0', react: '19.0.0', ai: '4.0.0', '@ai-sdk/openai': '1.0.0' } });
const HOSTILE = { name: '</script><script>alert(1)</script>' };

/** Runs the printed `JSON.stringify(data).replace(...)` and returns what it makes of hostile data. */
function runEscape(text) {
  const snippet = /JSON\.stringify\(data\)\.replace\(\/<\/g, '[^']*'\)/.exec(text)?.[0];
  assert.ok(snippet, text);
  return new Function('data', `return ${snippet};`)(HOSTILE);
}

test('the printed escape for JSON in a script block really takes out every "<"', async () => {
  const [fix] = await fixes('unsafe-html', {
    'package.json': PKG,
    'app/page.tsx': "export default async function Page({ searchParams }) {\n  const { q } = await searchParams;\n  return <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: JSON.stringify({ q }) }} />;\n}\n",
  });
  for (const text of [SCRIPT_JSON, fix]) {
    const out = runEscape(text);
    assert.ok(!out.includes('<'), out);
    assert.deepEqual(JSON.parse(out), HOSTILE, 'the data is unchanged');
  }
});

/** The regular expression a repair prints after "const safe = ", run against each address. */
function printedTest(text) {
  const literal = /const safe = (?:value && )?(\/.+?\/[a-z]*)\.test\(/.exec(text)?.[1];
  assert.ok(literal, text);
  return new Function(`return ${literal};`)();
}

test('the printed test for an address on your own site refuses the other ones', async () => {
  const [fix] = await fixes('unsafe-html', {
    'package.json': PKG,
    'app/page.tsx': "'use client';\nimport { useSearchParams, useRouter } from 'next/navigation';\nexport default function Page() {\n  const router = useRouter();\n  const next = useSearchParams().get('next');\n  return <button onClick={() => router.push(next)}>Go</button>;\n}\n",
  });
  const own = printedTest(fix);
  assert.ok(own.test('/account?tab=1'));
  for (const bad of ['//evil.example', '/\\evil.example', '/\t/evil.example', 'https://evil.example', 'javascript:alert(1)']) assert.ok(!own.test(bad), bad);
});
