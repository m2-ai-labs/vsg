# Writing a check

This page builds one small check from nothing. Follow it from top to bottom and you end with a working check, its tests and its documentation. The exact rules behind each step are in [check-contract.md](check-contract.md).

The finished example is also in [docs/examples/check-template/](examples/check-template/README.md), ready to copy.

## What a check is

A check is one folder, `src/checks/<id>/`. VSG finds it by itself at startup. It reads the files of someone's project, looks for one kind of problem and reports what it found. It never runs the project's code.

Every check can answer three ways about a piece of code:

| Answer | When | Effect |
| --- | --- | --- |
| Vulnerable | The check is sure | A finding that blocks |
| Safe | The check is sure it is fine, or the rule does not apply | Nothing is said |
| Could not verify | The check saw something relevant and cannot decide | A note to look by hand. It never blocks |

A check that blocks safe code is as broken as one that misses vulnerable code.

## 0. Set up

You need Node.js 22.13 or newer.

```
npm ci
npm test
```

Tests that need extra downloaded tools are skipped when you do not have them. Two of them also need Docker, and fail with a message about it when you have the tools but Docker is not running. Some tests also measure speed and can fail on a busy computer. Run those again on their own. Everything else should pass.

## 1. Pick a small problem

Our example: a Next.js app keeps you signed in with a cookie. If the cookie lacks the `httpOnly` flag, any script on the page can read it and take over the account.

A good first check looks at one kind of line and can say clearly what is safe. Before writing a real one, open a "New check proposal" issue so nobody else is building the same thing.

Our check is called `cookie-httponly`. The id is also the folder name.

## 2. Write the spec first

Decide what is vulnerable, safe and ambiguous before writing code. Think hardest about the safe list: each line there is a way you avoid blocking someone who did nothing wrong. Here, two are easy to miss. A theme cookie is meant to be readable. Signing out sets the session cookie to an empty text, often without `httpOnly`.

Create `docs/checks/cookie-httponly.md`.

File `docs/checks/cookie-httponly.md`:

```markdown
# cookie-httponly: sign-in cookie that page scripts can read

A cookie that keeps someone signed in should carry the `httpOnly` flag. Without it, any script running on the page can read the cookie and send it to someone else, who is then signed in as that person.

Category `code`. Applies to Next.js projects.

VSG looks at these calls:

- `cookies().set(...)`, where `cookies` is imported from `next/headers`, also through `await` and through a variable.
- `<response>.cookies.set(...)`, where `<response>` is made with `NextResponse`.

A **sign-in cookie** is one whose name, written as plain text in the call, is `session`, `sessionid`, `session_id`, `session_token`, `sid`, `auth`, `auth_token`, `access_token`, `refresh_token` or `jwt` (also with `-` in place of `_`, and with a `__Host-` or `__Secure-` prefix).

## Vulnerable: rule `cookie-httponly`

Severity `high`, confidence `high`.

1. A sign-in cookie set with no options at all.
2. A sign-in cookie whose options are written in the call and have no `httpOnly`, or have `httpOnly: false`.

## Safe

1. `httpOnly: true` written in the options.
2. Any other cookie name. A theme or language cookie is often meant to be read by page scripts.
3. Setting a sign-in cookie to an empty text, which is how an app signs someone out.

## Ambiguous: rule `cookie-httponly-unverified`

1. The options come from a variable, a function or an import.
2. The options spread another object and do not say `httpOnly` after it, or `httpOnly` is not written as `true` or `false`.

## Subjects

`cookie:<file>#<cookie name>`, with `:2`, `:3` for repeats in one file. Every sign-in cookie that is set is a subject. The finding key is `<rule>:<subject>`.

## Limits

A cookie name held in a variable is not examined. Cookies set with a `Set-Cookie` header, by Express (`res.cookie`) or by a sign-in library are not examined.
```

## 3. Write the fixtures

A fixture is a tiny fake project. You need at least two vulnerable, two safe and two ambiguous ones. Write them before the code, and do not weaken them later to make the code pass.

Rules for fixtures:

- Write them yourself. Never copy code from a real product or another project.
- Each one needs a `package.json`, so VSG can tell what kind of project it is.
- Anything that looks like a key must be obviously fake. See how `test/helpers/synthetic-keys.mjs` builds key-shaped values while tests run.
- The code is never run, so imports such as `@/lib/session` do not need to exist.

All of them live in `test/fixtures/checks/cookie-httponly/`, one folder per case.

### The package.json of each case

Each of the six folders gets one. This is `vulnerable-1`. In the others, change `name` to the folder name.

File `test/fixtures/checks/cookie-httponly/vulnerable-1/package.json`:

```json
{ "name": "vulnerable-1", "private": true, "dependencies": { "next": "16.0.0" } }
```

### Vulnerable cases

File `test/fixtures/checks/cookie-httponly/vulnerable-1/app/actions.ts`:

```ts
'use server';
import { cookies } from 'next/headers';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  const store = await cookies();
  store.set('session', token);
}
```

File `test/fixtures/checks/cookie-httponly/vulnerable-2/app/api/login/route.ts`:

```ts
import { NextResponse } from 'next/server';
import { createSession } from '@/lib/session';

export async function POST(request: Request) {
  const token = await createSession(await request.formData());
  const response = NextResponse.json({ ok: true });
  response.cookies.set('auth_token', token, { httpOnly: false, secure: true });
  return response;
}
```

### Safe cases

File `test/fixtures/checks/cookie-httponly/safe-1/app/actions.ts`:

```ts
'use server';
import { cookies } from 'next/headers';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  (await cookies()).set('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });
  (await cookies()).set({ name: 'refresh_token', value: token, httpOnly: true });
}
```

File `test/fixtures/checks/cookie-httponly/safe-2/app/actions.ts`:

```ts
'use server';
import { cookies } from 'next/headers';

const settings = new Map<string, string>();

export async function saveTheme(theme: string) {
  (await cookies()).set('theme', theme);
  settings.set('session', theme);
}

export async function signOut() {
  (await cookies()).set('session', '', { maxAge: 0 });
}
```

### Ambiguous cases

File `test/fixtures/checks/cookie-httponly/ambiguous-1/app/api/login/route.ts`:

```ts
import { cookies } from 'next/headers';
import { cookieOptions } from '@/lib/cookie-options';
import { createSession } from '@/lib/session';

export async function POST(request: Request) {
  const token = await createSession(await request.formData());
  (await cookies()).set('session', token, cookieOptions);
  return Response.json({ ok: true });
}
```

File `test/fixtures/checks/cookie-httponly/ambiguous-2/app/actions.ts`:

```ts
'use server';
import { cookies } from 'next/headers';
import { baseOptions } from '@/lib/cookie-options';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  (await cookies()).set('session', token, { ...baseOptions, path: '/' });
}
```

### The expected results

`rules` lists the rule ids of your check. `file` is the path inside the case folder.

File `test/fixtures/checks/cookie-httponly/expected.json`:

```json
{
  "check": "cookie-httponly",
  "rules": ["cookie-httponly", "cookie-httponly-unverified"],
  "cases": {
    "vulnerable-1": { "kind": "vulnerable", "note": "A server action stores the session with no options", "expect": [{ "ruleId": "cookie-httponly", "file": "app/actions.ts", "unverified": false }] },
    "vulnerable-2": { "kind": "vulnerable", "note": "A login route turns httpOnly off", "expect": [{ "ruleId": "cookie-httponly", "file": "app/api/login/route.ts", "unverified": false }] },
    "safe-1": { "kind": "safe", "note": "httpOnly is on", "expect": [] },
    "safe-2": { "kind": "safe", "note": "A theme cookie, signing out, and a Map that only looks similar", "expect": [] },
    "ambiguous-1": { "kind": "ambiguous", "note": "The options are imported", "expect": [{ "ruleId": "cookie-httponly-unverified", "file": "app/api/login/route.ts", "unverified": true }] },
    "ambiguous-2": { "kind": "ambiguous", "note": "The options are spread from somewhere else", "expect": [{ "ruleId": "cookie-httponly-unverified", "file": "app/actions.ts", "unverified": true }] }
  }
}
```

## 4. Watch the test fail

```
node --test test/check-fixtures.test.mjs
```

The `cookie-httponly` test fails with `No check named "cookie-httponly"`. Good. The test found your fixtures.

## 5. Write the check

Create `src/checks/cookie-httponly/index.mjs`. A few things to know before you read it:

- **Exports.** `id`, `title`, `modes`, `requiredIn` (leave it `[]`), `applies` and `run`.
- **Reading files.** Only through `projectFiles(ctx)` and `readText(ctx, file)`. They enforce size limits and never follow links. When `readText` returns `null`, the file could not be read, and the check says so with a `reason` that starts with `degraded:`. VSG then does not report a pass.
- **Reading code.** `parseSource` turns JavaScript or TypeScript into a syntax tree. `walk` visits every node. Nothing is executed.
- **No new packages.** Use what is in `src/checks/_lib/`.
- **Subjects.** A subject is the thing you judged, here one sign-in cookie. List the safe ones too. That is how VSG can later say "fixed" instead of only "gone". Never put a line number or a secret value in a subject.
- **Findings.** Write `title`, `description`, `impact`, `fix` and `verify` for someone who is not a security specialist. `fix` should be something they can paste into a coding assistant. `evidence` never holds a secret value.
- **Blocking.** A finding in category `code` blocks when its severity is `high` or `critical` and its confidence is `high`. A "could not verify" finding has `unverified: true` and never blocks.

File `src/checks/cookie-httponly/index.mjs`:

```js
// cookie-httponly: a sign-in cookie that page scripts can read (docs/checks/cookie-httponly.md).
// Reads source text and its syntax tree only. Nothing from the scanned project is imported or run.
import { CODE_FILE, dottedName, lineOf, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';

export const id = 'cookie-httponly';
export const title = 'Sign-in cookies are hidden from page scripts';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'cookie-httponly';
const UNVERIFIED = 'cookie-httponly-unverified';
const TEST_PATH = /(?:^|\/)(?:__tests__|__mocks__|tests?)\/|\.(?:test|spec)\.[^/]+$/;
const SIGN_IN_NAME = /^(?:__Host-|__Secure-)?(?:session(?:[_-]?(?:id|token))?|sid|auth(?:[_-]?token)?|access[_-]?token|refresh[_-]?token|jwt)$/i;

export function applies(ctx) {
  return ctx.detection.nextjs ? true : { applies: false, reason: 'the project does not use Next.js' };
}

/** The value of a property written by name in an object, or undefined. */
const property = (object, name) => object.properties.find((p) => p.type === 'ObjectProperty' && !p.computed && (p.key.name ?? p.key.value) === name)?.value;

/** 'safe', 'bad' or 'maybe' for the options of one cookie. Later properties win, as they do in JavaScript. */
function judge(options) {
  if (!options) return 'bad';
  const object = unwrap(options);
  if (object.type !== 'ObjectExpression') return 'maybe';
  let state = 'bad';
  for (const p of object.properties) {
    if (p.type === 'SpreadElement' || p.computed) state = 'maybe';
    else if ((p.key.name ?? p.key.value) === 'httpOnly') {
      const value = p.type === 'ObjectProperty' && p.value.type === 'BooleanLiteral' ? p.value.value : null;
      state = value === null ? 'maybe' : value ? 'safe' : 'bad';
    }
  }
  return state;
}

/** Every sign-in cookie set in one parsed file, in source order: [{ name, state, line }]. */
function cookiesIn(ast) {
  let fromNext = null; // the local name of `cookies` from next/headers
  const stores = new Set(); // variables that hold the cookie store
  const responses = new Set(); // variables that hold a NextResponse
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' && node.source.value === 'next/headers') {
      for (const s of node.specifiers) if (s.imported?.name === 'cookies') fromNext = s.local.name;
    }
    if (node.type !== 'VariableDeclarator' || node.id.type !== 'Identifier') return;
    const init = unwrap(node.init);
    if (init?.type !== 'CallExpression' && init?.type !== 'NewExpression') return;
    const name = dottedName(init.callee) ?? '';
    if (fromNext && name === fromNext) stores.add(node.id.name);
    if (name === 'NextResponse' || name.startsWith('NextResponse.')) responses.add(node.id.name);
  });

  const isCookieStore = (node) => {
    const name = dottedName(node);
    if (!name) return false;
    if (stores.has(name) || (fromNext && name === `${fromNext}()`)) return true;
    return name.endsWith('.cookies') && responses.has(name.slice(0, -'.cookies'.length));
  };

  const found = [];
  walk(ast, (node) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
    const callee = node.callee;
    if (callee.property?.name !== 'set' || !isCookieStore(callee.object)) return;
    // set(name, value, options) or set({ name, value, ...options })
    const [first, second, third] = node.arguments;
    const single = first?.type === 'ObjectExpression';
    const name = single ? property(first, 'name') : first;
    const value = single ? property(first, 'value') : second;
    if (name?.type !== 'StringLiteral' || !SIGN_IN_NAME.test(name.value)) return;
    const signingOut = value?.type === 'StringLiteral' && value.value === '';
    found.push({ name: name.value, state: signingOut ? 'safe' : judge(single ? first : third), line: lineOf(node), start: node.start });
  });
  return found.sort((a, b) => a.start - b.start);
}

function finding(file, subject, { name, state, line }) {
  const sure = state === 'bad';
  const rule = sure ? RULE : UNVERIFIED;
  return {
    category: 'code', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: sure ? 'high' : 'medium', confidence: sure ? 'high' : 'low', unverified: !sure,
    cwe: ['CWE-1004'], location: { file, line },
    title: sure ? `Page scripts can read the sign-in cookie "${name}"` : `Could not verify: whether page scripts can read the sign-in cookie "${name}"`,
    description: sure
      ? `The cookie "${name}" is set without httpOnly: true.`
      : `The options of the cookie "${name}" are built somewhere VSG does not follow. Open them and confirm httpOnly is true.`,
    impact: 'If anyone gets a script to run on your site, it can copy this cookie and sign in as your user.',
    fix: `Set the cookie with { httpOnly: true, secure: true, sameSite: 'lax' }. If code in the browser needs to know who is signed in, ask the server instead of reading the cookie.`,
    verify: 'Sign in, open the browser developer tools, and check that the cookie shows the HttpOnly mark. Then rerun VSG.',
    evidence: `${file}:${line} cookie "${name}" set ${sure ? 'without httpOnly: true' : 'with options VSG cannot read'}`,
  };
}

export async function run(ctx) {
  const findings = [];
  const subjects = [];
  const unread = [];
  for (const file of [...projectFiles(ctx)].sort()) {
    if (!CODE_FILE.test(file) || TEST_PATH.test(file)) continue;
    const text = readText(ctx, file);
    if (text === null) { unread.push(file); continue; }
    if (!text.includes('cookies')) continue;
    const parsed = parseSource(text, file);
    if (!parsed) { unread.push(file); continue; }
    const used = new Map();
    for (const cookie of cookiesIn(parsed.ast)) {
      used.set(cookie.name, (used.get(cookie.name) ?? 0) + 1);
      const n = used.get(cookie.name);
      const subject = `cookie:${file}#${cookie.name}${n > 1 ? `:${n}` : ''}`;
      subjects.push({ id: subject, file, state: { safe: 'safe', bad: 'vulnerable', maybe: 'unverified' }[cookie.state] });
      if (cookie.state !== 'safe') findings.push(finding(file, subject, cookie));
    }
  }
  const reason = unread.length ? `degraded: could not read or parse ${unread.join(', ')}` : `checked ${subjects.length} sign-in cookie(s)`;
  return { status: 'ran', reason, findings, subjects, evidence: { cookies: subjects.length, unread } };
}
```

## 6. Run the fixtures again

```
node --test test/check-fixtures.test.mjs
```

Everything passes. If a case fails, the message names the case, what was expected and what the check said. Fix the check, not the fixture, unless the fixture really is wrong.

## 7. Add tests for the details

Fixtures show whole projects. Smaller questions go in a normal test file. Create `test/cookie-httponly.test.mjs`.

File `test/cookie-httponly.test.mjs`:

```js
// Unit cases for the cookie-httponly check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/cookie-httponly/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const ACTIONS = 'app/actions.ts';

async function scan(body) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-cookie-'));
  try {
    fs.mkdirSync(path.join(repo, 'app'));
    fs.writeFileSync(path.join(repo, ACTIONS), `'use server';\nimport { cookies } from 'next/headers';\nexport async function signIn(token) {\n${body}\n}`);
    return await check.run({ repo, detection: { nextjs: true } });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

test('applies only to Next.js projects', () => {
  assert.equal(check.applies({ detection: { nextjs: true } }), true);
  assert.equal(check.applies({ detection: { nextjs: false } }).applies, false);
});

test('httpOnly written after a spread is safe, before a spread is not proven', async () => {
  const after = await scan(`(await cookies()).set('session', token, { ...base, httpOnly: true });`);
  assert.deepEqual(after.subjects.map((s) => s.state), ['safe']);
  const before = await scan(`(await cookies()).set('session', token, { httpOnly: true, ...base });`);
  assert.deepEqual(before.subjects.map((s) => s.state), ['unverified']);
});

test('a second cookie with the same name gets its own subject', async () => {
  const { subjects } = await scan(`const store = await cookies(); store.set('sid', token, { httpOnly: true }); store.set('sid', token);`);
  assert.deepEqual(subjects, [
    { id: `cookie:${ACTIONS}#sid`, file: ACTIONS, state: 'safe' },
    { id: `cookie:${ACTIONS}#sid:2`, file: ACTIONS, state: 'vulnerable' },
  ]);
});

test('findings are valid and their text survives redaction', async () => {
  const { findings } = await scan(`(await cookies()).set('access_token', token);`);
  const made = makeFinding(findings[0], check.id);
  for (const field of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
    assert.ok(made[field], field);
    assert.doesNotMatch(made[field], /\[redacted|\u2014/, field);
  }
});
```

```
node --test test/cookie-httponly.test.mjs
```

## 8. Document the check

Create `src/checks/cookie-httponly/README.md`. Say what it misses as plainly as what it finds.

File `src/checks/cookie-httponly/README.md`:

```markdown
# cookie-httponly

Finds sign-in cookies that scripts on the page can read. The full rules are in `docs/checks/cookie-httponly.md`.

## What it finds

A cookie with a sign-in name (`session`, `auth_token`, `jwt` and the like) set without `httpOnly: true`.

## Supported syntax

Next.js: `cookies().set` from `next/headers`, and `.cookies.set` on a `NextResponse`, in JavaScript and TypeScript.

## Ambiguous ("could not verify", never blocks)

Options that come from a variable, a function or an import, or that spread another object.

## Limits

A cookie name held in a variable is not examined. `Set-Cookie` headers, Express `res.cookie` and sign-in libraries are not examined.
```

## 9. Try it like a user

```
node bin/vsg.mjs scan test/fixtures/checks/cookie-httponly/vulnerable-1 --offline --out .vsg/try
```

Find your finding in the output and read it as if you had never heard of cookies. Does it say what is wrong, why it matters and what to do? Then run your check on a real app of your own and look for wrong alarms.

## 10. Join the Quick check

Your check already runs with `vsg scan`, because VSG found the folder. To make the result depend on it, so that a run where it fails to run is not a pass, add one row to the `scan` list in `REQUIRED_CHECKS` in `src/core/gate.mjs`:

```js
    { id: 'cookie-httponly', when: 'nextjs' },
```

`when` says which projects need the check. One test lists the required checks, so it now fails until you tell it about yours. In `test/gate.test.mjs`, find `const stack = [` and add the id:

```js
  const stack = ['server-action-auth', 'route-auth', 'stripe-webhook', 'stripe-client-price', 'supabase-static', 'service-role-browser', 'public-cache-private', 'cookie-httponly'];
```

A check that every project needs goes in the `scanEmpty` list instead. Maintainers decide whether a check becomes required, so say in your pull request whether you propose it.

Then list your check on the page that tells users what VSG checks. Add one entry for it in `scripts/coverage-data.mjs`, next to the others, and run `npm run coverage` to rebuild `docs/coverage.md`. Do not edit that page by hand. If your check covers something the table in `README.md` does not mention, add a few words there.

## 11. Send it

```
npm test
git add docs src/checks src/core/gate.mjs scripts/coverage-data.mjs test README.md
git commit -s -m "Add the cookie-httponly check"
```

The `-s` adds the sign-off line that every commit needs. [CONTRIBUTING.md](../CONTRIBUTING.md) explains it and the review.

The example check itself is only a lesson. Do not send it as a pull request.

## Loading checks from another folder

You can keep a check outside VSG, for example one that only makes sense for your own app. Set the environment variable `VSG_EXTRA_CHECKS_DIR` to a folder that holds one folder per check, each with an `index.mjs`:

```
my-checks/
  cookie-httponly/
    index.mjs
```

PowerShell: `$env:VSG_EXTRA_CHECKS_DIR = 'C:\path\to\my-checks'`. macOS or Linux: `export VSG_EXTRA_CHECKS_DIR=/path/to/my-checks`.

What VSG does with it:

- It loads these checks in addition to its own, when you run `scan`, `deep`, `url` or `release`. Each one runs when its `modes` include that command.
- An extra check can only add. If it uses the id of a built-in check, or an id VSG keeps for itself (`project`, `project-...`, `review:...`, `nested-project`), VSG stops with exit code 3.
- A check that does not load or lacks a required export also stops the run with exit code 3.
- The result names the folder and the checks loaded from it, and says VSG does not vouch for them.
- A folder that does not exist is not an error: the result names it and says no checks were found there.

Loading a check runs its code on your computer, with your permissions. Only point this at code you trust. The imports in the example above (`../_lib/...`) only work inside VSG's own `src/checks/` folder, so change them before you load a check from elsewhere.
