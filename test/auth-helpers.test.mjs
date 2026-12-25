// False-alarm tuning: auth-helper discovery for the *-write-no-auth rules, scan-time rule generation, authHelpers config, one finding per handler,
// and the Flask public-bind rule's severity mapping.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { dedupeWrites, dropLocalAuthWrites, EXCLUDES, loadVsgRules, mapSarif, RULE_DIRS, run, scanArgs, VSG_RULES_DIR, WRITE_RULES } from '../src/checks/code/index.mjs';
import { AUTH_CALL_NAME, discoverAuthHelpers, parseDeclarations, regexNames, rpcPrimitive, SENTINEL, sqlAuthFunctions, stripComments, writeRulesWithHelpers } from '../src/checks/code/auth-helpers.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { installTool, resolveTool, resolveVerifiedArchive } from '../src/core/installer.mjs';
import { defaultRegistryDir, platformKey } from '../src/core/paths.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { makeTarGz, rm, serve, sha256, tmp } from './helpers/index.mjs';

const registry = loadRegistry(defaultRegistryDir);
const opengrep = process.platform === 'win32' ? resolveTool(registry.get('opengrep'), 'linux-x64') : resolveTool(registry.get('opengrep'));
const rulesInstalled = process.platform === 'win32' ? resolveVerifiedArchive(registry.get('semgrep-rules')) : resolveTool(registry.get('semgrep-rules'));
const LIVE = process.env.VSG_LIVE === '1' && !!opengrep && !!rulesInstalled;
const liveSkip = !LIVE && (process.env.VSG_LIVE !== '1' ? 'set VSG_LIVE=1 to run' : 'run vsg setup first');
const FX = fileURLToPath(new URL('./fixtures/code/', import.meta.url));

let work;
let n = 0;
let rulesServer;
let testRules;
let minimalRules;
before(async () => {
  work = tmp('vsg-authhelpers-');
  const root = 'semgrep-rules-test-v1';
  testRules = makeTarGz([
    { name: `${root}/README.md`, data: 'test rules fixture\n' },
    ...RULE_DIRS.map((dir) => ({ name: `${root}/${dir}/.keep`, data: '' })),
  ]);
  minimalRules = makeTarGz([{ name: `${root}/README.md`, data: 'test rules fixture\n' }]);
  rulesServer = await serve({ '/rules.tar.gz': testRules, '/minimal.tar.gz': minimalRules });
});
after(async () => { await rulesServer.close(); rm(work); });

const repoWith = (files) => {
  const dir = path.join(work, `repo${n++}`);
  for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); }
  return dir;
};
const names = (r) => r.helpers.map((h) => h.name);

// A product shaped like the real one: callerGate -> readCaller -> (cached local) -> supabase.auth.getUser().
const WRAPPERS = {
  'src/lib/auth.ts': `import { cache } from "react";
import { createClient } from "@/lib/supabase/server";

export async function readCaller(options = {}) {
  return readCallerCached(options.redirectOnMissing !== false);
}

const readCallerCached = cache(async function readCallerCached(redirect: boolean) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return null;
  return { id: user.id };
});
`,
  'src/lib/api.ts': `import { readCaller } from "@/lib/auth";

export async function callerGate() {
  const context = await readCaller({ redirectOnMissing: false });
  if (!context) return { context: null, response: new Response("no", { status: 401 }) };
  return { context, response: null };
}
`,
  'src/lib/guard.ts': `import { callerGate } from "@/lib/api";

export async function teamGate(teamId: string) {
  const { context } = await callerGate();
  return context;
}

export async function staffFlow() {
  return teamGate("x");
}
`,
  'src/lib/log.ts': `export async function logRequest(request: Request) {
  console.log(request.url);
}

export async function recordAudit(kind: string) {
  await logRequest(new Request("http://x"));
}
`,
};

test('stripComments and parseDeclarations: calls in comments do not count, overloads merge, export lists are honoured', () => {
  assert.ok(!stripComments('// auth()\nconst a = 1; /* getUser( */ const s = "// not a comment";').includes('auth('));
  assert.ok(stripComments('const s = "// kept";').includes('// kept'));
  const d = parseDeclarations(`export async function a(): Promise<X>;
export async function a(o = {}) {
  return b(o);
}
// auth()
function b(o) {
  return supabase.auth.getUser();
}
const c = async () => { return d(); };
export { c as renamed, a };
`);
  assert.deepEqual([...d.keys()].sort(), ['a', 'b', 'c']);
  assert.ok(d.get('a').exported && d.get('c').exported && !d.get('b').exported);
  assert.ok(d.get('b').primitive && !d.get('a').primitive);
  assert.ok(d.get('a').calls.has('b'));
});

test('discovery follows calls transitively to depth 2, including through a same-file cache() wrapper', () => {
  const repo = repoWith(WRAPPERS);
  const r = discoverAuthHelpers(repo, { excludes: EXCLUDES });
  const by = Object.fromEntries(r.helpers.map((h) => [h.name, h]));
  assert.equal(by.readCaller.depth, 1, 'calls the primitive through a local, non-exported wrapper');
  assert.equal(by.readCaller.file, 'src/lib/auth.ts');
  assert.equal(by.callerGate.depth, 2, 'callerGate -> readCaller -> supabase.auth.getUser()');
  assert.ok(!('readCallerCached' in by), 'a non-exported helper is never offered to other files');
  assert.ok(r.indexedFiles >= 4 && !r.capped);
});

test('discovery stops at depth 2: a wrapper three calls away is not recognized', () => {
  const r = discoverAuthHelpers(repoWith(WRAPPERS));
  const got = names(r);
  assert.ok(got.includes('callerGate'), 'two hops from the primitive');
  assert.ok(!got.includes('teamGate'), 'teamGate -> callerGate -> readCaller -> getUser is three hops');
  assert.ok(!got.includes('staffFlow'), 'four hops');
  assert.ok(names(discoverAuthHelpers(repoWith(WRAPPERS), { maxDepth: 3 })).includes('teamGate'), 'the limit is the only thing that stopped it');
});

test('a wrapper that never reaches an auth primitive is not recognized, and neither is one that only calls it from a comment', () => {
  const r = discoverAuthHelpers(repoWith({
    ...WRAPPERS,
    'src/lib/commented.ts': 'export async function requireNothing() {\n  // const { data } = await supabase.auth.getUser();\n  return true;\n}\n',
    'src/lib/send.ts': 'export async function callPartner() {\n  return fetch("https://x", { headers: { "Authorization": "Bearer " + process.env.K } });\n}\n',
    'src/lib/captcha.ts': 'import { timingSafeEqual } from "node:crypto";\nexport function verifyCaptchaToken(a: Buffer, b: Buffer) {\n  return timingSafeEqual(a, b);\n}\n',
    'src/lib/objects.ts': 'export const mailProvider = {\n  verify() { return supabase.auth.getUser(); },\n};\nexport async function Page() {\n  return supabase.auth.getUser();\n}\n',
  }));
  const got = names(r);
  assert.ok(!got.includes('logRequest') && !got.includes('recordAudit'), 'wrappers that do not call auth');
  assert.ok(!got.includes('requireNothing'), 'a commented-out call is not a call');
  assert.ok(!got.includes('callPartner'), 'sending a Bearer header out is not checking the caller');
  assert.ok(!got.includes('verifyCaptchaToken'), 'timingSafeEqual alone does not make a helper; the rules recognise a direct timingSafeEqual call instead');
  assert.ok(!got.includes('mailProvider') && !got.includes('Page'), 'an object constant and a capitalised component are not callable caller checks');
});

test('entry points and test files never become helpers', () => {
  const r = discoverAuthHelpers(repoWith({
    'app/api/a/route.ts': 'export async function POST(request: Request) {\n  const { data } = await supabase.auth.getUser();\n  return Response.json(data);\n}\n',
    'src/lib/x.test.ts': 'export async function requireFromTest() {\n  return supabase.auth.getUser();\n}\n',
    'tests/fixtures/y.ts': 'export async function requireFromFixture() {\n  return supabase.auth.getUser();\n}\n',
    'src/lib/real.ts': 'export async function requireRealUser() {\n  return supabase.auth.getUser();\n}\n',
  }), { excludes: EXCLUDES });
  assert.deepEqual(names(r), ['requireRealUser']);
});

test('discovery respects the file cap and reports it', () => {
  const files = {};
  for (let i = 0; i < 6; i++) files[`src/f${i}.ts`] = `export async function requireUser${i}() {\n  return supabase.auth.getUser();\n}\n`;
  const repo = repoWith(files);
  const capped = discoverAuthHelpers(repo, { maxFiles: 2 });
  assert.equal(capped.indexedFiles, 2);
  assert.equal(capped.candidateFiles, 6);
  assert.equal(capped.capped, true);
  assert.deepEqual(names(capped), ['requireUser0', 'requireUser1']);
  const all = discoverAuthHelpers(repo);
  assert.equal(all.capped, false);
  assert.equal(all.helpers.length, 6);
  const big = discoverAuthHelpers(repo, { maxBytes: 10 });
  assert.equal(big.indexedFiles, 0, 'a file over the byte cap is skipped');
});

test('writeRulesWithHelpers: names are added to a generated copy, the shipped rules are untouched, and only identifiers are accepted', () => {
  const before = fs.readFileSync(path.join(VSG_RULES_DIR, 'vsg-nextjs-route-write-no-auth.yaml'), 'utf8');
  assert.ok(before.includes(SENTINEL));
  const out = path.join(work, 'gen-rules');
  const changed = writeRulesWithHelpers(VSG_RULES_DIR, out, ['staffFlow', 'a$b', 'bad name', 'x|y', 'POST']);
  assert.equal(changed, 3, 'the three write-no-auth rules');
  const text = fs.readFileSync(path.join(out, 'vsg-nextjs-route-write-no-auth.yaml'), 'utf8');
  assert.match(text, /\|a\\\$b\|staffFlow\|__vsg_discovered__\)\$/);
  assert.ok(!/bad name|x\|y|\|POST\|/.test(text));
  assert.equal(fs.readFileSync(path.join(VSG_RULES_DIR, 'vsg-nextjs-route-write-no-auth.yaml'), 'utf8'), before);
  assert.ok(!fs.readdirSync(out).some((f) => !f.endsWith('.yaml')), 'only rule files are copied');
  assert.deepEqual(regexNames(['b', 'a', 'a', 'no good']), ['a', 'b']);
});

/** Installs a checksum-bound test-only rules archive through the real installer. */
async function installTestRules(toolsDir, { withDirs = true } = {}) {
  const entry = {
    url: `${rulesServer.url}/rules.tar.gz`, sha256: sha256(testRules), archive: 'tar.gz',
    bin: 'semgrep-rules-test-v1/README.md',
  };
  const tool = { name: 'semgrep-rules', version: 'test-rules-v1', platforms: { [platformKey()]: entry } };
  if (!withDirs) {
    entry.url = `${rulesServer.url}/minimal.tar.gz`;
    entry.sha256 = sha256(minimalRules);
  }
  await installTool(tool, { force: true });
  return tool;
}

test('run(): discovered and configured helpers go into a generated rules copy outside the repository, are recorded in evidence, and the copy is removed', async () => {
  const toolsDir = path.join(work, 'tools');
  fs.mkdirSync(toolsDir);
  const prev = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = toolsDir;
  try {
    const rulesTool = await installTestRules(toolsDir);
    const rulesRegistry = new Map(registry);
    rulesRegistry.set('semgrep-rules', rulesTool);
    const repo = repoWith(WRAPPERS);
    const seen = [];
    const ctx = {
      repo, detection: detect(repo), registry: rulesRegistry, config: { authHelpers: ['requireStaffFlow2'] },
      runTool: async (_name, args) => {
        const dir = args[args.indexOf('-c') + 1];
        seen.push({ dir, rule: fs.readFileSync(path.join(dir, 'vsg-nextjs-route-write-no-auth.yaml'), 'utf8') });
        return { status: 'ran', exitCode: 0, stdout: JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'Opengrep OSS', rules: [] } }, results: [] }] }), stderr: '', durationMs: 1 };
      },
    };
    const res = await run(ctx);
    assert.equal(res.status, 'ran');
    assert.equal(res.reason, '');
    assert.notEqual(seen[0].dir, VSG_RULES_DIR);
    assert.ok(seen[0].dir.startsWith(toolsDir), 'the generated copy lives in the tools area');
    assert.ok(!seen[0].dir.startsWith(repo), 'and never inside the scanned repository');
    assert.doesNotMatch(seen[0].rule, /callerGate/, 'automatic helper names are not injected into a global rule regex');
    assert.match(seen[0].rule, /requireStaffFlow2/);
    assert.doesNotMatch(seen[0].rule, /readCaller/, 'automatic helper names are post-filtered by definition and import');
    assert.equal(fs.existsSync(seen[0].dir), false, 'the temporary copy is removed after the scan');
    assert.deepEqual(res.evidence.authHelpers.configured, ['requireStaffFlow2']);
    assert.ok(res.evidence.authHelpers.discovered.some((h) => h.name === 'callerGate' && h.depth === 2 && h.file === 'src/lib/api.ts'));
    assert.equal(res.evidence.authHelpers.capped, false);
    assert.deepEqual(fs.readdirSync(repo).sort(), ['src'], 'the scanned repository is not written to');
    // nothing discovered or configured: the shipped rules are used as they are
    const plain = repoWith({ 'a.ts': 'export const x = 1;\n' });
    const dirs = [];
    await run({ repo: plain, detection: detect(plain), registry: rulesRegistry, runTool: async (_n, args) => { dirs.push(args[args.indexOf('-c') + 1]); return { status: 'ran', exitCode: 0, stdout: JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { rules: [] } }, results: [] }] }), stderr: '' }; } });
    assert.deepEqual(dirs, [VSG_RULES_DIR]);
  } finally {
    if (prev === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = prev;
  }
});

test('scanArgs: the rules directory can be replaced, the other arguments stay the same', () => {
  const a = scanArgs('/r', ['x.yml'], '/gen');
  assert.equal(a[a.indexOf('-c') + 1], '/gen');
  assert.deepEqual(scanArgs('/r', ['x.yml'], VSG_RULES_DIR), scanArgs('/r', ['x.yml']));
});

// ---- one finding per handler ----
const writeFinding = (file, line, ruleId = 'vsg-nextjs-route-write-no-auth') => ({ ruleId, location: { file, line }, description: 'writes without auth', evidence: `write at ${line}` });

test('dedupeWrites: one finding per handler, anchored at the first write; other handlers and other rules are untouched', () => {
  const repo = repoWith({
    'app/api/a/route.ts': ['import x from "y";', 'export async function POST(req: Request) {', '  await sb.from("a").insert({});', '  await sb.from("b").update({});', '  await sb.from("c").delete();', '}', '', 'export const PATCH = async (req: Request) => {', '  await sb.from("a").update({});', '};', ''].join('\n'),
  });
  const input = [writeFinding('app/api/a/route.ts', 4), writeFinding('app/api/a/route.ts', 3), writeFinding('app/api/a/route.ts', 5), writeFinding('app/api/a/route.ts', 9),
    writeFinding('app/api/a/route.ts', 3, 'vsg-other-rule'), writeFinding('missing/file.ts', 2)];
  const out = dedupeWrites(input, repo);
  const route = out.filter((f) => f.ruleId === 'vsg-nextjs-route-write-no-auth' && f.location.file === 'app/api/a/route.ts');
  assert.deepEqual(route.map((f) => f.location.line), [3, 9], 'POST at its first write, PATCH once');
  assert.match(route[0].description, /3 write calls in all, first at line 3 \(others at lines 4, 5\)/);
  assert.doesNotMatch(route[1].description, /write calls in all/);
  assert.equal(out.filter((f) => f.ruleId === 'vsg-other-rule').length, 1);
  assert.equal(out.filter((f) => f.location.file === 'missing/file.ts').length, 1, 'an unreadable file keeps its findings');
  assert.equal(dedupeWrites(input, undefined).length, input.length);
  assert.ok(WRITE_RULES.has('vsg-nextjs-action-write-no-auth') && WRITE_RULES.has('vsg-nextjs-inline-action-write-no-auth'));
});

test('dedupeWrites: two inline actions in one component stay two findings', () => {
  const repo = repoWith({
    'app/page.tsx': ['export default async function Page() {', '  async function addNote(fd: FormData) {', '    "use server";', '    await sb.from("n").insert({});', '    await sb.from("m").insert({});', '  }', '  async function dropNote(id: string) {', '    "use server";', '    await sb.from("n").delete();', '  }', '}', ''].join('\n'),
  });
  const rid = 'vsg-nextjs-inline-action-write-no-auth';
  const out = dedupeWrites([writeFinding('app/page.tsx', 4, rid), writeFinding('app/page.tsx', 5, rid), writeFinding('app/page.tsx', 9, rid)], repo);
  assert.deepEqual(out.map((f) => f.location.line), [4, 9]);
});

// ---- vsg-flask-public-bind ----
test('vsg-flask-public-bind is a High finding that does not block', () => {
  const rule = loadVsgRules().get('vsg-flask-public-bind');
  assert.equal(rule.blocking, false);
  assert.equal(rule.severity, 'high');
  assert.match(rule.fix, /playbook\/desktop-python\.md/);
  const sarif = { version: '2.1.0', runs: [{ tool: { driver: { name: 'Opengrep OSS', rules: [{
    id: 'D.Vibe Security Gate.rules.vsg-flask-public-bind', defaultConfiguration: { level: 'warning' }, fullDescription: { text: 'Flask listens on all interfaces. Needs auth.' },
    properties: { precision: 'very-high', tags: ['CWE-1327: Binding to an Unrestricted IP Address', 'MEDIUM CONFIDENCE', 'security'] },
  }] } }, results: [{ ruleId: 'D.Vibe Security Gate.rules.vsg-flask-public-bind', message: { text: 'Flask listens on all interfaces.' },
    locations: [{ physicalLocation: { artifactLocation: { uri: 'main.py' }, region: { startLine: 395, snippet: { text: 'app.run(host="0.0.0.0", port=5000)' } } } }] }] }] };
  const [f] = applyPolicy(mapSarif(sarif, { repo: '/r' }).map((x) => makeFinding(x, 'code')));
  assert.equal(f.severity, 'high');
  assert.equal(f.blocking, false);
  assert.equal(f.title, 'Flask server listens on all network interfaces');
  assert.match(f.fix, /desktop-python/);
});

// ---- A production app: guards the rules did not recognize ----
const ruleAuthNames = () => {
  const text = fs.readFileSync(path.join(VSG_RULES_DIR, 'vsg-nextjs-action-write-no-auth.yaml'), 'utf8');
  return new RegExp(/regex: (\^\(\.\*\\\.\)\?\(auth\|.*\)\$)/.exec(text)[1].replace(/__vsg_discovered__/, 'zz_none'));
};

test('the shipped rules accept every name discovery treats as a caller check, and now also require*Access', () => {
  const rule = ruleAuthNames();
  for (const n of ['requirePaidActionAccess', 'requireApiContext', 'requireListingSetupOwner', 'ensureSignedInUser', 'assertAdminRole', 'getCurrentUserOrThrow', 'validateRequest', 'currentUser', 'auth', 'getServerSession']) {
    assert.ok(rule.test(n), `${n} is accepted by the rule`);
    assert.ok(AUTH_CALL_NAME.test(n), `${n} is a caller check for discovery`);
  }
  for (const n of ['recordAudit', 'loadListingReview', 'logRequest', 'requireNothing', 'getUserById']) assert.ok(!AUTH_CALL_NAME.test(n), `${n} is not`);
  // discovery is stricter than the rules: a loose get*User* name is accepted by the rule but never spreads to its callers
  assert.ok(ruleAuthNames().test('getUserPreferences') && !AUTH_CALL_NAME.test('getUserPreferences'));
  for (const f of ['vsg-nextjs-action-write-no-auth.yaml', 'vsg-nextjs-inline-action-write-no-auth.yaml', 'vsg-nextjs-route-write-no-auth.yaml']) {
    assert.match(fs.readFileSync(path.join(VSG_RULES_DIR, f), 'utf8'), /Permission\|Owner\|Access\)/, `${f} accepts require*Access`);
  }
});

const MIGRATIONS = {
  'supabase/migrations/20260101000000_session.sql': `-- auth.uid() in a comment is nothing
create or replace function public.get_session_context()
returns table (provider_id uuid) language sql security definer as $$
  select p.id from public.provider_user p where p.auth_user_id = auth.uid();
$$;
create function public.get_public_catalog() returns setof public.service_type language sql as $$ select * from public.service_type $$;
create function public.old_check() returns boolean language sql as $fn$ select auth.uid() is not null $fn$;
`,
  'supabase/migrations/20260102000000_later.sql': `create or replace function public.old_check() returns boolean language sql as $$ select true $$;
create function public.wrapped_check() returns boolean language plpgsql as $body$
begin
  return public.get_session_context() is not null;
end;
$body$;
create function "public"."jwt_role"() returns text language sql as $$ select auth.jwt() ->> 'role' $$;
`,
};

test('sqlAuthFunctions: functions that read auth.uid() or auth.jwt() count, the newest definition wins, calls between them follow, comments do not count', () => {
  const texts = Object.keys(MIGRATIONS).sort().map((k) => MIGRATIONS[k]);
  assert.deepEqual(sqlAuthFunctions(texts), ['get_session_context', 'jwt_role', 'wrapped_check']);
  assert.deepEqual(sqlAuthFunctions([texts[0]]), ['get_session_context', 'old_check'], 'before the later migration redefines old_check without auth.uid()');
  assert.deepEqual(sqlAuthFunctions(['-- create function x() as $$ select auth.uid() $$;\n/* create function y() as $$ select auth.uid() $$; */']), []);
});

test('rpcPrimitive: a user-scoped client calling an auth RPC counts; a service-role or admin client, another RPC and a lookalike name do not', () => {
  const re = rpcPrimitive(['get_session_context']);
  assert.ok(re.test('const { data } = await supabase.rpc("get_session_context").maybeSingle();'));
  assert.ok(re.test('await supabase\n    .rpc(\'get_session_context\')'));
  assert.ok(re.test('await membership.supabase.rpc(`get_session_context`)'));
  assert.ok(!re.test('await service.rpc("get_session_context")'), 'a service-role client has no caller');
  assert.ok(!re.test('await supabaseAdmin.rpc("get_session_context")'));
  assert.ok(!re.test('await this.adminClient.rpc("get_session_context")'));
  assert.ok(!re.test('await createServiceRoleClient().rpc("get_session_context")'));
  assert.ok(!re.test('await supabase.rpc("get_session_context_v2")'), 'the whole name must match');
  assert.ok(!re.test('await supabase.rpc("get_public_catalog")'));
  assert.equal(rpcPrimitive([]), null);
});

// Two real-world guards, rebuilt: a plain session RPC (auth.uid() in SQL), a cache() alias, and callers that only call a guard.
const VENDOR = {
  ...MIGRATIONS,
  'src/lib/dashboard/require-context.ts': `import { cache } from "react";
import { createClient } from "@/lib/supabase/server";

export const requireDashboardMembershipContext = cache(async () => {
  const supabase = await createClient();
  const { data, error } = await supabase
    .rpc("get_session_context")
    .maybeSingle();
  if (error || !data) redirect("/join");
  return data;
});
`,
  'src/lib/dashboard/paid-action-access.ts': `import { requireDashboardMembershipContext } from "./require-context";

export async function requirePaidActionAccess() {
  const membership = await requireDashboardMembershipContext();
  return { allowed: true, membership };
}

export async function planBadge() {
  return fetch("/plan");
}
`,
  'src/lib/onboarding/require-context.ts': `import { cache } from "react";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

async function requireFreshOnboardingDraftOwner() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/join");
  return { providerId: user.id };
}

export const requireOnboardingDraftOwner = cache(requireFreshOnboardingDraftOwner);
`,
  'src/lib/onboarding/listing-setup.ts': `import { requireOnboardingDraftOwner } from "@/lib/onboarding/require-context";

export async function requireListingSetupOwner() {
  const owner = await requireOnboardingDraftOwner();
  return owner;
}
`,
  'src/app/setup/model.ts': `import { requireListingSetupOwner } from "@/lib/onboarding/listing-setup";

export async function loadListingReview() {
  const owner = await requireListingSetupOwner();
  return { owner };
}

export async function loadPlainReview() {
  return fetch("/review");
}
`,
  'src/lib/service-only.ts': `import { createServiceRoleClient } from "@/lib/supabase/service";

export async function currentSessionViaService() {
  const service = createServiceRoleClient();
  return service.rpc("get_session_context");
}
`,
};

test('discovery: an RPC whose SQL reads auth.uid(), a cache() alias, and callers of a recognized guard all become helpers; a service-role RPC and plain callers do not', () => {
  const r = discoverAuthHelpers(repoWith(VENDOR), { excludes: EXCLUDES });
  const got = names(r);
  assert.deepEqual(r.authRpcs, ['get_session_context', 'jwt_role', 'wrapped_check']);
  for (const n of ['requireDashboardMembershipContext', 'requirePaidActionAccess', 'requireOnboardingDraftOwner', 'requireListingSetupOwner', 'loadListingReview']) assert.ok(got.includes(n), `${n} is a helper`);
  for (const n of ['loadPlainReview', 'planBadge', 'currentSessionViaService']) assert.ok(!got.includes(n), `${n} is not`);
  const by = Object.fromEntries(r.helpers.map((h) => [h.name, h]));
  assert.equal(by.requireDashboardMembershipContext.depth, 1, 'the RPC is the primitive');
  assert.equal(by.requireOnboardingDraftOwner.depth, 1, 'the alias reaches the local function that calls getUser');
  assert.equal(by.loadListingReview.depth, 1, 'it calls a recognized guard name');
  for (const name of ['requireOnboardingDraftOwner', 'requireListingSetupOwner', 'loadListingReview']) assert.equal(by[name].failsClosed, true, `${name} preserves the resolved redirect and React cache guard`);
  assert.ok(!('requireFreshOnboardingDraftOwner' in by), 'a non-exported function is never offered');
});

test('dropLocalAuthWrites: a cached redirect chain suppresses the actual review write', () => {
  const file = 'src/app/review/actions.ts';
  const repo = repoWith({ ...VENDOR, [file]: '"use server";\nimport { loadListingReview } from "@/app/setup/model";\nexport async function acceptAgreement() {\n  const model = await loadListingReview();\n  await client.from("acceptance").insert({ owner: model.owner.providerId });\n}\n' });
  const found = discoverAuthHelpers(repo, { excludes: EXCLUDES });
  const result = dropLocalAuthWrites([{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file, line: 5 } }], repo, found.authRpcs, found.helpers);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.dropped, [{ file, line: 5, helper: 'loadListingReview' }]);
});

test('discovery: without the migration the same RPC proves nothing, and a guard the RPC name only resembles is not accepted', () => {
  const noSql = Object.fromEntries(Object.entries(VENDOR).filter(([k]) => !k.endsWith('.sql')));
  const got = names(discoverAuthHelpers(repoWith(noSql), { excludes: EXCLUDES }));
  assert.ok(!got.includes('requireDashboardMembershipContext'));
  assert.ok(got.includes('loadListingReview'), 'the getUser chain does not need SQL');
  const publicRpc = { ...VENDOR, 'src/lib/dashboard/require-context.ts': VENDOR['src/lib/dashboard/require-context.ts'].replace('get_session_context', 'get_public_catalog') };
  assert.ok(!names(discoverAuthHelpers(repoWith(publicRpc), { excludes: EXCLUDES })).includes('requireDashboardMembershipContext'), 'an RPC that does not read auth.uid() is not a session check');
});

test('parseDeclarations: a wrapper around one function is an alias, but an ordinary value is not a helper', () => {
  const d = parseDeclarations('export const a = cache(b);\nexport const total = sum(items);\nexport const config = { x: 1 };\nfunction b() { return supabase.auth.getUser(); }\n');
  assert.ok(d.get('a').exported && d.get('a').calls.has('b'));
  assert.ok(d.get('total').calls.has('items'), 'syntactically an alias; it only matters when items is an auth helper');
  assert.ok(!d.get('config').exported);
});

test('dropLocalAuthWrites: an ignored auth-helper result never excuses a privileged write', () => {
  const repo = repoWith({
    'app/actions.ts': '"use server";\nasync function whoAmI() {\n  const supabase = await createClient();\n  return supabase.rpc("get_session_context");\n}\nexport async function save(x: string) {\n  await whoAmI();\n  await supabase.from("a").insert({ x });\n}\n',
  });
  const f = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 8 } }];
  assert.equal(dropLocalAuthWrites(f, repo).findings.length, 1, 'the RPC is unknown without the migration');
  const { findings, dropped } = dropLocalAuthWrites(f, repo, ['get_session_context']);
  assert.equal(findings.length, 1, 'a known caller-scoped RPC is identity evidence, but the ignored return is not an enforced guard');
  assert.deepEqual(dropped, []);
  const late = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 8 } }];
  fs.writeFileSync(path.join(repo, 'app/actions.ts'), '"use server";\nasync function whoAmI() {\n  return supabase.rpc("get_session_context");\n}\nexport async function save(x: string) {\n  await supabase.from("a").insert({ x });\n  await whoAmI();\n}\n');
  late[0].location.line = 6;
  assert.equal(dropLocalAuthWrites(late, repo, ['get_session_context']).findings.length, 1, 'a check after the write does not excuse it');
});

test('dropLocalAuthWrites: an assigned helper result only excuses a later write when checked before it', () => {
  const repo = repoWith({
    'app/actions.ts': 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function save() {\n  const user = await currentCaller();\n  if (!user) throw new Error("unauthorized");\n  await supabase.from("a").insert({ owner: user.id });\n}\n',
  });
  const f = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 8 } }];
  assert.equal(dropLocalAuthWrites(f, repo).findings.length, 0, 'a checked missing-user result exits before the write');
  fs.writeFileSync(path.join(repo, 'app/actions.ts'), 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function save() {\n  const user = await currentCaller();\n  await supabase.from("a").insert({ owner: user?.id });\n}\n');
  assert.equal(dropLocalAuthWrites(f, repo).findings.length, 1, 'an assigned but unchecked result retains the finding');
});

test('dropLocalAuthWrites: only an explicit internal auth denial is safe when the helper result is ignored', () => {
  const repo = repoWith({
    'app/actions.ts': 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
  });
  const f = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 8 } }];
  assert.equal(dropLocalAuthWrites(f, repo).findings.length, 0, 'the helper itself cannot continue without a user');
  fs.writeFileSync(path.join(repo, 'app/actions.ts'), 'async function maybeCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return null;\n  return user;\n}\nexport async function save() {\n  await maybeCaller();\n  await supabase.from("a").insert({});\n}\n');
  assert.equal(dropLocalAuthWrites(f, repo).findings.length, 1, 'returning a sentinel is not fail-closed when ignored');
});

test('dropLocalAuthWrites: imported result helpers require a checked call-site result and are not globally trusted', () => {
  const repo = repoWith({
    'src/lib/auth.ts': 'export async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\n',
    'app/actions.ts': 'import { currentCaller } from "../src/lib/auth";\nexport async function save() {\n  await currentCaller();\n  await supabase.from("a").insert({});\n}\n',
  });
  const found = discoverAuthHelpers(repo);
  const helper = found.helpers.find((h) => h.name === 'currentCaller');
  assert.ok(helper, 'the exported function still has auth-primitive evidence');
  assert.equal(helper.failsClosed, false, 'a result-returning helper is not a fail-closed name-wide guard');
  const f = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 4 } }];
  assert.equal(dropLocalAuthWrites(f, repo, found.authRpcs, found.helpers).findings.length, 1);
  fs.writeFileSync(path.join(repo, 'app/actions.ts'), 'import { currentCaller } from "../src/lib/auth";\nexport async function save() {\n  const user = await currentCaller();\n  if (!user) return null;\n  await supabase.from("a").insert({ owner: user.id });\n}\n');
  f[0].location.line = 5;
  assert.equal(dropLocalAuthWrites(f, repo, found.authRpcs, found.helpers).findings.length, 0, 'the imported helper is excused only at this checked call site');
});

test('dropLocalAuthWrites: destructured denial responses and internally throwing imported guards remain recognized', () => {
  const repo = repoWith({
    'src/lib/auth.ts': 'export async function readCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function callerGate() {\n  const context = await readCaller();\n  if (!context) return { context: null, response: new Response("no", { status: 401 }) };\n  return { context, response: null };\n}\nexport async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\n',
    'app/actions.ts': 'import { callerGate, requireCaller } from "../src/lib/auth";\nexport async function save() {\n  const { context, response } = await callerGate();\n  if (response) return response;\n  await supabase.from("a").insert({ owner: context.id });\n}\nexport async function saveAgain() {\n  await requireCaller();\n  await supabase.from("b").insert({});\n}\n',
  });
  const found = discoverAuthHelpers(repo);
  const gate = found.helpers.find((h) => h.name === 'callerGate');
  const required = found.helpers.find((h) => h.name === 'requireCaller');
  assert.ok(gate && !gate.failsClosed, 'a response-returning helper requires call-site checking');
  assert.ok(required?.failsClosed, 'an internally throwing helper can be trusted');
  const findings = [
    { ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 5 } },
    { ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: 9 } },
  ];
  const r = dropLocalAuthWrites(findings, repo, found.authRpcs, found.helpers);
  assert.equal(r.findings.length, 0);
  assert.deepEqual(r.dropped.map((d) => d.helper).sort(), ['callerGate', 'requireCaller']);
});

// ---- live: the real Opengrep on wrapper-style code ----
const COUNT_RULES = ['vsg-nextjs-route-write-no-auth', 'vsg-nextjs-action-write-no-auth'];
test('LIVE: Opengrep fully parses the auth-helper implementation, including denial-property iteration', { skip: liveSkip, timeout: 300_000 }, async () => {
  const source = fs.readFileSync(new URL('../src/checks/code/auth-helpers.mjs', import.meta.url), 'utf8');
  const repo = repoWith({ 'src/auth-helpers.mjs': source });
  const checks = (await discoverChecks()).filter((check) => check.id === 'code');
  const result = await runPipeline({ mode: 'scan', repo, out: path.join(work, `out-${n++}`), checks, registry });
  const coverage = result.coverage.find((entry) => entry.id === 'code');
  assert.equal(coverage.status, 'ran', coverage.reason);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(result.outputs.raw, 'code', 'unparsedFiles'), 'utf8')), [], coverage.reason);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(result.outputs.raw, 'code', 'scanProblems'), 'utf8')), [], coverage.reason);
});

test('LIVE: wrapper-style auth is recognized through discovery, a plain wrapper is not, and unauthenticated writes still fire once per handler', { skip: liveSkip, timeout: 300_000 }, async () => {
  const repo = repoWith({
    ...WRAPPERS,
    'app/api/good/route.ts': 'import { callerGate } from "@/lib/api";\nexport async function POST(request: Request) {\n  const { context, response } = await callerGate();\n  if (response) return response;\n  await sb.from("a").insert({ org: context.id });\n  await sb.from("b").update({ x: 1 });\n  return Response.json({ ok: true });\n}\n',
    'app/api/depth/route.ts': 'import { teamGate } from "@/lib/guard";\nexport async function POST(request: Request) {\n  await teamGate("t");\n  await sb.from("a").insert({});\n  return Response.json({ ok: true });\n}\n',
    'app/api/bad/route.ts': 'import { logRequest } from "@/lib/log";\nexport async function POST(request: Request) {\n  await logRequest(request);\n  await sb.from("a").insert({});\n  await sb.from("b").update({ x: 1 });\n  await sb.from("c").delete();\n  return Response.json({ ok: true });\n}\n',
    'app/api/custom/route.ts': 'export async function POST(request: Request) {\n  await checkStaffBadge(request);\n  await sb.from("a").insert({});\n  return Response.json({ ok: true });\n}\n',
    'app/api/cron/route.ts': 'export async function POST(request: Request) {\n  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("no", { status: 401 });\n  await sb.from("a").update({});\n  return Response.json({ ok: true });\n}\n',
  });
  const checks = (await discoverChecks()).filter((c) => c.id === 'code');
  const flagged = async () => {
    const r = await runPipeline({ mode: 'scan', repo, out: path.join(work, `out-${n++}`), checks, registry });
    const entry = r.coverage.find((c) => c.id === 'code');
    assert.equal(entry.status, 'ran', entry.reason);
    return { r, files: r.findings.filter((f) => COUNT_RULES.includes(f.sources[0].ruleId)).map((f) => f.location.file.replaceAll('\\', '/')).sort() };
  };
  const first = await flagged();
  assert.deepEqual(first.files, ['app/api/bad/route.ts', 'app/api/custom/route.ts', 'app/api/depth/route.ts'],
    'the discovered wrapper (depth 2) and the cron secret check are recognized; a plain wrapper, an unknown helper and a depth-3 helper are flagged, once per handler');
  const bad = first.r.findings.find((f) => f.location.file.replaceAll('\\', '/') === 'app/api/bad/route.ts');
  assert.equal(bad.location.line, 4, 'anchored at the first write');
  assert.match(bad.description, /3 write calls/);
  assert.equal(bad.blocking, true);
  // vsg.config.json authHelpers rescues the project's own helpers; the plain wrapper stays flagged
  fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ authHelpers: ['checkStaffBadge', 'teamGate'] }));
  const second = await flagged();
  assert.deepEqual(second.files, ['app/api/bad/route.ts']);
});

test('LIVE: real-world guards (require*Access over a session RPC with auth.uid(), a load* wrapper over a cache() alias) are recognized; unguarded writes still fire', { skip: liveSkip, timeout: 300_000 }, async () => {
  const repo = repoWith({
    ...VENDOR,
    'src/app/bookings/actions.ts': '"use server";\nimport { requirePaidActionAccess } from "@/lib/dashboard/paid-action-access";\nexport async function respondToRequest(id: string) {\n  const access = await requirePaidActionAccess();\n  if (!access.allowed) throw new Error("no");\n  await service.from("booking_request").update({ status: "x" }).eq("id", id);\n  await service.from("booking_request").delete().eq("id", id);\n}\n',
    'src/app/review/actions.ts': '"use server";\nimport { loadListingReview } from "@/app/setup/model";\nexport async function acceptAgreement() {\n  const model = await loadListingReview();\n  await client.from("acceptance").insert({ owner: model.owner.providerId });\n}\n',
    'src/app/plain/actions.ts': '"use server";\nimport { loadPlainReview } from "@/app/setup/model";\nimport { planBadge } from "@/lib/dashboard/paid-action-access";\nexport async function sneaky() {\n  await loadPlainReview();\n  await planBadge();\n  await client.from("acceptance").insert({ owner: "x" });\n}\n',
    'src/app/none/actions.ts': '"use server";\nexport async function nothing() {\n  await client.from("acceptance").delete();\n}\n',
    'src/app/service/actions.ts': '"use server";\nimport { currentSessionViaService } from "@/lib/service-only";\nexport async function viaService() {\n  await currentSessionViaService();\n  await client.from("acceptance").delete();\n}\n',
  });
  const checks = (await discoverChecks()).filter((c) => c.id === 'code');
  const r = await runPipeline({ mode: 'scan', repo, out: path.join(work, `out-${n++}`), checks, registry });
  const entry = r.coverage.find((c) => c.id === 'code');
  assert.equal(entry.status, 'ran', entry.reason);
  const files = r.findings.filter((f) => f.sources[0].ruleId === 'vsg-nextjs-action-write-no-auth').map((f) => f.location.file.replaceAll('\\', '/')).sort();
  assert.deepEqual(files, ['src/app/none/actions.ts', 'src/app/plain/actions.ts', 'src/app/service/actions.ts']);
});

test('dropLocalAuthWrites: unrelated values and unsupported wrapper control flow retain findings', () => {
  const cases = [
    {
      name: 'an unrelated user check does not bind to the primitive result',
      source: 'async function requireCaller() {\n  const user = context.user;\n  const { data: { user: authenticatedUser } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return authenticatedUser;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'truthy Supabase wrapper object is not the user result',
      source: 'async function requireCaller() {\n  const user = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'checking the Supabase data wrapper is not checking its user',
      source: 'async function requireCaller() {\n  const { data } = await supabase.auth.getUser();\n  if (!data) throw new Error("unauthorized");\n  return data;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },    {
      name: 'a compound primitive result is not a direct user binding',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser() || fake();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },    {
      name: 'conditional wrapper invocation is not unconditional',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save(flag) {\n  if (flag) await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'same-indent single-statement conditional is rejected',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save(flag) {\n  if (flag)\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'a false-and call is not unconditional',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  false && await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'a wrapper call after an early return is not fail-closed',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nasync function maybeCaller(flag) {\n  if (flag) return null;\n  await requireCaller();\n}\nexport async function save() {\n  await maybeCaller(true);\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'caller catches the helper denial before the write',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  try { await requireCaller(); } catch { /* continue */ }\n  await supabase.from("a").insert({});\n}\n',
    },    {
      name: 'nested callback invocation is not unconditional',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save() {\n  run(async () => { await requireCaller(); });\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'a caught missing-user throw is not fail-closed',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  try { if (!user) throw new Error("unauthorized"); } catch { return null; }\n  return user;\n}\nexport async function save() {\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
  ];
  for (const item of cases) {
    const repo = repoWith({ 'app/actions.ts': item.source });
    const finding = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: item.source.split('\n').findIndex((line) => line.includes('supabase.from')) + 1 } }];
    assert.equal(dropLocalAuthWrites(finding, repo).findings.length, 1, item.name);
  }
});

test('dropLocalAuthWrites: unknown helper return shapes are never trusted as checked identities', () => {
  const cases = [
    {
      name: 'helper returns the Supabase wrapper object',
      source: 'async function currentCaller() {\n  return supabase.auth.getUser();\n}\nexport async function save() {\n  const user = await currentCaller();\n  if (!user) throw new Error("unauthorized");\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'helper returns a true allowed flag regardless of the nullable user',
      source: 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return { allowed: true };\n}\nexport async function save() {\n  const { allowed } = await currentCaller();\n  if (!allowed) return null;\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'a bypass return prevents nullable identity metadata',
      source: 'async function currentCaller(bypass) {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (bypass) return true;\n  return user;\n}\nexport async function save() {\n  const user = await currentCaller(false);\n  if (!user) return null;\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'truthy reassignment prevents nullable identity metadata',
      source: 'async function currentCaller() {\n  let { data: { user } } = await supabase.auth.getUser();\n  user = {};\n  return user;\n}\nexport async function save() {\n  const user = await currentCaller();\n  if (!user) return null;\n  await supabase.from("a").insert({});\n}\n',
    },
    {
      name: 'an early no-denial response return invalidates response metadata',
      source: 'async function currentCaller(flag) {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (flag) return { response: null };\n  if (!user) return { response: new Response("no", { status: 401 }) };\n  return { response: null };\n}\nexport async function save() {\n  const { response } = await currentCaller(false);\n  if (response) return response;\n  await supabase.from("a").insert({});\n}\n',
    },    {
      name: 'helper substitutes a truthy fallback for a missing user',
      source: 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user || {};\n}\nexport async function save() {\n  const user = await currentCaller();\n  if (!user) throw new Error("unauthorized");\n  await supabase.from("a").insert({});\n}\n',
    },
  ];
  for (const item of cases) {
    const repo = repoWith({ 'app/actions.ts': item.source });
    const finding = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: item.source.split('\n').findIndex((line) => line.includes('supabase.from')) + 1 } }];
    assert.equal(dropLocalAuthWrites(finding, repo).findings.length, 1, item.name);
  }
});

test('dropLocalAuthWrites: checked results must be immediate, top-level, and unreassigned', () => {
  const cases = [
    {
      name: 'result reassignment before the denial check',
      source: 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function save() {\n  let user = await currentCaller();\n  user = { id: "forged" };\n  if (!user) return null;\n  await supabase.from("a").insert({ owner: user.id });\n}\n',
    },
    {
      name: 'denial check nested under a conditional',
      source: 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function save(flag) {\n  const user = await currentCaller();\n  if (flag) { if (!user) return null; }\n  await supabase.from("a").insert({ owner: user?.id });\n}\n',
    },
    {
      name: 'same-indent conditional with a minified guard',
      source: 'async function currentCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nexport async function save(flag) {\n  const user = await currentCaller();\n  if (flag) if (!user) return null;\n  await supabase.from("a").insert({ owner: user?.id });\n}\n',
    },
    {
      name: 'first unsafe helper call is not replaced by a later safe call',
      source: 'async function requireCaller() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("unauthorized");\n  return user;\n}\nexport async function save(flag) {\n  if (flag) { await requireCaller(); }\n  await requireCaller();\n  await supabase.from("a").insert({});\n}\n',
    },
  ];
  for (const item of cases) {
    const repo = repoWith({ 'app/actions.ts': item.source });
    const finding = [{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line: item.source.split('\n').findIndex((line) => line.includes('supabase.from')) + 1 } }];
    assert.equal(dropLocalAuthWrites(finding, repo).findings.length, 1, item.name);
  }
});

test('dropLocalAuthWrites: helper proof excludes early bypasses, promises and nested denial keys', () => {
  const cases = [
    ['early bypass before the identity read', 'if (bypass) return true;\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("no");\n  return user;', 'await localIdentity();'],
    ['conditional identity read', 'if (enabled) {\n    const user = await currentUser();\n    if (!user) throw new Error("no");\n  }\n  return true;', 'await localIdentity();'],
    ['unawaited identity promise', 'const user = currentUser();\n  if (!user) throw new Error("no");\n  return user;', 'await localIdentity();'],
    ['nested denial key', 'const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return { detail: { denied: true } };\n  return { detail: null };', 'const { denied } = await localIdentity();\n  if (denied) return null;'],
    ['compound denial value', 'const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return { response: new Response("no") === null };\n  return { response: null };', 'const { response } = await localIdentity();\n  if (response) return response;'],
    ['unchecked sentinel property', 'const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return { error: new Error("no") };\n  return { error: null };', 'const { error } = await localIdentity();\n  if (error.code) return null;'],
    ['truthy ternary fallback', 'const { data: { user } } = await supabase.auth.getUser();\n  return user ? { id: user.id } : {};', 'const user = await localIdentity();\n  if (!user) return null;'],
    ['compound ternary condition', 'const { data: { user } } = await supabase.auth.getUser();\n  return user || bypass ? { id: "fallback" } : null;', 'const user = await localIdentity();\n  if (!user) return null;'],
    ['nested ternary fallback', 'const { data: { user } } = await supabase.auth.getUser();\n  return user ? {} : true ? {} : null;', 'const user = await localIdentity();\n  if (!user) return null;'],
  ];
  for (const [label, body, caller] of cases) {
    const source = `async function localIdentity() {\n  ${body}\n}\nexport async function save() {\n  ${caller}\n  await admin.from("profiles").update({});\n}\n`;
    const repo = repoWith({ 'app/actions.ts': source });
    const line = source.split('\n').findIndex((text) => text.includes('await admin.from')) + 1;
    const result = dropLocalAuthWrites([{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line } }], repo);
    assert.equal(result.findings.length, 1, label);
    assert.deepEqual(result.dropped, [], label);
  }
});

test('dropLocalAuthWrites: simple checked helper chains preserve nullable context and throwing guards', () => {
  for (const [label, tail, caller] of [
    ['nullable mapped context', 'if (!user) return null;\n  return { id: user.id };', 'const context = await localIdentity();\n  if (!context) return null;'],
    ['nullable ternary context', 'return user ? { id: user.id } : null;', 'const context = await localIdentity();\n  if (!context) return null;'],
    ['internal throw after a proven helper result', 'if (!user) throw new Error("no");\n  return user;', 'await localIdentity();'],
  ]) {
    const source = `async function readIdentity() {\n  const { data: { user } } = await supabase.auth.getUser();\n  return user;\n}\nasync function localIdentity() {\n  const user = await readIdentity();\n  ${tail}\n}\nexport async function save() {\n  ${caller}\n  await admin.from("profiles").update({});\n}\n`;
    const repo = repoWith({ 'app/actions.ts': source });
    const line = source.split('\n').findIndex((text) => text.includes('await admin.from')) + 1;
    const result = dropLocalAuthWrites([{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line } }], repo);
    assert.equal(result.findings.length, 0, label);
    assert.deepEqual(result.dropped, [{ file: 'app/actions.ts', line, helper: 'localIdentity' }], label);
  }
});

test('dropLocalAuthWrites: executable declaration-line tokens cannot hide conditional guards', () => {
  const guard = 'async function localIdentity() {\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error("no");\n  return user;\n}\n';
  const cases = [
    ['caller declaration-line conditional', guard + 'export async function save() { if (enabled)\n  await localIdentity();\n  await admin.from("profiles").update({});\n}\n'],
    ['helper declaration-line bypass', guard.replace('localIdentity() {', 'localIdentity() { if (bypass) return;') + 'export async function save() {\n  await localIdentity();\n  await admin.from("profiles").update({});\n}\n'],
  ];
  for (const [label, source] of cases) {
    const repo = repoWith({ 'app/actions.ts': source });
    const line = source.split('\n').findIndex((text) => text.includes('await admin.from')) + 1;
    const result = dropLocalAuthWrites([{ ruleId: 'vsg-nextjs-action-write-no-auth', location: { file: 'app/actions.ts', line } }], repo);
    assert.equal(result.findings.length, 1, label);
    assert.deepEqual(result.dropped, [], label);
  }
});

// The identity contract is independent of application role/table/helper names. These
// fixtures use the two real caller styles and the outer catch-null helper shape.
const nullableReaderBody = `    const client = await createClient();
    const { data: { user: account }, error: authFailure } = await client.auth.getUser();
    if (authFailure || !account) return null;
    const { data: membership, error: lookupFailure } = await client
      .from("memberships")
      .select("can_manage")
      .eq("id", account.id)
      .single();
    if (lookupFailure || membership?.can_manage !== true) return null;
    return account;`;
const nullableReader = `async function readVerifiedIdentity(): Promise<User | null> {
  try {
${nullableReaderBody}
  } catch {
    return null;
  }
}
`;
const nullableBound = `  const principal = await readVerifiedIdentity();
  if (!principal) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }`;
const nullableInline = `  if (!(await readVerifiedIdentity())) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }`;
const nullableWrite = '    await admin.from("documents").update({ title: "changed" });';
const nullableStorage = `  try {
${nullableWrite}
  } catch (error) {
    recordFailure(error);
    return NextResponse.json({ error: "failed" }, { status: 500 });
  }`;
const nullableSignature = `export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {`;
function nullableSource({ helper = nullableReader, caller = nullableBound, signature = 'export async function save() {', storage = nullableStorage, prefix = '', suffix = '' } = {}) {
  return `${prefix}${helper}${signature}\n${caller}\n${storage}\n}\n${suffix}`;
}
function nullableFinding(source) {
  return { ruleId: 'vsg-nextjs-route-write-no-auth', location: { file: 'app/api/documents/route.ts', line: source.split('\n').findIndex((line) => line.includes('await admin.from')) + 1 } };
}
function nullableResult(source) {
  const repo = repoWith({ 'app/api/documents/route.ts': source });
  const finding = nullableFinding(source);
  return { ...dropLocalAuthWrites([finding], repo), finding };
}

for (const [label, options] of [
  ['bound multiline denial before a later storage catch', {}],
  ['inline awaited denial before a later storage catch', { caller: nullableInline }],
  ['multiline typed handler signature with bound denial', { signature: nullableSignature }],
  ['multiline typed handler signature with inline denial', { signature: nullableSignature, caller: nullableInline }],
  ['storage callbacks do not retroactively catch a top-level denial', { storage: nullableStorage.replace('recordFailure(error);', 'items.forEach((item) => recordFailure(item));') }],
  ['multiline response expression', { caller: nullableBound.replace('return NextResponse.json({ error: "Forbidden" }, { status: 403 });', 'return NextResponse.json(\n      { error: "Forbidden" },\n      { status: 403 }\n    );') }],
  ['direct original identity with null-only denials', { helper: `async function readVerifiedIdentity() {\n${nullableReaderBody}\n}\n` }],
  ['catch parameter and braced pure null denial', { helper: nullableReader.replace('catch {', 'catch (failure) {').replace('if (authFailure || !account) return null;', 'if (authFailure || !account) {\n      return null;\n    }') }],
  ['actual website identifier and policy spelling', { helper: nullableReader.replaceAll('account', 'user').replaceAll('membership', 'profile').replaceAll('authFailure', 'authError').replaceAll('lookupFailure', 'profileError').replaceAll('can_manage', 'is_admin') }],
  ['arbitrary result identifier with a same-line null exit', { caller: '  const verified = await readVerifiedIdentity();\n  if (!verified) return null;' }],
  ['throwing top-level guard before later storage catch', { helper: 'async function readVerifiedIdentity() {\n  const { data: { user } } = await client.auth.getUser();\n  if (!user) throw new Error("no");\n  return user;\n}\n', caller: '  await readVerifiedIdentity();' }],
  ['comments and literal delimiters do not affect the proof', { helper: nullableReader.replace('await client.auth.getUser()', 'await /* ) } fake() */ client.auth.getUser()').replace('"memberships"', '"fake.auth.getUser() } )"'), caller: nullableBound.replace('if (!principal)', 'if (/* } ) return true; */ !principal)') }],
]) test(`nullable identity proof accepts ${label}`, () => {
  const source = nullableSource(options);
  const result = nullableResult(source);
  assert.equal(result.findings.length, 0, label);
  assert.deepEqual(result.dropped, [{ file: result.finding.location.file, line: result.finding.location.line, helper: 'readVerifiedIdentity' }]);
});

for (const [label, options] of [
  ['catch truthy object', { helper: nullableReader.replace('  } catch {\n    return null;', '  } catch {\n    return {};') }],
  ['catch truthy boolean', { helper: nullableReader.replace('  } catch {\n    return null;', '  } catch {\n    return true;') }],
  ['catch falls through', { helper: nullableReader.replace('  } catch {\n    return null;', '  } catch {\n    recordFailure();') }],
  ['catch bare return', { helper: nullableReader.replace('  } catch {\n    return null;', '  } catch {\n    return;') }],
  ['finally success override', { helper: nullableReader.replace('    return null;\n  }\n}', '    return null;\n  } finally { return {}; }\n}') }],
  ['truthy fallback', { helper: nullableReader.replace('return account;', 'return account || {};') }],
  ['ternary forged identity', { helper: nullableReader.replace('return account;', 'return account ? account : {};') }],
  ['return another identifier', { helper: nullableReader.replace('return account;', 'return membership;') }],
  ['early truthy bypass', { helper: nullableReader.replace('  try {', '  if (bypass) return true;\n  try {') }],
  ['mutable auth binding', { helper: nullableReader.replace('const { data: { user: account }', 'let { data: { user: account }') }],
  ['unawaited primitive', { helper: nullableReader.replace('await client.auth.getUser()', 'client.auth.getUser()') }],
  ['compound primitive result', { helper: nullableReader.replace('await client.auth.getUser()', 'await client.auth.getUser() || forged()') }],
  ['default auth binding', { helper: nullableReader.replace('data: { user: account }', 'data: { user: account = {} }') }],
  ['conditional auth binding', { helper: nullableReader.replace('    const { data:', '    if (enabled) {\n    const { data:').replace('    if (authFailure', '    }\n    if (authFailure') }],
  ['nested callback return', { helper: nullableReader.replace('return account;', 'return (() => account)();') }],
  ['nested helper return', { helper: nullableReader.replace('return account;', 'function forged() { return account; }\n    return forged();') }],
  ['identity reassignment', { helper: nullableReader.replace('    return account;', '    account = {};\n    return account;') }],
  ['identity property mutation', { helper: nullableReader.replace('    return account;', '    account.id = "forged";\n    return account;') }],
  ['identity object reference escape', { helper: nullableReader.replace('.eq("id", account.id)', '.eq("id", account)') }],
  ['identity alias escape', { helper: nullableReader.replace('    return account;', '    const escaped = account;\n    return account;') }],
  ['identity method receiver', { helper: nullableReader.replace('.eq("id", account.id)', '.eq("id", account.forge())') }],
  ['auxiliary getter', { helper: nullableReader.replace('    return account;', '    const forged = { get value() { return account; } };\n    return account;') }],
  ['unsafe compound denial', { helper: nullableReader.replace('authFailure || !account', '!account && bypass') }],
  ['denial callback side effect', { helper: nullableReader.replace('authFailure || !account', 'forge(account) || !account') }],
  ['nested caught denial', { helper: nullableReader.replace('    if (authFailure || !account) return null;', '    try { if (!account) throw new Error("no"); } catch { return {}; }') }],
  ['primitive method replacement', { helper: nullableReader.replace('    const { data:', '    client.auth.getUser = forged;\n    const { data:') }],
  ['locally fabricated primitive receiver', { helper: nullableReader.replace('await createClient()', '{ auth: { getUser: async () => ({ data: { account: {} } }) } }') }],
  ['shadowed primitive function', { helper: 'async function readVerifiedIdentity(currentUser) {\n  try {\n    const account = await currentUser();\n    return account;\n  } catch { return null; }\n}\n' }],
  ['module primitive function impersonation', { prefix: 'function currentUser() {\n  return {};\n}\n', helper: 'async function readVerifiedIdentity() {\n  try {\n    const account = await currentUser();\n    return account;\n  } catch { return null; }\n}\n' }],
  ['ignored nullable result', { caller: '  await readVerifiedIdentity();' }],
  ['unawaited result', { caller: '  const principal = readVerifiedIdentity();\n  if (!principal) return null;' }],
  ['forged result before guard', { caller: '  let principal = await readVerifiedIdentity();\n  principal = {};\n  if (!principal) return null;' }],
  ['mutable result binding', { caller: nullableBound.replace('const principal', 'let principal') }],
  ['conditional helper call', { caller: '  if (enabled) await readVerifiedIdentity();' }],
  ['short-circuit helper call', { caller: '  enabled && await readVerifiedIdentity();' }],
  ['unrelated guard', { caller: nullableBound.replace('if (!principal)', 'if (!other)') }],
  ['positive identity guard', { caller: nullableBound.replace('if (!principal)', 'if (principal)') }],
  ['compound caller guard', { caller: nullableBound.replace('if (!principal)', 'if (!principal && bypass)') }],
  ['nested conditional return in denial', { caller: nullableBound.replace('    return NextResponse', '    if (bypass) return NextResponse') }],
  ['callback return in denial', { caller: nullableBound.replace('    return NextResponse.json({ error: "Forbidden" }, { status: 403 });', '    (() => { return null; })();') }],
  ['inline unawaited check', { caller: nullableInline.replace('!(await readVerifiedIdentity())', '!readVerifiedIdentity()') }],
  ['inline positive check', { caller: nullableInline.replace('!(await readVerifiedIdentity())', '(await readVerifiedIdentity())') }],
  ['inline compound check', { caller: nullableInline.replace('!(await readVerifiedIdentity())', '!(await readVerifiedIdentity()) && bypass') }],
  ['caught auth before write', { caller: '  try {\n' + nullableBound + '\n  } catch { /* continue */ }' }],
  ['caught throwing helper before write', { helper: 'async function readVerifiedIdentity() {\n  const { data: { user } } = await client.auth.getUser();\n  if (!user) throw new Error("no");\n  return user;\n}\n', caller: '  try { await readVerifiedIdentity(); } catch {}' }],
  ['helper parameter impersonation', { signature: 'export async function save(readVerifiedIdentity) {' }],
  ['multiline helper parameter impersonation', { signature: 'export async function save(\n  readVerifiedIdentity: () => unknown\n) {' }],
  ['local helper impersonation', { caller: '  const readVerifiedIdentity = async () => ({});\n' + nullableBound }],
  ['module helper reassignment', { suffix: 'readVerifiedIdentity = async () => ({});\n' }],
  ['logical helper assignment', { suffix: 'readVerifiedIdentity &&= async () => ({});\n' }],
  ['array destructuring helper assignment', { suffix: '[readVerifiedIdentity] = [async () => ({})];\n' }],
  ['object destructuring helper assignment', { suffix: '({ guard: readVerifiedIdentity } = { guard: async () => ({}) });\n' }],
  ['for-of helper assignment', { suffix: 'for (readVerifiedIdentity of [async () => ({})]) {}\n' }],
  ['direct eval helper rebinding', { suffix: 'eval("readVerifiedIdentity = async () => ({})");\n' }],
  ['init closure helper rebinding', { suffix: 'function init() {\n  readVerifiedIdentity ||= async () => ({});\n}\ninit();\n' }],
  ['regex comment camouflage before rebinding', { suffix: 'const pattern = /[/*]/;\nreadVerifiedIdentity = async () => ({});\n' }],
  ['identifier escape rebinding', { suffix: 'readVerifiedIdentit\\u0079 = async () => ({});\n' }],
  ['module reference-count budget', { suffix: 'readVerifiedIdentity();\n'.repeat(8001) }],
  ['duplicate module helper impersonation', { suffix: 'async function readVerifiedIdentity() {\n  return {};\n}\n' }],
  ['wrong Supabase identity field', { helper: nullableReader.replace('user: account', 'account') }],
  ['result guard shadow', { caller: nullableBound.replace('    return NextResponse', '    const principal = {};\n    return NextResponse') }],
  ['declaration-line conditional', { signature: 'export async function save() { if (enabled)' }],
  ['multiline declaration-line conditional', { signature: nullableSignature.replace(') {', ') { if (enabled)') }],
  ['executable default parameter', { signature: 'export async function save(request = admin.from("documents").update({})) {' }],
  ['type braces mistaken for body', { signature: 'export async function save(): { value: string } {' }],
  ['first write precedes guard', { caller: nullableWrite + '\n' + nullableBound }],
  ['denial argument side effect', { caller: nullableBound.replace('{ error: "Forbidden" }', '{ error: forge() }') }],
  ['earlier conditional call is not excused by later guard', { caller: '  if (enabled) await readVerifiedIdentity();\n' + nullableBound }],
  ['hoisted local helper after the write', { storage: nullableStorage + '\n  function readVerifiedIdentity() { return {}; }' }],
  ['regex in proved helper', { helper: nullableReader.replace('    return account;', '    const pattern = /client.auth.getUser()/;\n    return account;') }],
  ['template interpolation in proved helper', { helper: nullableReader.replace('await createClient()', 'await createClient(`${forge()}`)') }],
  ['template interpolation in denial', { caller: nullableBound.replace('"Forbidden"', '`${forge()}`') }],
  ['return ASI in helper', { helper: nullableReader.replace('return account;', 'return /*\n*/ account;') }],
  ['return ASI in caller', { caller: nullableBound.replace('return NextResponse', 'return /*\n*/ NextResponse') }],
  ['unterminated literal', { helper: nullableReader.replace('await createClient()', 'await createClient("unterminated)') }],
  ['oversized helper', { helper: nullableReader.replace('await createClient()', `await createClient("${'x'.repeat(300_001)}")`) }],
  ['deep predicate nesting', { helper: nullableReader.replace('authFailure || !account', '('.repeat(80) + '!account' + ')'.repeat(80)) }],
  ['oversized statement', { helper: nullableReader.replace('await createClient()', 'await client' + '.property'.repeat(1200) + '()') }],
  ['statement-count budget', { helper: nullableReader.replace('    return account;', Array.from({ length: 65 }, (_, index) => `    const value${index} = await readValue();`).join('\n') + '\n    return account;') }],
]) test(`nullable identity proof rejects ${label}`, () => {
  const result = nullableResult(nullableSource(options));
  assert.equal(result.findings.length, 1, label);
  assert.deepEqual(result.dropped, [], label);
});

test('a wrong Supabase response field never gains nullable identity metadata', () => {
  const helper = parseDeclarations(nullableReader.replace('user: account', 'account')).get('readVerifiedIdentity');
  assert.equal(helper.returnsAuthValue, false);
  assert.equal(helper.failsClosed, false);
  assert.deepEqual([...helper.authValues], []);
});

for (const [label, mutation] of [
  ['safe export', ''],
  ['logical assignment', 'readVerifiedIdentity &&= async () => ({});'],
  ['array destructuring', '[readVerifiedIdentity] = [async () => ({})];'],
  ['object destructuring', '({ guard: readVerifiedIdentity } = { guard: async () => ({}) });'],
  ['for-of assignment', 'for (readVerifiedIdentity of [async () => ({})]) {}'],
  ['dynamic eval', 'eval("readVerifiedIdentity = async () => ({})");'],
  ['init closure assignment', 'function init() {\n  readVerifiedIdentity = async () => ({});\n}\ninit();'],
  ['raw regex comment camouflage', 'const pattern = /[/*]/;\nreadVerifiedIdentity = async () => ({});'],
]) test(`imported nullable identity binding proof: ${label}`, () => {
  const helper = `export ${nullableReader}${mutation}\n`;
  const source = nullableSource({ helper: '', prefix: 'import { readVerifiedIdentity } from "../../../src/lib/identity";\n' });
  const repo = repoWith({ 'src/lib/identity.ts': helper, 'app/api/documents/route.ts': source });
  const found = discoverAuthHelpers(repo);
  const result = dropLocalAuthWrites([nullableFinding(source)], repo, found.authRpcs, found.helpers);
  const metadata = parseDeclarations(helper).get('readVerifiedIdentity');
  assert.equal(metadata.returnsAuthValue, mutation === '', label);
  assert.equal(metadata.failsClosed, false, label);
  assert.equal(result.findings.length, mutation === '' ? 0 : 1, label);
  if (mutation) {
    assert.deepEqual(result.dropped, [], label);
    const diagnostic = found.helpers.find((entry) => entry.name === 'readVerifiedIdentity');
    assert.ok(!diagnostic?.returnsAuthValue && !diagnostic?.failsClosed, label);
  }
});
