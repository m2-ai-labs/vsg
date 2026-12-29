// wrangler-secrets: secrets in Cloudflare Workers configuration. Behavior spec: docs/checks/wrangler-secrets.md.
// Values are read to classify them. No value, and no part of one, ever reaches a finding, a reason or the evidence.
import { classifyValue } from '../_lib/key-shapes.mjs';
import { git } from '../_lib/secrets.mjs';
import { supabasePublicKeyKind } from '../_lib/secrets.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';
import { parseJsonc } from '../agent-surface/patterns.mjs';
import { repositoryView } from '../secret-keys/ignore.mjs';
import { parseToml } from './toml.mjs';

export const id = 'wrangler-secrets';
export const title = 'Secrets placed in Cloudflare Workers configuration';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 300;

const CONFIG = /^wrangler\.(?:toml|jsonc?)$/;
const DEV_VARS = /^\.dev\.vars(?:\.[A-Za-z0-9_-]+)?$/;
const EXAMPLE = /\.(?:example|sample|template)$/i;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const dirOf = (f) => f.slice(0, f.lastIndexOf('/') + 1);

/** Configuration files at the project root or next to a package.json. */
function configFiles(files) {
  const homes = new Set(['', ...files.filter((f) => base(f) === 'package.json').map(dirOf)]);
  return files.filter((f) => CONFIG.test(base(f)) && homes.has(dirOf(f))).sort();
}

export function applies(ctx) {
  return configFiles(projectFiles(ctx)).length ? true : { applies: false, reason: 'No Cloudflare Workers configuration (wrangler.toml, wrangler.json or wrangler.jsonc) was found.' };
}

// ---- names and values ----
const SECRET_NAME = /SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|(?:^|_)PASS$|TOKEN|KEY|AUTH|CREDENTIAL/i;
// Google keys of this form are public in a browser app (maps, Firebase) and private for Gemini
const GEMINI = /GEMINI|GENERATIVE|GENAI/i;
const GOOGLE_KEY = /^AIza[0-9A-Za-z_-]{30,}$/;
const PUBLIC_NAME = /PUBLIC|PUBLISHABLE|ANON_?KEY|SITE_?KEY|CLIENT_ID/i;
const PUBLIC_VALUE = /^(?:pk_(?:live|test)_|pk\.|phc_|AIza|https?:\/\/|wss?:\/\/)/;
const PLACEHOLDER = /^[x*.-]+$|^[<[{$%]|your|placeholder|change[-_]?me|replace[-_]?(?:me|with)|\.\.\.|example|dummy|fake|redacted/i;
const OPAQUE_MIN = 12;

const entropy = (s) => {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  return -[...counts.values()].reduce((h, n) => h + (n / s.length) * Math.log2(n / s.length), 0);
};

/** A long value that looks generated and is not a known public or placeholder form. */
export const isOpaque = (v) => v.length >= OPAQUE_MIN && !/\s/.test(v) && !PUBLIC_VALUE.test(v) && !PLACEHOLDER.test(v)
  && !/^[a-z][a-z0-9+.-]*:\/\//i.test(v) // any URL: one with a real password on another machine is already a finding
  && !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(v) && !/^[a-z]+(?:[-_.][a-z]+)*$/i.test(v) && !/^\d+(?:\.\d+)?$/.test(v)
  && !supabasePublicKeyKind(v) && entropy(v) >= 3;

/**
 * True when a value is positively not a secret: empty, a written placeholder, a switch, a number, plain words, a domain, an address
 * with no login, or a key that is public by design. Anything else is not judged safe, whatever its name.
 */
function isHarmless(name, value) {
  const v = value.trim();
  if (!v || /^<[^<>]*>$|^\$\{[^{}]*\}$|^[x*.-]+$|^(?:your|change[-_]?me|replace[-_]?(?:me|with)|placeholder)[\w -]*$/i.test(v)) return true;
  if (/^(?:true|false|null|-?\d+(?:\.\d+)?)$/i.test(v) || supabasePublicKeyKind(v)) return true;
  if (GOOGLE_KEY.test(v) && GEMINI.test(name)) return false;
  if (/^(?:pk_(?:live|test)_|pk\.|phc_|AIza)[\w.-]*$/.test(v)) return true;
  if (/^[a-z][a-z0-9+.-]*:\/\/[^\s@"'{}]*$/i.test(v)) return !/[?&](?:token|key|secret|sig|signature|auth|password|passwd|pwd|apikey|api_key|access_token)=|\/webhooks?\//i.test(v);
  return /^[a-z]+(?:[-_. ][a-z0-9]{1,4}|[-_. ][a-z]+)*$/i.test(v) || /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(v);
}

// ---- words about a name from the project ----
// Only letters, digits and underscores go into a command or a sentence. Anything else is described, never pasted: a hostile
// repository could otherwise plant a shell command in the fix text.
const PLAIN_NAME = /^[A-Za-z0-9_]+$/;
const PLAIN_PATH = /^[A-Za-z0-9_./-]+$/;
const named = (v) => (PLAIN_NAME.test(v.name) ? v.name : `the variable on line ${v.line} (its name has unusual characters)`);
const fileWords = (file) => (PLAIN_PATH.test(file) ? file : 'the file (its path has unusual characters)');

// ---- configuration files ----
/** Every string inside a var's value (a JSON var may be an object). */
function strings(value, out = [], depth = 0) {
  if (typeof value === 'string') out.push(value);
  else if (value && typeof value === 'object' && depth < 6) for (const v of Object.values(value)) strings(v, out, depth + 1);
  return out;
}
const isTable = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** The line of a var in a JSON file: the first quoted name after the keys that lead to it. */
function jsonLine(text, path) {
  let at = 0;
  for (const part of path) {
    const next = text.indexOf(JSON.stringify(part), at);
    if (next < 0) break;
    at = next;
  }
  return text.slice(0, at).split('\n').length;
}

/** { vars: [{ env, name, value, line }], broken } for one configuration file. */
function readConfig(file, text) {
  let data;
  let lineOf;
  let broken = false;
  if (file.endsWith('.toml')) {
    const parsed = parseToml(text);
    data = parsed.data;
    broken = parsed.errors > 0;
    lineOf = (path) => {
      // an inline table records the path of each of its keys; fall back to the nearest recorded parent
      for (let n = path.length; n > 0; n--) {
        const line = parsed.lines.get(path.slice(0, n).join('\u0000'));
        if (line) return line;
      }
      return 1;
    };
  } else {
    data = parseJsonc(text);
    broken = data === undefined;
    lineOf = (path) => jsonLine(text, path);
  }
  const vars = [];
  const add = (env, table, path) => {
    if (!isTable(table)) return;
    for (const name of Object.keys(table)) vars.push({ env, name, value: table[name], line: lineOf([...path, name]) });
  };
  add('top', data?.vars, ['vars']);
  if (isTable(data?.env)) for (const env of Object.keys(data.env).sort()) add(env, data.env[env]?.vars, ['env', env, 'vars']);
  return { vars, broken };
}

// ---- findings ----
const ROTATE = 'Create a new key at the provider and revoke this one';
function putWords(name, env) {
  if (!PLAIN_NAME.test(name)) return 'the "wrangler secret put" command, under a name made of letters, digits and underscores';
  if (env === 'top') return `"wrangler secret put ${name}"`;
  return PLAIN_NAME.test(env) ? `"wrangler secret put ${name} --env ${env}"` : `"wrangler secret put ${name}", adding --env with the name of that environment`;
}
const section = (env) => (env === 'top' ? 'vars' : PLAIN_NAME.test(env) ? `env.${env}.vars` : 'the vars of one environment');

function varFinding(file, v, kind) {
  return {
    category: 'secret', severity: 'critical', confidence: 'high', tool: 'vsg', ruleId: 'wrangler-secret-in-vars',
    location: { file, line: v.line },
    title: `${named(v)} in ${file} holds ${kind.label} in plain text`,
    description: `Values under ${section(v.env)} are plain text: they are committed with your code and shown in the Cloudflare dashboard. VSG recognized this one as ${kind.label}. The value is not shown here.`,
    impact: 'Anyone who can see the code or the dashboard can copy this value and use it as if they were you, to read or change data or to spend money on your account.',
    evidence: `${file} line ${v.line}, ${section(v.env)}, ${named(v)} (${kind.label})`,
    fix: `${ROTATE}. Then remove ${named(v)} from ${fileWords(file)}, store the new value with ${putWords(v.name, v.env)}, and for local development put it in a .dev.vars file that git ignores.`,
    verify: `Confirm the old key is revoked and ${named(v)} is no longer in ${fileWords(file)}. Then run VSG again. A comparison with the earlier run cannot confirm a revoked key, so it says "cannot verify".`,
    cwe: 'CWE-798', refs: [],
  };
}

function varUnverified(file, v, why) {
  return {
    category: 'secret', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'wrangler-vars-unverified',
    location: { file, line: v.line },
    title: `Could not verify: whether ${named(v)} in ${file} is a secret`,
    description: `${why ?? 'The name suggests a key or password, and the value is a long generated-looking string of no provider VSG knows.'} Values under ${section(v.env)} are plain text and committed with your code. The value is not shown here.`,
    impact: 'If it is private, anyone who can see the code or the Cloudflare dashboard can use it.',
    evidence: `${file} line ${v.line}, ${section(v.env)}, ${named(v)}`,
    fix: `Look up what ${named(v)} is. If it is private, create a new key at the provider and revoke this one, then remove it from ${fileWords(file)} and store the new value with ${putWords(v.name, v.env)}. If it is public by design, keep it.`,
    verify: 'Check the documentation for this value. If you moved it, run VSG again and confirm this item is gone.',
    refs: [],
  };
}

/** NAME=value lines of a .dev.vars file. */
function devVars(text) {
  return text.split(/\r?\n/).flatMap((row, i) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$/.exec(row);
    if (!m) return [];
    const quoted = /^(["'`])(.*?)\1/.exec(m[2]);
    return [{ name: m[1], value: quoted ? quoted[2] : m[2].replace(/\s+#.*$/, '').trim(), line: i + 1 }];
  });
}

function committedFinding(file, hits, tracked) {
  const first = hits[0];
  const example = EXAMPLE.test(file);
  const out = PLAIN_PATH.test(file);
  return {
    category: 'secret', severity: 'critical', confidence: 'high', tool: 'vsg', ruleId: 'wrangler-dev-vars-committed',
    location: { file, line: first.line },
    title: tracked ? `${file} with real secrets is in git` : `${file} holds real secrets and nothing keeps it out of git`,
    description: `${example ? 'This example file is shared with the code and is meant to hold made-up stand-ins only.' : 'This file is meant to stay on your machine.'} It holds ${hits.length === 1 ? 'a private value' : `${hits.length} private values`} (${[...new Set(hits.map((h) => h.kind.label))].join(', ')}). No value is shown here.`,
    impact: 'Anyone who can see the code, now or later, can use these keys. A committed file stays in history even after it is deleted.',
    evidence: `${file}, names ${hits.slice(0, 10).map((h) => h.name).join(', ')}`,
    fix: example ? `${ROTATE}, for every private value in the file. Then replace each value in ${fileWords(file)} with an obvious stand-in such as "your-key-here". Changing the file does not remove the old values from git history.`
      : `${ROTATE}, for every private value in the file. Then add ${fileWords(file)} to .gitignore${tracked ? `, run ${out ? `"git rm --cached ${file}"` : 'git rm --cached on it'}` : ''}, and set the deployed values with "wrangler secret put".`,
    verify: `Confirm the old keys are revoked${tracked && !example ? ` and ${out ? `"git ls-files ${file}"` : 'git ls-files on it'} prints nothing` : ''}. Then run VSG again.`,
    cwe: 'CWE-798', refs: [],
  };
}

function devVarsUnverified(file, first) {
  return {
    category: 'secret', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'wrangler-vars-unverified',
    location: { file, line: first.line },
    title: `Could not verify: whether the committed ${file} holds secrets`,
    description: 'This file is meant to stay on your machine, but it goes into git. Its long values match no provider VSG knows, so VSG cannot tell whether they are secrets. No value is shown here.',
    impact: 'If any of them is private, anyone who can see the code can use it.',
    evidence: `${file} line ${first.line}, ${first.name}`,
    fix: `Look at each value. For each private one, create a new key at the provider and revoke this one. Then add ${fileWords(file)} to .gitignore and remove it from git with git rm --cached.`,
    verify: 'Confirm git no longer lists the file, then run VSG again.',
    refs: [],
  };
}

/** A value of the kinds secret-keys leaves to this check, and every other recognizable one. */
const privateIn = (values) => values.map((x) => classifyValue(x)).find(Boolean);

/** An AWS key id alone unlocks nothing; with its secret beside it, it does. */
const awsSecretAmong = (values) => values.some((x) => /^[A-Za-z0-9/+]{40}$/.test(x.trim()) && /[a-z]/.test(x) && /[A-Z]/.test(x));

/** Whether any commit holds the file (git only). */
async function everCommitted(ctx, file) {
  const log = await git(ctx, ['log', '--all', '--max-count=1', '--format=%H', '--', `:(literal)${file}`]);
  return log.status !== 'ran' || log.exitCode !== 0 ? log.exitCode !== 128 : !!log.stdout.trim();
}

/** Whether an earlier commit of a configuration file held a recognizable key: true, false, or true when git could not say. */
async function historyHeldKey(ctx, file) {
  const log = await git(ctx, ['log', '--all', '--max-count=500', '-p', '--unified=0', '--no-ext-diff', '--no-textconv', '--no-color', '--format=%H', '--', `:(literal)${file}`], { maxOutputBytes: 8 * 1024 * 1024 });
  if (log.status !== 'ran') return true;
  if (log.exitCode !== 0) return false; // no commits yet
  return !!log.truncated || log.stdout.split('\n').some((row) => /^[+-](?![+-]{2})/.test(row) && classifyValue(row.slice(1)) !== null);
}

export async function run(ctx) {
  const reader = { repo: ctx.repo, nestedRepos: ctx.nestedRepos, runProcess: ctx.runProcess };
  const files = projectFiles(reader);
  const findings = [];
  const subjects = [];
  const unread = [];
  const add = (finding, subject) => findings.push({ ...finding, subject, key: `${finding.ruleId}:${subject}` });

  const configs = configFiles(files);
  const view = await repositoryView(reader, files);
  for (const file of configs) {
    const text = readText(reader, file);
    if (text === null) { unread.push(file); continue; }
    const { vars, broken } = readConfig(file, text);
    if (broken) unread.push(file);
    let held;
    const everyValue = vars.flatMap((v) => strings(v.value));
    for (const v of vars) {
      const subject = `var:${file}#${v.env}/${v.name}`;
      const values = strings(v.value);
      const kind = privateIn(values);
      const loneAws = kind?.kind === 'aws-access-key-id' && !awsSecretAmong(everyValue);
      const sure = !!kind && !loneAws;
      const gemini = !kind && GEMINI.test(v.name) && values.some((x) => GOOGLE_KEY.test(x.trim()));
      const unsure = !sure && (loneAws || gemini || (SECRET_NAME.test(v.name) && !PUBLIC_NAME.test(v.name) && values.some((x) => isOpaque(x.trim()))));
      if (sure) add(varFinding(file, v, kind), subject);
      else if (unsure) add(varUnverified(file, v, loneAws ? 'This is an AWS access key ID, and VSG found no secret key beside it: the ID alone cannot be used.'
        : gemini ? 'This is a Google key under a Gemini name. A key of this form is public for Google Maps or Firebase, and private for Gemini.' : undefined), subject);
      // "safe" is a positive judgment: every part is harmless, and no earlier commit of this file held a key
      let state = sure ? 'vulnerable' : 'unverified';
      if (!sure && !unsure && !broken && values.every((x) => isHarmless(v.name, x))) {
        held ??= view.git ? await historyHeldKey(reader, file) : false;
        if (!held) state = 'safe';
      }
      subjects.push({ id: subject, file, state });
    }
  }

  const candidates = files.filter((f) => DEV_VARS.test(base(f))).sort();
  if (candidates.length) {
    for (const file of candidates) {
      // inside git the question is whether it is committed; without git, whether .gitignore would keep it out
      const exposed = view.git ? view.tracked.has(file) : view.reaches(file);
      const subject = `file:${file}`;
      // Out of git, and never in it: that is safe. Anything that was committed stays in history, so it is not called safe again.
      const committed = view.git && await everCommitted(reader, file);
      const example = EXAMPLE.test(file);
      let state = committed || (view.git && view.reaches(file)) ? 'unverified' : 'safe';
      if (exposed) {
        const text = readText(reader, file);
        if (text === null) { unread.push(file); continue; }
        const entries = devVars(text);
        const all = entries.map((e) => e.value);
        const hits = entries.map((e) => ({ ...e, kind: classifyValue(e.value) }))
          .filter((e) => e.kind && (e.kind.kind !== 'aws-access-key-id' || awsSecretAmong(all)));
        // an example file is meant to hold stand-ins, so only what is recognizably a key counts there
        const opaque = example ? undefined : entries.find((e) => !PUBLIC_NAME.test(e.name) && isOpaque(e.value));
        state = !committed && entries.every((e) => isHarmless(e.name, e.value)) ? 'safe' : 'unverified';
        if (hits.length) { add(committedFinding(file, hits, view.git), subject); state = 'vulnerable'; }
        else if (opaque) { add(devVarsUnverified(file, opaque), subject); state = 'unverified'; }
      }
      subjects.push({ id: subject, file, state });
    }
  }

  return {
    status: 'ran',
    degraded: unread.length > 0, reason: unread.length ? `degraded: ${unread.length} file(s) could not be read completely, for example ${unread.slice(0, 3).join(', ')}` : '',
    findings,
    subjects,
    evidence: { configFiles: configs, devVarsFiles: candidates, unreadFiles: unread },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
