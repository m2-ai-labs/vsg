// Environment exposure: private values behind a browser-visible variable, and committed .env files.
// Behavior spec: docs/checks/env-exposure.md. Reports names, places and kinds only. A value is classified as soon as it is read and
// is not kept: nothing after collect() holds one.
import fs from 'node:fs';
import path from 'node:path';
import { readText } from '../_lib/source.mjs';
import { CODE_FILE } from '../_lib/js-ast.mjs';
import { attributeSecrets, codeUses, configKind, configPassthrough, dataDefinitions, dockerDefinitions, envReferences, lineValues, parseEnvFile,
  publicReferences, vitePrefixes } from './uses.mjs';
import { classifyValue, isPublicEnvName, judge, looksLikeRealSecret, nameClass, namesASecret, PUBLIC_PREFIXES, realInExample } from './values.mjs';
import { envFileFinding, everythingFinding, exampleFinding, exampleUnsureFinding, publicFinding, secretFinding, servedFolder, spreadFinding, unverifiedFinding } from './findings.mjs';

export { envExampleNames, envReferences } from './uses.mjs';
export { isPublicEnvName, isSecretPublicName, privateKind, publicByDesign } from './values.mjs';

const TEXT_FILE = /(\.(?:[cm]?[jt]sx?|vue|svelte|astro|html|json|ya?ml|toml|sh)|\.env[^/]*)$/i;
const DATA_FILE = /(\.(?:json|ya?ml|toml|sh)|\.env[^/]*)$/i;
const SKIP_FILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$|\.min\.[cm]?js$|^\.vsg\//;
const EXAMPLE = /\.(?:example|sample|template|dist)$/i;
const DOCKERFILE = /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.[\w-]+)?$|\.dockerfile$/i;
// every name an environment file goes by, wider than isEnvFile (which the inventory shares): prod.env, env.production, .envrc
const ENV_LIKE = /^(?:\.env(?:\..+)?|\.envrc|.+\.env(?:\.(?:example|sample|template|dist))?|env\.(?:local|production|prod|development|dev|staging|test|example|sample|template)(?:\.local|\.example)?)$/i;

const base = (f) => f.slice(f.lastIndexOf('/') + 1);
export const isEnvFile = (f) => /^\.env(\..+)?$/.test(base(f));
/** True for .env.example, .env.sample and similar files, which hold names and placeholders. */
export const isEnvExample = (f) => EXAMPLE.test(f) && (isEnvFile(f) || /\.env\.(?:example|sample|template|dist)$/i.test(base(f)));
export const isEnvLike = (f) => ENV_LIKE.test(base(f));

/**
 * Environment files at the project root and next to each package.json, read from the folder itself so that files git ignores
 * (usually the ones holding the real values) are included. Links are not followed.
 */
function localEnvFiles(ctx, files, unread) {
  const homes = ['', ...files.filter((f) => base(f) === 'package.json').map((f) => f.slice(0, -'package.json'.length))];
  // the served folders too: a file there reaches visitors whether or not git ignores it
  const folders = new Set(homes.flatMap((home) => [home, `${home}public/`, `${home}static/`]));
  const out = [];
  for (const folder of [...folders].sort()) {
    let entries;
    try { entries = fs.readdirSync(path.join(ctx.repo, folder), { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (!isEnvLike(entry.name)) continue;
      if (entry.isFile()) out.push(folder + entry.name);
      else if (entry.isSymbolicLink()) unread.push(folder + entry.name);
    }
  }
  return out;
}

const SERVER_PLACE = /(?:^|\/)(?:api|server|functions|scripts|actions|workers?)\/|(?:^|\/)(?:middleware|route)\.[cm]?[jt]s$|\.server\.[cm]?[jt]sx?$|(?:^|\/)\+(?:page|layout)\.server\./i;
const BROWSER_PLACE = /(?:^|\/)(?:components|hooks|composables)\/|\.(?:vue|svelte)$/i;
/** Where a code file runs, as far as its place and its first lines say: 'browser', 'server' or 'unknown'. */
function sideOf(file, text) {
  if (/^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*['"]use client['"]/.test(text)) return 'browser';
  if (SERVER_PLACE.test(file) || /^\s*['"]use server['"]/.test(text)) return 'server';
  return BROWSER_PLACE.test(file) ? 'browser' : 'unknown';
}

const folderOf = (file) => file.slice(0, file.lastIndexOf('/') + 1);

/** What an environment file holds that matters when the file is shared: recognizable keys, and values under secret names. */
export function secretsOfFile(file, rows) {
  const example = EXAMPLE.test(file);
  const secrets = [];
  const unsure = [];
  for (const row of rows) {
    const value = classifyValue(row.value);
    if (example) {
      if (value.type === 'private' && realInExample(row.value)) secrets.push({ name: row.name, line: row.line, kind: value.kind });
      else if (value.type === 'opaque' && row.value.length >= 24 && /\d/.test(row.value) && !/\s/.test(row.value)
        && namesASecret(row.name, row.value) && looksLikeRealSecret(row.value)) unsure.push({ name: row.name, line: row.line });
    } else if (value.type === 'private') secrets.push({ name: row.name, line: row.line, kind: value.kind });
    else if (namesASecret(row.name, row.value) && looksLikeRealSecret(row.value)) {
      secrets.push({ name: row.name, line: row.line, kind: 'a value under a name that holds a secret', byName: true });
    }
  }
  return { secrets, unsure };
}

/** Reads every file once. Returns { variables, envFiles (file -> what it holds), serverNames, passedOn }. */
function collect(ctx, files, unread) {
  const uses = new Map(); // name -> [{ file, line, value: classification }]
  const serverValues = new Map(); // unprefixed name -> the same, for what a config file passes on
  const passed = []; // entries a build config copies into the app
  const envFiles = new Map();
  const serverNames = new Map(); // unprefixed name -> a file that reads or defines it
  const passedOn = new Set(); // private names handed to a component as an attribute
  const references = []; // public names filled from another variable
  const prefixes = []; // Vite envPrefix settings
  const rawRows = new Map(); // folder -> name -> value text, only to follow references; dropped on return
  const add = (map, name, hit) => { if (!map.has(name)) map.set(name, []); map.get(name).push(hit); };
  const serverName = (name, file) => { if (!isPublicEnvName(name) && !serverNames.has(name)) serverNames.set(name, file); };
  const use = (file, { name, line, value }, side) => { if (isPublicEnvName(name)) add(uses, name, { file, line, value: classifyValue(value), ...(side ? { side } : {}) }); else serverName(name, file); };

  const all = [...new Set([...files, ...localEnvFiles(ctx, files, unread)])].sort();
  for (const file of all) {
    const envLike = isEnvLike(file);
    const docker = DOCKERFILE.test(file);
    if ((!TEXT_FILE.test(file) && !envLike && !docker) || SKIP_FILE.test(file)) continue;
    const text = readText(ctx, file);
    if (text === null) { unread.push(file); continue; }
    if (envLike || docker) for (const ref of publicReferences(text)) references.push({ ...ref, file });
    if (envLike) {
      const rows = parseEnvFile(text);
      const folder = folderOf(file);
      if (!rawRows.has(folder)) rawRows.set(folder, new Map());
      for (const row of rows) {
        const value = classifyValue(row.value);
        if (value.type !== 'none' || !rawRows.get(folder).has(row.name)) rawRows.get(folder).set(row.name, row.value);
        serverName(row.name, file);
        add(isPublicEnvName(row.name) ? uses : serverValues, row.name, { file, line: row.line, value });
      }
      const open = rows.some((row) => !HARMLESS_VALUES.has(classifyValue(row.value).type));
      envFiles.set(file, { ...secretsOfFile(file, rows), open });
      continue;
    }
    if (configKind(file)) for (const entry of configPassthrough(text, file)) passed.push({ ...entry, file, value: classifyValue(entry.value) });
    for (const entry of vitePrefixes(text, file)) prefixes.push({ ...entry, file });

    let found;
    if (docker) found = dockerDefinitions(text);
    else if (CODE_FILE.test(file)) {
      found = codeUses(text, file) ?? envReferences(text);
      for (const name of attributeSecrets(text, file)) passedOn.add(name);
    } else if (DATA_FILE.test(file)) {
      found = [...envReferences(text), ...dataDefinitions(text)];
      references.push(...publicReferences(text).map((ref) => ({ ...ref, file })));
    } else {
      found = envReferences(text);
      for (const m of text.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"]\$env\/static\/public['"]/g)) {
        const line = text.slice(0, m.index).split('\n').length;
        for (const part of m[1].split(',')) found.push({ name: part.trim().split(/\s+/)[0], line });
      }
      if (/from\s*['"]\$env\/dynamic\/public['"]/.test(text)) {
        for (const m of text.matchAll(/\benv\.(PUBLIC_\w+)/g)) found.push({ name: m[1], line: text.slice(0, m.index).split('\n').length });
      }
    }
    const side = !docker && /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i.test(file) && !configKind(file) ? sideOf(file, text) : '';
    for (const hit of found) use(file, hit, side);
    // A private value written next to a public name counts wherever it is, even in a comment: it is in the file either way.
    for (const hit of lineValues(text)) {
      if (classifyValue(hit.value).type === 'private' && !found.some((f) => f.name === hit.name && f.line === hit.line && f.value === hit.value)) use(file, hit);
    }
  }

  // names a changed envPrefix makes public
  for (const { prefix, line, file } of prefixes) {
    for (const [name, at] of serverNames) {
      if (name.startsWith(prefix) && at.startsWith(folderOf(file))) passed.push({ exposedAs: name, from: name, file, line, value: classifyValue(''), how: 'envPrefix in' });
    }
  }
  // NEXT_PUBLIC_X=${SERVER_NAME}: the public name gets that variable's value, and is judged by both names
  const aliases = new Map();
  for (const { name, from, line, file } of references) {
    if (!aliases.has(name)) aliases.set(name, new Set());
    aliases.get(name).add(from);
    const value = rawRows.get(folderOf(file))?.get(from) ?? rawRows.get('')?.get(from);
    add(uses, name, { file, line, value: classifyValue(value ?? '') });
  }
  return { variables: variablesOf(uses, serverValues, passed, aliases), envFiles, serverNames, passedOn };
}

/** One record per variable name: { name, names, hits, config, kind } with hits in path and line order. */
function variablesOf(uses, serverValues, passed, aliases) {
  const variables = new Map();
  const of = (name) => {
    if (!variables.has(name)) variables.set(name, { name, names: new Set([name]), hits: [], config: null });
    return variables.get(name);
  };
  for (const [name, hits] of uses) {
    const variable = of(name);
    variable.hits.push(...hits);
    for (const from of aliases.get(name) ?? []) variable.names.add(from);
  }
  for (const entry of passed) {
    const variable = of(entry.from ?? entry.exposedAs);
    const spot = { file: entry.file, line: entry.line };
    variable.config ??= { ...spot, how: entry.how };
    variable.kind ??= entry.kind;
    variable.names.add(entry.exposedAs);
    variable.hits.push({ ...spot, value: entry.value }, ...(serverValues.get(variable.name) ?? []));
  }
  return [...variables.values()]
    .map((v) => ({ ...v, names: [...v.names], hits: v.hits.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line)) }))
    .sort((a, b) => (a.name < b.name ? -1 : 1));
}

const HARMLESS_TYPES = new Set(['public', 'flag', 'number', 'url', 'path']);
const HARMLESS_VALUES = new Set([...HARMLESS_TYPES, 'none']);
/** True when this public variable certainly carries nothing private. */
function explained(variable, judgement) {
  if (judgement.outcome !== 'safe') return false;
  if (judgement.kind) return true;
  const given = variable.hits.map((h) => h.value).filter((v) => v.type !== 'none');
  if (!given.every((v) => HARMLESS_TYPES.has(v.type))) return false;
  return given.length > 0 || /(?:^|_)(?:URL|URI|ID|PATH|MODE|NAME|ENABLED|HOST)$/i.test(variable.name);
}

/**
 * The usual fix is to drop the public prefix. When a private variable of the same name exists and no public variable could be
 * carrying its value, the old public name is judged safe, so a retest can say "fixed". Otherwise the old name is simply gone,
 * which a retest reports as "cannot verify": the value may be public under another name.
 */
function movedToPrivate(variables, serverNames, passedOn) {
  const present = new Set(variables.flatMap((v) => v.names));
  const out = [];
  for (const [name, file] of [...serverNames].sort()) {
    if (nameClass(name) === 'plain' || passedOn.has(name)) continue;
    for (const prefix of PUBLIC_PREFIXES) {
      const old = `${prefix}_${name}`;
      if (!present.has(old)) out.push({ id: `env:${old}`, file, state: 'safe' });
    }
  }
  return out;
}

/**
 * ctx: { repo }; files: relative posix paths git has or would take; tracked: Set of committed paths, or null when there is no git view.
 * history: Map of environment file -> secrets an earlier commit holds. Returns { findings, subjects }.
 * Files that could not be read are added to `unread`.
 */
export function examine(ctx, files, tracked, unread = [], history = new Map()) {
  const { variables, envFiles, serverNames, passedOn } = collect(ctx, files, unread);
  const findings = [];
  const subjects = [];
  const listedFiles = new Set(files);
  let suspects = unread.length > 0 || passedOn.size > 0;

  for (const file of [...new Set([...envFiles.keys(), ...history.keys()])].sort()) {
    const { secrets, unsure } = envFiles.get(file) ?? { secrets: [], unsure: [] };
    // "safe" for a file that is shared needs every value in it to be positively harmless
    let state = listedFiles.has(file) && envFiles.get(file)?.open ? 'unverified' : 'safe';
    const served = envFiles.has(file) && servedFolder(file) !== '';
    if ((listedFiles.has(file) || served) && !EXAMPLE.test(file)) {
      // a file only the served folder makes public is not committed
      const finding = envFileFinding(file, listedFiles.has(file) ? (tracked ? tracked.has(file) : null) : false, secrets);
      findings.push(finding);
      state = finding.category === 'secret' ? 'vulnerable' : 'unverified';
    } else if (listedFiles.has(file) && secrets.length) {
      findings.push(exampleFinding(file, secrets));
      state = 'vulnerable';
    } else if (listedFiles.has(file) && unsure.length) {
      findings.push(exampleUnsureFinding(file, unsure));
      state = 'unverified';
    }
    // no longer shared now, but an earlier commit still holds it
    const old = history.get(file);
    if (old && state !== 'vulnerable' && !(tracked?.has(file) && state === 'unverified')) {
      findings.push(old.finding);
      state = 'unverified';
    }
    if (state === 'vulnerable') suspects = true;
    subjects.push({ id: `file:${file}`, file, state });
  }

  for (const variable of variables) {
    const judgement = variable.kind === 'all' ? { outcome: 'vulnerable' } : variable.kind === 'spread' ? { outcome: 'unverified' }
      : judge(variable.names, variable.hits.map((h) => h.value));
    if (variable.kind === 'all') findings.push(everythingFinding(variable));
    else if (variable.kind === 'spread') findings.push(spreadFinding(variable));
    else if (judgement.outcome === 'vulnerable') findings.push(secretFinding(variable, judgement));
    else if (judgement.outcome === 'unverified') findings.push(unverifiedFinding(variable));
    else if (judgement.kind && /TOKEN/i.test(variable.name) && !/PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY/i.test(variable.name)) findings.push(publicFinding(variable, judgement.kind));
    if (!explained(variable, judgement)) suspects = true;
    // no private value is not yet "safe": the values must also be ones VSG can tell are harmless
    const state = judgement.outcome === 'safe' && !explained(variable, judgement) ? 'unverified' : judgement.outcome;
    subjects.push({ id: `env:${variable.name}`, file: (variable.config ?? variable.hits[0]).file, state });
  }
  if (!suspects) subjects.push(...movedToPrivate(variables, serverNames, passedOn));
  return { findings, subjects };
}

/** The findings alone. */
export const envExposure = (ctx, files, tracked, unread = []) => examine(ctx, files, tracked, unread).findings;
