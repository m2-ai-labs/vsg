// Small helpers shared by the nosql-where and xml-entities checks.
import path from 'node:path';
import { calleeName, isFunction } from '../_lib/js-ast.mjs';
import { noteNotLookedAt, projectFiles, readText } from '../_lib/source.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';

export const CODE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const SKIP = /\.min\.[cm]?js$/i;

/** Text taken from the project, made safe to put into a finding: one line, no control or direction characters, bounded length. */
export const safeText = (value, max = 240) => String(value)
  .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g, '?')
  .replace(/\u2014/g, '-')
  .slice(0, max);

/** Every code file of the project that is not a test, in a stable order, with its text (null when it could not be read). */
export function* codeFiles(ctx) {
  for (const file of [...projectFiles(ctx)].sort()) {
    if (!CODE.test(file) || isTestPath(file) || isDeclarationFile(file) || SKIP.test(file)) continue;
    yield { file, text: readText(ctx, file) };
  }
}

/**
 * Files left out although they may matter: [{ file, why }] for those whose text matches `relevant`. Each is also listed under
 * "Not looked at". These are minified files, .astro pages (their server code is not read) and files that are tests by their name
 * or folder but that the app's own code loads.
 */
export function skippedCode(ctx, files, relevant) {
  const all = projectFiles(ctx);
  const out = new Map();
  const add = (file, why) => {
    if (out.has(file) || !relevant.test(readText(ctx, file) ?? '')) return;
    out.set(file, why);
    noteNotLookedAt(ctx, file, why);
  };
  for (const file of all) {
    if (isTestPath(file)) continue;
    if (SKIP.test(file)) add(file, 'is a minified file, which VSG does not read');
    else if (/\.astro$/i.test(file)) add(file, 'is an Astro page, and VSG does not read the server code in .astro files');
  }
  const known = new Set(all);
  for (const { file, text } of files) {
    for (const [, source] of (text ?? '').matchAll(/(?:\bfrom|\brequire\s*\(|\bimport\s*\(|^\s*import)\s*['"](\.[^'"]*)['"]/gm)) {
      const base = path.posix.join(path.posix.dirname(file), source);
      const hit = ['', '.js', '.ts', '.mjs', '.cjs', '.tsx', '.jsx', '/index.js', '/index.ts'].map((e) => base + e).find((f) => known.has(f) && CODE.test(f));
      if (hit && isTestPath(hit)) add(hit, `is named or placed like a test file, so VSG did not judge it, but ${safeText(file)} loads it`);
    }
  }
  return [...out].sort(([a], [b]) => (a < b ? -1 : 1)).map(([file, why]) => ({ file, why }));
}

/** Declared dependency names of every package.json. */
export function dependencies(ctx) {
  const out = new Map();
  for (const file of ctx.detection.packageJsons ?? []) {
    let json;
    try { json = JSON.parse(readText(ctx, file) ?? 'null'); } catch { continue; }
    for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
      for (const [name, range] of Object.entries(json?.[field] ?? {})) if (!out.has(name) || field === 'dependencies') out.set(name, String(range));
    }
  }
  return out;
}

/** True when a package.json declares one of the names, or the source imports one (a broken manifest cannot switch a check off). */
export function usesLibrary(ctx, names) {
  const deps = dependencies(ctx);
  if (names.some((n) => deps.has(n))) return true;
  const list = names.map((n) => n.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|');
  const imported = new RegExp(`(?:\\bfrom|\\brequire\\s*\\(|\\bimport\\s*\\(|\\bimport)\\s*['"](?:npm:|https://esm\\.sh/)?(?:${list})(?:[/@][^'"]*)?['"]`);
  for (const { text } of codeFiles(ctx)) if (text !== null && imported.test(text)) return true;
  return false;
}

/** The name a function is known by: its own, or what it is assigned to or registered as. Null for an anonymous callback. */
export function functionName(node, parent) {
  if (node.id?.name) return node.id.name;
  if (node.key) return String(node.key.name ?? node.key.value ?? 'method');
  if (parent?.type === 'VariableDeclarator' && parent.id.name) return parent.id.name;
  if (parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') return String(parent.key.name ?? parent.key.value ?? 'method');
  if (parent?.type === 'AssignmentExpression') return parent.left.property?.name ?? parent.left.name ?? null;
  if (parent?.type === 'ExportDefaultDeclaration') return 'default';
  if (parent && (parent.type === 'CallExpression' || parent.type === 'OptionalCallExpression')) {
    const verb = calleeName(parent)?.split('.').pop();
    const route = parent.arguments[0]?.type === 'StringLiteral' ? parent.arguments[0].value : null;
    if (verb && route?.startsWith('/')) return `${verb.toUpperCase()} ${route}`;
  }
  return null;
}

/** The name of the nearest named function around a node, given its ancestors. */
export function enclosingName(ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i -= 1) {
    if (!isFunction(ancestors[i])) continue;
    const name = functionName(ancestors[i], ancestors[i - 1]);
    if (name) return name;
  }
  return 'module';
}

/** Numbers repeated subjects in source order (":2", ":3") and returns Map record -> subject. Records need file, base and start. */
export function numberSubjects(records) {
  const used = new Map();
  const out = new Map();
  for (const r of [...records].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.start - b.start))) {
    const n = (used.get(r.base) ?? 0) + 1;
    used.set(r.base, n);
    out.set(r, n > 1 ? `${r.base}:${n}` : r.base);
  }
  return out;
}
