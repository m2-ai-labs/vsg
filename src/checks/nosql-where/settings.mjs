// What a file of the project can count on: the Express version of its own package, and the settings that are really switched on for it.
// Everything is read from syntax trees. A comment, a text, or a setting in a file that the query never loads proves nothing.
import path from 'node:path';
import { dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { readText } from '../_lib/source.mjs';
import { keyName } from '../_lib/resolve.mjs';

const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const UNSURE_PARENT = /^(?:IfStatement|ConditionalExpression|LogicalExpression|SwitchStatement|ForStatement|ForOfStatement|ForInStatement|WhileStatement|DoWhileStatement|CatchClause)$/;

/** True when the code at this place may not run even though its file is loaded. */
export const conditional = (ancestors) => ancestors.some((a) => UNSURE_PARENT.test(a.type));

/** True when the object literal sets `name: true`. */
export const setsTrue = (node, name) => {
  const n = unwrap(node);
  return n?.type === 'ObjectExpression' && n.properties.some((p) => p.type === 'ObjectProperty' && String(keyName(p.key)) === name && p.value.type === 'BooleanLiteral' && p.value.value);
};

/** The express version range of the nearest package.json above a file that declares express, or ''. */
export function expressRanges(ctx) {
  const byDir = new Map();
  for (const file of ctx.detection.packageJsons ?? []) {
    let json;
    try { json = JSON.parse(readText(ctx, file) ?? 'null'); } catch { continue; }
    const range = json?.dependencies?.express ?? json?.devDependencies?.express ?? json?.peerDependencies?.express;
    if (range !== undefined) byDir.set(path.posix.dirname(file), String(range));
  }
  return (file) => {
    for (let dir = path.posix.dirname(file); ; dir = path.posix.dirname(dir)) {
      if (byDir.has(dir)) return byDir.get(dir);
      if (dir === '.') return '';
    }
  };
}

/** The folder of the nearest package.json above a file. */
export function packageFolder(ctx) {
  const dirs = new Set((ctx.detection.packageJsons ?? []).map((f) => path.posix.dirname(f)));
  return (file) => {
    for (let dir = path.posix.dirname(file); ; dir = path.posix.dirname(dir)) if (dirs.has(dir) || dir === '.') return dir;
  };
}

/** Every file that loading `file` also loads, through imports and require(), itself included. */
export function loader(project) {
  const direct = new Map();
  const all = new Map();
  const next = (file) => {
    if (!direct.has(file)) {
      const out = [];
      const module = project.load(file);
      if (module) {
        walk(module.program, (n) => {
          const source = /^(?:ImportDeclaration|ExportNamedDeclaration|ExportAllDeclaration|ImportExpression)$/.test(n.type) ? n.source
            : isCall(n) && (n.callee.type === 'Import' || n.callee.name === 'require') ? n.arguments[0] : null;
          if (source?.type === 'StringLiteral' && n.importKind !== 'type') {
            const hit = project.resolve(file, source.value).file;
            if (hit) out.push(hit);
          }
          return true;
        });
      }
      direct.set(file, out);
    }
    return direct.get(file);
  };
  return (file) => {
    if (!all.has(file)) {
      const seen = new Set([file]);
      const queue = [file];
      while (queue.length) for (const hit of next(queue.pop())) if (!seen.has(hit)) { seen.add(hit); queue.push(hit); }
      all.set(file, seen);
    }
    return all.get(file);
  };
}

/**
 * mongoose.set('sanitizeFilter', true) as a real call on the mongoose import: [{ file, sure }]. sure is false for a call that sits
 * under a condition, or in a function nothing is seen to call.
 */
export function filterSettings(project, files) {
  const found = [];
  const called = new Set();
  for (const { file, text } of files) {
    if (text === null) continue;
    const mentions = text.includes('sanitizeFilter');
    const module = project.load(file);
    if (!module) continue;
    walk(module.program, (node, ancestors) => {
      if (!isCall(node)) return true;
      const callee = unwrap(node.callee);
      const name = dottedName(callee) ?? '';
      if (name) called.add(name.split('.').pop());
      if (!mentions || callee.property?.name !== 'set') return true;
      let root = unwrap(callee.object);
      const required = isCall(root) && root.callee.name === 'require' && root.arguments[0]?.value === 'mongoose';
      const imported = root?.type === 'Identifier' && module.imports.get(root.name)?.source === 'mongoose';
      if (!required && !imported) return true;
      const [key, value] = node.arguments;
      if (key?.value !== 'sanitizeFilter' || value?.type !== 'BooleanLiteral' || !value.value) return true;
      const holder = [...ancestors].reverse().find(isFunction);
      const at = holder ? ancestors.indexOf(holder) : -1;
      const fnName = holder ? holder.id?.name ?? (ancestors[at - 1]?.type === 'VariableDeclarator' ? ancestors[at - 1].id.name : null) : null;
      found.push({ file, conditional: conditional(ancestors), holder: holder ? fnName ?? '' : null });
      return true;
    });
  }
  return found.map((f) => ({ file: f.file, sure: !f.conditional && (f.holder === null || (f.holder !== '' && called.has(f.holder))) }));
}

/** 'yes', 'maybe' or 'no': is the global sanitizeFilter setting on for a query in `file`? */
export function filterState(settings, loads, files, file) {
  if (!settings.length) return 'no';
  const together = (other) => files.some((f) => { const set = loads(f.file); return set.has(file) && set.has(other); });
  return settings.some((s) => s.sure && together(s.file)) ? 'yes' : 'maybe';
}
