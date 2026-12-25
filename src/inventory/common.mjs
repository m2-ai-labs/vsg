// Small helpers shared by the inventory parts.
import { unwrap, walk } from '../checks/_lib/js-ast.mjs';
import { isDeclarationFile, isTestPath } from '../checks/_lib/test-files.mjs';

/** Plain code-point comparison, so the order does not depend on the machine's locale. */
export function byCodePoint(a, b) {
  const x = [...a];
  const y = [...b];
  for (let i = 0; i < x.length && i < y.length; i += 1) {
    if (x[i] !== y[i]) return x[i].codePointAt(0) - y[i].codePointAt(0);
  }
  return x.length - y.length;
}

export const item = (kind, name, { file = null, line = null, areas, review = true, detail = {} }) =>
  ({ id: `${kind}:${name}`, kind, name, file, line, areas, review, detail });

/** Test files and type declarations are left out. The rule is shared with the checks (src/checks/_lib/test-files.mjs). */
export const isTestFile = (file) => isTestPath(file) || isDeclarationFile(file);

// Matches the AI packages that detection looks for (src/core/detect.mjs).
const AI_PACKAGE = /^(?:openai|ai|langchain|groq-sdk|@anthropic-ai\/.+|@ai-sdk\/.+|@google\/(?:genai|generative-ai)|@langchain\/.+|@mistralai\/.+)$/;
const packageName = (source) => source.split('/').slice(0, source.startsWith('@') ? 2 : 1).join('/');

/** Every module specifier a syntax tree imports: import, export from, require() and import(). */
export function importSources(ast) {
  const out = [];
  walk(ast, (node) => {
    if (['ImportDeclaration', 'ExportNamedDeclaration', 'ExportAllDeclaration', 'ImportExpression'].includes(node.type)) {
      if (node.source?.type === 'StringLiteral') out.push(node.source.value);
    } else if (node.type === 'CallExpression') {
      const callee = unwrap(node.callee);
      const loads = callee?.type === 'Import' || (callee?.type === 'Identifier' && callee.name === 'require');
      if (loads && node.arguments[0]?.type === 'StringLiteral') out.push(node.arguments[0].value);
    }
  });
  return out;
}

/** The payments and ai-features areas a file's imports ask for. */
export function importAreas(sources) {
  const names = sources.map(packageName);
  // Apps usually reach Stripe and the model through a helper of their own ("@/lib/stripe", "../lib/openai"), so the name of a
  // project file that is imported counts too.
  const local = sources.filter((s) => /^(?:\.|@\/|~\/|#)/.test(s)).map((s) => s.split('/').at(-1).replace(/\.[cm]?[jt]sx?$/, ''));
  const payments = names.includes('stripe') || local.some((n) => /stripe|billing|payments?|checkout/i.test(n));
  const ai = names.some((n) => AI_PACKAGE.test(n)) || local.some((n) => /openai|anthropic|gemini|llm|(?:^|[-_.])ai(?:$|[-_.])/i.test(n));
  return [...(payments ? ['payments'] : []), ...(ai ? ['ai-features'] : [])];
}

/** The same question for a file that could not be parsed, answered from its text. */
export const textImportSources = (text) => [...text.matchAll(/(?:\bfrom|\bimport|\brequire\()\s*\(?\s*['"]([^'"\n]+)['"]/g)].map((m) => m[1]);

const DEPENDENCY_KEYS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];

/**
 * The declared dependencies of the project's package.json files. `of(file)` gives the ones that apply to a file (its own package and
 * every package above it), `manifests(test)` the package.json files that declare a matching one.
 */
export function packageIndex(files, read) {
  const byDir = new Map();
  for (const file of files) {
    if (file !== 'package.json' && !file.endsWith('/package.json')) continue;
    let json = null;
    try { json = JSON.parse(read(file) ?? 'null'); } catch { /* a broken manifest declares nothing */ }
    byDir.set(file.slice(0, -'package.json'.length), new Set(DEPENDENCY_KEYS.flatMap((k) => Object.keys(json?.[k] ?? {}))));
  }
  return {
    of: (file) => {
      const names = new Set();
      for (const [dir, deps] of byDir) if (file.startsWith(dir)) for (const d of deps) names.add(d);
      return [...names];
    },
    manifests: (matches) => [...byDir].filter(([, deps]) => [...deps].some(matches)).map(([dir]) => `${dir}package.json`).sort(byCodePoint),
  };
}
