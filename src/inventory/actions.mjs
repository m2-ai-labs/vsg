// action items: every Next.js server action, named the way the server-action-auth check names them.
import { lineOf, parseSource } from '../checks/_lib/js-ast.mjs';
import { readText } from '../checks/_lib/source.mjs';
import { indirectActionExports, serverActions } from '../checks/server-action-auth/index.mjs';
import { importAreas, importSources, isTestFile, item, textImportSources } from './common.mjs';

const SOURCE_FILE = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const DIRECTIVE = /['"]use server['"]/;

export function actionItems(ctx, files, skip) {
  const out = [];
  for (const file of files) {
    if (!SOURCE_FILE.test(file) || isTestFile(file) || skip(file)) continue;
    const text = readText(ctx, file);
    if (text === null || !DIRECTIVE.test(text)) continue;
    const add = (name, line, sources, detail = {}) =>
      out.push(item('action', `${file}#${name}`, { file, line, areas: ['access-control', ...importAreas(sources)], detail }));
    try {
      const parsed = parseSource(text, file);
      if (!parsed) throw new Error('unparsed');
      const { program } = parsed.ast;
      const sources = importSources(parsed.ast);
      const names = new Set();
      for (const action of serverActions(program)) {
        names.add(action.key);
        add(action.key, lineOf(action.node), sources);
      }
      for (const { name, line } of indirectActionExports(program)) {
        if (!names.has(name)) { names.add(name); add(name, line, sources); }
      }
    } catch {
      // The actions cannot be listed one by one, so the file is listed once: it still has to be reviewed.
      add('unparsed', 1, textImportSources(text), { unparsed: true });
    }
  }
  return out;
}
