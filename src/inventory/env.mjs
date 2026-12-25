// env items: variable names read by source files or listed in environment example files. Real .env files are not opened.
import { readText } from '../checks/_lib/source.mjs';
import { envExampleNames, envReferences, isEnvExample, isPublicEnvName } from '../checks/env-exposure/env.mjs';
import { isTestFile, item } from './common.mjs';

const SOURCE_FILE = /\.(?:[cm]?[jt]s|[jt]sx|py|vue|svelte|astro)$/i;

export function envItems(ctx, files, skip) {
  const found = new Map();
  for (const file of files) {
    const example = isEnvExample(file);
    if (!example && (!SOURCE_FILE.test(file) || /\.min\.[cm]?js$/i.test(file))) continue;
    if (isTestFile(file) || skip(file)) continue;
    const text = readText(ctx, file);
    if (text === null) continue;
    const names = example ? envExampleNames(text) : envReferences(text).sort((a, b) => a.line - b.line);
    for (const { name, line } of names) if (!found.has(name)) found.set(name, { file, line });
  }
  return [...found].map(([name, at]) => item('env', name, { ...at, areas: ['secrets-config'], review: false, detail: { public: isPublicEnvName(name) } }));
}
