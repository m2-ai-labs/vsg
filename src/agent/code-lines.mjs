// Which lines of a file hold something other than space and comments. Used for one cheap honesty check: an answer of "protected"
// must point at code, not at a blank line or at a comment that says the code is safe. It judges nothing about what the code does.
import fs from 'node:fs';
import path from 'node:path';
import { parseSource } from '../checks/_lib/js-ast.mjs';

const JS = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
// [line comment markers, block comment pairs]
const styleOf = (file) => (/\.sql$/i.test(file) ? [['--'], [['/*', '*/']]]
  : /\.(?:py|rb|sh|toml|ya?ml|tf|env|ini|conf)$|(?:^|\/)(?:\.env[^/]*|Dockerfile)$/i.test(file) ? [['#'], []]
    : /\.(?:json|txt|md)$/i.test(file) ? [[], []]
      : /\.(?:svelte|vue|astro|html?)$/i.test(file) ? [['//'], [['/*', '*/'], ['<!--', '-->']]]
        : [['//'], [['/*', '*/']]]);

/** The text with comments blanked, line breaks kept. Text inside quotes (and $$ bodies in SQL) is never read as a comment. */
function withoutComments(text, file) {
  if (JS.test(file)) {
    const comments = parseSource(text, file)?.ast.comments;
    if (comments) {
      let out = '';
      let at = 0;
      for (const c of comments) { out += text.slice(at, c.start) + text.slice(c.start, c.end).replace(/[^\n]/g, ' '); at = c.end; }
      return out + text.slice(at);
    }
  }
  const [lineMarks, blocks] = styleOf(file);
  const sql = /\.sql$/i.test(file);
  let out = '';
  for (let i = 0; i < text.length;) {
    const block = blocks.find(([open]) => text.startsWith(open, i));
    let end = -1;
    if (block) {
      const close = text.indexOf(block[1], i + block[0].length);
      end = close < 0 ? text.length : close + block[1].length;
    } else if (lineMarks.some((m) => text.startsWith(m, i)) && (lineMarks[0] !== '#' || i === 0 || /\s/.test(text[i - 1])) && !(lineMarks[0] === '//' && text[i - 1] === ':')) {
      const close = text.indexOf('\n', i);
      end = close < 0 ? text.length : close;
    }
    if (end >= 0) { out += text.slice(i, end).replace(/[^\n]/g, ' '); i = end; continue; }
    const quote = text[i] === '"' || text[i] === "'" ? text[i] : sql && text.startsWith('$$', i) ? '$$' : null;
    if (quote) {
      let close = text.indexOf(quote, i + quote.length);
      const newline = text.indexOf('\n', i);
      // a lone apostrophe in a language VSG does not parse is not a string: it stops at the end of its line
      if (quote !== '$$' && !sql && newline >= 0 && (close < 0 || close > newline)) close = -1;
      if (close >= 0) { out += text.slice(i, close + quote.length); i = close + quote.length; continue; }
    }
    out += text[i];
    i++;
  }
  return out;
}

/** (citation) => its lines that hold code, each as a one-line citation. An unreadable file gives none. */
export function codeLineReader(repo) {
  const cache = new Map();
  const read = (file) => {
    if (!cache.has(file)) {
      let lines = [];
      try {
        const text = fs.readFileSync(path.join(repo, file), 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
        lines = withoutComments(text, file).split('\n').map((l) => !['', '{}'].includes(l.trim()));
      } catch { /* none */ }
      cache.set(file, lines);
    }
    return cache.get(file);
  };
  return (c) => {
    const code = read(c.file);
    const out = [];
    for (let n = c.start; n <= c.end; n++) if (code[n - 1]) out.push({ file: c.file, start: n, end: n });
    return out;
  };
}
