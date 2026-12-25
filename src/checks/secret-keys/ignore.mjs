// Which project files would reach the repository. Inside git, git's own answer (through repoFiles). Without git, the .gitignore files.
import fs from 'node:fs';
import path from 'node:path';
import { repoFiles } from '../_lib/secrets.mjs';
import { readText } from '../_lib/source.mjs';

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** One .gitignore line as { re, negated, dirOnly }, or null. `re` matches a path relative to the file's folder. */
function rule(line) {
  let p = line.replace(/(?<!\\)\s+$/, '');
  if (!p || p.startsWith('#') || p.length > 300) return null;
  const negated = p.startsWith('!');
  if (negated) p = p.slice(1);
  const dirOnly = p.endsWith('/');
  p = p.replace(/\/+$/, '');
  const anchored = p.includes('/');
  p = p.replace(/^\//, '');
  if (!p || (p.match(/\*+/g)?.length ?? 0) > 6) return null;
  let re = '';
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '*') {
      if (p[i + 1] === '*') {
        while (p[i + 1] === '*') i++;
        if (p[i + 1] === '/') { re += '(?:.*/)?'; i++; } else re += '.*';
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else if (c === '[' && p.indexOf(']', i + 2) > 0) {
      const end = p.indexOf(']', i + 2);
      re += `[${p.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '')}]`;
      i = end;
    } else if (c === '\\' && i + 1 < p.length) re += escapeRe(p[++i]);
    else re += escapeRe(c);
  }
  try { return { re: new RegExp(`^${anchored ? '' : '(?:.*/)?'}${re}$`), negated, dirOnly }; } catch { return null; }
}

/** git reads a .gitignore as plain bytes, so one saved as UTF-16 ignores nothing. */
function isUtf16(ctx, rel) {
  let fd;
  try {
    const mark = Buffer.alloc(2);
    fd = fs.openSync(path.join(ctx.repo, rel), 'r');
    fs.readSync(fd, mark, 0, 2, 0);
    return (mark[0] === 0xff && mark[1] === 0xfe) || (mark[0] === 0xfe && mark[1] === 0xff);
  } catch { return false; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

/** (file) => true when the project's .gitignore files hide it. Used only where git cannot answer. */
export function ignoreMatcher(ctx, files) {
  const sets = files.filter((f) => f === '.gitignore' || f.endsWith('/.gitignore')).sort((a, b) => a.length - b.length || (a < b ? -1 : 1))
    .map((f) => ({ base: f.slice(0, -'.gitignore'.length), rules: (isUtf16(ctx, f) ? '' : readText(ctx, f) ?? '').split(/\r?\n/).map(rule).filter(Boolean) }));
  const hidden = (rel, isDir) => {
    let out = false;
    for (const { base, rules } of sets) {
      if (!rel.startsWith(base)) continue;
      const local = rel.slice(base.length);
      for (const r of rules) if ((!r.dirOnly || isDir) && r.re.test(local)) out = !r.negated;
    }
    return out;
  };
  return (file) => {
    for (let i = file.indexOf('/'); i > 0; i = file.indexOf('/', i + 1)) if (hidden(file.slice(0, i), true)) return true;
    return hidden(file, false);
  };
}

/**
 * { reaches(file), tracked (Set, or null without git) }. A file reaches the repository when git tracks it or would add it.
 * `git` in the answer says whether git could be used.
 */
export async function repositoryView(ctx, files) {
  if (ctx.runProcess) {
    const listed = await repoFiles(ctx);
    if (listed.git) {
      const present = new Set(listed.files);
      return { git: true, tracked: listed.tracked, reaches: (f) => present.has(f) };
    }
  }
  const ignored = ignoreMatcher(ctx, files);
  return { git: false, tracked: null, reaches: (f) => !ignored(f) };
}
