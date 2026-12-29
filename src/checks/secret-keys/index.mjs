// secret-keys: provider keys in source files, build output and git history. Behavior spec: docs/checks/secret-keys.md.
// Keys are recognized by fixed shapes (../_lib/key-shapes.mjs). A key is held in memory only, to tell whether history and source hold
// the same one. It is never written, printed or hashed.
import fs from 'node:fs';
import path from 'node:path';
import { passOver } from '../../core/generated.mjs';
import { findKeys, isExampleFile } from '../_lib/key-shapes.mjs';
import { largeFileSize, noteNotLookedAt, projectFiles, readText, searchPieces, skippedReads } from '../_lib/source.mjs';
import { isTestPath } from '../_lib/test-files.mjs';
import { foldedStrings } from './folded.mjs';
import { eachAddition, readHistory } from './history.mjs';
import { repositoryView } from './ignore.mjs';
import { buildFinding, historyFinding, loneAwsFinding, noHistoryFinding, sourceFinding, testPathFinding } from './text.mjs';

export const id = 'secret-keys';
export const title = 'Live provider keys in source files, build output and git history';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 600;

export const applies = () => true;

const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|poetry\.lock|Pipfile\.lock|uv\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum)$/;
/** Images, fonts and other files that are not text. */
const BINARY = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|heic|woff2?|ttf|otf|eot|mp[34]|m4a|webm|mov|avi|wav|ogg|flac|pdf|zip|gz|tgz|br|bz2|xz|7z|rar|jar|wasm|node|exe|dll|so|dylib|class|pyc|sqlite|db|bin|glb|gltf|docx?|xlsx?|pptx?)$/i;
const skippedSource = (f) => LOCKFILE.test(f) || BINARY.test(f) || /\.min\.[cm]?js$|\.map$/i.test(f);
// example files are excused for stand-ins only; "NotARealKey" is one the shared placeholder words do not cover
const STAND_IN = /not[-_]?(?:a[-_]?)?real/i;

const BUILD_DIRS = ['.next/static', '.next/server', 'dist', 'build', 'out', 'public'];
const MAX_BUILD_FILES = 20_000;

/** The folders that get served or shipped: at the project root and next to every package.json. */
function buildRoots(files) {
  const homes = new Set(['']);
  for (const f of files) if (f === 'package.json' || f.endsWith('/package.json')) homes.add(f.slice(0, -'package.json'.length));
  return [...homes].sort().flatMap((home) => BUILD_DIRS.map((dir) => ({ dir: `${home}${dir}`, kind: dir })));
}

/** Every file in the build folders, sorted. Links, dependency folders and nested repositories are not entered. */
function buildFiles(ctx, files) {
  const out = new Set();
  let capped = false;
  const nested = new Set((ctx.nestedRepos ?? []).map((n) => n.path));
  const walk = (rel, kind, depth) => {
    let entries;
    try { entries = fs.readdirSync(path.join(ctx.repo, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const child = `${rel}/${e.name}`;
      if (e.isDirectory()) {
        if (depth < 12 && !['node_modules', '.git'].includes(e.name) && !nested.has(child)) walk(child, kind, depth + 1);
      } else if (e.isFile() && !BINARY.test(e.name) && !LOCKFILE.test(e.name)) {
        if (kind === '.next/server' && !/\.(?:js|html)$/i.test(e.name)) continue;
        // what the rest of the run passes over is passed over here too, and said so
        let size = 0;
        try { size = fs.statSync(path.join(ctx.repo, child)).size; } catch { /* the reader reports it */ }
        const passed = passOver(path.join(ctx.repo, child), child, size);
        if (passed?.drop) { noteNotLookedAt(ctx, child, passed.why); continue; }
        if (out.size >= MAX_BUILD_FILES) { capped = true; return; }
        out.add(child);
      }
    }
  };
  for (const { dir, kind } of buildRoots(files)) {
    // no folder on the way may be a link: it could lead outside the project
    const parts = dir.split('/');
    const linked = parts.some((_, i) => { try { return fs.lstatSync(path.join(ctx.repo, ...parts.slice(0, i + 1))).isSymbolicLink(); } catch { return false; } });
    if (!linked) walk(dir, kind, 0);
  }
  return { files: [...out].sort(), capped };
}

/** The key as written, without line breaks. Kept in memory for comparison only. */
const valueOf = (text, hit) => text.slice(hit.index, hit.index + hit.length).replace(/\\[rn]|[\s"'`+,]/g, '');

// String literals joined with +, on one line or across lines, are one value to the program.
const PIECE = String.raw`(?:"[^"\\\n]{0,512}"|'[^'\\\n]{0,512}'|\`[^\`\\\n$]{0,512}\`)`;
const JOINED = new RegExp(`${PIECE}(?:\\s{0,80}\\+\\s{0,80}${PIECE}){1,20}`, 'g');

function joinedKeys(text, direct) {
  if (!/["'`]\s*\+\s*["'`]/.test(text)) return [];
  const seen = new Set(direct.map((h) => h.value));
  const out = [];
  for (const m of text.matchAll(JOINED)) {
    const value = [...m[0].matchAll(new RegExp(PIECE, 'g'))].map((p) => p[0].slice(1, -1)).join('');
    for (const hit of findKeys(value, { all: true })) {
      const key = valueOf(value, hit);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ ...hit, index: m.index, line: text.slice(0, m.index).split('\n').length, value: key });
    }
  }
  return out;
}

/** Keys that only show once the pieces written in the file are put together (folded.mjs). Only shapes a provider issues for real use. */
function assembledKeys(text, file, direct) {
  const seen = new Set(direct.map((h) => h.value));
  const out = [];
  for (const piece of foldedStrings(text, file)) {
    for (const hit of findKeys(piece.value, { all: true })) {
      const key = valueOf(piece.value, hit);
      if (seen.has(key) || !liveShaped(hit)) continue;
      seen.add(key);
      out.push({ ...hit, index: piece.index, line: piece.line, value: key });
    }
  }
  return out;
}

const withValues = (text, file = '') => {
  const direct = findKeys(text, { all: true }).map((hit) => ({ ...hit, value: valueOf(text, hit) }));
  const joined = joinedKeys(text, direct);
  const written = [...direct, ...joined];
  const assembled = file ? assembledKeys(text, file, written) : [];
  return joined.length || assembled.length ? [...written, ...assembled].sort((a, b) => a.index - b.index) : direct;
};

/** A shape a provider only issues for real use. A signing secret and a private key look the same in a test as in production. */
const liveShaped = (hit) => hit.provider !== 'pem' && hit.prefix !== 'whsec_' && usable(hit);

const sizeOf = (reader, file) => { try { return fs.statSync(path.join(reader.repo, file)).size; } catch { return 0; } };

/** Every key shape in one file, or null when the file could not be read (and that is then recorded). */
function keysIn(reader, file, unread, assemble = false) {
  if (!largeFileSize(reader, file)) {
    const text = readText(reader, file);
    if (text === null) return null;
    // a data file that is not text (UTF-16 without its mark) reads as empty: the search below then says it could not read it
    if (text !== '' || !sizeOf(reader, file)) return withValues(text, assemble ? file : '');
  }
  const hits = [];
  const { why } = searchPieces(reader, file, ({ text, from, to, linesBefore }) => {
    for (const hit of withValues(text)) if (hit.index >= from && hit.index < to) hits.push({ ...hit, line: hit.line + linesBefore });
  });
  if (!why) return hits;
  unread.push({ file, why });
  return null;
}

/** A hit that is a finding on its own. An AWS id without its secret is not. */
const usable = (hit) => hit.provider !== 'aws' || hit.secretNearby === true;

const byProvider = (hits) => {
  const groups = new Map();
  for (const h of hits) groups.set(h.provider, [...(groups.get(h.provider) ?? []), h]);
  return [...groups.keys()].sort().map((k) => [k, groups.get(k)]);
};

/** The keys in one source file, turned into findings and subjects. */
function judgeSource(file, found, out, known) {
  const testPath = isTestPath(file);
  for (const [provider, hits] of byProvider(found)) {
    const real = hits.filter((h) => !h.placeholder && !(isExampleFile(file) && STAND_IN.test(h.value)));
    const sure = real.filter(testPath ? liveShaped : usable);
    // A stand-in gets no subject: a placeholder where a key was is no proof that the key is gone or revoked, so a retest must not
    // call that "safe". The number counts stand-ins too, so that the other keys keep theirs.
    hits.forEach((h, i) => {
      if (real.includes(h)) out.subjects.push({ id: `key:${file}#${provider}:${i + 1}`, file, state: sure.includes(h) ? 'vulnerable' : 'unverified' });
    });
    for (const h of real) {
      known.set(h.value, known.get(h.value) === true || sure.includes(h));
    }
    const subjectOf = (h) => `key:${file}#${provider}:${hits.indexOf(h) + 1}`;
    if (sure.length) out.findings.push({ ...sourceFinding(sure[0], file, sure.length), subject: subjectOf(sure[0]) });
    else if (real.length) out.findings.push({ ...(testPath ? testPathFinding(real[0], file, 'source') : loneAwsFinding(real[0], file, 'source')), subject: subjectOf(real[0]) });
  }
}

/** The keys in one served or shipped file. */
function judgeBuild(file, found, out) {
  const all = found.filter((h) => !(isExampleFile(file) && STAND_IN.test(h.value)));
  if (!all.length) return;
  let state = '';
  // Never "fixed when gone": a key that was served or built stays leaked until it is revoked.
  for (const [, hits] of byProvider(all.filter((h) => !h.placeholder))) {
    const sure = hits.filter(usable);
    const common = { subject: `file:${file}` };
    if (sure.length) { out.findings.push({ ...buildFinding(sure[0], file, sure.length), ...common }); state = 'vulnerable'; }
    else { out.findings.push({ ...loneAwsFinding(hits[0], file, 'build'), ...common }); state ||= 'unverified'; }
  }
  // no subject for a file with stand-ins only: that is not proof that an earlier key is gone for good
  if (state) out.subjects.push({ id: `file:${file}`, file, state });
}

/** Keys added by earlier commits that the current source no longer holds: one finding per file and provider. */
function historyJudge(out, known) {
  const groups = new Map(); // file, provider, strength -> { hit, commit, values }
  const read = (output) => eachAddition(output, (commit, file, added) => {
    if (skippedSource(file)) return;
    for (const hit of withValues(added).filter((h) => !h.placeholder)) {
      const value = hit.value;
      if (isExampleFile(file) && STAND_IN.test(value)) continue;
      const testPath = isTestPath(file);
      const strong = testPath ? liveShaped(hit) : usable(hit);
      // already reported under source, at least as strongly
      if (known.has(value) && (known.get(value) || !strong)) continue;
      const k = `${file}\u0000${hit.provider}\u0000${strong ? 0 : 1}`;
      const g = groups.get(k) ?? { file, provider: hit.provider, strong, testPath, values: new Set() };
      g.values.add(value);
      g.hit = hit; // the log runs newest first, so the last one seen is the commit that brought the key in
      g.commit = commit.slice(0, 10);
      groups.set(k, g);
    }
  });
  const finish = () => {
    for (const k of [...groups.keys()].sort()) {
      const g = groups.get(k);
      if (!g.strong && groups.has(`${g.file}\u0000${g.provider}\u00000`)) continue;
      const subject = `history:${g.provider}:${g.commit}:${g.file}`;
      out.subjects.push({ id: subject, file: g.file, state: g.strong ? 'vulnerable' : 'unverified' });
      const finding = g.strong ? historyFinding(g.hit, g.file, g.commit, g.values.size)
        : g.testPath ? testPathFinding(g.hit, g.file, 'history') : loneAwsFinding(g.hit, g.file, 'history');
      out.findings.push({ ...finding, subject });
    }
  };
  return { read, finish };
}

export async function run(ctx) {
  // Its own read budget: what other checks have read, or are reading at the same time, must not change which files this one sees.
  const reader = { repo: ctx.repo, nestedRepos: ctx.nestedRepos, runProcess: ctx.runProcess, detection: ctx.detection };
  const unsearched = [];
  const listed = projectFiles(reader);
  const view = await repositoryView(reader, listed);
  const out = { findings: [], subjects: [] };
  const known = new Map(); // key value -> reported as a blocking finding under source

  const roots = buildRoots(listed).map((r) => `${r.dir}/`);
  const source = listed.filter((f) => !skippedSource(f) && !roots.some((r) => f.startsWith(r)) && view.reaches(f));
  let filesScanned = 0;
  for (const file of source) {
    const hits = keysIn(reader, file, unsearched, true);
    if (!hits) continue;
    filesScanned++;
    judgeSource(file, hits, out, known);
  }

  const build = buildFiles(reader, listed);
  let buildFilesScanned = 0;
  for (const file of build.files) {
    const hits = keysIn(reader, file, unsearched);
    if (!hits) continue;
    buildFilesScanned++;
    judgeBuild(file, hits, out);
  }

  const gaps = [];
  const unread = [...skippedReads(reader), ...unsearched].map((s) => `${s.file} (${s.why})`).sort();
  if (unread.length) gaps.push(`${unread.length} file(s) could not be read, for example ${unread.slice(0, 3).join(', ')}`);
  if (build.capped) gaps.push(`the build output has more than ${MAX_BUILD_FILES} files and the rest were not read`);

  let history = 'not part of a scan run';
  let searched = 'none';
  if (ctx.mode === 'deep' || ctx.mode === 'release') {
    const judge = historyJudge(out, known);
    const read = await readHistory(ctx, judge.read);
    let why = '';
    if (read.state === 'read') {
      judge.finish();
      why = read.partial;
      history = why ? `read in part: ${why}` : `read, all ${read.commits} commits`;
      searched = why ? 'part' : 'all';
    } else {
      history = read.note;
      if (read.state === 'failed') why = read.note;
    }
    if (why) {
      out.findings.push(noHistoryFinding(why));
      gaps.push(`git history: ${why}`);
    }
  }

  return {
    status: 'ran',
    reason: gaps.length ? `degraded: ${gaps.join('; ')}` : '',
    ...(gaps.length ? { degraded: true } : {}),
    scope: { history: searched },
    findings: out.findings,
    subjects: out.subjects,
    evidence: { filesScanned, buildFilesScanned, git: view.git, history, unreadFiles: unread },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
