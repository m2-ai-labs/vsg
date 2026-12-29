// What a proof test really runs (docs/review.md, "What a proof has to run"). A test of the app's own code, or of its own rules in a real
// database, shows the flaw in the app. A test of a copy the assistant wrote shows that the copy has the flaw, which is weaker.
import fs from 'node:fs';
import path from 'node:path';
import { isTestFile } from '../inventory/common.mjs';

export const DRIVES = ['app_code', 'real_database', 'running_copy', 'stand_in'];
/** What kind of evidence a test gives, by what it really drove. A review file of an older version does not say. */
export const EVIDENCE_OF = { app_code: 'isolated_test', real_database: 'local_database', running_copy: 'running_copy', stand_in: 'copy' };
/** Database engines a test can start by itself, without a server: package name in node_modules. */
const ENGINES = ['@electric-sql/pglite', 'embedded-postgres'];

export const databaseEngine = (repo, home = '') => ENGINES.find((name) => [home, ''].some((dir) => fs.existsSync(path.join(repo, dir, 'node_modules', name, 'package.json')))) ?? null;

const fileOf = (token) => String(token).split(':').slice(3).join(':');
/** A finding only a database can show: every line it cites is SQL, so no code of the app would run in a test of it. */
export const needsDatabase = (f) => f.reproduction?.needs === 'database' || (f.citations.length > 0 && f.citations.every((t) => /\.sql$/i.test(fileOf(t))));

/**
 * Why a test does not drive what it says it drives, or null. `files` are the test file and the helpers it imports (pinTest). This finds
 * a test that never touches the app; whether the test is a fair one is for the second look.
 */
export function drivesProblem(repo, proof, files) {
  if (proof.drives === undefined || proof.drives === 'stand_in') return null;
  const target = String(proof.target ?? '').replaceAll('\\', '/').replace(/^\.\//, '').replace(/:\d+(?:-\d+)?$/, '');
  const inside = target && !path.isAbsolute(target) && !target.split('/').includes('..');
  let isFile = false;
  try { isFile = Boolean(inside) && fs.statSync(path.join(repo, target)).isFile(); } catch { /* said below */ }
  if (!isFile || isTestFile(target)) return '"target" must be the file of the app that the test runs, with its path from the project folder';
  // naming the file in a comment runs nothing
  const source = files.map((f) => { try { return fs.readFileSync(path.join(repo, f), 'utf8'); } catch { return ''; } }).join('\n').replace(/^\s*\/\*[\s\S]*?\*\//gm, '').replace(/^\s*\/\/.*$/gm, '');
  if (proof.drives === 'real_database') {
    if (!/\.sql$/i.test(target)) return 'a test of database rules needs a "target" that is one of the app\'s own SQL files';
    if (!ENGINES.some((name) => source.includes(name))) return `a test that drives a real database has to start one (${ENGINES.join(' or ')}). A database written by hand is a "stand_in"`;
    const folder = target.split('/').slice(0, -1).at(-1);
    return source.includes(target.split('/').at(-1)) || (folder && source.includes(folder)) ? null : `the test never reads ${target}`;
  }
  if (proof.drives === 'running_copy') {
    // the app itself has to answer, on this computer: a request to its own handler is an isolated test
    if (!/\b(?:127\.0\.0\.1|localhost)\b|\[::1\]/.test(source) || !/\bfetch\s*\(|\brequest\s*\(|\.goto\s*\(/.test(source)) return 'a test that drives a running copy has to send its requests to the app on this computer (127.0.0.1 or localhost). A test that calls a handler directly is "app_code"';
    return null;
  }
  // the path can be written as one string, with an alias, or in pieces
  const pieces = target.replace(/\.[^./]+$/, '').split('/').filter((x) => x !== 'src');
  return pieces.every((x) => source.includes(x)) ? null : `the test never loads ${target}, so it does not run the app's own code. Import that file, or say "stand_in"`;
}
