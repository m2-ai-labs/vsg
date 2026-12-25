#!/usr/bin/env node
// Builds the folder that becomes the public repository, and checks it for things that must not be published.
//
//   node scripts/export-public.mjs --out <empty folder> [--ref <commit>] [--terms <file>]
//
// What it does:
//   1. Writes every file of one commit (default: HEAD) into the folder, without touching this repository.
//   2. Leaves out the internal folders listed in EXCLUDED (build notes and launch preparation).
//   3. Searches what is left for private words, for folder paths of the machine it was built on, for links into the folders it left out, and for placeholders that
//      still need a real value before publishing.
//
// Private words (a personal name, a login, a local folder) are read from a file outside the repository, one per line,
// so that the list itself is never published: --terms <file>, or ~/.vsg/private-terms.txt when that exists.
//
// It makes no network request, creates no git history and pushes nothing. Exit code: 0 clean, 1 something private, a
// machine path or a broken link was found, 3 wrong usage.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Folders that stay private. Paths are relative to the repository root and end with a slash. */
export const EXCLUDED = ['docs/status/', 'docs/launch/'];

/** Placeholders that must be replaced before the repository is made public. */
const OPEN_ITEMS = [
  { pattern: /OWNER-DOMAIN/, what: 'contact address placeholder' },
  { pattern: /PIN-SHA/, what: 'action not pinned to a commit' },
  { pattern: /VSG_REF: '0{40}'/, what: 'CI template has no real commit to run' },
];

// A drive-letter path into somebody's user profile, or into a worktree folder. "<you>" after Users is an instruction, not a path.
const MACHINE_PATH = /(?<![A-Za-z])[A-Za-z]:(?:\\{1,2}|\/)(?:Users(?:\\{1,2}|\/)(?!<)[^\\/"'`\s]|(?:[^"'`\n]*?(?:\\{1,2}|\/))?[^\\/"'`\n]*worktrees?(?:\\{1,2}|\/))/i;
export const hasMachinePath = (line) => MACHINE_PATH.test(line);

const SAFE_EMAIL_DOMAINS = /(^|\.)(example\.(com|org|net)|invalid|test|localhost|users\.noreply\.github\.com|anthropic\.com)$/i;
// The last label must be letters, so that package versions such as name@1.2.3 are not listed.
const EMAIL = /[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g;

function usage(message) {
  if (message) console.error(message);
  console.error('Usage: node scripts/export-public.mjs --out <empty folder> [--ref <commit>] [--terms <file>]');
  process.exit(3);
}

function parseArgs(argv) {
  const args = { ref: 'HEAD' };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === '--out' || flag === '--ref' || flag === '--terms') {
      const value = argv[i + 1];
      if (!value) usage(`${flag} needs a value.`);
      args[flag.slice(2)] = value;
      i += 1;
    } else usage(`Unknown option: ${flag}`);
  }
  if (!args.out) usage('--out is required.');
  return args;
}

function git(args, options = {}) {
  return execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, ...options });
}

function readTerms(file) {
  const chosen = file ?? path.join(os.homedir(), '.vsg', 'private-terms.txt');
  if (!fs.existsSync(chosen)) {
    if (file) usage(`The terms file does not exist: ${file}`);
    return { file: null, terms: [] };
  }
  const terms = fs.readFileSync(chosen, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/)
    .map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  return { file: chosen, terms };
}

function walk(dir, base = dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, base, out);
    else if (entry.isFile()) out.push(path.relative(base, full).split(path.sep).join('/'));
  }
  return out;
}

function isText(buffer) {
  return !buffer.subarray(0, 8192).includes(0);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const out = path.resolve(args.out);
  if (out === ROOT || out.startsWith(ROOT + path.sep)) usage('--out must be outside this repository.');
  if (fs.existsSync(out) && fs.readdirSync(out).length > 0) usage(`--out must be empty or not exist yet: ${out}`);
  fs.mkdirSync(out, { recursive: true });

  const commit = git(['rev-parse', '--verify', `${args.ref}^{commit}`]).trim();
  const dirty = git(['status', '--porcelain']).trim().length > 0;

  // A throwaway index, so the files are written out without changing this repository's own index or work tree.
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-export-'));
  try {
    const env = { ...process.env, GIT_INDEX_FILE: path.join(scratch, 'index') };
    git(['read-tree', commit], { env });
    git(['checkout-index', '--all', `--prefix=${out.split(path.sep).join('/')}/`], { env });
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  for (const folder of EXCLUDED) fs.rmSync(path.join(out, folder), { recursive: true, force: true });

  const { file: termsFile, terms } = readTerms(args.terms);
  const lowered = terms.map((term) => term.toLowerCase());
  const files = walk(out);
  const leaks = [];
  const brokenLinks = [];
  const machinePaths = [];
  const testNotes = [];
  const open = [];
  const addresses = new Map();

  for (const rel of files) {
    const buffer = fs.readFileSync(path.join(out, rel));
    if (!isText(buffer)) continue;
    const lines = buffer.toString('utf8').split('\n');
    lines.forEach((line, index) => {
      const where = `${rel}:${index + 1}`;
      const lower = line.toLowerCase();
      lowered.forEach((term, n) => { if (lower.includes(term)) leaks.push(`${where}  contains private word #${n + 1}`); });
      if (hasMachinePath(line)) machinePaths.push(`${where}  holds a folder path from a particular computer`);
      // This script names its own folders and placeholders, so it is not searched for them.
      if (rel !== 'scripts/export-public.mjs') {
        // A test comment may say which internal review a case came from. That is listed, and does not fail the export.
        for (const folder of EXCLUDED) if (line.includes(folder)) (rel.startsWith('test/') ? testNotes : brokenLinks).push(`${where}  mentions ${folder}, which is not published`);
        for (const item of OPEN_ITEMS) if (item.pattern.test(line)) open.push(`${where}  ${item.what}`);
      }
      for (const address of line.match(EMAIL) ?? []) {
        const domain = address.slice(address.lastIndexOf('@') + 1);
        if (!SAFE_EMAIL_DOMAINS.test(domain) && !addresses.has(address)) addresses.set(address, where);
      }
    });
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(out, 'package.json'), 'utf8'));
  if (manifest.private === true) open.push('package.json  still says "private": true (remove it only when publishing is approved)');

  const say = (title, list, limit = 40) => {
    console.log(`\n${title}: ${list.length}`);
    for (const line of list.slice(0, limit)) console.log(`  ${line}`);
    if (list.length > limit) console.log(`  ... and ${list.length - limit} more`);
  };
  console.log(`Exported commit ${commit.slice(0, 12)} to ${out}`);
  console.log(`Files written: ${files.length}. Left out: ${EXCLUDED.join(', ')}`);
  if (dirty) console.log('Note: this repository has uncommitted changes. They are NOT in the export.');
  console.log(termsFile ? `Private words checked: ${terms.length} (from a file outside the repository)` : 'No private-words file was given, so that search was skipped.');
  say('Private words found (must be 0)', leaks);
  say('Machine folder paths found (must be 0)', machinePaths);
  say('Links into folders that are not published (must be 0)', brokenLinks);
  say('Test comments that name an unpublished folder (harmless, tidy when convenient)', testNotes);
  say('Placeholders to replace before publishing', open);
  say('Email addresses to look at (test data is fine, a real person\'s address is not)', [...addresses].map(([address, where]) => `${where}  ${address}`), 25);
  console.log('\nNothing was committed or pushed. The folder has no git history yet.');
  // Some test projects have their own .gitignore that names files the tests need, so a plain "git add" leaves them out.
  console.log('For the first commit use "git add --all --force", or some test files are left out.');
  process.exit(leaks.length || machinePaths.length || brokenLinks.length ? 1 : 0);
}

// Run only when started as a script, so that a test can import the rules above.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
