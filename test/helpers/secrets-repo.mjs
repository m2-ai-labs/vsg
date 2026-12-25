// A temp git repository with generated secrets (never committed to this project): working tree, history only, build output,
// a public-prefixed service-role variable, plus a clean variant. Used by the secrets tests and the live proof.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const rand = (n) => Array.from(crypto.randomBytes(n), (b) => ALNUM[b % ALNUM.length]).join('');
const write = (root, rel, text) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); };

export function gitIn(dir, ...args) {
  return execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: 'pipe' }).toString();
}

/** Secrets in formats Betterleaks detects, assembled at runtime from parts. */
export const makeRepoSecrets = () => ({
  tree: `sk${'_'}live${'_'}${rand(24)}`,
  history: `ghp${'_'}${rand(36)}`,
  build: `sk${'_'}live${'_'}${rand(24)}`,
  serviceRole: rand(40),
});

/** variant: 'vulnerable' (cases a to d) or 'clean' (case e). Returns { root, secrets }. */
export function makeSecretRepo(root, variant = 'vulnerable', { init = true } = {}) {
  fs.mkdirSync(root, { recursive: true });
  const secrets = makeRepoSecrets();
  if (init) gitIn(root, 'init', '-q');
  write(root, '.gitignore', 'node_modules/\nbuild/\n.next/\n');
  write(root, 'package.json', JSON.stringify({ name: 'secrets-fixture', version: '1.0.0', dependencies: { next: '14.0.0' } }));
  if (variant === 'vulnerable') {
    write(root, 'old-config.js', `export const token = "${secrets.history}";\n`);
    if (init) { gitIn(root, 'add', '.'); gitIn(root, 'commit', '-qm', 'add config'); gitIn(root, 'rm', '-q', 'old-config.js'); gitIn(root, 'commit', '-qm', 'remove config'); }
    write(root, 'src/payments.js', `const stripe = "${secrets.tree}";\nexport default stripe;\n`);
    write(root, 'build/static/main.js', `var s="${secrets.build}";\n`);
    write(root, '.env.production', `NEXT_PUBLIC_SUPABASE_URL=https://example.test\nNEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${secrets.serviceRole}\n`);
  } else {
    write(root, '.env.example', 'NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nNEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\n');
    write(root, 'src/client.js', 'export const url = process.env.NEXT_PUBLIC_SUPABASE_URL;\nexport const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\nexport const pk = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;\n');
    write(root, 'build/static/main.js', 'var a=1;\n');
  }
  if (init) { gitIn(root, 'add', '-A'); gitIn(root, 'commit', '-qm', 'work'); }
  return { root, secrets };
}

/** Every generated value, for output searches. */
export const allValues = (secrets) => Object.values(secrets);
