// Which Supabase project belongs to this repository, and which public key to ask it with (docs/live-contract.md, section 4).
// Reasons name files and variables, never a value: these files also hold secrets.
import { projectFiles, readText } from '../checks/_lib/source.mjs';
import { isPublicKey, keyClaims } from './supabase-key.mjs';

const PREFIXES = ['NEXT_PUBLIC_', 'VITE_', 'EXPO_PUBLIC_', 'PUBLIC_', ''];
export const URL_VARIABLES = PREFIXES.map((p) => `${p}SUPABASE_URL`);
const KEY_NAMES = ['SUPABASE_ANON_KEY', 'SUPABASE_PUBLISHABLE_KEY', 'SUPABASE_PUBLISHABLE_DEFAULT_KEY', 'SUPABASE_PUBLISHABLE_OR_ANON_KEY'];
export const KEY_VARIABLES = PREFIXES.flatMap((p) => KEY_NAMES.map((n) => `${p}${n}`));
const ENV_FILE = /(^|\/)\.env(\.[A-Za-z0-9_.-]+)?$/;
const PLACEHOLDER_FILE = /\.(?:example|sample|template|dist)$/i;

/** [{ file, name, value }] for the variables asked for, from every env file that is not an example. */
function envValues(ctx, names) {
  const wanted = new Set(names);
  const out = [];
  for (const file of projectFiles(ctx).filter((f) => ENV_FILE.test(f) && !PLACEHOLDER_FILE.test(f)).sort()) {
    for (const line of (readText(ctx, file) ?? '').split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
      if (!m || !wanted.has(m[1])) continue;
      const quoted = /^(["'])(.*?)\1/.exec(m[2]);
      const value = (quoted ? quoted[2] : m[2].replace(/\s+#.*$/, '')).trim();
      if (value) out.push({ file, name: m[1], value });
    }
  }
  return out;
}

function configSupabase(ctx) {
  if (!projectFiles(ctx).includes('vsg.config.json')) return {};
  try { return JSON.parse((readText(ctx, 'vsg.config.json') ?? '{}').replace(/^\uFEFF/, ''))?.supabase ?? {}; } catch { return {}; }
}

export const mentionsSupabase = (ctx) => Boolean(configSupabase(ctx).url) || envValues(ctx, URL_VARIABLES).length > 0;

const originOf = (text) => {
  try {
    const u = new URL(text);
    return u.pathname === '/' && !u.search && !u.hash && !u.username && !u.password && /^https?:$/.test(u.protocol) ? u.origin : null;
  } catch { return null; }
};
const where = (s) => `${s.name} in ${s.file}`;

/** { ok: true, url, fromConfig, source } or { ok: false, reason }. supabase.url in vsg.config.json, when set, wins over the env files. */
export function findProject(ctx) {
  const config = configSupabase(ctx);
  const sources = typeof config.url === 'string' && config.url ? [{ file: 'vsg.config.json', name: 'supabase.url', value: config.url }] : envValues(ctx, URL_VARIABLES);
  if (!sources.length) return { ok: false, reason: 'No Supabase address was found. Set supabase.url in vsg.config.json, or keep NEXT_PUBLIC_SUPABASE_URL (or your framework\'s public equivalent) in an env file.' };
  const unreadable = sources.find((s) => !originOf(s.value));
  if (unreadable) return { ok: false, reason: `${where(unreadable)} is not a plain project address, so VSG cannot tell which project is yours.` };
  const origins = new Set(sources.map((s) => originOf(s.value)));
  if (origins.size > 1) return { ok: false, reason: `Two sources disagree about which Supabase project this is: ${sources.map(where).join(', ')}. Set supabase.url in vsg.config.json to the one your live site uses, then run again.` };
  const url = [...origins][0];
  const projectRef = typeof config.projectRef === 'string' ? config.projectRef : null;
  const host = new URL(url).hostname;
  if (projectRef && host.endsWith('.supabase.co') && host !== `${projectRef}.supabase.co`) return { ok: false, reason: 'The Supabase address does not match supabase.projectRef in vsg.config.json.' };
  return { ok: true, url, fromConfig: sources[0].file === 'vsg.config.json', source: where(sources[0]) };
}

/** The public key: from the environment, else from the env files. { ok: true, key } or { ok: false, reason }. */
export function findKey(ctx, fromEnvironment, url) {
  let key = fromEnvironment || null;
  let source = 'VSG_SUPABASE_ANON_KEY';
  if (!key) {
    // a file that names a different project (a local stack, say) holds that project's key, not this one's
    const others = new Set(envValues(ctx, URL_VARIABLES).filter((s) => originOf(s.value) !== url).map((s) => s.file));
    const all = envValues(ctx, KEY_VARIABLES);
    const found = all.filter((f) => !others.has(f.file));
    if (!found.length && all.length) return { ok: false, reason: `The public keys in the env files (${all.map(where).join(', ')}) sit beside a different project address, so they were not used. Set the VSG_SUPABASE_ANON_KEY environment variable to the public key of the project being tested.` };
    if (!found.length) return { ok: false, reason: 'No public key was found. Set the VSG_SUPABASE_ANON_KEY environment variable to the publishable or anon (public) key of your project.' };
    if (new Set(found.map((f) => f.value)).size > 1) return { ok: false, reason: `Two sources disagree about the public anon key: ${found.map(where).join(', ')}. Set VSG_SUPABASE_ANON_KEY to the one your live site uses.` };
    key = found[0].value;
    source = where(found[0]);
  }
  if (!isPublicKey(key)) return { ok: false, reason: `The key in ${source} is not an anon key or a publishable key, so it was not sent anywhere. Use the publishable key (sb_publishable_...) or the "anon public" key. Never put a secret or service_role key there.` };
  const ref = keyClaims(key)?.ref;
  const host = new URL(url).hostname;
  if (ref && host.endsWith('.supabase.co') && host !== `${ref}.supabase.co`) return { ok: false, reason: `The key in ${source} belongs to a different Supabase project than the address found in the repository.` };
  return { ok: true, key };
}
