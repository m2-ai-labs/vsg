// Simple static discovery for the agent brief: where untrusted input and authorization decisions live, and which environment variable
// names the code and env files mention. It reads names and paths only; no value from any environment file is ever kept.
import fs from 'node:fs';
import path from 'node:path';
import { isTestPath } from '../checks/_lib/test-files.mjs';
import { listFiles } from '../core/detect.mjs';

const MAX_BYTES = 256 * 1024;
const MAX_SOURCE_FILES = 4000;
const SOURCE = /\.(?:[cm]?[jt]sx?|py|sql)$|(?:^|\/)config\.toml$/;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);

export const GROUPS = [
  ['routes', 'Route handlers and API routes'],
  ['actions', 'Server actions'],
  ['webhooks', 'Webhook and integration handlers'],
  ['auth', 'Auth middleware and authorization helpers'],
  ['payments', 'Payment code'],
  ['supabase', 'Supabase migrations, policies and functions'],
  ['ai', 'AI SDK call sites and tool handlers'],
  ['expo', 'Expo screens that call APIs'],
  ['python', 'Python entry points and desktop code'],
];

function routeWhy(file, text) {
  if (/(^|\/)app\/(?:.*\/)?route\.[cm]?[jt]sx?$/.test(file)) {
    const methods = [...text.matchAll(/export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g)].map((m) => m[1]);
    return `Next.js route handler${methods.length ? ` (${[...new Set(methods)].join(', ')})` : ''}`;
  }
  if (/(^|\/)pages\/api\//.test(file)) return 'Next.js pages API route';
  if (/(^|\/)supabase\/functions\/[^/]+\/index\.[jt]s$/.test(file)) return 'Supabase Edge Function';
  if (/\.[cm]?[jt]sx?$/.test(file) && /\b(?:router|app|server|fastify)\.(?:get|post|put|patch|delete|all)\(\s*['"`]/.test(text)) return 'Express-style route handlers';
  if (file.endsWith('.py') && /@(?:\w+\.)?(?:route|get|post|put|patch|delete)\(\s*['"]|\bpath\(\s*['"]/.test(text)) return 'Python web handlers';
  return null;
}

const DIRECTIVE = /^\s*['"]use server['"]/m;
const WEBHOOK = /constructEvent|stripe-signature|x-hub-signature|x-signature|svix|verifyWebhook|webhooks?\.(?:verify|construct)|hmac/i;
const AUTH_NAME = /^(?:auth|authz|authn|session|sessions|permissions?|rbac|guards?|roles?|policy|policies|acl|middleware)(?:[-_.]|$)/i;
const AUTH_EXPORT = /export\s+(?:async\s+)?(?:function|const)\s+(?:require\w+|with\w*Auth\w*|is(?:Admin|Owner|Member)\w*|can[A-Z]\w*|assert\w*|get(?:Session|CurrentUser|User)\w*)/;
const PAYMENT = /\bstripe\b|paymentIntent|checkout\.sessions|createCheckout|subscription|priceId|unit_amount/i;
const AI_CALL = /from\s+['"](?:openai|@anthropic-ai\/sdk|ai|@ai-sdk\/[^'"]+|@google\/genai|@google\/generative-ai|groq-sdk|@mistralai\/[^'"]+)['"]|require\(\s*['"](?:openai|@anthropic-ai\/sdk)['"]\s*\)|^\s*(?:import|from)\s+(?:openai|anthropic)\b/m;
const AI_TOOL = /tool_calls?|tool_use|toolCall|tools\s*:|function_call|tool-?handler|runTool/i;
const EXPO_API = /\bfetch\(|axios|\bsupabase\s*\.|\.functions\.invoke|apiClient/;
const PY_MAIN = /if\s+__name__\s*==\s*['"]__main__['"]/;
const PY_DESKTOP = /^\s*(?:import|from)\s+(?:tkinter|PyQt\d|PySide\d|wx|win32\w*|pywintypes|winreg|ctypes|subprocess)\b/m;

/** Returns [[groupKey, why]] for one source file. */
function classify(file, text, detection) {
  const hits = [];
  const name = base(file);
  const stem = name.replace(/\.[^.]+$/, '');
  const route = routeWhy(file, text);
  if (route) hits.push(['routes', route]);
  if (DIRECTIVE.test(text) && /\.[cm]?[jt]sx?$/.test(file)) hits.push(['actions', "file uses the 'use server' directive"]);
  if (/webhook/i.test(file) || WEBHOOK.test(text)) hits.push(['webhooks', /webhook/i.test(file) ? 'webhook path' : 'signature or webhook verification code']);
  if (/(^|\/)middleware\.[cm]?[jt]s$/.test(file)) hits.push(['auth', 'Next.js middleware']);
  else if (AUTH_NAME.test(stem) || /(^|\/)(?:auth|authz|permissions|guards)\//.test(file) || AUTH_EXPORT.test(text)) hits.push(['auth', 'auth, session or role helper']);
  if (detection.stripe && PAYMENT.test(text) && !/^supabase\//.test(file)) hits.push(['payments', 'payment or price handling']);
  if (/(^|\/)supabase\//.test(file) && file.endsWith('.sql')) hits.push(['supabase', /create\s+policy|row level security/i.test(text) ? 'SQL with policies or RLS statements' : 'SQL migration']);
  else if (file.endsWith('.sql') && /create\s+policy|row level security/i.test(text)) hits.push(['supabase', 'SQL with policies or RLS statements']);
  else if (/(^|\/)supabase\/config\.toml$/.test(file)) hits.push(['supabase', 'Supabase project configuration']);
  else if (/(^|\/)supabase\/functions\//.test(file)) hits.push(['supabase', 'Edge Function code']);
  if (AI_CALL.test(text)) hits.push(['ai', 'AI SDK import']);
  else if (/tool/i.test(name) && AI_TOOL.test(text)) hits.push(['ai', 'AI tool handler']);
  if (detection.expo && /\.[jt]sx?$/.test(file) && /(^|\/)(?:app|screens|src\/screens|src\/app)\//.test(file) && EXPO_API.test(text)) hits.push(['expo', 'screen or component that calls an API']);
  if (file.endsWith('.py')) {
    if (PY_MAIN.test(text) || ['main.py', '__main__.py', 'app.py', 'manage.py', 'cli.py', 'wsgi.py', 'asgi.py'].includes(name)) hits.push(['python', 'Python entry point']);
    else if (PY_DESKTOP.test(text)) hits.push(['python', 'desktop UI, Windows API or subprocess use']);
  }
  return hits;
}

const ENV_FILE = /(^|\/)(?:\.env(?:\.[\w.-]+)?|[\w.-]+\.env)$/;
const ENV_USE = [
  /process\.env\.([A-Za-z_][A-Za-z0-9_]{0,63})/g, /process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]\s*\]/g,
  /import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]{0,63})/g, /Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]/g,
  /os\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]/g, /os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]/g,
];
const PUBLIC_PREFIX = /^(?:NEXT_PUBLIC_|EXPO_PUBLIC_|VITE_|PUBLIC_|REACT_APP_)/;
const SECRETISH = /SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN|API_KEY/i;

/** Returns { groups: { key: [{ file, why }] }, envNames: [{ name, clientExposed, looksSecret }], filesRead }. Names only. */
export function discover(repo, detection, files = listFiles(repo)) {
  const groups = Object.fromEntries(GROUPS.map(([k]) => [k, []]));
  const names = new Set();
  let read = 0;
  for (const file of files) {
    if (ENV_FILE.test(file)) {
      let text = '';
      try { if (fs.statSync(path.join(repo, file)).size < MAX_BYTES) text = fs.readFileSync(path.join(repo, file), 'utf8'); } catch { /* unreadable */ }
      for (const m of text.matchAll(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,63})\s*=/gm)) names.add(m[1]); // the value is never captured
      continue;
    }
    if (!SOURCE.test(file) || isTestPath(file) || read >= MAX_SOURCE_FILES) continue;
    let text;
    try {
      const abs = path.join(repo, file);
      if (fs.statSync(abs).size > MAX_BYTES) continue;
      text = fs.readFileSync(abs, 'utf8');
    } catch { continue; }
    read++;
    for (const [group, why] of classify(file, text, detection)) groups[group].push({ file, why });
    for (const re of ENV_USE) for (const m of text.matchAll(re)) names.add(m[1]);
  }
  const envNames = [...names].sort().map((name) => ({ name, clientExposed: PUBLIC_PREFIX.test(name), looksSecret: SECRETISH.test(name) }));
  return { groups, envNames, filesRead: read };
}
