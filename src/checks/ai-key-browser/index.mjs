// ai-key-browser: an AI provider key used from code that ships to the browser or app.
// Behavior spec: docs/checks/ai-key-browser.md. Reads source text and syntax trees only; nothing is run or imported.
import { projectFiles, readText } from '../_lib/source.mjs';
import { lineOf } from '../_lib/js-ast.mjs';
import { browserView, SECRET_SETTING, sorted } from '../service-role-browser/browser.mjs';
import { AI_IMPORT, AI_PACKAGE, HOST_TEXT, providerAddress, REQUEST_TEXT, usesIn } from './providers.mjs';

export const id = 'ai-key-browser';
export const title = 'AI provider keys are only used by your server';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'ai-key-in-browser';
const UNVERIFIED = 'ai-key-browser-unverified';
// what a file must not contain to count as having handed the AI work to the server
const KEY_LIKE = /\bsk-[A-Za-z0-9_-]{16,}|\bgsk_[A-Za-z0-9]{16,}|\bAIza[A-Za-z0-9_-]{30,}/;
const handlesAi = (text) => HOST_TEXT.test(text) || AI_IMPORT.test(text) || KEY_LIKE.test(text) || SECRET_SETTING.test(text);

export function applies(ctx) {
  const files = projectFiles(ctx);
  for (const file of files) {
    if (file !== 'package.json' && !file.endsWith('/package.json')) continue;
    try {
      const data = JSON.parse(readText(ctx, file).replace(/^\uFEFF/, ''));
      const names = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].flatMap((k) => Object.keys(data[k] ?? {}));
      if (names.some((n) => AI_PACKAGE.test(n))) return true;
    } catch { /* a broken manifest is reported by the run itself; the source is looked at next */ }
  }
  for (const file of files) {
    if (!/\.(?:[cm]?[jt]s|[jt]sx|vue|svelte)$/i.test(file)) continue;
    const text = readText(ctx, file);
    // a file that cannot be read may be the one that matters
    if (text === null || HOST_TEXT.test(text) || AI_IMPORT.test(text)) return true;
  }
  return { applies: false, reason: 'the project does not use an AI library or call an AI provider' };
}

const IMPACT = 'Anyone who opens your site or unpacks your app can copy the key and run AI requests that you pay for, until the key is replaced or the account runs out of money.';
/** The repair, naming only what this finding actually has. */
const fixFor = (use) => `Move the AI call to your own server (a route handler, server action or backend function). The browser sends only the question to your server; your server checks who is signed in, limits how often they can ask, adds the key and calls the provider. Read the key on the server from an environment variable without a public prefix (no NEXT_PUBLIC_, VITE_ or EXPO_PUBLIC_).${use.allow ? ' Remove dangerouslyAllowBrowser from the browser code.' : ''}${use.host ? ` The browser must no longer call ${use.host} itself or set the key header.` : ''} Replace the key in the provider dashboard if the app was ever deployed or shared.`;
const VERIFY = 'Open the site, use the AI feature and watch the network tab of the browser developer tools: requests must go to your own address only and no provider key may appear. Then rerun VSG.';

const TITLES = {
  client: 'Your AI provider key is used in code that reaches the browser',
  allow: 'An AI client is explicitly allowed to run in the browser with your key',
  request: 'The browser calls an AI provider directly with a key',
  untraced: 'Could not verify: where the AI key used in the browser comes from',
  requestUntraced: 'Could not verify: where the AI key sent from the browser comes from',
  proxy: 'Could not verify: an AI client in the browser sends requests to another address',
  shared: 'Could not verify: an AI client sits in a file that browser code could import',
  unparsed: 'Could not verify: a file that VSG could not read imports this AI client',
  headers: 'Could not verify: what the browser sends to an AI provider',
  unread: 'Could not verify: browser code names an AI provider address VSG cannot follow',
  guarded: 'Could not verify: an AI key use in browser code is behind a browser test',
};

function describe(why, use, verdict) {
  const via = verdict.via ? `The browser file ${verdict.via} imports this file.` : 'This file is browser code.';
  switch (why) {
    case 'headers': return `A ${use.what} request to ${use.host} gets its headers from code VSG cannot read (a helper, a shared client or a value passed in). Check by hand that your own provider key is not among them. ${via}`;
    case 'unread': return `This file holds an AI provider address, and VSG could not follow how it is called (your own request helper, a shared client, a WebSocket or another library). Check by hand that no provider key is sent from the browser. ${via}`;
    case 'client': return `${use.what} gets its key from ${use.from}. ${via}`;
    case 'allow': return `${use.what} sets dangerouslyAllowBrowser to true, which turns off the protection that stops the key being used in a browser. It uses ${use.from}. ${via}`;
    case 'request': return `A ${use.what} request to ${use.host} sends a key taken from ${use.from}. ${via}`;
    case 'untraced': return `${use.what} runs in browser code and VSG cannot tell where its key comes from. Check by hand: if this value is your own provider key delivered to the browser, every visitor can copy it, so move the call to your server. If it is a key the visitor typed in, this is fine (so is a short-lived token from your server). ${via}`;
    case 'requestUntraced': return `A ${use.what} request to ${use.host} sends a key VSG cannot trace. Check by hand: if this value is your own provider key delivered to the browser, every visitor can copy it. If it is a key the visitor typed in, or a short-lived token from your server, this is fine. ${via}`;
    case 'proxy': return `${use.what} runs in browser code and points to an address that is not an AI provider or your own computer. That is the right design if it is your own server and the real key stays there. Check that the address is yours and that the key given here is not a real provider key. ${via}`;
    case 'shared': return `${use.what ?? 'An AI client'} is created in a file without \`import "server-only"\`. No browser file imports it today, but one wrong import would ship the key code to the browser. Add that import at the top of the file.`;
    case 'unparsed': return `${verdict.importer} imports this file and could not be parsed, so VSG cannot tell whether it is browser code. Fix its syntax, or check by hand that it never runs in the browser.`;
    default: return `${use.what} is inside a \`typeof window\` test in code that reaches the browser. Check by hand that this branch only runs on the server. ${via}`;
  }
}

function finding(file, use, verdict) {
  const bad = verdict.kind === 'vulnerable';
  const rule = bad ? RULE : UNVERIFIED;
  const subject = `file:${file}`;
  return {
    category: 'secret', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: bad ? 'critical' : 'medium', confidence: bad ? 'high' : 'low', unverified: !bad,
    cwe: ['CWE-798'], location: { file, line: use.line }, title: TITLES[verdict.why], description: describe(verdict.why, use, verdict), impact: IMPACT,
    fix: verdict.why === 'shared' ? 'Put `import "server-only"` at the top of this file (install the small server-only package), so the build fails if browser code ever imports it.'
      : bad ? fixFor(use) : `Only if this is your own provider key or account: ${fixFor(use)}`,
    verify: VERIFY,
    evidence: `${file}:${use.line} ${use.what}${use.host ? ` to ${use.host}` : ''}, key from ${use.from}${verdict.via ? `; imported from ${verdict.via}` : ''}`,
  };
}

export async function run(ctx) {
  const view = browserView(ctx);
  // files that name a provider address: a request to it may be written in a file that imports them
  const hostFiles = new Set(view.files.filter((f) => HOST_TEXT.test(view.text(f))));
  const uses = new Map(); // file -> uses
  const handled = new Set(); // files where a provider request was read
  const broken = [];
  for (const file of view.files) {
    const text = view.text(file);
    const library = AI_IMPORT.test(text);
    // a request in this file may reach a provider through an address or a client that another file defines
    const requests = REQUEST_TEXT.test(text) && (hostFiles.has(file)
      || (hostFiles.size > 0 && [...text.matchAll(/(?:\bfrom|\brequire\s*\()\s*['"]([^'"\n]+)['"]/g)].some((m) => hostFiles.has(view.resolve(file, m[1])))));
    if (!library && !requests && !hostFiles.has(file)) continue;
    const program = view.program(file);
    if (!program) { broken.push(file); continue; }
    const found = usesIn(view, file, program);
    if (found.uses.length) uses.set(file, found.uses);
    if (found.handled) handled.add(file);
  }
  // A provider address that no read request explains, here or in a file that imports it, is not "nothing there".
  const importers = new Map();
  for (const file of view.files) {
    for (const m of view.text(file).matchAll(/(?:\bfrom|\brequire\s*\(|\bimport\s*\()\s*['"]([^'"\n]+)['"]/g)) {
      const to = view.resolve(file, m[1]);
      if (to) importers.set(to, [...(importers.get(to) ?? []), file]);
    }
  }
  const explained = (file) => {
    const queue = [file];
    for (let i = 0; i < queue.length; i++) {
      if (uses.has(queue[i]) || handled.has(queue[i])) return true;
      for (const from of importers.get(queue[i]) ?? []) if (!queue.includes(from)) queue.push(from);
    }
    return false;
  };
  for (const file of sorted(hostFiles)) {
    const program = explained(file) ? null : view.program(file);
    const node = program ? providerAddress(program) : null;
    if (node) uses.set(file, [{ level: 'maybe', why: 'unread', what: 'provider address', key: 'unknown', from: 'a request VSG cannot follow', line: lineOf(node) ?? 1, start: node.start, place: view.placeOf(file, node, [program]) }]);
  }
  const targets = [...uses].filter(([, list]) => list.some((u) => u.level !== 'safe' && u.place !== 'server')).map(([file]) => file);
  const places = targets.length ? view.judge(targets) : new Map();

  const findings = [];
  const subjects = [];
  const unparsedImporters = new Set();
  for (const file of sorted(uses.keys())) {
    const risky = (uses.get(file) ?? []).filter((u) => u.level !== 'safe' && u.place !== 'server');
    const where = places.get(file);
    let verdict = null;
    let use = risky[0];
    if (risky.length) {
      if (where.browser) {
        const bad = risky.find((u) => u.level === 'bad' && u.place === 'file');
        use = bad ?? risky[0];
        verdict = bad ? { kind: 'vulnerable', why: bad.why, via: where.via } : { why: use.place === 'guarded' ? 'guarded' : use.why, via: where.via };
      } else if (where.unparsedImporter) {
        verdict = { why: 'unparsed', importer: where.unparsedImporter };
        unparsedImporters.add(where.unparsedImporter);
      } else if (use.why !== 'unread') {
        // only clients can be picked up by an import; a request inside a server helper is not reported
        const client = risky.find((u) => u.what.endsWith('(...)'));
        if (client && !view.isServerPlace(file)) { use = client; verdict = { why: 'shared' }; }
      }
    }
    if (verdict) findings.push(finding(file, use, verdict));
    subjects.push({ id: `file:${file}`, file, state: !verdict ? 'safe' : verdict.kind === 'vulnerable' ? 'vulnerable' : 'unverified' });
  }

  // A file that stopped using a provider and now asks the app's own server is a subject too, so that a retest can confirm the
  // repair. Only when nothing at all is reported: otherwise the key may simply have moved to the file that is.
  if (!findings.length) {
    const serverHasIt = [...uses].some(([file, list]) => view.isServerPlace(file) || list.some((u) => u.place === 'server'));
    for (const file of view.files) {
      if (!uses.has(file) && view.handsOver(file, handlesAi, serverHasIt)) subjects.push({ id: `file:${file}`, file, state: 'safe' });
    }
    subjects.sort((a, b) => (a.id < b.id ? -1 : 1));
  }

  const bad = sorted(new Set([...view.unreadable, ...broken, ...unparsedImporters]));
  const reason = bad.length ? `degraded: could not read or parse ${bad.slice(0, 10).join(', ')}${bad.length > 10 ? ` and ${bad.length - 10} more` : ''}` : `checked ${uses.size} file(s) that use an AI provider`;
  return { status: 'ran', degraded: bad.length > 0, reason, findings, subjects, evidence: { providerFiles: uses.size, unread: bad } };
}
