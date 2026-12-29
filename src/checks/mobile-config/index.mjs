// mobile-config: static review of Expo / React Native configuration, plus optional MobSF over a built APK.
// app.json and app.config.json are parsed as data. app.config.js/.ts/.mjs/.cjs are only read as text (regex heuristics): vsg never executes repository code.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { decodeText } from '../../core/scope.mjs';
import { importMobsf, runMobsf } from './mobsf.mjs';

export const id = 'mobile-config';
export const title = 'Mobile (Expo) configuration';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 1000;

const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');
const readText = (repo, rel) => { try { return decodeText(fs.readFileSync(path.join(repo, rel))) ?? ''; } catch { return ''; } };
const readJson = (repo, rel) => { try { return JSON.parse(readText(repo, rel)); } catch { return null; } };
const CONFIG_JSON = new Set(['app.json', 'app.config.json']);
const CONFIG_TEXT = /^app\.config\.(?:js|ts|mjs|cjs)$/;

export const HIGH_RISK_PERMISSIONS = {
  READ_SMS: 'reads text messages',
  RECEIVE_SMS: 'receives text messages',
  READ_CALL_LOG: 'reads the call log',
  SYSTEM_ALERT_WINDOW: 'draws over other apps (a common overlay-attack permission)',
  REQUEST_INSTALL_PACKAGES: 'can prompt to install other apps',
  MANAGE_EXTERNAL_STORAGE: 'all-files access to shared storage',
  ACCESS_BACKGROUND_LOCATION: 'reads location while the app is in the background',
};
const PERM_RE = new RegExp(`\\b(?:android\\.permission\\.)?(${Object.keys(HIGH_RISK_PERMISSIONS).join('|')})\\b`, 'g');

/** Dependencies of the package.json in this directory or the nearest parent. */
function depsNear(repo, dir) {
  for (let d = dir; ; d = dirOf(d)) {
    const j = readJson(repo, d ? `${d}/package.json` : 'package.json');
    if (j) return new Set(['dependencies', 'devDependencies', 'optionalDependencies'].flatMap((k) => Object.keys(j[k] ?? {})));
    if (!d) return new Set();
  }
}

const quoted = (s) => [...String(s).matchAll(/['"`]([^'"`]+)['"`]/g)].map((m) => m[1]);

/** Facts from a parsed Expo config object. */
function factsFromJson(raw) {
  const e = raw?.expo && typeof raw.expo === 'object' ? raw.expo : raw ?? {};
  const plugins = Array.isArray(e.plugins) ? e.plugins : [];
  const bp = plugins.filter((p) => Array.isArray(p) && p[0] === 'expo-build-properties').map((p) => p[1] ?? {});
  const ats = e.ios?.infoPlist?.NSAppTransportSecurity ?? {};
  const filters = Array.isArray(e.android?.intentFilters) ? e.android.intentFilters : [];
  return {
    updatesSigned: !!e.updates?.codeSigningCertificate,
    cleartext: e.android?.usesCleartextTraffic === true || bp.some((p) => p.android?.usesCleartextTraffic === true),
    atsArbitrary: Object.entries(ats).some(([k, v]) => /^NSAllowsArbitraryLoads/.test(k) && v === true),
    atsDomains: Object.keys(ats.NSExceptionDomains ?? {}),
    permissions: [...new Set((Array.isArray(e.android?.permissions) ? e.android.permissions : []).map((p) => String(p).replace(/^android\.permission\./, '')).filter((p) => HIGH_RISK_PERMISSIONS[p]))],
    schemes: [].concat(e.scheme ?? []).map(String),
    intentFilters: filters.flatMap((f) => [].concat(f.data ?? []).map((d) => `${d.scheme ?? '*'}://${d.host ?? ''}${d.pathPrefix ?? d.path ?? ''}`)).concat(filters.length && !filters.some((f) => f.data) ? ['(no data element)'] : []),
    hasFilters: filters.length > 0,
  };
}

/** Same facts from the text of a JS/TS config (regex only; the file is never loaded). */
function factsFromText(text) {
  const scheme = /\bscheme\s*:\s*(\[[^\]]*\]|['"`][^'"`]+['"`])/.exec(text);
  return {
    updatesSigned: /codeSigningCertificate/.test(text),
    cleartext: /usesCleartextTraffic\s*:\s*true/.test(text),
    atsArbitrary: /NSAllowsArbitraryLoads\w*\s*:\s*true/.test(text),
    atsDomains: /NSExceptionDomains\s*:\s*\{\s*[^}\s]/.test(text) ? ['(see file)'] : [],
    permissions: [...new Set([...text.matchAll(PERM_RE)].map((m) => m[1]))],
    schemes: scheme ? quoted(scheme[1]) : [],
    intentFilters: [],
    hasFilters: /intentFilters\s*:/.test(text),
  };
}

const lineOf = (text, re) => { const i = text.search(re); return i < 0 ? undefined : text.slice(0, i).split('\n').length; };

function findingsFor(file, text, facts, { heuristic, hasUpdates }) {
  const confidence = heuristic ? 'low' : 'high';
  const how = heuristic ? ' (found by reading the file as text; vsg does not run JavaScript or TypeScript configs, so confirm it)' : '';
  const mk = (key, severity, title, description, fix, re) => ({
    category: 'config', severity, confidence, tool: 'vsg', ruleId: `vsg/mobile/${key}`, key: `mobile:${key}`, title,
    description: description + how, location: { file, line: lineOf(text, re) }, evidence: `file: ${file}`, fix,
  });
  const out = [];
  if (hasUpdates && !facts.updatesSigned) {
    out.push(mk('updates-unsigned', 'medium', 'expo-updates is installed but over-the-air updates are not code-signed',
      'The app depends on expo-updates and the config has no updates.codeSigningCertificate, so the app accepts any update the update server returns. Anyone who can alter the update host or the CDN path can ship code to every installation.',
      'Generate a code-signing certificate and key (npx expo-updates codesigning:generate), set updates.codeSigningCertificate and updates.codeSigningMetadata in the app config, and sign each update when publishing. Keep the private key out of the repository.', /expo-updates|"updates"|updates\s*:/));
  }
  if (facts.cleartext) {
    out.push(mk('android-cleartext', 'medium', 'Android cleartext (HTTP) traffic is allowed',
      'android.usesCleartextTraffic is true, so the Android app may send and receive data over plain HTTP that anyone on the network can read or change.',
      'Remove usesCleartextTraffic (or set it to false) and serve every endpoint over HTTPS. If one development host needs HTTP, scope it with a network security config for debug builds only.', /usesCleartextTraffic/));
  }
  if (facts.atsArbitrary) {
    out.push(mk('ios-ats-disabled', 'medium', 'iOS App Transport Security is disabled (NSAllowsArbitraryLoads)',
      'NSAppTransportSecurity allows arbitrary loads, which turns off the HTTPS requirement for the whole iOS app.',
      'Remove NSAllowsArbitraryLoads and move every endpoint to HTTPS. If one legacy host cannot, use a narrow NSExceptionDomains entry for that host only.', /NSAllowsArbitraryLoads/));
  }
  if (facts.atsDomains.length) {
    out.push(mk('ios-ats-exceptions', 'medium', `iOS App Transport Security exception domains: ${facts.atsDomains.join(', ')}`,
      'NSExceptionDomains weakens the HTTPS requirement for the listed hosts (cleartext HTTP or older TLS).',
      'Remove each exception once the host serves modern TLS. Keep the list to hosts you control and review it before each release.', /NSExceptionDomains/));
  }
  for (const p of facts.permissions) {
    out.push(mk(`permission-${p}`, 'low', `High-risk Android permission requested: ${p}`,
      `The app asks for ${p}, which ${HIGH_RISK_PERMISSIONS[p]}. Google Play restricts several of these, and a compromised app with them can do real harm.`,
      `Confirm the feature needs ${p}. If it does not, remove it from android.permissions (and from any plugin that adds it).`, new RegExp(p)));
  }
  if (facts.schemes.length) {
    out.push(mk('deep-link-schemes', 'info', `Deep link scheme(s): ${facts.schemes.join(', ')}`,
      'Custom URL schemes can be claimed by any other app on the device. Listed so the agent review can read the handlers (Linking, Expo Router routes) and check that links never carry tokens or trigger sensitive actions without confirmation.',
      'Prefer HTTPS app links or universal links for sign-in and payment redirects; treat every link parameter as untrusted input. See playbook/mobile-expo.md.', /\bscheme\b/));
  }
  if (facts.hasFilters) {
    out.push(mk('intent-filters', 'info', `Android intent filters declared${facts.intentFilters.length ? `: ${facts.intentFilters.slice(0, 5).join(', ')}` : ''}`,
      'Intent filters make the app reachable from links and other apps. Listed so the agent review can read the handlers behind them.',
      'Verify autoVerify app links where possible and validate all incoming data. See playbook/mobile-expo.md.', /intentFilters/));
  }
  return out;
}

const isReactNative = (repo, detection) => detection.packageJsons.some((pj) => {
  const j = readJson(repo, pj);
  return j && ['dependencies', 'devDependencies'].some((k) => j[k]?.['react-native']);
});

export const applies = (ctx) => (ctx.detection.expo || isReactNative(ctx.repo, ctx.detection)
  ? true
  : { applies: false, reason: 'no Expo or React Native project was detected' });

export async function run(ctx, deps = {}) {
  const repo = ctx.repo;
  const files = listFiles(repo);
  const findings = [];
  const configs = [];
  const unreadable = [];
  for (const f of files) {
    const b = base(f);
    const deps_ = () => depsNear(repo, dirOf(f));
    if (CONFIG_JSON.has(b)) {
      const j = readJson(repo, f);
      if (!j || typeof j !== 'object') { configs.push({ file: f, mode: 'unreadable' }); unreadable.push(f); continue; }
      const d = deps_();
      if (!j.expo && !d.has('expo') && !d.has('react-native')) continue; // an app.json from some other tool
      configs.push({ file: f, mode: 'json' });
      findings.push(...findingsFor(f, readText(repo, f), factsFromJson(j), { heuristic: false, hasUpdates: d.has('expo-updates') }));
    } else if (CONFIG_TEXT.test(b)) {
      const text = readText(repo, f); // read as text only; never imported or executed
      if (!text.trim()) unreadable.push(f);
      configs.push({ file: f, mode: 'text-heuristic' });
      findings.push(...findingsFor(f, text, factsFromText(text), { heuristic: true, hasUpdates: deps_().has('expo-updates') }));
    }
  }

  let mobsf;
  const apk = ctx.config?.mobile?.apk ?? null;
  if (!apk) mobsf = { status: 'skipped', reason: 'No mobile.apk is set in vsg.config.json, so MobSF did not run.' };
  else if (ctx.offline) mobsf = { status: 'not_run', apk, reason: 'This run is offline, and MobSF cannot be kept off the network, so it did not run.' };
  else {
    const r = await runMobsf({ repo, apk, image: ctx.registry?.get('mobsf')?.image, runProcess: deps.runProcess ?? ctx.runProcess, fetchFn: deps.fetch });
    if (r.status === 'ran') {
      const imported = importMobsf(r.report, apk.replace(/\\/g, '/'));
      findings.push(...imported);
      mobsf = { status: 'ran', apk, imported: imported.length, image: ctx.registry?.get('mobsf')?.image };
    } else mobsf = { status: r.status, apk, reason: r.reason };
  }

  const evidence = { configs, mobsf, note: configs.length ? undefined : 'No Expo config file (app.json, app.config.json, app.config.js/ts) was found.' };
  // no mobile.apk is a choice, not a gap; an app file that was set and not analyzed is one
  const gaps = [
    ...(unreadable.length ? [`could not read ${unreadable.join(', ')} as an app configuration`] : []),
    ...(apk && mobsf.status !== 'ran' ? [`the app file ${apk} was not analyzed: ${mobsf.reason}`] : []),
  ];
  const reason = gaps.length ? `degraded: ${gaps.join('; ')}` : '';
  return { status: 'ran', degraded: gaps.length > 0, reason, findings, evidence };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
