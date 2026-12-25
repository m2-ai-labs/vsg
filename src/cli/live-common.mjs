// Shared by vsg url and vsg release: authorize the target before any request, then build the rate-limited live session. With --active,
// also read the test accounts and the resource list, and prove ownership before any active request.
import fs from 'node:fs';
import path from 'node:path';
import { loadOwn } from '../checks/live-isolation/own.mjs';
import { loadConfig } from '../core/accept.mjs';
import { UsageError } from '../core/errors.mjs';
import { vsgHome } from '../core/paths.mjs';
import { vsgVersion } from '../core/pipeline.mjs';
import { readProof } from '../live/proof.mjs';
import { loadResources, readAccounts } from '../live/resources.mjs';
import { createSession, databaseHostProblem } from '../live/session.mjs';
import { findKey, findProject } from '../live/supabase-source.mjs';
import { authorize, isLoopback, resolveRate } from '../live/targets.mjs';

export const LIVE_OPTIONS = [
  { flag: '--rate', type: 'string', arg: 'n', help: 'Requests per second (default 2; more only for a loopback origin registered as local in ~/.vsg/targets.json, and never with --active)' },
  { flag: '--active', type: 'bool', help: 'Also run the two active tests (database exposure, cross-account). Needs ownership proof: see vsg verify' },
  { flag: '--resources', type: 'string', arg: 'file', help: 'With --active: list of account A\'s addresses (default: vsg.live.json in the project)' },
];

export const homeOf = (io) => io.env?.VSG_HOME || vsgHome();

/** Offline means no request at all, so a live check of a URL cannot be asked for together with it. */
export function refuseOffline(io, flag = false) {
  if (flag || io.env?.VSG_OFFLINE === '1') throw new UsageError('A check of a live site cannot be combined with --offline (or VSG_OFFLINE=1): it sends requests. Nothing was sent.');
}

/** Said before the first active request: which database the exposure test would ask, or what it still needs to ask it. */
function databaseNotice(repo, anonKey, rules) {
  if (!repo) return null;
  const ctx = { repo };
  const project = findProject(ctx);
  if (!project.ok || !findKey(ctx, anonKey, project.url).ok || databaseHostProblem(project.url, rules)) return null;
  const { host } = new URL(project.url);
  if (rules.supabaseHosts.includes(host.toLowerCase())) return `Database host that will be queried: ${host}`;
  return `Your project files name the database ${host}. It is queried only if your site's own pages or scripts name it, or you confirm it by adding "supabaseHosts": ["${host}"] to this site's entry in ~/.vsg/targets.json.`;
}

/** The warning of rail 8, or null. An origin known only from a project file is not one the builder registered as local or staging. */
export function productionWarning(auth) {
  const registered = path.basename(auth.entry.source) === 'targets.json';
  if (registered ? auth.environment !== 'production' : isLoopback(auth.hostname)) return null;
  return `WARNING: active tests are running against ${registered ? 'a production site' : 'a site that is not registered as local or staging (treat it as production)'}. They only read, but they appear in its logs.`;
}

export const proofSteps = (url) => `Prove you own it (a proof lasts 90 days): run "vsg verify ${url}", put the line it prints where it says, run "vsg verify ${url} --check", then run this command again.`;

/**
 * Returns { session, auth, info: { target, authorization }, flags } for run flags. Throws UsageError (exit 3) for an unregistered origin;
 * sends nothing. With `active` it returns a promise, because the ownership proof is checked first; without it, the result itself.
 */
export function prepareLive(urlText, { io, repo, rateFlag, active = false, resourcesFlag, offline = false }) {
  if (resourcesFlag !== undefined && !active) throw new UsageError('--resources is only used with --active.');
  refuseOffline(io, offline);
  const home = homeOf(io);
  const repoConfig = repo && fs.existsSync(path.join(repo, 'vsg.config.json')) ? loadConfig(repo) : null;
  const auth = authorize(urlText, { home, repoConfig, repoPath: repo });
  let rps = resolveRate(rateFlag, auth);
  for (const n of auth.notes) io.stderr(`Note: ${n}`);

  let activeOptions = null;
  let secret = null;
  if (active) {
    const { accounts, secrets } = readAccounts(io.env ?? {});
    const resources = loadResources({ repo, flag: resourcesFlag, cwd: io.cwd, origin: auth.origin, secrets });
    if (resources) resources.own = loadOwn({ repo, flag: resourcesFlag, cwd: io.cwd, origin: auth.origin, secrets });
    activeOptions = { version: vsgVersion(), accounts, secrets, resources, supabaseHosts: auth.supabaseHosts, signInHosts: auth.signInHosts, anonKey: String(io.env?.VSG_SUPABASE_ANON_KEY ?? '').trim() || null };
    if (rps > 2) io.stderr('Note: active tests never send more than 2 requests a second, so --rate is lowered to 2 for this run.');
    rps = Math.min(rps, 2);
  }
  // read for every run: without a proof that succeeds now, no guessed file is asked for on a site elsewhere
  if (!isLoopback(auth.hostname)) secret = readProof(home, auth.origin).secret ?? null;
  const session = createSession({ proofSecret: secret, version: vsgVersion(), origin: auth.origin, url: auth.url, displayUrl: auth.displayUrl, environment: auth.environment, rps, fetchImpl: io.fetchImpl, resolver: io.resolver ?? null, clock: io.clock ?? null, active: activeOptions });

  const prepared = (authorization) => ({ session, auth, info: { target: auth.displayUrl, authorization }, flags: { live: session } });
  if (!active) return prepared(auth.description);

  const warning = productionWarning(auth);
  if (warning) io.stderr(warning);
  const notice = databaseNotice(repo, activeOptions.anonKey, { loopback: isLoopback(auth.hostname), supabaseHosts: auth.supabaseHosts });
  if (notice) io.stderr(notice);
  return session.active.unlock(secret).then((proof) => {
    if (!proof.ok) throw new UsageError(`${auth.origin} is registered but ownership is not proven (${proof.reason}), so no active request was sent. ${proofSteps(auth.origin)}`);
    const how = proof.method === 'loopback' ? 'this machine, no proof needed' : `ownership proven by ${proof.method}`;
    return prepared(`${auth.description}; active tests (${how})${warning ? `. ${warning}` : ''}`);
  });
}

export function requireDirectory(dir, label = 'repository') {
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new UsageError(`"${dir}" is not a directory. Pass the ${label} path.`);
}
