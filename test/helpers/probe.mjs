// Loaded with `node --import` in front of the VSG command line by test/quick-guarantees.test.mjs. It records every child process and every
// file-system write, and refuses every network connection, so a test can prove what a run did and did not touch.
// Records go to the file named by VSG_PROBE_LOG, one JSON object per line.
import cp from 'node:child_process';
import dns from 'node:dns';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import path from 'node:path';

const log = process.env.VSG_PROBE_LOG;
const append = fs.appendFileSync.bind(fs);
const note = (kind, detail) => { try { append(log, `${JSON.stringify({ kind, detail })}\n`); } catch { /* the log is best effort */ } };
const asPath = (p) => (typeof p === 'string' || p instanceof URL || Buffer.isBuffer(p) ? path.resolve(p instanceof URL ? p.pathname : String(p)) : null);

// file-system writes: [function name, index of the argument that is written to]
const WRITES = [['writeFileSync', 0], ['appendFileSync', 0], ['mkdirSync', 0], ['rmSync', 0], ['rmdirSync', 0], ['unlinkSync', 0], ['renameSync', 1], ['copyFileSync', 1], ['cpSync', 1],
  ['mkdtempSync', 0], ['symlinkSync', 1], ['linkSync', 1], ['truncateSync', 0], ['createWriteStream', 0], ['writeFile', 0], ['appendFile', 0], ['mkdir', 0], ['rm', 0], ['rmdir', 0],
  ['unlink', 0], ['rename', 1], ['copyFile', 1], ['cp', 1], ['mkdtemp', 0], ['symlink', 1], ['truncate', 0]];
const wrapWrites = (target) => {
  for (const [name, arg] of WRITES) {
    const real = target[name];
    if (typeof real !== 'function') continue;
    target[name] = function probed(...args) { const p = asPath(args[arg]); if (p && p !== path.resolve(log)) note('write', p); return real.apply(this, args); };
  }
};
wrapWrites(fs);
wrapWrites(fs.promises);
for (const name of ['openSync', 'open']) {
  for (const target of [fs, fs.promises]) {
    const real = target[name];
    if (typeof real !== 'function') continue;
    target[name] = function probed(...args) { if (/[wa+]/.test(String(args[1] ?? 'r'))) { const p = asPath(args[0]); if (p) note('write', p); } return real.apply(this, args); };
  }
}

// child processes: recorded and allowed (the test decides which are acceptable)
for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync', 'exec', 'execSync', 'fork']) {
  const real = cp[name];
  cp[name] = function probed(...args) {
    note('process', String(args[0]));
    // the arguments of every git start, so a test can prove the safe settings were passed
    if (/(^|[\\/])git(\.exe)?$/i.test(String(args[0])) && Array.isArray(args[1])) note('git', args[1]);
    return real.apply(this, args);
  };
}

// network: recorded and refused
const refuse = (what) => { note('network', what); throw new Error(`probe: network access refused (${what})`); };
net.Socket.prototype.connect = function probed(...args) { return refuse(`connect ${JSON.stringify(args[0]) ?? ''}`); };
for (const name of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveTxt', 'resolveMx']) dns[name] = (host) => refuse(`dns ${host}`);
for (const name of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveTxt', 'resolveMx']) dns.promises[name] = async (host) => refuse(`dns ${host}`);
globalThis.fetch = async (url) => refuse(`fetch ${String(url?.url ?? url)}`);

syncBuiltinESMExports();
