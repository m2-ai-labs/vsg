// Loaded first by every Node program that a proof command starts, through NODE_OPTIONS (guard.mjs; docs/review.md, "What a test may reach").
// It does three things: connections to anything but this computer are refused, the program ends itself when its time is up, and it leaves a
// note with its process id, so that VSG can end what is still running afterwards. The assistant's own program is left alone, because it has
// to reach its service. It loads nothing but Node's own modules.
'use strict';

const path = require('node:path');

const LOADED = Symbol.for('vsg.proof.net');
const env = process.env;
const [parent, script] = String(env.VSG_PROOF_ASSISTANT || '').split('|');
const isAssistant = (parent && Number(parent) === process.ppid) || (script && process.argv[1] && path.resolve(process.argv[1]) === path.resolve(script));

if (!isAssistant && !process[LOADED]) {
  process[LOADED] = true;
  refuseTheNetwork();
  if (require('node:worker_threads').isMainThread) { endInTime(); leaveNote(); }
}

function isHere(host) {
  if (host === undefined || host === null || host === '') return true; // Node takes localhost then
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '::' || h === '0.0.0.0' || /^(?:::ffff:)?127(?:\.\d{1,3}){3}$/.test(h);
}
function refusal(host) {
  const e = new Error(`VSG refused a connection to ${host}: a test may reach only this computer. Replace the outside service with a stand-in.`);
  e.code = 'ERR_VSG_OUTSIDE';
  return e;
}

function refuseTheNetwork() {
  const net = require('node:net');
  const connect = net.Socket.prototype.connect; // http, https, tls, fetch and WebSocket all end up here
  net.Socket.prototype.connect = function guarded(...args) {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    const isPath = typeof first === 'string' && !/^\d+$/.test(first);
    const host = first !== null && typeof first === 'object' ? (first.path ? undefined : first.host) : isPath ? undefined : typeof args[1] === 'string' ? args[1] : undefined;
    if (isHere(host)) return connect.apply(this, args);
    process.nextTick(() => this.destroy(refusal(host)));
    return this;
  };

  const { Socket } = require('node:dgram');
  for (const name of ['send', 'connect']) {
    const real = Socket.prototype[name];
    Socket.prototype[name] = function guarded(...args) {
      const host = args.slice(1).find((a) => typeof a === 'string');
      if (!isHere(host)) throw refusal(host);
      return real.apply(this, args);
    };
  }

  // a question to a name server leaves the computer as well
  const dns = require('node:dns');
  const ask = (target, promises) => {
    for (const name of Object.keys(Object.getOwnPropertyDescriptors(target))) {
      if (!/^(?:lookup|resolve\w*|reverse)$/.test(name) || typeof target[name] !== 'function') continue;
      const real = target[name];
      target[name] = function guarded(host, ...rest) {
        if (isHere(host)) return real.call(this, host, ...rest);
        if (promises) return Promise.reject(refusal(host));
        const done = rest.find((a) => typeof a === 'function');
        if (!done) throw refusal(host);
        process.nextTick(done, refusal(host));
        return undefined;
      };
    }
  };
  ask(dns, false);
  ask(dns.promises, true);
  ask(dns.Resolver.prototype, false);
  ask(dns.promises.Resolver.prototype, true);
  require('node:module').syncBuiltinESMExports();
}

function endInTime() {
  const limit = Number(env.VSG_PROOF_LIMIT_MS);
  if (limit > 0) setTimeout(() => { process.stdout.write('\nStopped by VSG: the time for this command was over.\n', () => process.exit(1)); setTimeout(() => process.exit(1), 1000); }, limit).unref();
}

function leaveNote() {
  const dir = env.VSG_PROOF_RUNNING;
  if (!dir) return;
  const fs = require('node:fs');
  const { unlinkSync } = fs;
  const file = path.join(dir, String(process.pid));
  try { fs.writeFileSync(file, String(Math.round(Date.now() - process.uptime() * 1000))); } catch { return; }
  process.on('exit', () => { try { unlinkSync(file); } catch { /* VSG removed it */ } });
}
