// vsg verify <url> [--check | --withdraw | --from-capture <file>] (docs/live-contract.md, sections 2 and 3): sets up, tests and
// removes the proof that the builder owns a site, and turns a browser capture into a list of addresses for the builder to edit.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../core/accept.mjs';
import { UsageError } from '../core/errors.mjs';
import { vsgVersion } from '../core/pipeline.mjs';
import { dnsName, ensureProof, PROOF_DAYS, PROOF_PATH, proofLine, readProof, withdrawProof } from '../live/proof.mjs';
import { candidatesFromCapture, useHideKey } from '../live/resources.mjs';
import { createSession } from '../live/session.mjs';
import { authorize, isLoopback, parseTargetUrl } from '../live/targets.mjs';
import { homeOf, refuseOffline, requireDirectory } from './live-common.mjs';

export default {
  name: 'verify',
  summary: 'Prove you own a site, which the active live tests require',
  usage: '<url>',
  maxPositionals: 1,
  purpose: 'Without options, creates a proof line for the site\'s origin (scheme, host and port) and says where to put it: in a small text file on the site, or in a DNS TXT record. It sends nothing. With --check, looks for that proof the way an active run will; the origin must be registered (see vsg url --help). With --withdraw, forgets the proof. With --from-capture, turns a browser capture (HAR) into a list in your VSG home with every address switched off, for you to read and switch on; it sends nothing. A site on this machine (localhost, 127.0.0.1) needs no proof.',
  options: [
    { flag: '--check', type: 'bool', help: 'Test whether the proof is in place; changes nothing' },
    { flag: '--withdraw', type: 'bool', help: 'Forget the proof for this origin; then delete the published line' },
    { flag: '--from-capture', type: 'string', arg: 'file', help: 'Write a list of addresses, all switched off, from a browser capture (HAR) file into the VSG home' },
    { flag: '--repo', type: 'string', arg: 'dir', help: 'With --check: product repository whose vsg.config.json urls register the origin (default: the current directory when it has a vsg.config.json)' },
  ],
  examples: ['vsg verify https://preview.example.com', 'vsg verify https://preview.example.com --check', 'vsg verify --withdraw https://preview.example.com', 'vsg verify https://preview.example.com --from-capture session.har'],
  async run(args, io) {
    const urlText = args.positionals[0];
    if (!urlText) throw new UsageError('vsg verify needs the URL of your site. Run vsg verify --help.');
    const home = homeOf(io);
    const url = parseTargetUrl(urlText);
    const say = (result, lines, code) => {
      if (args.flags.json) io.stdout(JSON.stringify({ origin: url.origin, ...result }));
      else for (const l of lines) io.stdout(l);
      return code;
    };
    const capture = args.flags.fromCapture ?? args.flags['from-capture'];
    if ([args.flags.check, args.flags.withdraw, capture !== undefined].filter(Boolean).length > 1) throw new UsageError('Use only one of --check, --withdraw and --from-capture.');
    if (capture !== undefined) {
      useHideKey(home);
      return fromCapture(path.resolve(io.cwd, capture), home, url, say);
    }
    if (args.flags.withdraw) {
      const had = withdrawProof(home, url.origin);
      if (!had) throw new UsageError(`Nothing was withdrawn: there is no proof for ${url.origin} on this machine. Check the address: the proof belongs to the exact scheme, host and port.`);
      return say({ withdrawn: had }, [
        `Withdrawn: VSG on this machine no longer holds a proof for ${url.origin}.`,
        `Now delete the published line: the file ${url.origin}${PROOF_PATH}, or the TXT record ${dnsName(url.hostname)}.`,
      ], 0);
    }
    if (isLoopback(url.hostname)) return say({ proofNeeded: false }, [`${url.origin} is on this machine, so no ownership proof is needed.`], 0);

    if (!args.flags.check) {
      const renewed = readProof(home, url.origin).expired === true;
      const line = proofLine(ensureProof(home, url.origin), url.origin);
      return say({ file: `${url.origin}${PROOF_PATH}`, dnsName: dnsName(url.hostname), line, renewed }, [
        ...(renewed ? [`The earlier proof for ${url.origin} is more than ${PROOF_DAYS} days old. The line below is a NEW one: replace the old published line with it.`, ''] : []),
        `Ownership proof for ${url.origin}. Do ONE of these.`,
        '',
        `  1. File: make ${url.origin}${PROOF_PATH} return this one line:`,
        `       ${line}`,
        `     (In Next.js, save the line as public${PROOF_PATH} and deploy.)`,
        '',
        `  2. DNS: add a TXT record named ${dnsName(url.hostname)} with this value:`,
        `       ${line}`,
        '',
        `Then run: vsg verify ${url.origin} --check`,
        '',
        `The file must be served as plain text and hold only that line. The proof lasts ${PROOF_DAYS} days. To remove it sooner: vsg verify --withdraw ${url.origin}`,
      ], 0);
    }

    refuseOffline(io);
    let repo = args.flags.repo ? path.resolve(io.cwd, args.flags.repo) : null;
    if (repo) requireDirectory(repo);
    else if (fs.existsSync(path.join(io.cwd, 'vsg.config.json'))) repo = io.cwd;
    const auth = authorize(urlText, { home, repoConfig: repo && fs.existsSync(path.join(repo, 'vsg.config.json')) ? loadConfig(repo) : null, repoPath: repo });
    const held = readProof(home, auth.origin);
    if (held.expired) throw new UsageError(`The proof for ${auth.origin} is more than ${PROOF_DAYS} days old. Run vsg verify ${auth.origin} and replace the published line.`);
    if (!held.secret) throw new UsageError(`There is no proof line for ${auth.origin} yet. Run vsg verify ${auth.origin} first.`);
    const session = createSession({ origin: auth.origin, url: auth.url, fetchImpl: io.fetchImpl, resolver: io.resolver ?? null, active: { version: vsgVersion() } });
    const proof = await session.active.checkProof(held.secret);
    return say({ proven: proof.ok, ...(proof.ok ? { method: proof.method } : { reason: proof.reason }) },
      [proof.ok ? `Proven: ${auth.origin} (by ${proof.method}).` : `Not proven: ${auth.origin}. ${proof.reason}.`], proof.ok ? 0 : 3);
  },
};

/** Writes the list a capture suggests into the VSG home. Sends nothing, and prints counts only: a capture holds private addresses. */
function fromCapture(file, home, url, say) {
  let data;
  try { data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch (e) {
    // never the parser's message: it quotes the file, and a capture file holds cookies
    throw new UsageError(`The capture file ${e.code ? `could not be read (${e.code})` : 'is not valid JSON'}.`);
  }
  const { resources, refused } = candidatesFromCapture(data, url.origin);
  const out = path.join(home, 'captures', `${url.host.replace(/[^A-Za-z0-9.-]/g, '_')}-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(2).toString('hex')}.json`);
  try {
    fs.mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
    fs.writeFileSync(out, `${JSON.stringify({ resources }, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  } catch (e) { throw new UsageError(`${out} could not be written (${e.code}).`); }
  return say({ written: out, addresses: resources.length, refused }, [
    `Wrote ${resources.length} address(es) to ${out}. Every one is switched off. Nothing was sent.`,
    ...(refused ? [`${refused} of them look like they change something; each says so.`] : []),
    'Open the file and set "enabled": true only on addresses that show something belonging to account A and change nothing when opened.',
    'Private parts of addresses are written as [hidden-...]: put the real value back before you switch such an entry on.',
    'Add "sessionCheck": an address that any signed-in account can read and a visitor cannot.',
    `Then run: vsg release --url ${url.origin} --active --resources "${out}"`,
    'Delete the capture file: it holds your cookies.',
  ], 0);
}
