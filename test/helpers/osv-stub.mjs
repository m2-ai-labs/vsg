// A local stand-in for the OSV API and the CISA list. It records every request. All packages and advisories are invented.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { discoverChecks } from '../../src/core/checks.mjs';
import { runPipeline } from '../../src/core/pipeline.mjs';
import { ALWAYS_SCAN } from './required.mjs';

export const advisory = (id, name, { fixed, introduced = '0', ecosystem = 'npm', ...rest } = {}) => ({
  id, summary: `Invented problem in ${name}`, database_specific: { severity: 'HIGH' },
  affected: [{ package: { name, ecosystem }, ranges: [{ type: 'SEMVER', events: [{ introduced }, ...(fixed ? [{ fixed }] : [])] }] }],
  ...rest,
});

/**
 * db: { packages: { 'npm:name@version': [id] }, vulns: { id: record }, kev: [cve] }. `handle(req, res, body)` may answer a request
 * itself by returning true. Returns { url, requests, flags, close }.
 */
export async function osvStub(db = {}, handle = () => false) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      requests.push({ method: req.method, path: req.url, headers: req.headers, body });
      if (handle(req, res, body)) return;
      const send = (x) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(x)); };
      if (req.url === '/v1/querybatch') {
        return send({ results: JSON.parse(body).queries.map((q) => {
          const ids = db.packages?.[`${q.package.ecosystem}:${q.package.name}@${q.version}`];
          return ids ? { vulns: ids.map((id) => ({ id })) } : {};
        }) });
      }
      const id = /^\/v1\/vulns\/([^/]+)$/.exec(req.url)?.[1];
      if (id && db.vulns?.[id]) return send(db.vulns[id]);
      if (req.url === '/kev.json') return send({ catalogVersion: 'test-1', vulnerabilities: (db.kev?.length ? db.kev : ['CVE-2000-0000']).map((cveID) => ({ cveID })) });
      res.statusCode = 404;
      return res.end('{}');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return {
    url, requests, flags: { depsAdvisories: { osvUrl: url, kevUrl: `${url}/kev.json` } },
    queried: () => requests.filter((r) => r.path === '/v1/querybatch').flatMap((r) => JSON.parse(r.body).queries),
    close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }),
  };
}

export function writeTree(dir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
}

let check;
export const depsCheck = async () => (check ??= (await discoverChecks()).find((c) => c.id === 'deps-advisories'));

// The other checks every scan requires are stood in for, so the verdict here depends on this check alone.
const others = ALWAYS_SCAN.filter((id) => id !== 'deps-advisories').map((id) => ({ id, title: id, modes: ['scan'], requiredIn: [], applies: () => true, run: async () => ({ status: 'ran', findings: [] }) }));

/** Runs the real check through the pipeline. Online runs require it, as the gate row will. */
export async function runDeps(repo, out, { stub, offline = false, flags = {} } = {}) {
  const c = { ...await depsCheck(), requiredIn: offline ? [] : ['scan'] };
  const result = await runPipeline({ mode: 'scan', repo, out, checks: [c, ...others], flags: { offline, noReview: true, ...(stub?.flags ?? {}), ...flags } });
  return { ...result, check: result.coverage.find((x) => x.id === 'deps-advisories'), mine: result.findings.filter((f) => f.check === 'deps-advisories') };
}
