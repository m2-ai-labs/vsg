// Runtime provenance: the identity of the VSG source that ran, recorded beside every result.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

function hashTree(root) {
  const hash = crypto.createHash('sha256');
  const walk = (dir, rel = '') => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      const child = path.join(dir, entry.name);
      const stat = fs.lstatSync(child);
      if (stat.isSymbolicLink()) throw new Error(`Runtime provenance rejected linked path ${childRel}.`);
      if (entry.isDirectory()) walk(child, childRel);
      else if (entry.isFile()) {
        hash.update(childRel);
        hash.update('\0');
        hash.update(fs.readFileSync(child));
        hash.update('\0');
      }
    }
  };
  walk(root);
  return hash.digest('hex');
}

const fileDigest = (file) => (fs.existsSync(file) && fs.statSync(file).isFile() ? sha256(fs.readFileSync(file)) : null);

/** Captures the VSG package that is executing the run: version, entrypoint, source, rules and tool registry digests. */
export function captureRuntimeProvenance({ runtimeRoot, extraChecks = [] }) {
  runtimeRoot = fs.realpathSync(path.resolve(runtimeRoot));
  const packageJson = JSON.parse(fs.readFileSync(path.join(runtimeRoot, 'package.json'), 'utf8'));
  return {
    schemaVersion: 2,
    kind: 'vsg-package',
    vsgVersion: packageJson.version,
    entrypointSha256: fileDigest(path.join(runtimeRoot, 'bin', 'vsg.mjs')),
    // which checks ran: all of VSG's source (the checks, and the core that gives them their files and judges their results), plus any
    // checks loaded from VSG_EXTRA_CHECKS_DIR
    checksDigest: extraChecks.length ? sha256([hashTree(path.join(runtimeRoot, 'src')), ...extraChecks.map((dir) => hashTree(path.resolve(dir)))].join('\n')) : hashTree(path.join(runtimeRoot, 'src')),
    rulesDigest: hashTree(path.join(runtimeRoot, 'rules')),
    registryDigest: hashTree(path.join(runtimeRoot, 'tools', 'registry')),
  };
}
