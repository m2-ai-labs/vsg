// Fixture repositories that hold hostile-looking configuration are stored with renamed paths so they are inert in this repository
// (and so `vsg` scanning its own source stays clean): a "dot-" prefix on a directory stands for ".", and a ".fixture" suffix is dropped.
import fs from 'node:fs';
import path from 'node:path';

const real = (name) => name.replace(/^dot-/, '.').replace(/\.fixture$/, '');

/** Copies a fixture directory into dest, restoring the real file and directory names. Returns dest. */
export function materialize(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const to = path.join(dest, real(e.name));
    if (e.isDirectory()) materialize(path.join(src, e.name), to);
    else fs.copyFileSync(path.join(src, e.name), to);
  }
  return dest;
}
