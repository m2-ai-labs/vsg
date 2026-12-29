import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const packageRoot = fileURLToPath(new URL('../..', import.meta.url));
export const defaultRegistryDir = path.join(packageRoot, 'tools', 'registry');
export const defaultChecksDir = path.join(packageRoot, 'src', 'checks');
export const platformKey = () => `${process.platform}-${process.arch}`;

export function vsgHome() {
  return process.env.VSG_HOME || path.join(os.homedir(), '.vsg');
}

export function toolsDir() {
  if (process.env.VSG_TOOLS_DIR) return process.env.VSG_TOOLS_DIR;
  if (process.platform === 'win32') {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'vsg', 'tools');
  }
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'vsg', 'tools');
}

/**
 * How this VSG was started, as a command that can be typed again in PowerShell and in bash: "vsg" when it is installed, the npx form when npx
 * fetched it or runs the project's own copy, and the file itself for a copy of the repository.
 */
export function howStarted({ env = process.env, entry = process.argv[1], root = packageRoot } = {}) {
  const inside = root.split(/[\\/]/);
  if (env.npm_command === 'exec') {
    if (inside.includes('node_modules') && !inside.includes('_npx')) return 'npx vsg';
    const { name, version } = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
    return `npx -y ${name}@${version}`;
  }
  const file = path.join(root, 'bin', 'vsg.mjs');
  if (inside.includes('node_modules') || !entry || path.resolve(entry) !== file) return 'vsg';
  const shown = file.replaceAll('\\', '/');
  return `node ${/[^\w./:-]/.test(shown) ? (shown.includes("'") ? `"${shown}"` : `'${shown}'`) : shown}`;
}
