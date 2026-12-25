import os from 'node:os';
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
