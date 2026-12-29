// env-exposure: private values behind a browser-visible variable, and committed .env files.
// Behavior spec: docs/checks/env-exposure.md. Pure JavaScript; the only process is git, through repoFiles, to learn what is tracked.
import { repoFiles } from '../_lib/secrets.mjs';
import { examine } from './env.mjs';
import { envHistory } from './history.mjs';

export const id = 'env-exposure';
export const title = 'Private keys exposed to the browser through public environment variables';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 300;

export const applies = () => true;

export async function run(ctx) {
  const { files, tracked, git } = await repoFiles(ctx);
  const unread = [];
  const history = git ? await envHistory(ctx, tracked) : { files: new Map(), failed: false };
  if (history.failed) unread.push('the git history of environment files');
  const { findings, subjects } = examine(ctx, files, tracked, unread, history.files);
  return {
    status: 'ran',
    degraded: unread.length > 0, reason: unread.length ? `degraded: ${unread.length} file(s) could not be read, for example ${unread.slice(0, 3).join(', ')}` : '',
    findings,
    subjects,
    evidence: { filesListed: files.length, git, unreadFiles: unread },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
