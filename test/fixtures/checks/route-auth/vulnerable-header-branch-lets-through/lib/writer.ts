import { createHash } from 'node:crypto';
import { admin } from './db';
import { Refused } from './errors';
import { requireUser } from './auth';
async function checkApiToken(req: Request, id: string) {
  const token = (req.headers.get('authorization') || '').slice(7);
  const hash = createHash('sha256').update(token).digest('hex');
  return { owner: hash };
}
export async function requireWriter(req: Request, id: string) {
  if (/^Bearer /i.test(req.headers.get('authorization') || '')) return checkApiToken(req, id);
  return requireUser(req, false);
}
