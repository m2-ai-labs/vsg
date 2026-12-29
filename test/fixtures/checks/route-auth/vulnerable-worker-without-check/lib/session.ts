import { createHash } from 'node:crypto';
import { admin } from './db';
import { Refused } from './errors';
export function readBearer(h: Headers) { return (h.get('authorization') || '').replace(/^Bearer /, ''); }
export async function recordResult({ token, score }: { token: string; score: number }) {
  const hash = createHash('sha256').update(token).digest('hex');
  await admin.from('results').insert({ token_hash: hash, score });
}
