import { createHash } from 'node:crypto';
import { admin } from './db';
export async function checkKey(req: Request) {
  const sent = req.headers.get('x-api-key') ?? '';
  const { data } = await admin.from('keys').select('org').eq('hash', createHash('sha256').update(sent).digest('hex')).maybeSingle();
  if (!data) throw new Error('bad key');
  return data;
}
