import { ok } from '@/lib/http';
import { findByToken } from '@/lib/db';

export async function GET(request: Request) {
  const token = request.headers.get('authorization')?.replace('Bearer ', '');
  const account = await findByToken(token);
  return ok(account);
}
