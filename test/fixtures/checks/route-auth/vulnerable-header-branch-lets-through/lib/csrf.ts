import { cookies } from 'next/headers';
import { admin } from './db';
export async function checkFormToken(req: Request) {
  const sent = req.headers.get('x-form-token');
  await admin.from('form_token_uses').insert({ sent });
  return { ok: sent === (await cookies()).get('form')?.value };
}
