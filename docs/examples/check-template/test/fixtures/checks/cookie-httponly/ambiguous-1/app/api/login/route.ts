import { cookies } from 'next/headers';
import { cookieOptions } from '@/lib/cookie-options';
import { createSession } from '@/lib/session';

export async function POST(request: Request) {
  const token = await createSession(await request.formData());
  (await cookies()).set('session', token, cookieOptions);
  return Response.json({ ok: true });
}
