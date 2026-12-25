import { jwtVerify } from 'jose';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';

export async function verifySession() {
  const token = (await cookies()).get('session')?.value;
  if (!token) redirect('/login');
  const { payload } = await jwtVerify(token, new TextEncoder().encode(process.env.SESSION_SECRET));
  return { userId: payload.sub as string };
}
