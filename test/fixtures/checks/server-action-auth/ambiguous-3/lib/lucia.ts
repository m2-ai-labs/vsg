import { cookies } from 'next/headers';
import { validateSessionToken } from './lucia-session';
export async function getCurrentSession() {
  const token = (await cookies()).get('session')?.value ?? null;
  if (!token) return { session: null, user: null };
  return validateSessionToken(token);
}
