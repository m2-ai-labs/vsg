import { cookies } from 'next/headers';
import { auth } from './auth';

export async function loadViewer() {
  const session = await auth.api.getSession({ headers: await cookies() });
  if (!session) throw new Error('Not signed in');
  return session.user;
}
