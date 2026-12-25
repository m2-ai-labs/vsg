'use server';
import { cookies } from 'next/headers';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  (await cookies()).set('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });
  (await cookies()).set({ name: 'refresh_token', value: token, httpOnly: true });
}
