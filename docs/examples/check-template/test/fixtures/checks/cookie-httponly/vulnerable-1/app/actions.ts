'use server';
import { cookies } from 'next/headers';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  const store = await cookies();
  store.set('session', token);
}
