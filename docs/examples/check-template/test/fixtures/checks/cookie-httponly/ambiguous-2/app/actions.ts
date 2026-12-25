'use server';
import { cookies } from 'next/headers';
import { baseOptions } from '@/lib/cookie-options';
import { createSession } from '@/lib/session';

export async function signIn(formData: FormData) {
  const token = await createSession(formData);
  (await cookies()).set('session', token, { ...baseOptions, path: '/' });
}
