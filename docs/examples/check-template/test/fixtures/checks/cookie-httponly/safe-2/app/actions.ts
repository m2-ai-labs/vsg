'use server';
import { cookies } from 'next/headers';

const settings = new Map<string, string>();

export async function saveTheme(theme: string) {
  (await cookies()).set('theme', theme);
  settings.set('session', theme);
}

export async function signOut() {
  (await cookies()).set('session', '', { maxAge: 0 });
}
