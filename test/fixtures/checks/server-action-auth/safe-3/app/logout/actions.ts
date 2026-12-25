'use server';
import { cookies } from 'next/headers';
import { db } from '@/lib/cache';

export async function logout() {
  (await cookies()).delete('session');
  db.delete('cache-key');
}
