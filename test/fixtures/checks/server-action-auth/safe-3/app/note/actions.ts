'use server';
import { auth } from '@/lib/better';
import { headers } from 'next/headers';
import { db } from '@/lib/db';

export async function addNote(text: string) {
  const session = await auth.api.getSession({ headers: await headers() });
  if (!session) throw new Error('Unauthorized');
  await db.note.create({ data: { text, userId: session.user.id } });
}
