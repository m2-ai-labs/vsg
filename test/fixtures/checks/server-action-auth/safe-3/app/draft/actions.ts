'use server';
import { prisma } from '@/lib/db';
import { auth } from '@clerk/nextjs/server';

export async function saveDraft(text: string) {
  const { userId } = await auth();
  if (!userId) return { error: 'Not signed in' };
  await prisma.draft.create({ data: { text, userId } });
}
