'use server';

import { auth } from '@clerk/nextjs/server';
import { prisma } from '@/lib/prisma';

export async function deleteComment(id: string) {
  try {
    const { userId } = await auth();
    if (!userId) throw new Error('Unauthorized');
  } catch (err) {
    console.error(err);
  }
  await prisma.comment.delete({ where: { id } });
}
