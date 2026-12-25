'use server';
import { prisma } from '@/lib/db';
import { withAuth } from '@/lib/with-auth';

export const removePost = withAuth(async (id: string) => {
  await prisma.post.delete({ where: { id } });
});
