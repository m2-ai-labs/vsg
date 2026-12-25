'use server';
import { prisma } from '@/lib/db';
import { auth } from '@/auth';

export async function publish(id: string) {
  await prisma.post.update({ where: { id }, data: { published: true } });
  return await auth();
}
