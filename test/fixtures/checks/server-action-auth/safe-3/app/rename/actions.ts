'use server';
import { prisma } from '@/lib/db';
import { auth } from '@clerk/nextjs/server';

export async function rename(name: string) {
  const { userId } = await auth.protect();
  await prisma.user.update({ where: { id: userId }, data: { name } });
}
