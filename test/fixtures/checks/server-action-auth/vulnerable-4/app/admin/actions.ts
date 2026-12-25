'use server';
import { prisma } from '@/lib/db';
import { getUser } from '@/lib/lookup';

export async function makeAdmin(userId: string) {
  const user = await getUser(userId);
  await prisma.user.update({ where: { id: user.id }, data: { role: 'admin' } });
}
