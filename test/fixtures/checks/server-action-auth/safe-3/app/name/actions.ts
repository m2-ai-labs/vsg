'use server';
import { prisma } from '@/lib/db';
import { verifySession } from '@/lib/dal';

export async function updateName(name: string) {
  const session = await verifySession();
  await prisma.user.update({ where: { id: session.userId }, data: { name } });
}
