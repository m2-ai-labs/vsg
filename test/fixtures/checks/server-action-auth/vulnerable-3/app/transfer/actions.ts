'use server';
import { prisma } from '@/lib/db';

export async function transferCredits(from: string, to: string, n: number) {
  await prisma.$transaction(async (tx) => {
    await tx.account.update({ where: { id: from }, data: { credits: { decrement: n } } });
    await tx.account.update({ where: { id: to }, data: { credits: { increment: n } } });
  });
}
