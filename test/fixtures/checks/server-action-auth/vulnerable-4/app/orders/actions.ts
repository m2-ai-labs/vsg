'use server';
import { prisma } from '@/lib/db';
import { getSession } from '@/lib/checkout';

export async function markPaid(orderId: string, sessionId: string) {
  await getSession(sessionId);
  await prisma.order.update({ where: { id: orderId }, data: { paid: true } });
}
