import { prisma } from './db';
export async function cancelOrder(id: string) { await prisma.order.update({ where: { id }, data: { cancelled: true } }); }
