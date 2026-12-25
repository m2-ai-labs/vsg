import { prisma } from './prisma';

export async function pruneSessions() {
  await prisma.session.deleteMany({ where: { expiresAt: { lt: new Date() } } });
}
