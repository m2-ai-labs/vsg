import { prisma } from './db';
export const getUser = (id: string) => prisma.user.findUnique({ where: { id } });
