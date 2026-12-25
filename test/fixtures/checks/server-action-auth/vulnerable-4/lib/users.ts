import { prisma } from './db';
export async function deleteUserById(id: string) { return prisma.user.delete({ where: { id } }); }
