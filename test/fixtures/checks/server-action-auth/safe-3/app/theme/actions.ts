'use server';
import { prisma } from '@/lib/db';
import { checkUser, getAuthedUser } from '@/lib/auth';

export async function setTheme(theme: string) {
  const user = await checkUser();
  await prisma.user.update({ where: { id: user.id }, data: { theme } });
}
