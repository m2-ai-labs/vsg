'use server';
import { prisma } from '@/lib/db';
import { getCurrentSession } from '@/lib/lucia';

export async function setLang(lang: string) {
  const { user } = await getCurrentSession();
  if (!user) throw new Error('no');
  await prisma.user.update({ where: { id: user.id }, data: { lang } });
}
