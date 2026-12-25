'use server';
import { prisma } from '@/lib/db';
import { getAuthedUser } from '#guards/guards';

export async function setBio(bio: string) {
  const user = await getAuthedUser();
  await prisma.user.update({ where: { id: user.id }, data: { bio } });
}
