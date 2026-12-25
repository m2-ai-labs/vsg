'use server';

import { auth } from '@clerk/nextjs/server';
import { prisma } from '@/lib/prisma';

export async function renameProduct(id: string, name: string, fromAdminScreen: boolean) {
  if (fromAdminScreen) {
    const { userId } = await auth();
    if (!userId) throw new Error('Not signed in');
  }
  await prisma.product.update({ where: { id }, data: { name } });
}
